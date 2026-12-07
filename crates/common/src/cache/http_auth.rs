/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{HttpAuthCache, auth::TokenScope};
use ahash::AHashMap;
use quick_cache::sync::DefaultLifecycle;
use siphasher::sip128::{Hasher128, SipHasher13};
use std::{
    hash::{BuildHasher, Hash, Hasher},
    sync::atomic::{AtomicU64, Ordering},
};
use store::rand;
use tokio::sync::{Mutex, MutexGuard};
use utils::cache::{Cache, CacheItemWeight, TtlClock};

pub struct HttpAuthEntries {
    entries: Cache<
        HttpAuthKey,
        HttpAuthCache,
        DefaultLifecycle<HttpAuthKey, HttpAuthCache>,
        HttpAuthKeyHasher,
    >,
    keys: (u64, u64),
    clock: TtlClock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpAuthKey([u64; 2]);

#[derive(Debug, Clone, Copy, Default)]
pub struct HttpAuthKeyHasher(u64);

#[derive(Debug, Default)]
pub struct GrantRevocations {
    epoch: AtomicU64,
    change: Mutex<()>,
    push_access_changes: parking_lot::Mutex<PushAccessChanges>,
}

#[derive(Debug, Default)]
struct PushAccessChanges {
    all: RevocationEpoch,
    owners: AHashMap<u32, RevocationEpoch>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct RevocationEpoch(u64);

pub struct RevocationChange<'a> {
    epoch: &'a AtomicU64,
    _lock: MutexGuard<'a, ()>,
}

impl Drop for RevocationChange<'_> {
    fn drop(&mut self) {
        self.epoch.fetch_add(1, Ordering::Release);
    }
}

impl RevocationEpoch {
    fn is_stable(self) -> bool {
        self.0 & 1 == 0
    }
}

impl HttpAuthEntries {
    pub fn new(weight_capacity: u64) -> Self {
        HttpAuthEntries {
            entries: Cache::new_with_hasher(
                weight_capacity,
                (size_of::<HttpAuthKey>() + size_of::<HttpAuthCache>()) as u64,
            )
            .with_name("httpAuth"),
            keys: (rand::random(), rand::random()),
            clock: TtlClock::new(),
        }
    }

    fn key(&self, token: &str) -> HttpAuthKey {
        let mut hasher = SipHasher13::new_with_keys(self.keys.0, self.keys.1);
        hasher.write(token.as_bytes());
        let hash = hasher.finish128();
        HttpAuthKey([hash.h1, hash.h2])
    }

    #[inline]
    pub fn get(&self, token: &str) -> Option<HttpAuthCache> {
        self.entries.get(&self.key(token))
    }

    #[inline]
    pub fn remove(&self, token: &str) {
        self.entries.remove(&self.key(token));
    }

    #[inline]
    pub fn is_live(&self, entry: &HttpAuthCache) -> bool {
        self.clock.is_live(entry.expires)
    }

    #[inline]
    pub fn expires_in(&self, ttl_secs: u64) -> u32 {
        self.clock
            .now()
            .saturating_add(u32::try_from(ttl_secs).unwrap_or(u32::MAX))
    }

    pub fn retain(&self, f: impl Fn(&HttpAuthCache) -> bool) {
        self.entries.inner().retain(|_, entry| f(entry));
    }

    pub fn weight(&self) -> u64 {
        self.entries.weight()
    }

    fn insert(&self, key: HttpAuthKey, entry: HttpAuthCache) {
        self.entries.insert(key, entry);
    }

    pub(super) fn clear(&self) {
        self.entries.clear();
    }

    pub(super) fn evict_grants(&self, grant_ids: &[u64]) {
        self.retain(|entry| {
            entry
                .token_scope
                .and_then(TokenScope::grant_id)
                .is_none_or(|grant_id| !grant_ids.contains(&grant_id))
        });
    }
}

impl GrantRevocations {
    #[inline]
    pub fn epoch(&self) -> RevocationEpoch {
        RevocationEpoch(self.epoch.load(Ordering::Acquire))
    }

    pub fn last_push_access_change(&self, owner: u32) -> RevocationEpoch {
        let changes = self.push_access_changes.lock();
        changes.owners.get(&owner).copied().unwrap_or(changes.all)
    }

    // Both recording methods run inside the epoch guard. Use its closing (even)
    // epoch so publications made while the write was in progress are also stale.
    pub(super) fn record_push_access_changes(&self, owners: impl IntoIterator<Item = u32>) {
        let epoch = RevocationEpoch(self.epoch().0 + 1);
        self.push_access_changes
            .lock()
            .owners
            .extend(owners.into_iter().map(|owner| (owner, epoch)));
    }

    pub(super) fn record_all_push_access_changes(&self) {
        let mut changes = self.push_access_changes.lock();
        changes.all = RevocationEpoch(self.epoch().0 + 1);
        changes.owners.clear();
    }

    pub async fn stable_epoch(&self) -> RevocationEpoch {
        let _lock = self.change.lock().await;
        self.epoch()
    }

    pub async fn is_current(&self, epoch: RevocationEpoch) -> bool {
        let _lock = self.change.lock().await;
        self.epoch() == epoch
    }

    pub async fn begin_change(&self) -> RevocationChange<'_> {
        let lock = self.change.lock().await;
        self.epoch.fetch_add(1, Ordering::AcqRel);
        RevocationChange {
            epoch: &self.epoch,
            _lock: lock,
        }
    }

    pub(super) fn begin_change_in_place(&self) -> RevocationChange<'_> {
        // The synchronous cache invalidation callers run on the multi-thread server runtime.
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(self.begin_change())
        })
    }

    pub fn insert(
        &self,
        entries: &HttpAuthEntries,
        token: &str,
        entry: HttpAuthCache,
        epoch: RevocationEpoch,
    ) {
        if epoch.is_stable() && self.epoch() == epoch {
            let key = entries.key(token);
            entries.insert(key, entry);
            if self.epoch() != epoch {
                entries.entries.remove(&key);
            }
        }
    }
}

impl Hash for HttpAuthKey {
    #[inline(always)]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.0[0]);
    }
}

impl Hasher for HttpAuthKeyHasher {
    #[inline(always)]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(byte);
        }
    }

    #[inline(always)]
    fn write_u64(&mut self, value: u64) {
        self.0 = value;
    }
}

impl BuildHasher for HttpAuthKeyHasher {
    type Hasher = HttpAuthKeyHasher;

    #[inline(always)]
    fn build_hasher(&self) -> Self::Hasher {
        HttpAuthKeyHasher(0)
    }
}

impl CacheItemWeight for HttpAuthKey {
    fn weight(&self) -> u64 {
        size_of::<HttpAuthKey>() as u64
    }
}

#[cfg(test)]
mod epoch_tests {
    use super::*;

    #[tokio::test]
    async fn publication_between_access_changes_is_stale_without_revalidation() {
        let revocations = GrantRevocations::default();
        let before = revocations.epoch();
        let revoke = revocations.begin_change().await;
        revocations.record_push_access_changes([7]);
        let during_revoke = revocations.epoch();
        drop(revoke);
        let between = revocations.epoch();
        let restore = revocations.begin_change().await;
        revocations.record_push_access_changes([7]);
        let during_restore = revocations.epoch();
        drop(restore);

        let cutoff = revocations.last_push_access_change(7);
        assert!(before < cutoff && during_revoke < cutoff);
        assert!(between < cutoff && during_restore < cutoff);
        assert_eq!(revocations.epoch(), cutoff);
        assert_eq!(revocations.last_push_access_change(8), before);

        let grant_eviction = revocations.begin_change().await;
        drop(grant_eviction);
        assert_eq!(revocations.last_push_access_change(7), cutoff);

        let reload = revocations.begin_change().await;
        revocations.record_all_push_access_changes();
        drop(reload);
        assert_eq!(revocations.last_push_access_change(7), revocations.epoch());
        assert_eq!(revocations.last_push_access_change(8), revocations.epoch());
    }

    #[tokio::test]
    async fn writers_serialize_and_stale_epochs_cannot_admit() {
        let revocations = GrantRevocations::default();
        let initial = revocations.stable_epoch().await;
        assert!(revocations.is_current(initial).await);
        let first = revocations.begin_change().await;
        assert_eq!(revocations.epoch(), RevocationEpoch(1));
        let stale_admission = revocations.is_current(initial);
        tokio::pin!(stale_admission);
        assert!(futures::poll!(stale_admission.as_mut()).is_pending());
        let second = revocations.begin_change();
        tokio::pin!(second);
        assert!(futures::poll!(second.as_mut()).is_pending());
        drop(first);

        assert!(!stale_admission.await);
        let second = second.await;
        assert_eq!(revocations.epoch(), RevocationEpoch(3));
        drop(second);
        let current = revocations.stable_epoch().await;
        assert_eq!(current, RevocationEpoch(4));
        assert!(revocations.is_current(current).await);
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/common/src/cache/http_auth/tests.rs"]
mod tests;
