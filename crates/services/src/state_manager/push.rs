/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    Event,
    http::{PushOutcome, build_push_client, http_request},
};
use crate::state_manager::{DeliveryResult, PushBatch, PushRegistration};
use common::{
    BuildServer, IPC_CHANNEL_BUFFER, Inner, LONG_1Y_SLUMBER, Server,
    auth::BuildAccessToken,
    cache::http_auth::RevocationEpoch,
    ipc::{PushEvent, PushNotification},
};
use email::push::{PushSubscription, PushSubscriptions, Urgency};
#[cfg(not(feature = "enterprise"))]
use registry::schema::structs::Domain;
use registry::{
    schema::{enums::Permission, prelude::ObjectType, structs::Account},
    types::id::ObjectId,
};
use std::{
    collections::hash_map::Entry,
    sync::Arc,
    time::{Duration, Instant},
};
use store::{
    Serialize, ValueKey,
    ahash::{AHashMap, AHashSet},
    write::{Archive, ArchiveBytes, Archiver, BatchBuilder, now},
};
use tokio::sync::mpsc;
use trc::{AddContext, PushSubscriptionEvent, ServerEvent};
use types::{collection::Collection, field::PrincipalField, id::Id};
use utils::outbound::OutboundClient;

pub fn spawn_push_manager(inner: Arc<Inner>) -> mpsc::Sender<Event> {
    let (push_tx_, mut push_rx) = mpsc::channel::<Event>(IPC_CHANNEL_BUFFER);
    let push_tx = push_tx_.clone();
    let (register_tx, mut register_rx) = mpsc::unbounded_channel::<PushEvent>();
    let router_tx = inner.ipc.push_tx.clone();

    tokio::spawn(async move {
        while let Some(event) = register_rx.recv().await {
            if router_tx.send(event).await.is_err() {
                trc::event!(
                    Server(ServerEvent::ThreadError),
                    Details = "Error sending push server registration.",
                    CausedBy = trc::location!()
                );
                break;
            }
        }
    });

    tokio::spawn(async move {
        let mut push_servers: AHashMap<Id, PushRegistration> = AHashMap::default();
        let mut account_push_ids: AHashMap<u32, AHashSet<Id>> = AHashMap::default();
        let mut dropped_owners = AHashSet::default();
        let mut last_verify: AHashMap<u32, (Instant, u32, bool)> = AHashMap::default();
        let mut pending_verify: AHashMap<u32, (Instant, Arc<PushSubscription>)> =
            AHashMap::default();
        let mut next_verify: Option<Instant> = None;
        let mut last_retry = Instant::now();
        let mut retry_timeout = LONG_1Y_SLUMBER;
        let mut retry_ids = AHashSet::default();
        let push_client = build_push_client(inner.clone());

        // Load active subscriptions on startup
        {
            let server = inner.build_server();

            if server.core.network.roles.push_notifications {
                match server
                    .document_ids(
                        u32::MAX,
                        Collection::Principal,
                        PrincipalField::PushSubscriptions,
                    )
                    .await
                {
                    Ok(account_ids) => {
                        for account_id in account_ids {
                            if server.core.jmap.push_total_shards <= 1
                                || account_id % server.core.jmap.push_total_shards
                                    == server.registry().cluster_push_shard()
                            {
                                // Load push subscriptions for account
                                let (server, validated_epoch, loaded) =
                                    load_current_subscriptions(&inner, account_id).await;
                                let (subscriptions, member_account_ids) = match loaded {
                                    Ok(Some(subscriptions)) => subscriptions,
                                    Ok(None) => {
                                        dropped_owners.insert(account_id);
                                        continue;
                                    }
                                    Err(err) => {
                                        trc::error!(err.caused_by(trc::location!()));
                                        dropped_owners.insert(account_id);
                                        continue;
                                    }
                                };
                                let current_time = now();
                                for subscription in subscriptions
                                    .subscriptions
                                    .into_iter()
                                    .filter(|s| s.verified && s.expires > current_time)
                                {
                                    let id = Id::from_parts(subscription.id, account_id);
                                    let subscription = Arc::new(subscription);

                                    for account_id in &member_account_ids {
                                        account_push_ids.entry(*account_id).or_default().insert(id);
                                    }
                                    push_servers.insert(
                                        id,
                                        PushRegistration {
                                            member_account_ids: member_account_ids.clone(),
                                            num_attempts: 0,
                                            last_request: Instant::now()
                                                - (server.core.jmap.push_throttle
                                                    + Duration::from_millis(1)),
                                            pending: PushBatch::default(),
                                            server: subscription,
                                            in_flight: None,
                                            validated_epoch,
                                        },
                                    );
                                }
                            }
                        }
                    }
                    Err(err) => {
                        trc::error!(err.caused_by(trc::location!()));
                    }
                }

                // Subscribe to push events
                if !account_push_ids.is_empty()
                    && register_tx
                        .send(PushEvent::PushServerRegister {
                            activate: account_push_ids.keys().copied().collect(),
                            expired: vec![],
                        })
                        .is_err()
                {
                    trc::event!(
                        Server(ServerEvent::ThreadError),
                        Details = "Error sending state change.",
                        CausedBy = trc::location!()
                    );
                }
            }
        }

        loop {
            let current_instant = Instant::now();
            let mut event = if next_verify.is_some_and(|due| due <= current_instant) {
                let mut owners = Vec::new();
                next_verify = None;
                for (&owner, (due, _)) in &pending_verify {
                    if *due <= current_instant {
                        owners.push(owner);
                    } else {
                        next_verify = Some(next_verify.map_or(*due, |next| next.min(*due)));
                    }
                }
                Some(Event::AccessChanged {
                    account_ids: Some(owners),
                })
            } else {
                let wait_timeout = next_verify.map_or(retry_timeout, |due| {
                    retry_timeout.min(due.saturating_duration_since(current_instant))
                });
                match tokio::time::timeout(wait_timeout, push_rx.recv()).await {
                    Ok(Some(event)) => Some(event),
                    Ok(None) => break,
                    Err(_) => None,
                }
            };

            // Load settings
            let server = inner.build_server();
            let push_attempt_interval = server.core.jmap.push_attempt_interval;
            let push_attempts_max = server.core.jmap.push_attempts_max;
            let push_retry_interval = server.core.jmap.push_retry_interval;
            let push_throttle = server.core.jmap.push_throttle;

            while let Some(current_event) = event.take() {
                match current_event {
                    Event::Update { .. } | Event::AccessChanged { .. } => {
                        let (owner_ids, subscription_update) = match current_event {
                            Event::Update { account_id } => (Some(vec![account_id]), true),
                            Event::AccessChanged { account_ids } => (account_ids, false),
                            _ => unreachable!(),
                        };
                        let mut owner_ids = owner_ids.unwrap_or_else(|| {
                            push_servers
                                .keys()
                                .map(|id| id.document_id())
                                .chain(dropped_owners.iter().copied())
                                .chain(pending_verify.keys().copied())
                                .chain(
                                    last_verify
                                        .iter()
                                        .filter_map(|(&id, &(_, _, active))| active.then_some(id)),
                                )
                                .collect()
                        });
                        owner_ids.sort_unstable();
                        owner_ids.dedup();
                        for account_id in owner_ids {
                            let (server, validated_epoch, loaded) =
                                load_current_subscriptions(&inner, account_id).await;
                            let cutoff = inner
                                .cache
                                .grant_revocations
                                .last_push_access_change(account_id);
                            let (subscriptions, member_account_ids) = match loaded {
                                Ok(Some(subscriptions)) => {
                                    dropped_owners.remove(&account_id);
                                    subscriptions
                                }
                                Ok(None) => {
                                    dropped_owners.insert(account_id);
                                    last_verify.remove(&account_id);
                                    (PushSubscriptions::default(), Vec::new())
                                }
                                Err(err) => {
                                    trc::error!(err.caused_by(trc::location!()));
                                    // An unavailable read is not a decision to discard queued work.
                                    if let Some((due, _)) = pending_verify.get_mut(&account_id) {
                                        *due = (*due).max(Instant::now() + push_retry_interval);
                                        next_verify =
                                            Some(next_verify.map_or(*due, |next| next.min(*due)));
                                    }
                                    continue;
                                }
                            };
                            let deferred = pending_verify.remove(&account_id);
                            // Reload only subscriptions owned by this account, not other owners
                            // who receive notifications for it through group membership.
                            let mut remove_push_ids = account_push_ids
                                .get(&account_id)
                                .into_iter()
                                .flatten()
                                .filter(|id| id.document_id() == account_id)
                                .copied()
                                .collect::<AHashSet<_>>();

                            // Process subscriptions
                            let current_time = now();
                            let mut newest_unverified: Option<Arc<PushSubscription>> = None;
                            let mut activate = false;
                            let mut inactive_account_ids = Vec::new();
                            for subscription in subscriptions
                                .subscriptions
                                .into_iter()
                                .filter(|s| s.expires > current_time)
                            {
                                let id = Id::from_parts(subscription.id, account_id);

                                if subscription.verified {
                                    let subscription = Arc::new(subscription);
                                    remove_push_ids.remove(&id);
                                    for account_id in &member_account_ids {
                                        account_push_ids.entry(*account_id).or_default().insert(id);
                                    }

                                    match push_servers.entry(id) {
                                        Entry::Occupied(mut entry) => {
                                            // Update existing subscription
                                            let entry = entry.get_mut();
                                            entry.server = subscription;
                                            entry.pending.retain_since(cutoff);
                                            entry.validated_epoch = validated_epoch;
                                            if entry.member_account_ids != member_account_ids {
                                                activate = true;
                                                for old_account_id in entry
                                                    .member_account_ids
                                                    .iter()
                                                    .filter(|old_id| {
                                                        !member_account_ids.contains(old_id)
                                                    })
                                                {
                                                    if let Some(ids) =
                                                        account_push_ids.get_mut(old_account_id)
                                                    {
                                                        ids.remove(&id);
                                                        if ids.is_empty() {
                                                            account_push_ids.remove(old_account_id);
                                                            inactive_account_ids
                                                                .push(*old_account_id);
                                                        }
                                                    }
                                                }
                                                entry.update_members(member_account_ids.clone());
                                            }
                                        }
                                        Entry::Vacant(entry) => {
                                            activate = true;
                                            entry.insert(PushRegistration {
                                                member_account_ids: member_account_ids.clone(),
                                                num_attempts: 0,
                                                last_request: Instant::now()
                                                    - (server.core.jmap.push_throttle
                                                        + Duration::from_millis(1)),
                                                pending: PushBatch::default(),
                                                server: subscription,
                                                in_flight: None,
                                                validated_epoch,
                                            });
                                        }
                                    }
                                } else if (subscription_update
                                    && newest_unverified
                                        .as_ref()
                                        .is_none_or(|existing| existing.id < subscription.id))
                                    || (!subscription_update
                                        && deferred.as_ref().is_some_and(|(_, old)| {
                                            old.id == subscription.id
                                                && old.verification_code
                                                    == subscription.verification_code
                                        }))
                                {
                                    newest_unverified = Some(Arc::new(subscription));
                                }
                            }

                            if let Some(subscription) = newest_unverified {
                                let current_time = Instant::now();
                                let push_verify_timeout = server.core.jmap.push_verify_timeout;
                                #[cfg(stalwart_tests)]
                                if subscription_update && subscription.url.contains("skip_checks") {
                                    last_verify.remove(&account_id);
                                }

                                let due = if subscription_update {
                                    match last_verify
                                        .get(&account_id)
                                        .map(|(at, id, _)| (*at + push_verify_timeout, *id))
                                        .filter(|(due, _)| *due >= current_time)
                                    {
                                        Some((_, id)) if id == subscription.id => {
                                            trc::event!(
                                                PushSubscription(PushSubscriptionEvent::Error),
                                                Details = "Failed to verify push subscription",
                                                Url = subscription.url.clone(),
                                                AccountId = account_id,
                                                Reason = "Too many requests"
                                            );
                                            None
                                        }
                                        Some((due, _)) => {
                                            trc::event!(
                                                PushSubscription(PushSubscriptionEvent::Error),
                                                Details = "Push subscription verification deferred",
                                                Url = subscription.url.clone(),
                                                AccountId = account_id,
                                                Reason = "Too many requests"
                                            );
                                            Some(due)
                                        }
                                        None => Some(current_time),
                                    }
                                } else {
                                    deferred.map(|(due, _)| due)
                                };
                                if let Some(due) = due {
                                    if due > current_time {
                                        next_verify =
                                            Some(next_verify.map_or(due, |next| next.min(due)));
                                        pending_verify.insert(account_id, (due, subscription));
                                    } else {
                                        last_verify.retain(|_, (verified_at, _, active)| {
                                            *active
                                                || current_time.duration_since(*verified_at)
                                                    <= push_verify_timeout
                                        });
                                        last_verify.insert(
                                            account_id,
                                            (current_time, subscription.id, true),
                                        );
                                        send_verification(
                                            &push_client,
                                            subscription,
                                            server,
                                            push_tx.clone(),
                                            account_id,
                                            current_time,
                                            validated_epoch,
                                        );
                                    }
                                }
                            }

                            // Update push server registrations
                            if !remove_push_ids.is_empty() {
                                for id in remove_push_ids {
                                    if let Some(subscription) = push_servers.remove(&id) {
                                        retry_ids.remove(&id);
                                        for account_id in &subscription.member_account_ids {
                                            if let Some(ids) = account_push_ids.get_mut(account_id)
                                            {
                                                ids.remove(&id);
                                                if ids.is_empty() {
                                                    account_push_ids.remove(account_id);
                                                    inactive_account_ids.push(*account_id);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if (activate || !inactive_account_ids.is_empty())
                                && register_tx
                                    .send(PushEvent::PushServerRegister {
                                        activate: if activate {
                                            member_account_ids
                                        } else {
                                            Vec::new()
                                        },
                                        expired: inactive_account_ids,
                                    })
                                    .is_err()
                            {
                                trc::event!(
                                    Server(ServerEvent::ThreadError),
                                    Details = "Error sending state change.",
                                    CausedBy = trc::location!()
                                );
                            }
                        }
                    }
                    Event::Push {
                        notification,
                        epoch,
                    } => {
                        let account_id = notification.recipient();
                        if let Some(ids) = account_push_ids.get_mut(&account_id) {
                            let current_time = now();
                            let mut remove_ids = Vec::new();

                            for id in ids.iter() {
                                if let Some(subscription) = push_servers.get_mut(id) {
                                    if subscription.server.expires > current_time {
                                        // P0: undelivered notifications for an owner published
                                        // before an actual access change affecting that owner
                                        // are dropped, even if access has since been restored.
                                        if epoch
                                            < inner
                                                .cache
                                                .grant_revocations
                                                .last_push_access_change(id.document_id())
                                        {
                                            continue;
                                        }
                                        let as_state_change;
                                        let candidate = match &notification {
                                            PushNotification::EmailPush(email_push)
                                                if !subscription
                                                    .server
                                                    .email_push
                                                    .iter()
                                                    .any(|ep| ep.account_id == account_id) =>
                                            {
                                                as_state_change = PushNotification::StateChange(
                                                    email_push.to_state_change(),
                                                );
                                                &as_state_change
                                            }
                                            _ => &notification,
                                        };

                                        if let Some(notification) =
                                            candidate.filter_types(&subscription.server.types)
                                        {
                                            subscription.pending.push(notification, epoch);
                                            let last_request = subscription.last_request.elapsed();

                                            if subscription.in_flight.is_none()
                                                && ((subscription.num_attempts == 0
                                                    && last_request > push_throttle)
                                                    || ((1..push_attempts_max)
                                                        .contains(&subscription.num_attempts)
                                                        && last_request > push_attempt_interval))
                                            {
                                                subscription.send(
                                                    *id,
                                                    &push_client,
                                                    push_tx.clone(),
                                                    inner.build_server(),
                                                );
                                                retry_ids.remove(id);
                                            } else {
                                                retry_ids.insert(*id);
                                            }
                                        }
                                    } else {
                                        push_servers.remove(id);
                                    }
                                } else {
                                    remove_ids.push(*id);
                                }
                            }

                            if !remove_ids.is_empty() {
                                for remove_id in remove_ids {
                                    ids.remove(&remove_id);
                                }
                                if ids.is_empty() {
                                    account_push_ids.remove(&account_id);
                                    if register_tx
                                        .send(PushEvent::PushServerRegister {
                                            activate: vec![],
                                            expired: vec![account_id],
                                        })
                                        .is_err()
                                    {
                                        trc::event!(
                                            Server(ServerEvent::ThreadError),
                                            Details = "Error sending state change.",
                                            CausedBy = trc::location!()
                                        );
                                    }
                                }
                            }
                        }
                    }
                    Event::Reset => {
                        push_servers.clear();
                        account_push_ids.clear();
                        dropped_owners.clear();
                        last_verify.clear();
                        pending_verify.clear();
                        next_verify = None;
                    }
                    Event::Delivery {
                        id,
                        members,
                        result,
                    } => {
                        if members.has_changed().is_ok()
                            && let Some(subscription) = push_servers.get_mut(&id)
                        {
                            subscription.in_flight = None;
                            match result {
                                DeliveryResult::Gone => {
                                    push_servers.remove(&id);
                                    retry_ids.remove(&id);
                                }
                                DeliveryResult::Success => {
                                    subscription.num_attempts = 0;
                                }
                                DeliveryResult::Failure { mut batch, blocked } => {
                                    batch.retain_members(&members.borrow());
                                    batch.retain_since(
                                        inner
                                            .cache
                                            .grant_revocations
                                            .last_push_access_change(id.document_id()),
                                    );
                                    if blocked {
                                        // Put unsent items back before revalidation can prune or drop them.
                                        if subscription.validated_epoch
                                            != inner.cache.grant_revocations.epoch()
                                        {
                                            event = Some(Event::AccessChanged {
                                                account_ids: Some(vec![id.document_id()]),
                                            });
                                        }
                                        // A blocked admission must not consume an attempt.
                                        subscription.pending.merge_failed(batch);
                                    } else if batch.is_empty() {
                                        subscription.num_attempts = 0;
                                    } else {
                                        subscription.last_request = Instant::now();
                                        subscription.num_attempts += 1;
                                        subscription.pending.merge_failed(batch);
                                    }
                                }
                            }
                            if push_servers.get(&id).is_some_and(|s| !s.pending.is_empty()) {
                                retry_ids.insert(id);
                            } else {
                                retry_ids.remove(&id);
                            }
                        }
                    }
                    Event::Verification {
                        account_id,
                        started,
                        subscription,
                        blocked,
                    } => {
                        if let Some(verify) = last_verify.get_mut(&account_id)
                            && *verify == (started, subscription.id, true)
                        {
                            if blocked {
                                last_verify.remove(&account_id);
                                pending_verify
                                    .entry(account_id)
                                    .or_insert((Instant::now(), subscription));
                                event = Some(Event::AccessChanged {
                                    account_ids: Some(vec![account_id]),
                                });
                            } else {
                                verify.2 = false;
                            }
                        }
                    }
                }
            }

            retry_timeout = if !retry_ids.is_empty() {
                let last_retry_elapsed = last_retry.elapsed();

                if last_retry_elapsed >= push_retry_interval {
                    retry_ids.retain(|retry_id| {
                        let Some(subscription) = push_servers.get_mut(retry_id) else {
                            return false;
                        };
                        let last_request = subscription.last_request.elapsed();
                        if subscription.pending.is_empty() {
                            return false;
                        }
                        let is_due = subscription.in_flight.is_none()
                            && ((subscription.num_attempts == 0 && last_request >= push_throttle)
                                || (subscription.num_attempts > 0
                                    && last_request >= push_attempt_interval));
                        if !is_due {
                            return true;
                        }

                        if subscription.num_attempts < push_attempts_max {
                            subscription.send(
                                *retry_id,
                                &push_client,
                                push_tx.clone(),
                                inner.build_server(),
                            );
                        } else {
                            trc::event!(
                                PushSubscription(PushSubscriptionEvent::Error),
                                Details = "Failed to deliver push subscription",
                                Url = subscription.server.url.clone(),
                                Reason = "Too many failed attempts"
                            );

                            subscription.pending.clear();
                            subscription.num_attempts = 0;
                        }
                        false
                    });

                    if retry_ids.is_empty() {
                        LONG_1Y_SLUMBER
                    } else {
                        last_retry = Instant::now();
                        push_retry_interval
                    }
                } else {
                    push_retry_interval - last_retry_elapsed
                }
            } else {
                LONG_1Y_SLUMBER
            };
        }
    });

    push_tx_
}

fn send_verification(
    push_client: &OutboundClient,
    subscription: Arc<PushSubscription>,
    server: Server,
    push_tx: mpsc::Sender<Event>,
    account_id: u32,
    started: Instant,
    epoch: RevocationEpoch,
) {
    let push_client = push_client.clone();
    tokio::spawn(async move {
        let outcome = http_request(
            &push_client,
            &subscription,
            format!(
                concat!(
                    "{{\"@type\":\"PushVerification\",",
                    "\"pushSubscriptionId\":\"{}\",",
                    "\"verificationCode\":\"{}\"}}"
                ),
                Id::from(subscription.id),
                subscription.verification_code
            )
            .into_bytes(),
            &server,
            epoch,
            Urgency::Normal,
        )
        .await;
        push_tx
            .send(Event::Verification {
                account_id,
                started,
                subscription,
                blocked: matches!(outcome, PushOutcome::Blocked),
            })
            .await
            .ok();
    });
}

pub(crate) async fn destroy_push_subscription(
    server: &Server,
    account_id: u32,
    subscription_id: u32,
) -> trc::Result<()> {
    let Some(archive) = server
        .store()
        .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
            account_id,
            Collection::Principal,
            0,
            PrincipalField::PushSubscriptions,
        ))
        .await?
    else {
        return Ok(());
    };
    let mut subscriptions = archive
        .deserialize::<PushSubscriptions>()
        .caused_by(trc::location!())?;
    let num_subscriptions = subscriptions.subscriptions.len();
    subscriptions
        .subscriptions
        .retain(|subscription| subscription.id != subscription_id);
    if subscriptions.subscriptions.len() == num_subscriptions {
        return Ok(());
    }

    let mut batch = BatchBuilder::new();
    if subscriptions.subscriptions.is_empty() {
        batch
            .with_account_id(u32::MAX)
            .with_collection(Collection::Principal)
            .with_document(account_id)
            .untag(PrincipalField::PushSubscriptions);
    }
    batch
        .with_account_id(account_id)
        .with_collection(Collection::Principal)
        .with_document(0)
        .assert_value(PrincipalField::PushSubscriptions, archive);
    if subscriptions.subscriptions.is_empty() {
        batch.clear(PrincipalField::PushSubscriptions);
    } else {
        batch.set(
            PrincipalField::PushSubscriptions,
            Archiver::new(subscriptions)
                .serialize()
                .caused_by(trc::location!())?,
        );
    }
    server
        .commit_batch(batch)
        .await
        .caused_by(trc::location!())?;

    trc::event!(
        PushSubscription(PushSubscriptionEvent::Error),
        Details = "Push subscription destroyed",
        AccountId = account_id,
        Reason = "Push endpoint reported the subscription as gone"
    );

    if server
        .inner
        .ipc
        .push_tx
        .send(PushEvent::PushServerUpdate {
            account_id,
            broadcast: true,
        })
        .await
        .is_err()
    {
        trc::event!(
            Server(ServerEvent::ThreadError),
            Details = "Error sending push updates.",
            CausedBy = trc::location!()
        );
    }

    Ok(())
}

async fn load_current_subscriptions(
    inner: &Arc<Inner>,
    account_id: u32,
) -> (
    Server,
    RevocationEpoch,
    trc::Result<Option<(PushSubscriptions, Vec<u32>)>>,
) {
    let revocations = &inner.cache.grant_revocations;
    loop {
        let epoch = revocations.stable_epoch().await;
        let server = inner.build_server();
        let loaded = if server.core.network.roles.push_notifications
            && (server.core.jmap.push_total_shards <= 1
                || account_id % server.core.jmap.push_total_shards
                    == server.registry().cluster_push_shard())
        {
            load_push_subscriptions(&server, account_id).await
        } else {
            Ok(None)
        };
        if revocations.stable_epoch().await == epoch {
            return (server, epoch, loaded);
        }
    }
}

async fn load_push_subscriptions(
    server: &Server,
    account_id: u32,
) -> trc::Result<Option<(PushSubscriptions, Vec<u32>)>> {
    if let Some(push_subscriptions) = server
        .store()
        .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
            account_id,
            Collection::Principal,
            0,
            PrincipalField::PushSubscriptions,
        ))
        .await?
    {
        let account = server
            .registry()
            .get_fresh(ObjectId::new(ObjectType::Account, account_id.into()))
            .await?;
        let Some(account) = account else {
            return Ok(None);
        };
        let access_token = server
            .access_token(account_id)
            .await
            .caused_by(trc::location!())?
            .build();
        if !access_token.has_permission(Permission::Authenticate) {
            return Ok(None);
        }
        if let Account::User(account) = Account::from(account)
            && let Some(issuer) = account.oidc_issuer
            && !server
                .domain_by_id(account.domain_id.document_id())
                .await?
                .and_then(|domain| server.get_directory_for_cached_domain(&domain))
                .and_then(|directory| directory.oidc_discovery_document())
                .is_some_and(|discovery| discovery.document.issuer == issuer)
        {
            return Ok(None);
        }
        #[cfg(not(feature = "enterprise"))]
        if let Some(domain_id) = access_token.domain_id()
            && !server
                .registry()
                .get_fresh(ObjectId::new(ObjectType::Domain, domain_id.into()))
                .await?
                .is_some_and(|domain| Domain::from(domain).enable)
        {
            return Ok(None);
        }

        let mut push_subscriptions = push_subscriptions
            .deserialize::<PushSubscriptions>()
            .caused_by(trc::location!())?;
        if !access_token.has_permission(Permission::JmapEmailGet) {
            for subscription in &mut push_subscriptions.subscriptions {
                subscription.email_push.clear();
            }
        }
        Ok(Some((
            push_subscriptions,
            access_token.member_ids().collect(),
        )))
    } else {
        Ok(Some((PushSubscriptions::default(), Vec::new())))
    }
}
