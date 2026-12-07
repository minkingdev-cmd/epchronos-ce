/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    Event,
    http::{PushOutcome, build_push_client, guarded_post, http_request},
};
use crate::state_manager::{DeliveryResult, PushBatch, PushRegistration};
use common::{
    BuildServer, IPC_CHANNEL_BUFFER, Inner, LONG_1Y_SLUMBER, Server,
    auth::BuildAccessToken,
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
use tokio::sync::{mpsc, watch};
use trc::{AddContext, PushSubscriptionEvent, ServerEvent};
use types::{collection::Collection, field::PrincipalField, id::Id};
use utils::outbound::OutboundClient;

pub fn spawn_push_manager(
    inner: Arc<Inner>,
    delivery_gate: watch::Receiver<usize>,
) -> mpsc::Sender<Event> {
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
        let mut last_verify: AHashMap<u32, (Instant, u32, watch::Sender<bool>)> =
            AHashMap::default();
        let mut pending_verify: AHashMap<u32, (Instant, Arc<PushSubscription>)> =
            AHashMap::default();
        let mut next_verify: Option<Instant> = None;
        let mut last_retry = Instant::now();
        let mut retry_timeout = LONG_1Y_SLUMBER;
        let mut retry_ids = AHashSet::default();
        let push_client = build_push_client();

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
                                let (subscriptions, member_account_ids) =
                                    match load_push_subscriptions(&server, account_id).await {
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
                                            server: subscription.clone(),
                                            in_flight: None,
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
            if let Some(verify_due) = next_verify {
                let current_instant = Instant::now();
                if verify_due <= current_instant {
                    let server = inner.build_server();
                    let push_timeout = server.core.jmap.push_timeout;
                    let current_time = now();
                    next_verify = None;
                    pending_verify.retain(|account_id, (verify_due, subscription)| {
                        if *verify_due > current_instant {
                            next_verify =
                                Some(next_verify.map_or(*verify_due, |next| next.min(*verify_due)));
                            true
                        } else {
                            if subscription.expires > current_time {
                                let active = send_verification(
                                    &push_client,
                                    subscription.clone(),
                                    &server,
                                    push_timeout,
                                    delivery_gate.clone(),
                                );
                                last_verify.insert(
                                    *account_id,
                                    (current_instant, subscription.id, active),
                                );
                            }
                            false
                        }
                    });
                }
            }

            // Wait for the next event or timeout
            let wait_timeout = next_verify.map_or(retry_timeout, |verify_due| {
                retry_timeout.min(verify_due.saturating_duration_since(Instant::now()))
            });
            let event_or_timeout = tokio::time::timeout(wait_timeout, push_rx.recv()).await;

            // Load settings
            let server = inner.build_server();
            let push_attempt_interval = server.core.jmap.push_attempt_interval;
            let push_attempts_max = server.core.jmap.push_attempts_max;
            let push_retry_interval = server.core.jmap.push_retry_interval;
            let push_timeout = server.core.jmap.push_timeout;
            let push_verify_timeout = server.core.jmap.push_verify_timeout;
            let push_throttle = server.core.jmap.push_throttle;

            match event_or_timeout {
                Ok(Some(event)) => match event {
                    Event::Update { .. } | Event::AccessChanged { .. } => {
                        let (owner_ids, subscription_update, revalidation) = match event {
                            Event::Update { account_id } => (Some(vec![account_id]), true, None),
                            Event::AccessChanged {
                                account_ids,
                                delivery_gate,
                            } => (account_ids, false, Some(delivery_gate)),
                            _ => unreachable!(),
                        };
                        let owner_ids = match owner_ids {
                            Some(mut owner_ids) => {
                                owner_ids.retain(|id| {
                                    server.core.network.roles.push_notifications
                                        && (server.core.jmap.push_total_shards <= 1
                                            || id % server.core.jmap.push_total_shards
                                                == server.registry().cluster_push_shard())
                                });
                                owner_ids
                            }
                            None => {
                                let mut owner_ids = push_servers
                                    .keys()
                                    .map(|id| id.document_id())
                                    .chain(dropped_owners.iter().copied())
                                    .chain(pending_verify.keys().copied())
                                    .chain(last_verify.iter().filter_map(
                                        |(&id, (_, _, active))| {
                                            (active.receiver_count() > 0).then_some(id)
                                        },
                                    ))
                                    .collect::<Vec<_>>();
                                owner_ids.sort_unstable();
                                owner_ids.dedup();
                                owner_ids
                            }
                        };
                        for account_id in owner_ids {
                            // Load push subscriptions for account
                            let (subscriptions, member_account_ids) =
                                match load_push_subscriptions(&server, account_id).await {
                                    Ok(Some(subscriptions)) => {
                                        dropped_owners.remove(&account_id);
                                        subscriptions
                                    }
                                    Ok(None) => {
                                        dropped_owners.insert(account_id);
                                        (PushSubscriptions::default(), Vec::new())
                                    }
                                    Err(err) => {
                                        trc::error!(err.caused_by(trc::location!()));
                                        // Do not keep registrations whose authorization cannot be loaded.
                                        dropped_owners.insert(account_id);
                                        (PushSubscriptions::default(), Vec::new())
                                    }
                                };
                            if member_account_ids.is_empty()
                                && let Some((_, _, active)) = last_verify.get(&account_id)
                            {
                                active.send_replace(false);
                            }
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
                                let subscription = Arc::new(subscription);

                                if subscription.verified {
                                    remove_push_ids.remove(&id);
                                    for account_id in &member_account_ids {
                                        account_push_ids.entry(*account_id).or_default().insert(id);
                                    }

                                    match push_servers.entry(id) {
                                        Entry::Occupied(mut entry) => {
                                            // Update existing subscription
                                            let entry = entry.get_mut();
                                            entry.server = subscription.clone();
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
                                                    - (push_throttle + Duration::from_millis(1)),
                                                pending: PushBatch::default(),
                                                server: subscription.clone(),
                                                in_flight: None,
                                            });
                                        }
                                    }
                                } else if subscription_update {
                                    match &newest_unverified {
                                        Some(existing) if existing.id >= subscription.id => {}
                                        _ => newest_unverified = Some(subscription),
                                    }
                                }
                            }

                            if let Some(subscription) = newest_unverified {
                                let current_time = Instant::now();

                                #[cfg(stalwart_tests)]
                                if subscription.url.contains("skip_checks") {
                                    last_verify.remove(&account_id);
                                }

                                match last_verify
                                    .get(&account_id)
                                    .map(|(verified_at, verified_id, _)| {
                                        (*verified_at + push_verify_timeout, *verified_id)
                                    })
                                    .filter(|(verify_due, _)| *verify_due >= current_time)
                                {
                                    None => {
                                        last_verify.retain(|_, (verified_at, _, _)| {
                                            current_time.duration_since(*verified_at)
                                                <= push_verify_timeout
                                        });
                                        pending_verify.remove(&account_id);
                                        let subscription_id = subscription.id;
                                        let active = send_verification(
                                            &push_client,
                                            subscription,
                                            &server,
                                            push_timeout,
                                            delivery_gate.clone(),
                                        );
                                        last_verify.insert(
                                            account_id,
                                            (current_time, subscription_id, active),
                                        );
                                    }
                                    Some((_, verified_id)) if verified_id == subscription.id => {
                                        trc::event!(
                                            PushSubscription(PushSubscriptionEvent::Error),
                                            Details = "Failed to verify push subscription",
                                            Url = subscription.url.clone(),
                                            AccountId = account_id,
                                            Reason = "Too many requests"
                                        );
                                        pending_verify.remove(&account_id);
                                    }
                                    Some((verify_due, _)) => {
                                        trc::event!(
                                            PushSubscription(PushSubscriptionEvent::Error),
                                            Details = "Push subscription verification deferred",
                                            Url = subscription.url.clone(),
                                            AccountId = account_id,
                                            Reason = "Too many requests"
                                        );
                                        next_verify = Some(
                                            next_verify
                                                .map_or(verify_due, |next| next.min(verify_due)),
                                        );
                                        pending_verify
                                            .insert(account_id, (verify_due, subscription));
                                    }
                                }
                            } else if subscription_update || member_account_ids.is_empty() {
                                pending_verify.remove(&account_id);
                            }

                            // Update push server registrations
                            if !remove_push_ids.is_empty() {
                                for id in remove_push_ids {
                                    if let Some(subscription) = push_servers.remove(&id) {
                                        drop(subscription.in_flight);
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
                        if let Some(delivery_gate) = revalidation {
                            delivery_gate.send_modify(|pending| *pending -= 1);
                        }
                    }
                    Event::Push { notification } => {
                        let account_id = notification.recipient();
                        if let Some(ids) = account_push_ids.get_mut(&account_id) {
                            let current_time = now();
                            let mut remove_ids = Vec::new();

                            for id in ids.iter() {
                                if let Some(subscription) = push_servers.get_mut(id) {
                                    if subscription.server.expires > current_time {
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
                                            subscription.pending.push(notification);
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
                                                    push_timeout,
                                                    server.clone(),
                                                    delivery_gate.clone(),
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
                                DeliveryResult::Failure(mut failed) => {
                                    failed.retain_members(&members.borrow());
                                    if failed.is_empty() {
                                        subscription.num_attempts = 0;
                                    } else {
                                        subscription.last_request = Instant::now();
                                        subscription.num_attempts += 1;
                                        subscription.pending.merge_failed(failed);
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
                },
                Ok(None) => {
                    break;
                }
                Err(_) => (),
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
                                push_timeout,
                                server.clone(),
                                delivery_gate.clone(),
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
    server: &Server,
    push_timeout: Duration,
    mut delivery_gate: watch::Receiver<usize>,
) -> watch::Sender<bool> {
    let core = server.core.clone();
    let push_client = push_client.clone();
    let (active, authorized) = watch::channel(true);
    tokio::spawn(async move {
        guarded_post(&mut delivery_gate, async {
            if !*authorized.borrow() || authorized.has_changed().is_err() {
                return PushOutcome::Done;
            }
            http_request(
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
                push_timeout,
                core.jmap.vapid.as_ref(),
                Urgency::Normal,
            )
            .await
        })
        .await;
    });
    active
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
        let access_token = server
            .access_token(account_id)
            .await
            .caused_by(trc::location!())?
            .build();
        if !access_token.has_permission(Permission::Authenticate) {
            return Ok(None);
        }
        let account = server
            .registry()
            .get_fresh(ObjectId::new(ObjectType::Account, account_id.into()))
            .await?;
        let Some(account) = account else {
            return Ok(None);
        };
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
