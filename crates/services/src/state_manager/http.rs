/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    Event,
    ece::{ECE_WEBPUSH_MAX_PLAINTEXT_SIZE, WEBPUSH_MAX_BODY_SIZE, ece_encrypt},
    email_push::build_email_push_object,
};
use crate::state_manager::{
    DeliveryResult, PushBatch, PushRegistration, merge_state, push::destroy_push_subscription,
};
use calcard::jscalendar::JSCalendarDateTime;
use common::{Server, ipc::PushNotification, network::webpush::Vapid};
use compact_str::CompactString;
use email::push::{PushSubscription, Urgency};
use jmap_proto::{
    object::email::{EmailProperty, EmailValue},
    response::status::PushObject,
    types::state::State,
};
use jmap_tools::Value;
use reqwest::{
    Method, StatusCode,
    header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE},
};
use std::{
    future::{Future, poll_fn},
    pin::pin,
    task::Poll,
    time::{Duration, Instant},
};
use store::write::now;
use tokio::sync::{mpsc, watch};
use trc::PushSubscriptionEvent;
use types::id::Id;
use utils::{
    HttpLimitResponse, error_chain,
    map::vec_map::VecMap,
    outbound::{OutboundClient, OutboundPolicy, Redirects},
};

const MAX_ERROR_RESPONSE_LEN: usize = 1024;
const MAX_REDIRECTS: usize = 4;
const PUSH_OBJECT_OVERHEAD: usize = 128;

pub(crate) enum PushOutcome {
    Done,
    Retry,
    Gone,
}

#[derive(Default)]
struct EmailPushObject {
    emails: Vec<Value<'static, EmailProperty, EmailValue>>,
    change_id: Option<u64>,
    urgency: Urgency,
    used: usize,
}

impl PushRegistration {
    pub fn send(
        &mut self,
        id: Id,
        push_client: &OutboundClient,
        push_tx: mpsc::Sender<Event>,
        push_timeout: Duration,
        server: Server,
        mut delivery_gate: watch::Receiver<usize>,
    ) {
        let subscription = self.server.clone();
        let push_client = push_client.clone();
        let batch = std::mem::take(&mut self.pending);

        let (in_flight, members) = watch::channel(self.member_account_ids.clone());
        self.in_flight = Some(in_flight);
        self.last_request = Instant::now();

        tokio::spawn(async move {
            let vapid = server.core.jmap.vapid.as_ref();
            let mut email_pushes: VecMap<Id, EmailPushObject> = VecMap::new();

            let mut failed = PushBatch::default();
            let mut failed_email_pushes = Vec::new();
            let mut failed_calendar_alerts = Vec::new();
            let mut is_gone = false;

            for notification in &batch.notifications {
                match notification {
                    PushNotification::StateChange(_) | PushNotification::ViewerStateChange(_) => {}
                    PushNotification::CalendarAlert(calendar_alert) => {
                        match guarded_post(&mut delivery_gate, async {
                            if !delivery_covers(&members, calendar_alert.account_id) {
                                return PushOutcome::Done;
                            }
                            let payload = PushObject::CalendarAlert {
                                account_id: calendar_alert.event_account_id.into(),
                                calendar_event_id: calendar_alert.event_id.into(),
                                uid: calendar_alert.uid.clone(),
                                recurrence_id: calendar_alert.recurrence_id.map(|timestamp| {
                                    JSCalendarDateTime::new(timestamp, true).to_rfc3339()
                                }),
                                alert_id: calendar_alert.alert_id.clone(),
                            };
                            post_object(
                                &push_client,
                                &subscription,
                                &payload,
                                push_timeout,
                                vapid,
                                Urgency::Normal,
                            )
                            .await
                        })
                        .await
                        {
                            PushOutcome::Done => {}
                            PushOutcome::Retry => failed_calendar_alerts
                                .push((calendar_alert.account_id, calendar_alert.event_id)),
                            PushOutcome::Gone => is_gone = true,
                        }
                    }
                    PushNotification::EmailPush(email_push) => {
                        if !delivery_covers(&members, email_push.account_id) {
                            continue;
                        }
                        if let Some(config) = subscription
                            .email_push
                            .iter()
                            .find(|config| config.account_id == email_push.account_id)
                        {
                            let emails =
                                email_pushes.get_mut_or_insert(Id::from(email_push.account_id));
                            let remaining = server
                                .core
                                .jmap
                                .push_max_size
                                .min(if subscription.keys.is_some() {
                                    ECE_WEBPUSH_MAX_PLAINTEXT_SIZE
                                } else {
                                    WEBPUSH_MAX_BODY_SIZE
                                })
                                .saturating_sub(PUSH_OBJECT_OVERHEAD)
                                .saturating_sub(emails.used);

                            match build_email_push_object(
                                &server,
                                email_push.account_id,
                                email_push.email_id,
                                config,
                                remaining,
                            )
                            .await
                            {
                                Ok(Some((object, used))) => {
                                    emails.urgency = config.urgency;
                                    if emails
                                        .change_id
                                        .is_none_or(|change_id| email_push.change_id > change_id)
                                    {
                                        emails.change_id = Some(email_push.change_id);
                                    }
                                    emails.used += used;
                                    emails.emails.push(object);
                                }
                                Ok(None) => {}
                                Err(err) => {
                                    trc::error!(
                                        err.details(
                                            "Failed to build EmailPush notification object."
                                        )
                                    );
                                    failed_email_pushes.push(email_push.account_id);
                                }
                            }
                        }
                    }
                }
            }

            if !batch.state_changes.is_empty() {
                match guarded_post(&mut delivery_gate, async {
                    let mut changed = VecMap::new();
                    if members.has_changed().is_ok() {
                        let allowed = members.borrow();
                        for ((recipient, account_id), changes) in &batch.state_changes {
                            if allowed.contains(recipient) {
                                let states = changed.get_mut_or_insert(*account_id);
                                for (&data_type, state) in changes {
                                    if let State::Exact(change_id) = state {
                                        merge_state(states, data_type, *change_id);
                                    }
                                }
                            }
                        }
                    }
                    if changed.is_empty() {
                        return PushOutcome::Done;
                    }
                    post_object(
                        &push_client,
                        &subscription,
                        &PushObject::StateChange { changed },
                        push_timeout,
                        vapid,
                        Urgency::Normal,
                    )
                    .await
                })
                .await
                {
                    PushOutcome::Done => {}
                    PushOutcome::Retry => failed.state_changes = batch.state_changes,
                    PushOutcome::Gone => is_gone = true,
                }
            }

            for (account_id, email_push) in email_pushes {
                if email_push.emails.is_empty() {
                    continue;
                }

                let payload = PushObject::EmailPush {
                    account_id,
                    emails: email_push.emails,
                    state: email_push.change_id.map(State::Exact),
                };

                match guarded_post(&mut delivery_gate, async {
                    if !delivery_covers(&members, account_id.document_id()) {
                        return PushOutcome::Done;
                    }
                    post_object(
                        &push_client,
                        &subscription,
                        &payload,
                        push_timeout,
                        vapid,
                        email_push.urgency,
                    )
                    .await
                })
                .await
                {
                    PushOutcome::Done => {}
                    PushOutcome::Retry => failed_email_pushes.push(account_id.document_id()),
                    PushOutcome::Gone => is_gone = true,
                }
            }

            let result = if is_gone {
                if members.has_changed().is_ok()
                    && let Err(err) =
                        destroy_push_subscription(&server, id.document_id(), subscription.id).await
                {
                    trc::error!(err.caused_by(trc::location!()));
                }
                DeliveryResult::Gone
            } else if failed.state_changes.is_empty()
                && failed_email_pushes.is_empty()
                && failed_calendar_alerts.is_empty()
            {
                DeliveryResult::Success
            } else {
                failed.notifications = batch
                    .notifications
                    .into_iter()
                    .filter(|notification| match notification {
                        PushNotification::StateChange(_)
                        | PushNotification::ViewerStateChange(_) => false,
                        PushNotification::EmailPush(email_push) => {
                            failed_email_pushes.contains(&email_push.account_id)
                        }
                        PushNotification::CalendarAlert(calendar_alert) => failed_calendar_alerts
                            .contains(&(calendar_alert.account_id, calendar_alert.event_id)),
                    })
                    .collect();

                DeliveryResult::Failure(failed)
            };

            push_tx
                .send(Event::Delivery {
                    id,
                    members,
                    result,
                })
                .await
                .ok();
        });
    }
}

fn delivery_covers(members: &watch::Receiver<Vec<u32>>, recipient: u32) -> bool {
    members.borrow().contains(&recipient) && members.has_changed().is_ok()
}

pub(super) async fn guarded_post(
    gate: &mut watch::Receiver<usize>,
    post: impl Future<Output = PushOutcome>,
) -> PushOutcome {
    let mut post = pin!(post);
    let mut started = false;
    loop {
        if gate.wait_for(|pending| *pending == 0).await.is_err() {
            return PushOutcome::Done;
        }
        if let Some(outcome) = poll_fn(|cx| {
            // Hold the watch read lock only for the poll that can dispatch a POST.
            let pending = if started {
                gate.borrow()
            } else {
                gate.borrow_and_update()
            };
            if started && pending.has_changed() {
                // Do not resume an old request: it could still redirect or retry.
                return Poll::Ready(Some(PushOutcome::Done));
            }
            if *pending != 0 {
                return Poll::Ready(None);
            }
            started = true;
            post.as_mut().poll(cx).map(Some)
        })
        .await
        {
            return outcome;
        }
    }
}

async fn post_object(
    push_client: &OutboundClient,
    subscription: &PushSubscription,
    object: &PushObject,
    push_timeout: Duration,
    vapid: Option<&Vapid>,
    urgency: Urgency,
) -> PushOutcome {
    match serde_json::to_vec(object) {
        Ok(body) => {
            http_request(
                push_client,
                subscription,
                body,
                push_timeout,
                vapid,
                urgency,
            )
            .await
        }
        Err(err) => {
            trc::event!(
                PushSubscription(PushSubscriptionEvent::Error),
                Details = "Failed to serialize push object",
                Url = subscription.url.to_string(),
                Reason = err.to_string()
            );
            PushOutcome::Done
        }
    }
}

pub(crate) fn build_push_client() -> OutboundClient {
    OutboundClient::new(
        utils::http::http_client_builder(cfg!(stalwart_tests)),
        OutboundPolicy::PublicOnly,
        Redirects::SameOrganization(MAX_REDIRECTS),
    )
}

pub(crate) async fn http_request(
    push_client: &OutboundClient,
    details: &PushSubscription,
    mut body: Vec<u8>,
    push_timeout: Duration,
    vapid: Option<&Vapid>,
    urgency: Urgency,
) -> PushOutcome {
    let mut client = match push_client.request(Method::POST, &details.url) {
        Ok(client) => client,
        Err(err) => {
            trc::event!(
                PushSubscription(PushSubscriptionEvent::Error),
                Details = "Push subscription URL rejected",
                Url = CompactString::from(&details.url),
                Reason = err.as_str()
            );
            return PushOutcome::Done;
        }
    }
    .timeout(push_timeout)
    .header("TTL", "86400")
    .header("Urgency", urgency.as_str());

    if let Some(authorization) = vapid.and_then(|vapid| vapid.authorization(&details.url, now())) {
        client = client.header(AUTHORIZATION, authorization);
    }

    let mut content_type = "application/json";
    if let Some(keys) = &details.keys {
        match ece_encrypt(&keys.p256dh, &keys.auth, &body) {
            Ok(body_) => {
                body = body_;
                content_type = "application/octet-stream";
                client = client.header(CONTENT_ENCODING, "aes128gcm");
            }
            Err(err) => {
                // Do not reattempt if encryption fails.

                trc::event!(
                    PushSubscription(PushSubscriptionEvent::Error),
                    Details = "Failed to encrypt push subscription",
                    Url = CompactString::from(&details.url),
                    Reason = err
                );
                return PushOutcome::Done;
            }
        }
    }

    match client
        .header(CONTENT_TYPE, content_type)
        .body(body)
        .send()
        .await
    {
        Ok(response) => {
            let status = response.status();

            if status.is_success() {
                trc::event!(
                    PushSubscription(PushSubscriptionEvent::Success),
                    Url = CompactString::from(&details.url)
                );

                PushOutcome::Done
            } else {
                let reason = response
                    .bytes_prefix(MAX_ERROR_RESPONSE_LEN)
                    .await
                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                    .unwrap_or_default();

                trc::event!(
                    PushSubscription(PushSubscriptionEvent::Error),
                    Details = "HTTP POST failed",
                    Url = CompactString::from(&details.url),
                    Code = status.as_u16(),
                    Reason = reason,
                );

                if matches!(status, StatusCode::NOT_FOUND | StatusCode::GONE) {
                    PushOutcome::Gone
                } else {
                    PushOutcome::Retry
                }
            }
        }
        Err(err) => {
            trc::event!(
                PushSubscription(PushSubscriptionEvent::Error),
                Details = "HTTP POST failed",
                Url = CompactString::from(&details.url),
                Reason = error_chain(&err)
            );

            PushOutcome::Retry
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        task::{Context, Waker},
    };

    #[test]
    fn revalidation_blocks_new_posts_and_stops_an_in_flight_post() {
        let (gate, mut old_gate) = watch::channel(0);
        let mut new_gate = gate.subscribe();
        let mut cx = Context::from_waker(Waker::noop());
        let polls = Cell::new(0);
        let mut old_post = pin!(guarded_post(
            &mut old_gate,
            poll_fn(|_| {
                polls.set(polls.get() + 1);
                Poll::Pending
            })
        ));
        assert!(old_post.as_mut().poll(&mut cx).is_pending());

        gate.send_modify(|pending| *pending += 1);
        gate.send_modify(|pending| *pending += 1);
        let mut new_post = pin!(guarded_post(&mut new_gate, async { PushOutcome::Retry }));
        assert!(new_post.as_mut().poll(&mut cx).is_pending());
        gate.send_modify(|pending| *pending -= 1);
        assert!(new_post.as_mut().poll(&mut cx).is_pending());
        gate.send_modify(|pending| *pending -= 1);

        assert!(matches!(
            old_post.as_mut().poll(&mut cx),
            Poll::Ready(PushOutcome::Done)
        ));
        assert_eq!(polls.get(), 1);
        assert!(matches!(
            new_post.as_mut().poll(&mut cx),
            Poll::Ready(PushOutcome::Retry)
        ));
    }
}
