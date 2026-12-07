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
use common::{Inner, Server, cache::http_auth::RevocationEpoch, ipc::PushNotification};
use compact_str::CompactString;
use email::push::{PushSubscription, Urgency};
use jmap_proto::{
    object::email::{EmailProperty, EmailValue},
    response::status::PushObject,
    types::state::State,
};
use jmap_tools::Value;
use reqwest::{
    Method, Request, StatusCode, Url,
    header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, HeaderMap, LOCATION, REFERER},
};
use std::{
    error::Error,
    fmt,
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Instant,
};
use store::write::now;
use tokio::sync::{mpsc, watch};
use tower_layer::layer_fn;
use tower_service::Service;
use trc::PushSubscriptionEvent;
use types::id::Id;
use utils::{
    HttpLimitResponse, error_chain,
    map::vec_map::VecMap,
    outbound::{OutboundClient, OutboundError, OutboundPolicy, RedirectDecision, Redirects},
};

const MAX_ERROR_RESPONSE_LEN: usize = 1024;
const MAX_REDIRECTS: usize = 4;
const PUSH_OBJECT_OVERHEAD: usize = 128;

tokio::task_local! {
    // Reqwest passes only the destination, not request extensions, to the connector.
    static PUSH_EPOCH: RevocationEpoch;
}

type BoxError = Box<dyn Error + Send + Sync>;

#[derive(Clone)]
struct PushAdmission<S> {
    connector: S,
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct PushNotAuthorised;

impl fmt::Display for PushNotAuthorised {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Webhook push not authorised")
    }
}

impl Error for PushNotAuthorised {}

impl<S, Req> Service<Req> for PushAdmission<S>
where
    S: Service<Req, Error = BoxError>,
    S::Future: Send + 'static,
    S::Response: Send + 'static,
{
    type Response = S::Response;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.connector.poll_ready(cx)
    }

    fn call(&mut self, request: Req) -> Self::Future {
        let connecting = self.connector.call(request);
        let inner = self.inner.clone();
        Box::pin(async move {
            let connection = connecting.await?;
            let epoch = PUSH_EPOCH
                .try_with(|epoch| *epoch)
                .map_err(|_| PushNotAuthorised)?;
            // Accepted residual for P0: a race affecting a single delivery attempt per delivery
            // task that was admitted after connection establishment but not yet transmitted.
            if inner.cache.grant_revocations.is_current(epoch).await {
                Ok(connection)
            } else {
                Err(PushNotAuthorised.into())
            }
        })
    }
}

pub(crate) enum PushOutcome {
    Done,
    Retry,
    Gone,
    Blocked,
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
        server: Server,
    ) {
        let cutoff = server
            .inner
            .cache
            .grant_revocations
            .last_push_access_change(id.document_id());
        self.pending.retain_since(cutoff);
        if self.pending.is_empty() {
            return;
        }
        let subscription = self.server.clone();
        let push_client = push_client.clone();
        let batch = std::mem::take(&mut self.pending);
        let epoch = self.validated_epoch;

        let (in_flight, members) = watch::channel(self.member_account_ids.clone());
        self.in_flight = Some(in_flight);
        self.last_request = Instant::now();

        tokio::spawn(async move {
            let mut email_pushes: VecMap<Id, EmailPushObject> = VecMap::new();

            let mut failed = PushBatch::default();
            let mut failed_email_pushes = Vec::new();
            let mut email_notifications = Vec::new();
            let mut blocked = false;
            let mut is_gone = false;

            for (notification, published_at) in batch.notifications {
                match &notification {
                    PushNotification::StateChange(_) | PushNotification::ViewerStateChange(_) => {}
                    PushNotification::CalendarAlert(calendar_alert) => {
                        if !delivery_covers(&members, calendar_alert.account_id) {
                            continue;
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
                        let outcome = post_object(
                            &push_client,
                            &subscription,
                            &payload,
                            &server,
                            epoch,
                            Urgency::Normal,
                        )
                        .await;
                        blocked |= matches!(outcome, PushOutcome::Blocked);
                        match outcome {
                            PushOutcome::Done => {}
                            PushOutcome::Retry | PushOutcome::Blocked => {
                                failed.notifications.push((notification, published_at));
                            }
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
                            email_notifications.push((notification, published_at));
                        }
                    }
                }
            }

            let mut changed = VecMap::new();
            if members.has_changed().is_ok() {
                let allowed = members.borrow();
                for ((recipient, account_id, _), changes) in &batch.state_changes {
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
            if !changed.is_empty() {
                let outcome = post_object(
                    &push_client,
                    &subscription,
                    &PushObject::StateChange { changed },
                    &server,
                    epoch,
                    Urgency::Normal,
                )
                .await;
                blocked |= matches!(outcome, PushOutcome::Blocked);
                match outcome {
                    PushOutcome::Done => {}
                    PushOutcome::Retry | PushOutcome::Blocked => {
                        failed.state_changes = batch.state_changes
                    }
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

                if !delivery_covers(&members, account_id.document_id()) {
                    continue;
                }
                let outcome = post_object(
                    &push_client,
                    &subscription,
                    &payload,
                    &server,
                    epoch,
                    email_push.urgency,
                )
                .await;
                blocked |= matches!(outcome, PushOutcome::Blocked);
                match outcome {
                    PushOutcome::Done => {}
                    PushOutcome::Retry | PushOutcome::Blocked => {
                        failed_email_pushes.push(account_id.document_id())
                    }
                    PushOutcome::Gone => is_gone = true,
                }
            }

            failed
                .notifications
                .extend(email_notifications.into_iter().filter(|(notification, _)| {
                    failed_email_pushes.contains(&notification.recipient())
                }));
            let result = if is_gone {
                if members.has_changed().is_ok()
                    && let Err(err) =
                        destroy_push_subscription(&server, id.document_id(), subscription.id).await
                {
                    trc::error!(err.caused_by(trc::location!()));
                }
                DeliveryResult::Gone
            } else if failed.is_empty() {
                DeliveryResult::Success
            } else {
                DeliveryResult::Failure {
                    batch: failed,
                    blocked,
                }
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

async fn post_object(
    push_client: &OutboundClient,
    subscription: &PushSubscription,
    object: &PushObject,
    server: &Server,
    epoch: RevocationEpoch,
    urgency: Urgency,
) -> PushOutcome {
    match serde_json::to_vec(object) {
        Ok(body) => http_request(push_client, subscription, body, server, epoch, urgency).await,
        Err(err) => {
            trc::event!(
                PushSubscription(PushSubscriptionEvent::Error),
                Details = "Failed to serialize push object",
                Url = subscription.url.to_string(),
                Reason = err.to_string()
            );
            PushOutcome::Retry
        }
    }
}

pub(crate) fn build_push_client(inner: Arc<Inner>) -> OutboundClient {
    OutboundClient::new(
        utils::http::http_client_builder(cfg!(stalwart_tests))
            .retry(reqwest::retry::never())
            // A reused connection would bypass post-connect admission.
            .pool_max_idle_per_host(0)
            .connector_layer(layer_fn(move |connector| PushAdmission {
                connector,
                inner: inner.clone(),
            })),
        OutboundPolicy::PublicOnly,
        Redirects::None,
    )
}

pub(crate) async fn http_request(
    push_client: &OutboundClient,
    details: &PushSubscription,
    mut body: Vec<u8>,
    server: &Server,
    epoch: RevocationEpoch,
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
            return PushOutcome::Retry;
        }
    }
    .header("TTL", "86400")
    .header("Urgency", urgency.as_str());

    if let Some(authorization) = server
        .core
        .jmap
        .vapid
        .as_ref()
        .and_then(|vapid| vapid.authorization(&details.url, now()))
    {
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
                trc::event!(
                    PushSubscription(PushSubscriptionEvent::Error),
                    Details = "Failed to encrypt push subscription",
                    Url = CompactString::from(&details.url),
                    Reason = err
                );
                return PushOutcome::Retry;
            }
        }
    }

    let (client, request) = client
        .header(CONTENT_TYPE, content_type)
        .body(body)
        .build_split();
    let response = match request {
        Ok(mut request) => {
            let deadline = tokio::time::Instant::now() + server.core.jmap.push_timeout;
            let mut previous = Vec::new();
            loop {
                *request.timeout_mut() =
                    Some(deadline.saturating_duration_since(tokio::time::Instant::now()));
                // The body is buffered, so cloning retains it for a possible 307/308.
                let hop = request.try_clone().expect("buffered push request");
                match PUSH_EPOCH
                    .scope(epoch, async { client.execute(hop).await })
                    .await
                {
                    Ok(response) => match follow_redirect(
                        &mut request,
                        response.status(),
                        response.headers(),
                        &mut previous,
                    ) {
                        Ok(true) => {}
                        Ok(false) => break Ok(response),
                        Err(err) => {
                            trc::event!(
                                PushSubscription(PushSubscriptionEvent::Error),
                                Details = "Push redirect rejected",
                                Url = CompactString::from(&details.url),
                                Reason = err.as_str()
                            );
                            return PushOutcome::Retry;
                        }
                    },
                    Err(err) => break Err(err),
                }
            }
        }
        Err(err) => Err(err),
    };

    match response {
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
            let mut source = err.source();
            while let Some(cause) = source {
                if cause.is::<PushNotAuthorised>() {
                    return PushOutcome::Blocked;
                }
                source = cause.source();
            }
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

// Redirects must return to the admission boundary rather than run inside reqwest.
fn follow_redirect(
    request: &mut Request,
    status: StatusCode,
    headers: &HeaderMap,
    previous: &mut Vec<Url>,
) -> Result<bool, OutboundError> {
    let drop_body = match status {
        StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND | StatusCode::SEE_OTHER => true,
        StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT => false,
        _ => return Ok(false),
    };
    let Some(next) = headers
        .get(LOCATION)
        .and_then(|location| location.to_str().ok())
        .and_then(|location| request.url().join(location).ok())
    else {
        return Ok(false);
    };
    previous.push(request.url().clone());
    match Redirects::SameOrganization(MAX_REDIRECTS).decide(
        OutboundPolicy::PublicOnly,
        &next,
        previous,
    ) {
        RedirectDecision::Follow => {}
        RedirectDecision::Stop => return Ok(false),
        RedirectDecision::Reject(err) => return Err(err),
    }
    let old = request.url_mut();
    let cross_origin = old.origin() != next.origin();
    let mut referer = std::mem::replace(old, next);
    referer.set_fragment(None);
    if drop_body {
        *request.method_mut() = Method::GET;
        *request.body_mut() = None;
        request.headers_mut().remove(CONTENT_TYPE);
        request.headers_mut().remove(CONTENT_ENCODING);
    }
    if cross_origin {
        request.headers_mut().remove(AUTHORIZATION);
    }
    if let Ok(referer) = referer.as_str().parse() {
        request.headers_mut().insert(REFERER, referer);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_preserves_post_body_only_when_required_and_strips_cross_origin_auth() {
        let mut request = Request::new(
            Method::POST,
            Url::parse("https://a.example.com/push").unwrap(),
        );
        request
            .headers_mut()
            .insert(AUTHORIZATION, "vapid token".parse().unwrap());
        *request.body_mut() = Some("push".into());
        let mut previous = Vec::new();
        let mut headers = HeaderMap::new();
        headers.insert(LOCATION, "https://b.example.com/push".parse().unwrap());

        assert_eq!(
            follow_redirect(
                &mut request,
                StatusCode::TEMPORARY_REDIRECT,
                &headers,
                &mut previous
            ),
            Ok(true)
        );
        assert_eq!(request.method(), Method::POST);
        assert!(request.body().is_some());
        assert!(!request.headers().contains_key(AUTHORIZATION));

        headers.insert(LOCATION, "/confirmed".parse().unwrap());
        assert_eq!(
            follow_redirect(&mut request, StatusCode::SEE_OTHER, &headers, &mut previous),
            Ok(true)
        );
        assert_eq!(request.method(), Method::GET);
        assert!(request.body().is_none());

        headers.insert(LOCATION, "https://example.net/".parse().unwrap());
        assert_eq!(
            follow_redirect(
                &mut request,
                StatusCode::PERMANENT_REDIRECT,
                &headers,
                &mut previous
            ),
            Ok(false)
        );
    }
}
