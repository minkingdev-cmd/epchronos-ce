/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::task_manager::{
    outcome::{ErrorClass, Failure, Outcome, RetryClass},
    tasks::append_error,
};
use common::{Server, auth::BuildAccessToken, network::ServerInstance};
use groupware::{
    calendar::itip::{ItipIngest, ItipIngestError, ItipOrigin},
    scheduling::{ItipMessages, ItipSummary},
};
use registry::{
    schema::enums::Permission,
    schema::structs::{
        Domain, Task, TaskCalendarItipContents, TaskCalendarItipMessage, TaskStatus,
    },
    types::{list::List, map::Map},
};
use std::sync::Arc;
use store::write::BatchBuilder;
use trc::AddContext;

pub(crate) trait SendImipTask: Sync + Send {
    fn send_imip(
        &self,
        task: &TaskCalendarItipMessage,
        server_instance: Arc<ServerInstance>,
    ) -> impl Future<Output = Outcome> + Send;
}

impl SendImipTask for Server {
    async fn send_imip(
        &self,
        task: &TaskCalendarItipMessage,
        server_instance: Arc<ServerInstance>,
    ) -> Outcome {
        match send_imip(self, task, server_instance).await {
            Ok(outcome) => outcome,
            Err(err) => {
                let result = Outcome::error(&err);
                trc::error!(
                    err.account_id(task.account_id.document_id())
                        .document_id(task.document_id.document_id())
                        .caused_by(trc::location!())
                        .details("Failed to send iMIP message")
                );
                result
            }
        }
    }
}

async fn send_imip(
    server: &Server,
    imip: &TaskCalendarItipMessage,
    _server_instance: Arc<ServerInstance>,
) -> trc::Result<Outcome> {
    // Obtain iMIP payload
    let account_id = imip.account_id.document_id();
    let document_id = imip.document_id.document_id();
    let Some(account) = server
        .try_account(account_id)
        .await
        .caused_by(trc::location!())?
    else {
        return Ok(Outcome::Obsolete("Account no longer exists"));
    };

    let account_info = server
        .build_account_info(account)
        .await
        .caused_by(trc::location!())?;
    let mut pending = List::default();
    let mut errors = String::new();

    for itip_message in imip.messages.iter() {
        if serde_json::from_str::<ItipSummary>(&itip_message.summary).is_err() {
            return Ok(Outcome::fatal("Failed to parse iMIP message summary."));
        }
        let mut retry_to = Vec::new();

        let from = itip_message.from.as_str();
        for recipient in itip_message.to.iter() {
            // Use the local mail delivery lookup, without mail routing or ingest.
            let local_delivery: Result<bool, ItipIngestError> = async {
                let Some(recipient_id) = server
                    .account_id_from_email(recipient.as_str(), false)
                    .await?
                else {
                    return Ok(false);
                };
                if !server.core.groupware.itip_enabled {
                    return Ok(true);
                }
                let data = itip_message.i_calendar_data.as_str();
                let limit = server.core.groupware.itip_inbound_max_ical_size;
                if data.len() >= limit {
                    trc::event!(
                        Calendar(trc::CalendarEvent::ItipMessageError),
                        AccountId = account_id,
                        DocumentId = document_id,
                        From = from.to_owned(),
                        To = recipient.clone(),
                        Reason = "iMIP message too large",
                        Limit = limit,
                        Size = data.len(),
                    );
                    return Ok(true);
                }

                server
                    .access_token(recipient_id)
                    .await?
                    .build()
                    .enforce_permission(Permission::CalendarSchedulingReceive)?;
                let recipient_info = server.account_info(recipient_id).await?;
                // Use the task account's primary domain, not the message's From address.
                let tenant_matches = if let (Some(sender_domain_id), Some(recipient_domain_id)) = (
                    account_info.account().domain_id(),
                    recipient_info.account().domain_id(),
                ) && let Some(domain) = server
                    .registry()
                    .object::<Domain>(sender_domain_id.into())
                    .await?
                {
                    sender_domain_id == recipient_domain_id
                        || server
                            .domain_binding_matches(
                                recipient_domain_id.into(),
                                domain.tenant_binding.as_deref(),
                            )
                            .await?
                } else {
                    false
                };
                if !tenant_matches {
                    trc::event!(
                        Calendar(trc::CalendarEvent::ItipMessageError),
                        AccountId = account_id,
                        DocumentId = document_id,
                        From = from.to_owned(),
                        To = recipient.clone(),
                        Reason = "Primary domain tenant bindings do not match",
                    );
                    return Ok(true);
                }

                if let Some(response) = Box::pin(server.itip_ingest(
                    &recipient_info,
                    from,
                    ItipOrigin::Submission,
                    recipient.as_str(),
                    data,
                ))
                .await?
                {
                    let mut batch = BatchBuilder::new();
                    batch
                        .with_account_id(recipient_id)
                        .schedule_task(Task::CalendarItipMessage(TaskCalendarItipMessage {
                            account_id: recipient_id.into(),
                            document_id: Default::default(),
                            messages: ItipMessages::new(vec![response]).messages.into(),
                            status: TaskStatus::now(),
                        }));
                    server
                        .commit_batch(batch)
                        .await
                        .caused_by(trc::location!())?;
                }
                trc::event!(
                    Calendar(trc::CalendarEvent::ItipMessageReceived),
                    AccountId = recipient_id,
                    From = from.to_owned(),
                    To = recipient.clone(),
                );
                Ok(true)
            }
            .await;
            match local_delivery {
                Ok(false) => (),
                Ok(true) => continue,
                Err(err) => {
                    let (reason, retry) = match err {
                        ItipIngestError::Message(err) => (err.to_string(), false),
                        ItipIngestError::Internal(err) => (
                            err.to_string(),
                            matches!(ErrorClass::of(&err), ErrorClass::Retry(_)),
                        ),
                    };
                    if retry {
                        append_error(&mut errors, format_args!("{recipient}: {reason}"));
                        retry_to.push(recipient.clone());
                    }
                    trc::event!(
                        Calendar(trc::CalendarEvent::ItipMessageError),
                        AccountId = account_id,
                        DocumentId = document_id,
                        From = from.to_owned(),
                        To = recipient.clone(),
                        Reason = reason,
                    );
                    continue;
                }
            }

            trc::event!(
                Calendar(trc::CalendarEvent::ItipMessageError),
                AccountId = account_id,
                DocumentId = document_id,
                From = from.to_owned(),
                To = recipient.clone(),
                Reason = "external iTIP recipient skipped: outbound email disabled",
            );
        }

        if !retry_to.is_empty() {
            pending.push(TaskCalendarItipContents {
                from: itip_message.from.clone(),
                from_name: itip_message.from_name.clone(),
                to: Map::new(retry_to),
                is_from_organizer: itip_message.is_from_organizer,
                i_calendar_data: itip_message.i_calendar_data.clone(),
                summary: itip_message.summary.clone(),
            });
        }
    }

    if pending.is_empty() {
        Ok(Outcome::done())
    } else {
        Ok(Outcome::Partial {
            remaining: Box::new(Task::CalendarItipMessage(TaskCalendarItipMessage {
                messages: pending,
                account_id: imip.account_id,
                document_id: imip.document_id,
                status: imip.status.clone(),
            })),
            failure: Failure::new(RetryClass::Transient, errors),
        })
    }
}
