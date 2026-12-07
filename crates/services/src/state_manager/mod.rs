/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

pub mod ece;
pub mod email_push;
pub mod http;
pub mod manager;
pub mod push;

use common::{
    cache::http_auth::RevocationEpoch,
    ipc::{PushNotification, ViewerStateChange},
};
use email::push::PushSubscription;
use jmap_proto::types::state::State;
use std::{sync::Arc, time::Instant};
use tokio::sync::watch;
use types::{id::Id, type_state::DataType};
use utils::map::vec_map::VecMap;

#[derive(Debug)]
pub struct PushRegistration {
    server: Arc<PushSubscription>,
    member_account_ids: Vec<u32>,
    num_attempts: u32,
    last_request: Instant,
    pending: PushBatch,
    in_flight: Option<watch::Sender<Vec<u32>>>,
    validated_epoch: RevocationEpoch,
}

#[derive(Debug, Default)]
pub struct PushBatch {
    // Keep the viewer separate from the payload account, and coalesce only within
    // one publication epoch so an older state cannot displace a fresh one.
    state_changes: VecMap<(u32, Id, RevocationEpoch), VecMap<DataType, State>>,
    notifications: Vec<(PushNotification, RevocationEpoch)>,
}

#[derive(Debug)]
pub enum Event {
    Push {
        notification: PushNotification,
        epoch: RevocationEpoch,
    },
    Update {
        account_id: u32,
    },
    Delivery {
        id: Id,
        members: watch::Receiver<Vec<u32>>,
        result: DeliveryResult,
    },
    AccessChanged {
        account_ids: Option<Vec<u32>>,
    },
    Verification {
        account_id: u32,
        started: Instant,
        subscription: Arc<PushSubscription>,
        blocked: bool,
    },
    Reset,
}

#[derive(Debug)]
pub enum DeliveryResult {
    Success,
    Failure { batch: PushBatch, blocked: bool },
    Gone,
}

impl PushBatch {
    pub fn push(&mut self, notification: PushNotification, epoch: RevocationEpoch) {
        let recipient = notification.recipient();
        match notification {
            PushNotification::StateChange(state_change)
            | PushNotification::ViewerStateChange(ViewerStateChange {
                change: state_change,
                ..
            }) => {
                if !state_change.types.is_empty() {
                    let states = self.state_changes.get_mut_or_insert((
                        recipient,
                        Id::from(state_change.account_id),
                        epoch,
                    ));
                    for data_type in state_change.types {
                        merge_state(states, data_type, state_change.change_id);
                    }
                }
            }
            notification => self.notifications.push((notification, epoch)),
        }
    }

    pub fn merge_failed(&mut self, failed: PushBatch) {
        for (key, failed_states) in failed.state_changes {
            let states = self.state_changes.get_mut_or_insert(key);
            for (data_type, state) in failed_states {
                if let State::Exact(change_id) = state {
                    merge_state(states, data_type, change_id);
                }
            }
        }

        if !failed.notifications.is_empty() {
            let mut notifications = failed.notifications;
            notifications.append(&mut self.notifications);
            self.notifications = notifications;
        }
    }

    fn retain_members(&mut self, members: &[u32]) {
        self.state_changes
            .inner
            .retain(|entry| members.contains(&entry.key.0));
        self.notifications
            .retain(|(notification, _)| members.contains(&notification.recipient()));
    }

    fn retain_since(&mut self, cutoff: RevocationEpoch) {
        self.state_changes
            .inner
            .retain(|entry| entry.key.2 >= cutoff);
        self.notifications.retain(|(_, epoch)| *epoch >= cutoff);
    }

    pub fn is_empty(&self) -> bool {
        self.state_changes.is_empty() && self.notifications.is_empty()
    }

    pub fn clear(&mut self) {
        self.state_changes.clear();
        self.notifications.clear();
    }
}

impl PushRegistration {
    fn update_members(&mut self, members: Vec<u32>) {
        self.pending.retain_members(&members);
        if let Some(in_flight) = &self.in_flight {
            // A later addition must not resurrect items from this delivery.
            in_flight.send_modify(|current| current.retain(|id| members.contains(id)));
        }
        self.member_account_ids = members;
    }
}

fn merge_state(states: &mut VecMap<DataType, State>, data_type: DataType, change_id: u64) {
    match states.get_mut(&data_type) {
        Some(State::Exact(current)) if *current >= change_id => {}
        Some(state) => *state = State::Exact(change_id),
        None => states.append(data_type, State::Exact(change_id)),
    }
}

#[cfg(test)]
mod membership_tests {
    use super::*;
    use common::{cache::http_auth::GrantRevocations, ipc::CalendarAlert};
    use types::type_state::StateChange;

    #[test]
    fn pending_batch_drops_departed_recipients() {
        let mut batch = PushBatch::default();
        let state = StateChange {
            account_id: 1,
            change_id: 42,
            types: [DataType::CalendarEvent].into_iter().collect(),
        };
        let epoch = RevocationEpoch::default();
        batch.push(PushNotification::StateChange(state), epoch);
        batch.push(
            PushNotification::ViewerStateChange(ViewerStateChange {
                viewer_id: 2,
                change: state,
            }),
            epoch,
        );
        for account_id in [1, 2] {
            batch.push(
                PushNotification::CalendarAlert(CalendarAlert {
                    account_id,
                    event_account_id: 1,
                    event_id: 7,
                    recurrence_id: None,
                    uid: "event".into(),
                    alert_id: "alarm".into(),
                }),
                epoch,
            );
        }

        batch.retain_members(&[1]);
        assert_eq!(
            batch.state_changes.keys().copied().collect::<Vec<_>>(),
            [(1, Id::from(1u32), epoch)],
        );
        assert_eq!(batch.notifications.len(), 1);
        assert_eq!(batch.notifications[0].0.recipient(), 1);
    }

    #[tokio::test]
    async fn pruning_a_retry_keeps_only_states_from_the_current_access_epoch() {
        let revocations = GrantRevocations::default();
        let before = revocations.epoch();
        drop(revocations.begin_change().await);
        let after = revocations.epoch();
        let mut retry = PushBatch::default();
        let mut pending = PushBatch::default();
        for (batch, epoch, change_id) in [(&mut retry, before, 42), (&mut pending, after, 41)] {
            batch.push(
                PushNotification::StateChange(StateChange {
                    account_id: 1,
                    change_id,
                    types: [DataType::CalendarEvent].into_iter().collect(),
                }),
                epoch,
            );
        }

        pending.merge_failed(retry);
        pending.retain_since(after);
        assert_eq!(
            pending.state_changes.keys().copied().collect::<Vec<_>>(),
            [(1, Id::from(1u32), after)],
        );
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/services/src/state_manager/tests.rs"]
mod tests;
