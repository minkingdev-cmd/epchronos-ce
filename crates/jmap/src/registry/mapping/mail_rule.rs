/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::mapping::RegistrySetResponse;
use email::sieve::rules::{
    RuleError,
    managed::{ManagedScriptState, ManagedSieveScript, SaveError},
};
use jmap_proto::{
    error::set::{SetError, SetErrorType},
    types::state::State,
};
use jmap_tools::{JsonPointer, Map, Value};
use registry::{
    jmap::{JsonPointerPatch, MaybeUnpatched, RegistryJsonPatch, RegistryValue},
    schema::prelude::Property,
    types::ObjectImpl,
};
use types::id::Id;

pub(super) type ServerSetProperties = Map<'static, Property, RegistryValue>;

pub(super) enum Outcome {
    Created(String, Id, ServerSetProperties),
    NotCreated(String, SetError<Property>),
    Destroyed(Id),
    NotDestroyed(Id, SetError<Property>),
}

pub(super) async fn save_changes(
    set: RegistrySetResponse<'_>,
    state: ManagedScriptState,
    mut outcomes: Vec<Outcome>,
    changed: bool,
) -> trc::Result<RegistrySetResponse<'_>> {
    if !changed {
        return Ok(finish(set, outcomes, None));
    }
    match set
        .server
        .managed_script_save(set.access_token, set.account_id, state)
        .await?
    {
        Ok(change_id) => Ok(finish(set, outcomes, change_id)),
        Err(SaveError::Conflict) => {
            fail_applied(&mut outcomes, || {
                SetError::forbidden()
                    .with_description("Another process modified the mail rules, please try again.")
            });
            Ok(finish(set, outcomes, None))
        }
        Err(SaveError::Invalid(err)) => {
            let description = err.to_string();
            fail_applied(&mut outcomes, || invalid(description.clone()));
            Ok(finish(set, outcomes, None))
        }
    }
}

pub(super) fn fail_applied(outcomes: &mut [Outcome], error: impl Fn() -> SetError<Property>) {
    for outcome in outcomes {
        *outcome = match std::mem::replace(outcome, Outcome::Destroyed(Id::default())) {
            Outcome::Created(client_id, ..) => Outcome::NotCreated(client_id, error()),
            Outcome::Destroyed(id) => Outcome::NotDestroyed(id, error()),
            failed => failed,
        };
    }
}

pub(super) fn finish(
    mut set: RegistrySetResponse<'_>,
    outcomes: Vec<Outcome>,
    change_id: Option<u64>,
) -> RegistrySetResponse<'_> {
    for outcome in outcomes {
        match outcome {
            Outcome::Created(client_id, id, properties) => {
                let mut created = Map::with_capacity(properties.len() + 1);
                created.insert_unchecked(Property::Id, Value::Element(RegistryValue::Id(id)));
                created.as_mut_vec().extend(properties.into_vec());
                set.response
                    .created
                    .insert(client_id, Value::Object(created));
            }
            Outcome::NotCreated(client_id, err) => set.response.not_created.append(client_id, err),
            Outcome::Destroyed(id) => set.response.destroyed.push(id),
            Outcome::NotDestroyed(id, err) => set.response.not_destroyed.append(id, err),
        }
    }
    if let Some(change_id) = change_id {
        set.response.new_state = Some(State::Exact(change_id));
    }
    set
}

pub(super) fn patch_object(
    object: &mut impl RegistryJsonPatch,
    ptr: &JsonPointer<Property>,
    value: Value<'_, Property, RegistryValue>,
    is_create: bool,
) -> Result<(), SetError<Property>> {
    match object.patch(JsonPointerPatch::new(ptr).with_create(is_create), value) {
        Ok(MaybeUnpatched::Patched) => Ok(()),
        Ok(MaybeUnpatched::Unpatched { .. } | MaybeUnpatched::UnpatchedMany { .. }) => {
            Err(SetError::invalid_properties().with_description("Cannot set property."))
        }
        Err(err) => Err(err.into()),
    }
}

pub(super) fn validate_object(object: &impl ObjectImpl) -> Result<(), SetError<Property>> {
    let mut errors = Vec::new();
    if object.validate(&mut errors) {
        Ok(())
    } else {
        Err(SetError::new(SetErrorType::ValidationFailed).with_validation_errors(errors))
    }
}

pub(super) fn rule_error(err: RuleError) -> SetError<Property> {
    invalid(err.to_string())
}

fn invalid(description: String) -> SetError<Property> {
    SetError::invalid_properties().with_description(description)
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/jmap/src/registry/mapping/mail_rule/tests.rs"]
mod tests;
