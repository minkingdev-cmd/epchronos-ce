/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{
    Server,
    auth::{AccessToken, oauth::scope::OAuthScopes},
};
use jmap_proto::request::capability::{
    Account, BaseCapabilities, Capabilities, Capability, CapabilityIds, EmptyCapabilities, Session,
};
use registry::schema::enums::Permission;
use std::future::Future;
use trc::AddContext;
use types::id::Id;

pub trait SessionHandler: Sync + Send {
    fn handle_session_resource(
        &self,
        base_url: String,
        access_token: &AccessToken,
    ) -> impl Future<Output = trc::Result<Session>> + Send;
}

pub trait JmapAccount {
    fn jmap_account(&self, access_token: &AccessToken, account_id: u32, name: String) -> Account;

    fn jmap_account_capabilities(
        &self,
        access_token: &AccessToken,
        account_id: u32,
    ) -> impl Iterator<Item = (Capability, Capabilities)>;
}

impl JmapAccount for Server {
    fn jmap_account(&self, access_token: &AccessToken, account_id: u32, name: String) -> Account {
        Account {
            name,
            is_personal: account_id == access_token.account_id(),
            is_read_only: access_token.is_read_only(account_id),
            account_capabilities: self
                .jmap_account_capabilities(access_token, account_id)
                .collect(),
        }
    }

    fn jmap_account_capabilities(
        &self,
        access_token: &AccessToken,
        account_id: u32,
    ) -> impl Iterator<Item = (Capability, Capabilities)> {
        let base_capabilities = &self.core.jmap.capabilities;
        let is_owner = access_token.is_member(account_id);
        let current_user_principal_id = Some(Id::from(access_token.account_id()));
        access_token
            .account_capabilities()
            .filter(move |capability| {
                is_owner || !matches!(capability, Capability::Quota | Capability::Stalwart)
            })
            .map(move |capability| {
                let may_create = is_owner
                    && (capability != Capability::Calendars
                        || access_token.has_permission(Permission::JmapCalendarCreate));
                let capabilities = match base_capabilities.account.get(&capability) {
                    Some(capabilities) => {
                        capabilities.to_account_capabilities(current_user_principal_id, may_create)
                    }
                    None => Capabilities::Empty(EmptyCapabilities::default()),
                };
                (capability, capabilities)
            })
    }
}

impl SessionHandler for Server {
    async fn handle_session_resource(
        &self,
        base_url: String,
        access_token: &AccessToken,
    ) -> trc::Result<Session> {
        let mut session = new_session(base_url, &self.core.jmap.capabilities);
        session.set_state(access_token.session_state());
        if access_token.oauth_scopes().is_some() {
            for capability in Capability::all_capabilities() {
                if !access_token.allows_oauth_scopes(capability_scopes(*capability)) {
                    session.capabilities.remove(capability);
                }
            }
        }

        // Set primary account
        let account = self
            .account(access_token.account_id())
            .await
            .caused_by(trc::location!())?;
        session.username = account.name().to_string();
        let account_id = Id::from(access_token.account_id());
        let primary_account = self.jmap_account(
            access_token,
            access_token.account_id(),
            account.name().to_string(),
        );
        for capability in access_token.account_capabilities() {
            session.primary_accounts.append(capability, account_id);
        }
        session.accounts.append(account_id, primary_account);

        // Add secondary accounts
        for &account_id in access_token.secondary_ids() {
            let Some(account) = self
                .try_account(account_id)
                .await
                .caused_by(trc::location!())?
            else {
                trc::event!(
                    Auth(trc::AuthEvent::Warning),
                    AccountId = account_id,
                    Reason = "Skipping orphan secondary account id in session",
                );
                continue;
            };
            session.accounts.append(
                Id::from(account_id),
                self.jmap_account(access_token, account_id, account.name().to_string()),
            );
        }

        Ok(session)
    }
}

trait AccountCapabilities {
    fn account_capabilities(&self) -> impl Iterator<Item = Capability>;
}

impl AccountCapabilities for AccessToken {
    fn account_capabilities(&self) -> impl Iterator<Item = Capability> {
        Capability::all_capabilities()
            .iter()
            .filter(move |capability| {
                let permission = match capability {
                    Capability::Calendars => Permission::JmapCalendarEventGet,
                    Capability::CalendarsParse => Permission::JmapCalendarEventParse,
                    Capability::Blob => Permission::JmapBlobGet,
                    Capability::Quota => Permission::JmapQuotaGet,
                    Capability::WebSocket
                    | Capability::Principals
                    | Capability::PrincipalsAvailability
                    | Capability::Stalwart => return true,
                    _ => return false,
                };
                self.has_permission(permission)
            })
            .filter(|capability| self.allows_oauth_scopes(capability_scopes(**capability)))
            .copied()
    }
}

pub fn new_session(base_url: impl Into<String>, base_capabilities: &BaseCapabilities) -> Session {
    let mut session = Session::new(base_url, base_capabilities);
    for &capability in Capability::all_capabilities() {
        if !is_calendar_capability(capability) {
            session.capabilities.remove(&capability);
        }
    }
    session.capabilities.append(
        Capability::Stalwart,
        Capabilities::Empty(EmptyCapabilities::default()),
    );
    session.capabilities.append(
        Capability::SetUnit,
        Capabilities::Empty(EmptyCapabilities::default()),
    );
    session
}

pub(crate) fn is_calendar_capability(capability: Capability) -> bool {
    matches!(
        capability,
        Capability::Core
            | Capability::Calendars
            | Capability::CalendarsParse
            | Capability::Principals
            | Capability::PrincipalsAvailability
            | Capability::Blob
            | Capability::Quota
            | Capability::WebSocket
            | Capability::Stalwart
            | Capability::SetUnit
    )
}

pub fn capability_scopes(capability: Capability) -> OAuthScopes {
    match capability {
        Capability::Core => OAuthScopes::INTEROPERABLE | OAuthScopes::STALWART,
        Capability::Blob
        | Capability::Quota
        | Capability::Principals
        | Capability::PrincipalsOwner
        | Capability::WebSocket
        | Capability::WebPushVapid
        | Capability::Metadata => OAuthScopes::INTEROPERABLE,
        Capability::Mail
        | Capability::Submission
        | Capability::VacationResponse
        | Capability::Sieve
        | Capability::MailShare
        | Capability::EmailPush
        | Capability::Mdn => OAuthScopes::MAIL,
        Capability::Contacts | Capability::ContactsParse => OAuthScopes::CONTACTS,
        Capability::Calendars
        | Capability::CalendarsParse
        | Capability::PrincipalsAvailability
        | Capability::SetUnit => OAuthScopes::CALENDARS,
        Capability::FileNode => OAuthScopes::FILES,
        Capability::Stalwart => OAuthScopes::STALWART,
    }
}

pub fn allowed_capabilities(access_token: &AccessToken, using: CapabilityIds) -> CapabilityIds {
    Capability::all_capabilities()
        .iter()
        .copied()
        .filter(|capability| {
            using.contains(*capability)
                && is_calendar_capability(*capability)
                && access_token.allows_oauth_scopes(capability_scopes(*capability))
        })
        .collect()
}
