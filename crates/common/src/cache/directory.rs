/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{Server, auth::DomainCache, cache::invalidate::CacheInvalidationBuilder};
use compact_str::CompactString;
use directory::backend::oidc::TenantBinding;
use registry::{
    schema::{
        prelude::{Object, ObjectInner, ObjectType},
        structs::{
            Account, Credential, Domain, EmailAlias, GroupAccount, PasswordCredential, Roles,
            UserAccount, UserRoles,
        },
    },
    types::{datetime::UTCDateTime, id::ObjectId, list::List},
};
use std::sync::Arc;
use store::registry::write::{RegistryWrite, RegistryWriteResult};
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use registry::schema::enums::TenantStorageQuota;
// SPDX-SnippetEnd
use trc::AddContext;
use types::id::Id;

pub struct AccountWithId {
    pub id: u32,
    pub account: Account,
}

impl Server {
    pub async fn synchronize_account(
        &self,
        account: directory::Account,
    ) -> trc::Result<AccountWithId> {
        self.synchronize_directory_account(account, None, false)
            .await
    }

    pub(crate) async fn synchronize_directory_account(
        &self,
        account: directory::Account,
        tenant_binding: Option<&TenantBinding>,
        external_oidc: bool,
    ) -> trc::Result<AccountWithId> {
        Box::pin(self.sync_account(account, tenant_binding, external_oidc)).await
    }

    pub async fn synchronize_group(&self, group: directory::Group) -> trc::Result<u32> {
        Box::pin(self.sync_group(group, None)).await
    }

    async fn sync_account(
        &self,
        account: directory::Account,
        tenant_binding: Option<&TenantBinding>,
        external_oidc: bool,
    ) -> trc::Result<AccountWithId> {
        let (local, domain) = self.validate_address(&account.email).await?;
        let account_id = self
            .account_id_from_parts(local, domain.id)
            .await
            .caused_by(trc::location!())?;

        // Recheck the binding against the primary domain after resolving address aliases.
        let primary_only = tenant_binding.is_some();
        if let Some(binding) = tenant_binding {
            if binding.domain_id.id().document_id() != domain.id {
                return Err(trc::AuthEvent::Failed
                    .into_err()
                    .details("OIDC tenant binding does not match the resolved domain"));
            }
            self.assert_oidc_tenant_binding(binding, &account.email)
                .await?;
        }

        match account_id {
            Some(account_id) => {
                let current_account = self
                    .registry()
                    .get_fresh(ObjectId::new(ObjectType::Account, account_id.into()))
                    .await
                    .caused_by(trc::location!())?
                    .ok_or_else(|| {
                        trc::AuthEvent::Error
                            .into_err()
                            .details("Account ID from directory does not exist in registry")
                            .ctx(trc::Key::AccountName, account.email.clone())
                            .ctx(trc::Key::AccountId, account_id)
                    })?;
                if primary_only
                    && !matches!(
                        &current_account.inner,
                        ObjectInner::Account(current)
                            if matches!(current.as_ref(), Account::User(user)
                                if user.name == local && user.domain_id.document_id() == domain.id)
                    )
                {
                    return Err(trc::AuthEvent::Failed
                        .into_err()
                        .details("OIDC identity does not match a primary user account"));
                }
                // An unstamped account cannot establish ownership on first use.
                if let Some(binding) = tenant_binding
                    && !matches!(
                        &current_account.inner,
                        ObjectInner::Account(current)
                            if matches!(current.as_ref(), Account::User(user)
                                if user.oidc_issuer.as_deref() == Some(binding.issuer.as_str()))
                    )
                {
                    return Err(trc::AuthEvent::Failed
                        .into_err()
                        .details("OIDC issuer does not own the user account"));
                }
                if !primary_only
                    && let ObjectInner::Account(current) = &current_account.inner
                    && let Account::User(user) = current.as_ref()
                {
                    self.assert_unbound_login(user.domain_id, user.oidc_issuer.as_deref())
                        .await?;
                }
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                if domain.allows_scim_provisioning() && self.core.is_enterprise_edition() {
                    return Account::from(current_account)
                        .into_user()
                        .map(|account| AccountWithId {
                            id: account_id,
                            account: Account::User(account),
                        })
                        .ok_or_else(|| {
                            trc::AuthEvent::Error
                                .into_err()
                                .details(
                                    "Account ID from directory does not correspond to a user account",
                                )
                                .ctx(trc::Key::AccountName, account.email.clone())
                                .ctx(trc::Key::AccountId, account_id)
                        });
                }
                // SPDX-SnippetEnd

                let current_user = match &current_account.inner {
                    ObjectInner::Account(current) if let Account::User(user) = current.as_ref() => {
                        user
                    }
                    _ => {
                        return Err(trc::AuthEvent::Error
                            .into_err()
                            .details(
                                "Account ID from directory does not correspond to a user account",
                            )
                            .ctx(trc::Key::AccountName, account.email.clone())
                            .ctx(trc::Key::AccountId, account_id));
                    }
                };

                let secret = account
                    .secret
                    .filter(|secret| secret != current_user.password().unwrap_or_default());
                let description = account
                    .description
                    .filter(|description| current_user.description.as_ref() != Some(description));
                let mut new_aliases = Vec::new();
                for alias in account.email_aliases {
                    if let Some((local, alias_domain)) = self.validate_alias(&alias).await?
                        && alias_domain.is_same_tenant(&domain)
                        && self
                            .rcpt_id_from_parts(local, alias_domain.id)
                            .await?
                            .is_none()
                    {
                        new_aliases.push(EmailAlias {
                            name: local.to_string(),
                            domain_id: Id::from(alias_domain.id),
                            enable: true,
                            description: None,
                        });
                    }
                }
                let mut new_member_group_ids = None;
                if let Some(groups) = account.groups {
                    let mut member_group_ids = Vec::with_capacity(groups.len());
                    for email in groups {
                        member_group_ids.push(
                            self.sync_group(
                                directory::Group {
                                    email,
                                    ..Default::default()
                                },
                                tenant_binding,
                            )
                            .await
                            .caused_by(trc::location!())?
                            .into(),
                        );
                    }
                    if current_user.member_group_ids.len() != member_group_ids.len()
                        || !current_user
                            .member_group_ids
                            .iter()
                            .all(|id| member_group_ids.contains(id))
                    {
                        new_member_group_ids = Some(member_group_ids);
                    }
                }

                let has_changes = secret.is_some()
                    || description.is_some()
                    || !new_aliases.is_empty()
                    || new_member_group_ids.is_some();

                if has_changes {
                    let changes_authorisation = secret.is_some() || new_member_group_ids.is_some();
                    let mut updated_account = current_user.clone();
                    if let Some(secret) = secret {
                        updated_account.set_password(secret);
                    }
                    if description.is_some() {
                        updated_account.description = description;
                    }
                    for alias in new_aliases {
                        updated_account.aliases.push(alias);
                    }
                    if let Some(member_group_ids) = new_member_group_ids {
                        updated_account.member_group_ids = member_group_ids.into();
                    }
                    let updated_account = Object::from(Account::User(updated_account));
                    // Group resolution (which may sync accounts) is complete before
                    // taking the guard. Pass it through local cache invalidation.
                    let change = if changes_authorisation {
                        Some(self.inner.cache.grant_revocations.begin_change().await)
                    } else {
                        None
                    };
                    if external_oidc {
                        self.assert_authentication_core_current()?;
                    }
                    match self
                        .registry()
                        .write(RegistryWrite::update(
                            Id::from(account_id),
                            &updated_account,
                            &current_account,
                        ))
                        .await
                        .caused_by(trc::location!())?
                    {
                        RegistryWriteResult::Success(id) => {
                            let mut invalidator = CacheInvalidationBuilder::default();
                            invalidator.process_update(id, &current_account, &updated_account);
                            self.invalidate_caches_after_write(invalidator, change)
                                .await
                                .caused_by(trc::location!())?;

                            Ok(AccountWithId {
                                id: id.document_id(),
                                account: updated_account.into(),
                            })
                        }
                        failure => Err(trc::AuthEvent::Error
                            .into_err()
                            .caused_by(trc::location!())
                            .details("Failed to synchronize account with directory")
                            .reason(failure)),
                    }
                } else {
                    Ok(AccountWithId {
                        id: account_id,
                        account: Account::from(current_account),
                    })
                }
            }
            None => {
                if !primary_only {
                    self.assert_unbound_login(domain.id.into(), None).await?;
                }
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                if domain.allows_scim_provisioning() && self.core.is_enterprise_edition() {
                    return Err(trc::AuthEvent::Error
                        .into_err()
                        .details(concat!(
                            "Accounts in this domain are provisioned through SCIM, ",
                            "just-in-time provisioning is disabled"
                        ))
                        .ctx(trc::Key::Domain, CompactString::from(domain.name())));
                }
                #[cfg(feature = "enterprise")]
                self.assert_can_provision(&domain, TenantStorageQuota::MaxAccounts)
                    .await?;
                // SPDX-SnippetEnd

                let mut aliases = Vec::with_capacity(account.email_aliases.len());
                for alias in account.email_aliases {
                    if let Some((local, alias_domain)) = self.validate_alias(&alias).await?
                        && alias_domain.is_same_tenant(&domain)
                        && self
                            .rcpt_id_from_parts(local, alias_domain.id)
                            .await?
                            .is_none()
                    {
                        aliases.push(EmailAlias {
                            name: local.to_string(),
                            domain_id: Id::from(alias_domain.id),
                            enable: true,
                            description: None,
                        });
                    }
                }
                let mut member_group_ids = Vec::new();
                for email in account.groups.unwrap_or_default() {
                    member_group_ids.push(
                        self.sync_group(
                            directory::Group {
                                email,
                                ..Default::default()
                            },
                            tenant_binding,
                        )
                        .await
                        .caused_by(trc::location!())?
                        .into(),
                    );
                }
                // A binding addition checks for accounts under the same guard.
                let change = self.inner.cache.grant_revocations.begin_change().await;
                if let Some(binding) = tenant_binding {
                    self.assert_oidc_tenant_binding(binding, &account.email)
                        .await?;
                } else {
                    self.assert_unbound_login(domain.id.into(), None).await?;
                }
                let account = Object::from(Account::User(UserAccount {
                    name: local.to_string(),
                    domain_id: Id::from(domain.id),
                    aliases: aliases.into(),
                    created_at: UTCDateTime::now(),
                    description: account.description,
                    member_group_ids: member_group_ids.into(),
                    oidc_issuer: tenant_binding.map(|binding| binding.issuer.clone()),
                    // SPDX-SnippetBegin
                    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                    // SPDX-License-Identifier: LicenseRef-SEL
                    #[cfg(feature = "enterprise")]
                    member_tenant_id: domain.id_tenant.map(Id::from),
                    // SPDX-SnippetEnd
                    roles: UserRoles::User,
                    credentials: List::from_iter(account.secret.map(|secret| {
                        Credential::Password(PasswordCredential {
                            credential_id: 0u64.into(),
                            secret,
                            ..Default::default()
                        })
                    })),
                    ..Default::default()
                }));

                if external_oidc {
                    self.assert_authentication_core_current()?;
                }
                let result = self
                    .registry()
                    .write(RegistryWrite::insert(&account))
                    .await
                    .caused_by(trc::location!())?;
                drop(change);
                match result {
                    RegistryWriteResult::Success(id) => {
                        let mut invalidator = CacheInvalidationBuilder::default();
                        invalidator.process_create(&account);
                        self.invalidate_caches(invalidator)
                            .await
                            .caused_by(trc::location!())?;

                        Ok(AccountWithId {
                            id: id.document_id(),
                            account: account.into(),
                        })
                    }
                    failure => Err(trc::AuthEvent::Error
                        .into_err()
                        .caused_by(trc::location!())
                        .details("Failed to create account from directory")
                        .reason(failure)),
                }
            }
        }
    }

    pub(crate) async fn assert_unbound_login(
        &self,
        domain_id: Id,
        issuer: Option<&str>,
    ) -> trc::Result<()> {
        if issuer.is_some()
            || self
                .registry()
                .get_fresh(ObjectId::new(ObjectType::Domain, domain_id))
                .await
                .caused_by(trc::location!())?
                .is_none_or(|domain| Domain::from(domain).tenant_binding.is_some())
        {
            Err(trc::AuthEvent::Failed
                .into_err()
                .details("Account requires tenant-bound OIDC authentication"))
        } else {
            Ok(())
        }
    }

    pub(crate) async fn assert_oidc_tenant_binding(
        &self,
        binding: &TenantBinding,
        email: &str,
    ) -> trc::Result<()> {
        let primary_domain = self
            .registry()
            .get_fresh(binding.domain_id)
            .await
            .caused_by(trc::location!())?
            .map(Domain::from);
        if primary_domain.is_some_and(|primary| {
            primary.enable
                && primary.tenant_binding.as_deref() == Some(binding.value.as_str())
                && email
                    .rsplit_once('@')
                    .is_some_and(|(_, name)| name == primary.name)
        }) {
            Ok(())
        } else {
            Err(trc::AuthEvent::Failed
                .into_err()
                .details("OIDC tenant binding does not match an enabled primary domain"))
        }
    }

    async fn sync_group(
        &self,
        group: directory::Group,
        tenant_binding: Option<&TenantBinding>,
    ) -> trc::Result<u32> {
        let (local, domain) = self.validate_address(&group.email).await?;
        if tenant_binding.is_some_and(|binding| binding.domain_id.id().document_id() != domain.id) {
            return Err(trc::AuthEvent::Failed
                .into_err()
                .details("OIDC group does not match the tenant domain"));
        }

        match self
            .account_id_from_parts(local, domain.id)
            .await
            .caused_by(trc::location!())?
        {
            Some(account_id) if tenant_binding.is_some() => {
                let current = self
                    .registry()
                    .object::<Account>(account_id.into())
                    .await
                    .caused_by(trc::location!())?;
                if matches!(current, Some(Account::Group(group))
                    if group.name == local && group.domain_id.document_id() == domain.id)
                {
                    Ok(account_id)
                } else {
                    Err(trc::AuthEvent::Failed
                        .into_err()
                        .details("OIDC group does not match a primary group account"))
                }
            }
            Some(account_id) if group.description.is_none() && group.email_aliases.is_empty() => {
                match self
                    .try_account(account_id)
                    .await
                    .caused_by(trc::location!())?
                {
                    Some(account) if account.is_group_account() => Ok(account_id),
                    Some(_) => Err(trc::AuthEvent::Error
                        .into_err()
                        .details("Account ID from directory does not correspond to a group account")
                        .ctx(trc::Key::AccountName, group.email)
                        .ctx(trc::Key::AccountId, account_id)),
                    None => Err(trc::AuthEvent::Error
                        .into_err()
                        .details("Account ID from directory does not exist in registry")
                        .ctx(trc::Key::AccountName, group.email)
                        .ctx(trc::Key::AccountId, account_id)),
                }
            }
            Some(account_id) => {
                let current_account = self
                    .registry()
                    .get(ObjectId::new(ObjectType::Account, account_id.into()))
                    .await
                    .caused_by(trc::location!())?
                    .ok_or_else(|| {
                        trc::AuthEvent::Error
                            .into_err()
                            .details("Account ID from directory does not exist in registry")
                            .ctx(trc::Key::AccountName, group.email.clone())
                            .ctx(trc::Key::AccountId, account_id)
                    })?;
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                if domain.allows_scim_provisioning() && self.core.is_enterprise_edition() {
                    return if matches!(
                        &current_account.inner,
                        registry::schema::prelude::ObjectInner::Account(account)
                            if matches!(account.as_ref(), Account::Group(_))
                    ) {
                        Ok(account_id)
                    } else {
                        Err(trc::AuthEvent::Error
                            .into_err()
                            .details(
                                "Account ID from directory does not correspond to a group account",
                            )
                            .ctx(trc::Key::AccountName, group.email.clone())
                            .ctx(trc::Key::AccountId, account_id))
                    };
                }
                // SPDX-SnippetEnd

                let mut updated_account = Account::from(current_account.clone())
                    .into_group()
                    .ok_or_else(|| {
                        trc::AuthEvent::Error
                            .into_err()
                            .details(
                                "Account ID from directory does not correspond to a group account",
                            )
                            .ctx(trc::Key::AccountName, group.email.clone())
                            .ctx(trc::Key::AccountId, account_id)
                    })?;

                let mut has_changes = false;
                if group.description.is_some() && group.description != updated_account.description {
                    updated_account.description = group.description;
                    has_changes = true;
                }
                for alias in group.email_aliases {
                    if let Some((local, alias_domain)) = self.validate_alias(&alias).await?
                        && alias_domain.is_same_tenant(&domain)
                        && self
                            .rcpt_id_from_parts(local, alias_domain.id)
                            .await?
                            .is_none()
                    {
                        updated_account.aliases.push(EmailAlias {
                            name: local.to_string(),
                            domain_id: Id::from(alias_domain.id),
                            enable: true,
                            description: None,
                        });
                        has_changes = true;
                    }
                }

                if has_changes {
                    let updated_account = Object::from(Account::Group(updated_account));
                    match self
                        .registry()
                        .write(RegistryWrite::update(
                            Id::from(account_id),
                            &updated_account,
                            &current_account,
                        ))
                        .await
                        .caused_by(trc::location!())?
                    {
                        RegistryWriteResult::Success(id) => {
                            let mut invalidator = CacheInvalidationBuilder::default();
                            invalidator.process_update(id, &current_account, &updated_account);
                            self.invalidate_caches(invalidator)
                                .await
                                .caused_by(trc::location!())?;

                            Ok(id.document_id())
                        }
                        failure => Err(trc::AuthEvent::Error
                            .into_err()
                            .caused_by(trc::location!())
                            .details("Failed to synchronize account with directory")
                            .reason(failure)),
                    }
                } else {
                    Ok(account_id)
                }
            }
            None => {
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                if domain.allows_scim_provisioning() && self.core.is_enterprise_edition() {
                    return Err(trc::AuthEvent::Error
                        .into_err()
                        .details(concat!(
                            "Groups in this domain are provisioned through SCIM, ",
                            "just-in-time provisioning is disabled"
                        ))
                        .ctx(trc::Key::Domain, CompactString::from(domain.name())));
                }
                #[cfg(feature = "enterprise")]
                self.assert_can_provision(&domain, TenantStorageQuota::MaxGroups)
                    .await?;
                // SPDX-SnippetEnd

                let mut aliases = Vec::with_capacity(group.email_aliases.len());
                for alias in group.email_aliases {
                    if let Some((local, alias_domain)) = self.validate_alias(&alias).await?
                        && alias_domain.is_same_tenant(&domain)
                        && self
                            .rcpt_id_from_parts(local, alias_domain.id)
                            .await?
                            .is_none()
                    {
                        aliases.push(EmailAlias {
                            name: local.to_string(),
                            domain_id: Id::from(alias_domain.id),
                            enable: true,
                            description: None,
                        });
                    }
                }

                let account = Object::from(Account::Group(GroupAccount {
                    name: local.to_string(),
                    domain_id: Id::from(domain.id),
                    aliases: aliases.into(),
                    created_at: UTCDateTime::now(),
                    description: group.description,
                    // SPDX-SnippetBegin
                    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                    // SPDX-License-Identifier: LicenseRef-SEL
                    #[cfg(feature = "enterprise")]
                    member_tenant_id: domain.id_tenant.map(Id::from),
                    // SPDX-SnippetEnd
                    roles: Roles::Default,
                    ..Default::default()
                }));

                // A binding addition checks for accounts under the same guard.
                let change = self.inner.cache.grant_revocations.begin_change().await;
                if let Some(binding) = tenant_binding {
                    self.assert_oidc_tenant_binding(binding, &group.email)
                        .await?;
                } else {
                    self.assert_unbound_login(domain.id.into(), None).await?;
                }
                let result = self
                    .registry()
                    .write(RegistryWrite::insert(&account))
                    .await
                    .caused_by(trc::location!())?;
                drop(change);
                match result {
                    RegistryWriteResult::Success(id) => {
                        let mut invalidator = CacheInvalidationBuilder::default();
                        invalidator.process_create(&account);
                        self.invalidate_caches(invalidator)
                            .await
                            .caused_by(trc::location!())?;

                        Ok(id.document_id())
                    }
                    failure => Err(trc::AuthEvent::Error
                        .into_err()
                        .caused_by(trc::location!())
                        .details("Failed to create account from directory")
                        .reason(failure)),
                }
            }
        }
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    async fn assert_can_provision(
        &self,
        domain: &DomainCache,
        quota: TenantStorageQuota,
    ) -> trc::Result<()> {
        if !self.core.is_enterprise_edition() {
            return Ok(());
        }
        if !self.can_create_account().await? {
            return Err(trc::AuthEvent::Error
                .into_err()
                .details("Account creation not possible: license key account limit reached"));
        }
        if let Some(tenant_id) = domain.id_tenant
            && let Some(reached) = self
                .tenant_quota_reached(tenant_id, quota)
                .await
                .caused_by(trc::location!())?
        {
            return Err(trc::AuthEvent::Error
                .into_err()
                .details(format!(
                    "Account creation not possible: tenant quota of {} {} reached",
                    reached.limit, reached.objects
                ))
                .ctx(trc::Key::Domain, CompactString::from(domain.name()))
                .ctx(trc::Key::Limit, reached.limit));
        }
        Ok(())
    }
    // SPDX-SnippetEnd

    async fn validate_address<'x>(
        &self,
        email: &'x str,
    ) -> trc::Result<(&'x str, Arc<DomainCache>)> {
        if email.is_empty() {
            return Err(trc::AuthEvent::Error
                .into_err()
                .details("Account email cannot be empty"));
        }
        match email.rsplit_once('@') {
            Some((local, domain)) => self
                .domain(domain)
                .await
                .caused_by(trc::location!())?
                .map(|domain| (local, domain))
                .ok_or_else(|| {
                    trc::AuthEvent::Error
                        .into_err()
                        .details("Account domain does not exist or has been disabled")
                        .ctx(trc::Key::Domain, CompactString::from(domain))
                }),
            None => {
                trc::event!(
                    Auth(trc::AuthEvent::Warning),
                    AccountName = CompactString::from(email),
                    Details = "Directory account is not an email, appended default domain",
                );
                self.domain_by_id(self.core.email.default_domain_id)
                    .await
                    .caused_by(trc::location!())?
                    .ok_or_else(|| {
                        trc::AuthEvent::Error
                            .into_err()
                            .details("Default domain does not exist or has been disabled")
                            .ctx(trc::Key::Id, self.core.email.default_domain_id)
                    })
                    .map(|domain| (email, domain))
            }
        }
    }

    async fn validate_alias<'x>(
        &self,
        email: &'x str,
    ) -> trc::Result<Option<(&'x str, Arc<DomainCache>)>> {
        match email.rsplit_once('@') {
            Some((local, domain)) => self
                .domain(domain)
                .await
                .caused_by(trc::location!())
                .map(|domain| domain.map(|domain| (local, domain))),
            None => Ok(None),
        }
    }
}
