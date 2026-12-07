/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Directories, Directory, UnavailableDirectory,
    backend::{ldap::LdapDirectory, oidc::OpenIdDirectory, sql::SqlDirectory},
};
use registry::schema::{
    prelude::ObjectType,
    structs::{self, Authentication},
};
use std::{collections::HashMap, sync::Arc};
use store::registry::bootstrap::Bootstrap;

impl Directories {
    pub async fn build(bp: &mut Bootstrap) -> Self {
        let mut directories = HashMap::default();
        let auth = bp.setting_infallible::<Authentication>().await;
        let default_directory_key = auth.directory_id.map(|id| id.document_id());
        let mut default_directory_config = None;

        for directory in bp.list_infallible::<structs::Directory>().await {
            let id = directory.id;
            let key = id.id().document_id();
            if Some(key) == default_directory_key {
                default_directory_config = Some(directory.object.clone());
            }
            let directory_type = directory.object.object_type();
            let result = match directory.object {
                structs::Directory::Ldap(directory) => LdapDirectory::open(directory).await,
                structs::Directory::Sql(directory) => {
                    SqlDirectory::open(directory, &bp.data_store).await
                }
                structs::Directory::Oidc(directory) => OpenIdDirectory::open(directory).await,
            };

            let directory = match result {
                Ok(directory) => directory,
                Err(err) => {
                    bp.build_warning(id, err.clone());
                    Directory::Unavailable(UnavailableDirectory::new(directory_type, err))
                }
            };
            directories.insert(key, Arc::new(directory));
        }

        let default_directory = if let Some(directory_id) = auth.directory_id {
            match directories.get(&directory_id.document_id()) {
                Some(default_directory) => default_directory.clone().into(),
                None => {
                    bp.build_error(
                        ObjectType::Authentication.singleton(),
                        format!("Default directory with ID {} not found", directory_id),
                    );
                    None
                }
            }
        } else {
            None
        };

        Directories {
            default_directory,
            directories,
            auth_config: (auth, default_directory_config),
        }
    }
}
