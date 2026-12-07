# Registry schema maintenance

The registry schema files in `crates/registry/src/schema/` are generated upstream, but no generator or generator input ships with Stalwart v1.2.3. EPChronos CE therefore keeps its schema additions as hand-maintained edits. Re-check them after every upstream merge:

```sh
resources/scripts/epchronos-verify-schema.sh .
```

| Addition | Object | Storage | Notes |
|---|---|---|---|
| `claimTenant` | OIDC directory | property id 1167 | optional tenant claim name (contract §3) |
| `tenantBinding` | Domain | property id 1168, unique keyword index | immutable once assigned |
| internal OIDC issuer | UserAccount | pickle field 15, optional-flag bit 4, no property id | not exposed through the API |

Merge risk: property ids are persisted in registry index keys. If an upstream release assigns 1167 or 1168 to a different property, renumber the EPChronos properties before merging, and migrate any stored index, or stored indexes would change meaning. The script detects id collisions and a stale `COUNT`.

The admin web UI schema bundle (`resources/schema`) does not describe these fields. Configure them through the registry API.
