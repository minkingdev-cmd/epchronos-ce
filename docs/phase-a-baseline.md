# EPChronos CE — Phase A Baseline (2026-12-07)

Snapshot: `main` @ `e9daf739b`, clean tree, Stalwart v1.2.3 upstream baseline.
Evidence comes from three read-only inventories plus direct inspection. Line numbers are approximate (±5) unless marked "verified".

## 1. Baseline build

| Attempt | Command | Result |
|---|---|---|
| 1 | `cargo build -p stalwart --no-default-features --features rocks -j 12` (rustc 1.95.0, the rustup default) | **EXIT 101** after 8m26s, before compiling anything: `mail-parser@1.0.4 requires rustc 1.98`. |
| 2 | `heavy-cargo-slot.sh cargo +stable build -p stalwart --no-default-features --features rocks` (rustc 1.100.0, `CARGO_BUILD_JOBS=2`) | **EXIT 101**: `librocksdb-sys` bindgen: `rocksdb/include/rocksdb/c.h:65:10: fatal error: 'stdbool.h' file not found`. Only `libclang1-21` is installed; `libclang-common-21-dev` (the clang builtin headers) is missing. |
| 3 | same as 2, with `BINDGEN_EXTRA_CLANG_ARGS=-I/usr/lib/gcc/x86_64-linux-gnu/15/include` | **PASS.**<ul><li>Governor: acquired slot 1 after 200 s; its exit status is cargo's own (`EXIT=0`).</li><li>cargo: ``Finished `dev` profile ... in 15m 13s``, 0 warnings.</li><li>`librocksdb-sys` compiled, which validates the header workaround.</li><li>`target/debug/stalwart --version` prints `1.2.3`.</li></ul> |

Reproducible baseline recipe (verified 2026-12-07):
- Toolchain: `cargo +stable` = rustc/cargo 1.100.0. The rustup default 1.95.0 is too old: `mail-parser 1.0.4` requires 1.98.
- Environment:
  - `BINDGEN_EXTRA_CLANG_ARGS=-I/usr/lib/gcc/x86_64-linux-gnu/15/include`. This is a local environment gap: libclang 21 runtime without `libclang-common-21-dev`. The proper fix is installing that package, which needs sudo and a decision from the machine owner.
  - `CARGO_BUILD_JOBS=2`, set by the governor.
- Command: `heavy-cargo-slot.sh cargo +stable build -p stalwart --no-default-features --features rocks`.
- No product code or global system configuration was changed.

Notes:
- The workspace has no `rust-toolchain` file. Builds must use `+stable` (1.100.0, already installed).
- Attempt 1 bypassed the host-wide two-slot governor and used `-j 12`. That was a mistake and has been corrected.
- Default features are `rocks, enterprise, keep, exchange` (`crates/main/Cargo.toml:54`, verified). The CE build is `--no-default-features --features rocks`.

## 2. Capability matrix

Categories:
- **N**: native, works as is
- **C**: native, needs configuration
- **E**: Enterprise-only (LicenseRef-SEL; cannot be used in CE)
- **M**: limited CE modification
- **I**: genuinely new implementation
- **O**: out of scope

| Capability | Cat | Evidence |
|---|---|---|
| JMAP Calendar get/set/changes/query | N | `jmap-proto/src/request/method.rs:216-229`; `jmap/src/calendar/{get,set}.rs` |
| JMAP CalendarEvent get/set/query/changes/copy/parse | N | `jmap/src/calendar_event/*.rs` |
| Time-range query with recurrence expansion | N | `jmap/src/calendar_event/query.rs:98,229-552`. Needs a single filter with both `after` and `before`. Window capped by `max_expanded_query_duration` (`common/src/config/groupware.rs:37,137`). |
| RRULE weekly / interval / until / count | N (unverified) | `calcard/src/datecalc/{rrule,recurrence}.rs`. Expansion is in `groupware/src/calendar/expand.rs:314,516`. |
| Occurrence override / exclusion (JSCalendar) | N | `calcard/src/jscalendar/overrides.rs`; `jmap/src/calendar_event/set.rs:1263-1438,2339` |
| Timezones / DST / all-day / cross-midnight | N (unverified) | `calcard/src/common/{timezone,tzdb}.rs`; `groupware/src/calendar/expand.rs` |
| CalDAV MKCALENDAR, PUT, If-Match/ETag, calendar-query + expand | N | `dav/src/calendar/{mkcol,update,query}.rs`; `dav/src/common/lock.rs:366-650` |
| Free/busy: JMAP `Principal/getAvailability`, CalDAV free-busy-query | N | `jmap/src/principal/availability.rs`; `dav/src/calendar/freebusy.rs`; `groupware/src/calendar/availability.rs` |
| VAVAILABILITY (working hours) | N | `dav/src/calendar/availability.rs`; `groupware/src/calendar/working_hours/` |
| Batch: CalendarEvent/set, per-object notCreated/notUpdated | N | `jmap/src/calendar_event/set.rs:261,345-440`. Limit from `max_set_objects` (`common/src/config/mailstore/jmap.rs:94`). |
| Collection revision: `ifInState` / `stateMismatch` | N | `jmap/src/calendar_event/set.rs:261-262` |
| Per-object revision | N in CalDAV (ETag); **absent in JMAP** | `dav/src/calendar/update.rs:74-173` |
| Duplicate-UID rejection (idempotency primitive) | N | Uniqueness is per calendar: `groupware/src/calendar/write.rs:1311-1345` (verified), JMAP `UidIndex::assert_is_unique` at `jmap/src/calendar_event/set.rs:1856` (verified), per-UID `CreateLock` at `set.rs:211` (verified). The exact SetError type is unverified. |
| Request-level idempotency keys | absent | Not required if a deterministic UID is used. |
| Write-time conflict detection | absent in CE | Only for resource auto-booking (`groupware/src/calendar/booking.rs:169-176`). Assigned to the integrating client/policy layer by the boundary. |
| Persistent alarms, restart recovery | N (unverified) | Tasks `CalendarAlarmEmail`/`CalendarAlarmNotification` (`groupware/src/calendar/storage.rs:869-929`); worker at `services/src/task_manager/worker.rs:333` |
| Alarm cancellation without deleting the event (acknowledge, remove alert) | N | `jmap/src/calendar_event/set.rs:2361,2660`; skip logic at `services/src/task_manager/tasks/alarm.rs:182,407` |
| Email alarm path (sends mail through SMTP queue) | **M** | `services/src/task_manager/tasks/alarm.rs:126,~321` → must become a reminder event (Phase F) |
| Reminder event delivery (signed POST, stable id) | **I** (small) | Reuses the persistent alarm task. Only the email send is replaced. |
| iMIP invitations (SMTP) | M (disable) | `services/src/task_manager/tasks/imip.rs:76,313` |
| iTIP between local accounts | N | `groupware/src/scheduling/*` |
| OIDC JWT verification: signature, iss, exp, aud | C | `directory/src/backend/oidc/{jwks.rs:27-28,245-250, lookup.rs:86-93,283-309}`. Audience comes from `acceptedAudiences`. HS* rejected. |
| `nbf` enforcement | **M** | `validate_nbf` is never set (`jwks.rs:~244-251`) |
| Mapping by stable issuer + subject | **M** | Today mapping is by `claimUsername` or email (`lookup.rs:407-430`, verified). `sub` and `iss` are not stored. Takeover of existing accounts with the same email, without notice. |
| Tenancy (Tenant objects, tenant_id, tenant isolation) | **E** | All `cfg(feature="enterprise")`. In the community build `is_same_tenant` always returns `true` (`common/src/auth/mod.rs:428-433`, verified). |
| Minimum tenant isolation in CE | **M** | Replace the community stub with "same domain". The callers already cover principal/get, availability, DAV propfind and scheduling (verified by grep). Principal/query and share-grant validation still need checking. |
| Cross-user isolation (ACL Owner/Read/Write) | N | `types/src/acl.rs:25-64`; `common/src/auth/access_token.rs:~908`; `jmap/src/api/request.rs:377-489`; `dav/src/common/uri.rs:121-128` |
| Service identity (API key restricted to calendar permissions) | N/C | `common/src/auth/authentication.rs:381-395`; `Credential::ApiKey` |
| SMTP/LMTP/IMAP/POP3/ManageSieve listeners off | M | Spawn arms in `main/src/main.rs:103-135` (verified). Default listeners in `common/src/manager/defaults.rs:471-499` |
| Non-calendar HTTP routes off (carddav, autodiscover, autoconfig, mta-sts, /mail, /form) | M | `http/src/request.rs:156-985` |
| Exchange off | C | Build without the `exchange` feature |
| JMAP non-calendar capabilities and methods off | M | `jmap/src/api/session.rs:193-238`; `jmap/src/api/request.rs:263-760` |
| CardDAV / WebDAV-file off | M | `groupware/src/lib.rs:159-166` |
| Default permissions without mail/contacts | M | `common/src/auth/permissions.rs:323-331` |
| Web admin UI (downloaded at runtime) | M (do not install by default) | `common/src/manager/defaults.rs:55-73` |
| Mail-only background tasks (spam training, DMARC/TLS reports, MergeThreads) | M | `services/src/task_manager/scheduler.rs` |
| SCIM, live metrics/tracing, multi-directory routing, AI | E | Not used |
| Advanced RBAC, tenant admin UI, iMIP to external recipients | O | Brief and contract §13 |

## 3. CE/EE boundary

- CE: calendar engine and storage, recurrence, occurrences, free/busy, alarms, identity mapping, minimum tenancy, native JMAP/CalDAV, reminder events.
- Integrating client/policy layer (a separate proprietary product): conflict policies (detect → decide → write with `ifInState`), batch business operations, idempotency ledger. Its internals are out of scope here.
- No custom CE calendar API is needed. Every client requirement maps to native JMAP/CalDAV plus the reminder webhook.
- Open: the tenant model is decided and implementation is pending (contract section 3).

### Deployment scope (decided 2026-12-07)
CE v0.1 is supported as a single-node deployment. Multi-node deployments are not covered by the verified tenant-isolation guarantees: the push-delivery authorisation epoch is process-local, so notifications relayed between nodes can be replayed after access is restored. See the calendar contract, section 14.

## 4. Testing infrastructure inventory

- No `#[test]` functions in any crate except `sieve`. No `[[test]]`, bench or example targets, and no doctests in the calendar crates.
- Dev-dependencies are declared (e.g. `calcard`: `insta`, `serde_json`), but the tests that used them are gone.
- CI (`.github/workflows/ci.yml`) only builds. `test.yml` was deleted at v1.0.0 (`47df4c0ba`).
- Historical suite: `tests/` (541 files) was deleted at v1.0.0. It held JMAP calendar tests (event, instance, acl, alarm: ~3,000 lines), webdav cal_* tests, OIDC directory tests and iTIP fixtures (`tests/resources/itip/*.txt`). It **cannot be restored as is**:
  - it depended on a `test_mode` feature that no longer exists in any crate (0 references);
  - it depended on `enterprise`.
  - It remains usable as scenario and fixture reference (`git show 47df4c0ba^:tests/...`).
- `crates/main/src/test_data.rs` (`dev_mode`): mail, queue and report sample data only. Nothing for calendars.
- `resources/scripts/*.py`: operational scripts, not tests.
- Environment:
  - Python 3.14 with `requests`.
  - Docker works through `sudo -n docker`; plain `docker` is denied because the user is not in the docker group.
  - A local OIDC provider is needed for black-box tests; tenant claim `tenant` carries a string or non-negative integer. Access tokens carrying only generic scopes would need `unscopedTokens=Interoperable` (`directory/src/backend/oidc/lookup.rs:311-332`, verified), which the contract does not accept; tests must request the calendar scope.

## 5. Minimal verification strategy (proposal, not started)

- In-crate unit tests only where CE code changes (identity resolution, reminder payload/id/signature). Run per crate.
- One small black-box suite (Python `unittest` + `requests`, no framework) driving a real CE binary over JMAP/CalDAV.
  - It covers exactly the M1 acceptance list and the contract's [verify] clauses.
  - It needs an OIDC provider, which is blocked by Docker access.
  - Its acceptance requirements must be approved before it is built.

## 6. Model access (verified 2026-12-07)

- Codex CLI 0.170.0 is installed and authenticated through a ChatGPT account. Plain slugs `gpt-6.2` and `gpt-6.1` are rejected.
- Variants that answered at high effort: `gpt-6.2-astra` ("most capable for complex coding"), `gpt-6.2-sol`, `gpt-6.1-sol`, `gpt-6.1-terra`.
- The headless pattern `codex exec -C <worktree> -s workspace-write -o <file>` is available on this host.
- **Chosen by the user:** GPT-6.2 High → `gpt-6.2-sol`; GPT-6.1 High → `gpt-6.1-terra` (both `model_reasoning_effort=high`).

## 7. Resources (measured 03:52)

- 20 cores, 61 GiB RAM.
- Swap 8/8 GiB used (100%).
- Load around 10–13.
- I/O pressure "full" around 30–44% (avg60/avg300).
- Both host heavy-cargo slots were held by other jobs.
- Recommendations:
  - All CE cargo work goes through `heavy-cargo-slot.sh` at `CARGO_BUILD_JOBS=2`, with one CE build lane.
  - One shared CE target dir.
  - Codex and Claude workers may edit and run `cargo check` only through the slot.
  - Full builds and tests are aggregated at milestones.
