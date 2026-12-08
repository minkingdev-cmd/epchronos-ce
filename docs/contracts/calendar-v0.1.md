# EPChronos Calendar Contract v0.1

Status: **FROZEN for CE-owned provisions (v0.1, 2026-12-07), accepted on the final build recorded in section 15. Provisional items are marked PROVISIONAL.** Owner: EPChronos CE lead. Frozen provisions may be built against; PROVISIONAL ones may change. Verification markers: **[native, verified]** / **[CE-change, verified]** (covered by a black-box test, named by id), **[native, unverified]** / **[CE-change, unverified]** (no black-box test; code-read), **[native]** / **[CE-change]** (upstream behaviour / behaviour CE adds).

EPChronos CE is a vendor-independent, open-source (AGPL) calendar service. A separate proprietary product (EE) exists that builds on CE through the public interfaces in this document only; its internals are not described here. Integration with any particular identity provider or platform is defined outside this document.

Decisions and open items (2026-12-07):
- CE and any integrating product are separately built and deployed services. Sharing an identity model does not mean sharing executables, secrets or tokens, or unrestricted access across resources. CE never links proprietary code, and no integrating product accesses CE's database.
- Prohibited mechanisms: privileged impersonation credentials, and disabling DPoP, downgrading DPoP-bound tokens to Bearer, or sharing DPoP keys.
- Tenant model (section 3): **IMPLEMENTED.**
- Calendar scope (section 2): **PROVISIONAL** (PROPOSED; cross-project).
- DPoP (section 2): **IMPLEMENTED and accepted** (black-box d1-d8).
- Revision and concurrency (section 9): **IMPLEMENTED** (commit-time `ifInState`; opt-in `epchronos:allOrNothing`).
- **PROVISIONAL** (cross-project, may change): the calendar scope (section 2), integration with EE/EPClaw, and the provider prerequisites owned outside CE.
- Black-box test ids (`tests/blackbox`): auth 1-6, surface 7-9, calendar 10-11, batch 12-14e, reminders 15-20d, DPoP d1-d8, replace r1-r9, scheduling s1-s6, tenant security t1-t8 (t5 and t8 are skipped by the harness).

## 1. Transport and protocols

- CE exposes only HTTP(S). There are no SMTP, LMTP, IMAP, POP3 or ManageSieve listeners and no Exchange, CardDAV, WebDAV-file, autodiscover/autoconfig or MTA-STS endpoints. **[CE-change]**
- Calendar API: JMAP (RFC 8620) with `urn:ietf:params:jmap:calendars` (JMAP for Calendars / JSCalendar RFC 8984) at `/jmap`; session at `/.well-known/jmap`. **[native]**
- CalDAV (RFC 4791, RFC 6638) at `/dav/cal/...`, `/.well-known/caldav`. **[native]**
- The JMAP session advertises only `core`, `calendars`, `calendars:parse` (if present), `principals`, `principals:availability`, `blob` and `quota`. Mail, submission, contacts, sieve, vacation, file and Stalwart-mail capabilities are absent and their methods return `unknownMethod`/`forbidden`. **[CE-change]**
- Clients MUST use native JMAP and CalDAV only. CE adds no custom calendar API in v0.1.

## 2. Identity

- Authentication: `Authorization: Bearer <access token>`, or `Authorization: DPoP <access token>` for DPoP-bound tokens (below), issued by the configured OIDC provider. The validation mode is operator configuration: local JWT validation (the EPChronos deployment profile, below), or token introspection or UserInfo, under which opaque tokens are accepted if the provider vouches for them.
- CE verifies the token locally against the provider's JWKS: asymmetric signature (RS*/PS*/ES*/EdDSA; HS* rejected), `iss` equal to the single configured issuer, `exp` (60 s leeway), and `aud` containing one of the operator-configured accepted audiences (`acceptedAudiences`). **[native, configured]** `nbf` enforcement: **[native, unverified]** (no black-box test sends a not-yet-valid token; test_02 covers wrong audience, tampered `exp`/signature, missing and unknown tenant).
- Accepted tokens: access tokens of the configured issuer whose `aud` contains an accepted audience. A token whose `aud` lacks it, for example a token issued only for another resource such as EE, is rejected with HTTP 401 **[native, verified]** (auth: wrong-audience token). `azp`/`client_id` is not used for authorization.
- DPoP (RFC 9449): CE is a DPoP resource server for external access tokens. **[CE-change]** IMPLEMENTED and accepted (black-box d1-d8: valid proof, bound token as Bearer, replay, wrong `htu`, wrong `ath`, other key, unbound token with the DPoP scheme, JMAP POST under DPoP). Not covered black-box: the 120 s/10 s `iat` window, the restart rule, the per-key cap, WebSocket/EventSource proofs; those are code-level (unit tests).
  - A token carrying `cnf.jkt`, from the JWT claims or the introspection response, is DPoP-bound. It is accepted only as `Authorization: DPoP <token>` together with exactly one `DPoP` proof header. A bound token sent as `Bearer` is rejected with 401, and so is an unbound token sent with the `DPoP` scheme.
  - Proof checks: `typ` is `dpop+jwt`; asymmetric `alg` only (ES256, ES384, RS256, PS256, EdDSA); the embedded `jwk` holds a public key only and verifies the signature; `htm` equals the request method; `htu` equals CE's configured public HTTPS URL plus the request path, without query or fragment; `ath` is the base64url SHA-256 of the access token; the RFC 7638 JWK thumbprint equals `cnf.jkt`.
  - Time and replay: `iat` must fall within 120 s in the past and 10 s in the future. Each (`jkt`, `jti`) pair is accepted once. Proofs whose `iat` is earlier than CE's start time plus 10 s are rejected, so no proof made before a restart is accepted after it; clients should create proofs only for immediate use. CE issues no `DPoP-Nonce`.
  - The proof is verified on every request, including WebSocket upgrade and EventSource open. Bound tokens are never served from the credential cache.
  - Failures return 401 with `WWW-Authenticate: DPoP error="invalid_dpop_proof"`, or `error="invalid_token"` for a binding mismatch.
  - Single-node P0: the replay set is process-local (section 14). At most 8192 live proofs are held per key within the window; any further proofs for that key are rejected until older ones expire.
  - Opaque tokens can be DPoP-bound only under JWT or introspection validation. Under UserInfo-only validation, CE cannot see `cnf`: it rejects the `DPoP` scheme, and it relies on the provider rejecting a bound token presented as Bearer at its UserInfo endpoint (RFC 9449 §7.1).
  - Browser clients: `DPoP` is an allowed CORS request header.
  - Dual-audience tokens: a token whose `aud` contains both CE's and another resource's audience is not a valid EPChronos token, but CE does NOT reject it: CE accepts any token whose `aud` contains an accepted audience. No dual-audience rejection is implemented or tested in CE. Preventing such tokens is a **PROVISIONAL deployment prerequisite**, not yet verified: the trusted issuer must never issue a token carrying both resource audiences.
- Scopes: **PROVISIONAL (PROPOSED).** CE keeps `unscopedTokens = Reject`, and blanket grants (`Interoperable`) are not accepted. Calendar API access requires an operator-configured calendar scope. The OAuth client is assigned it as an OPTIONAL scope, never a default scope, and the caller requests it explicitly. Scope only gates the calendar APIs; per-calendar authorization is always CE's ACL (section 4). A valid tenant binding grants no calendar permission.
- Provider prerequisites **PROVISIONAL** (owned outside CE): a registered OAuth client and audience for the resource server, the calendar scope available as an optional scope on calling clients, and a tenant claim (section 3) present in tokens that reach CE.
- Account mapping: one CE deployment trusts exactly one issuer. With `claimTenant` set (section 3), the local account for a token is `<claimUsername value>@<bound domain>`, where `claimUsername` names a stable claim such as the standard `sub` claim. Email and display-name claims are never used for mapping, so changing a user's email or username does not change their CE account. **[CE-change]**
- Accounts are provisioned just-in-time on first valid token. The account's display name comes from the `name` claim.
- Service identities: a normal CE account in the tenant, authenticated with a CE API key (`Bearer API_...`) whose permissions are restricted to calendar permissions. Global administrator credentials are never used for user operations. **[native]**

## 3. Tenant context

- OIDC directory optional field **`claimTenant`**: the name of a claim in a validated access token (example: `tenant`).
- Domain optional field **`tenantBinding`**: a string, unique across domains. Only enabled domains match.
- Tenant claim value: a JSON string, compared exactly (example `"t-1001"`), or a non-negative JSON integer, compared as its canonical decimal string (example `1001`). Any other value is rejected.
- A missing, invalid, unknown, ambiguous or mismatched binding is rejected with HTTP 401. **[CE-change]**
- The account is `<claimUsername value>@<bound domain>` (example: `user-42@tenant-a.example`, where `tenant-a.example` has `tenantBinding` `"t-1001"`).
- Validation happens after alias resolution. A change to a binding cannot leave previously cached authorization valid.
- Operators (or an integrating product) provision domains and binding values through the existing admin API. CE never derives domain names from claims. The operator must create the domain before the tenant's users can sign in.
- With `claimTenant` unset, standalone behaviour is unchanged.
- Isolation rules **[CE-change]**:
  - Accounts in different tenants cannot see each other: Principal/get, Principal/query, Principal/getAvailability, CalDAV principal search and free-busy return nothing for, and accept no ACL grants to, accounts outside the caller's tenant.
  - Sharing (Calendar `shareWith`, CalDAV ACL) to an account in another tenant is rejected (`SetError` `invalidProperties` on `shareWith`; CalDAV 403).
  - Cross-user isolation within a tenant is by account plus ACL (section 4). **[native]**
  - Exception (upstream administrative semantics, retained by design): accounts holding the system permissions `SysAccountQuery` or `Impersonate` are not tenant-filtered in principal queries and CalDAV principal search. These are operator-level permissions; operators must not grant them to tenant accounts. **[native]**
- Clients obtain the caller's `accountId` from the JMAP session (`primaryAccounts["urn:ietf:params:jmap:calendars"]`). An integrating client MUST NOT accept tenant or account ids from untrusted tool or user arguments.

## 4. Permissions (Owner / Read / Write)

Mapped onto native JMAP calendar rights (`shareWith` → `CalendarRights`) **[native]**:

| Contract role | JMAP `CalendarRights` |
|---|---|
| Owner | account owner; not grantable |
| Read  | `mayReadFreeBusy`, `mayReadItems` |
| Write | Read + `mayWriteAll`, `mayWriteOwn`, `mayUpdatePrivate`, `mayRSVP` |

Other rights combinations are not part of v0.1. Free/busy-only visibility uses `mayReadFreeBusy`.

## 5. Calendar and CalendarEvent

- Calendar: JMAP `Calendar/get|set|changes|query` and CalDAV MKCALENDAR/PROPFIND/PROPPATCH/DELETE. **[native]**
- CalendarEvent: JSCalendar objects through `CalendarEvent/get|set|changes|query|queryChanges|copy|parse`, or iCalendar through CalDAV PUT/GET/DELETE. **[native]**
- Supported time semantics: `timeZone` (IANA) and DST transitions (local wall-clock time is preserved across the 2027-03-28 transition) **[native, verified]** (calendar 10). Floating time, all-day events (`showWithoutTime: true`, date-only start) and events crossing midnight: **[native, unverified]** (no black-box test).

## 6. Recurrence and occurrences

- `recurrenceRule` (RRULE, singular object; section 5a) with `frequency: "weekly"`, `interval: 1|2` (odd/even weeks), `byDay`, `until` (semester end, local date-time in the event's time zone) or `count`. `interval` 1 and 2 with `until` **[native, verified]** (calendar 10); `count` **[native, verified]** (calendar 11, replace r1-r9); `byDay` **[native, unverified]**. 
- Occurrence identity: the `recurrenceId` (LocalDateTime of the original start, in the event's `timeZone`).
- Modify a single occurrence: `CalendarEvent/set update` with patch `recurrenceOverrides/<recurrenceId>/<property>`. **[native]**
- Cancel a single occurrence: patch `recurrenceOverrides/<recurrenceId>` to `{"excluded": true}`. **[native]**
- Expansion for reads: `CalendarEvent/query` with `filter: {inCalendars?, after, before}` and `expandRecurrences: true`. The result contains one id per occurrence; `CalendarEvent/get` on those ids returns the occurrence with its `recurrenceId`. **[native, verified]** (calendar 10, 11; batch 13). Limits (configured server values, reported in errors, not guaranteed constants): the query window must not exceed `maxExpandedQueryDuration`, and at most `maxRecurrenceExpansions` instances are expanded per event. Exceeding the window fails the call; the client must split long windows. The limits themselves are **[native, unverified]**.
- Per-series index limit **[native]**: when an event is stored, at most `maxRecurrenceExpansions` occurrences per series (operator configuration, default 3000) are indexed (`groupware/src/calendar/dates.rs:43`, `expand_dates`). Later occurrences of the series are absent from expanded queries and availability, and no error is returned. This differs from the query-level limit, which fails with `cannotCalculateOccurrences` (`jmap/src/calendar_event/query.rs` ~552). CE's interfaces expose neither the limit nor whether a stored series was truncated. **Accepted CE limitation; EE integration acceptance constraint:** conditional writes (section 9) do not make the conflict-analysis input complete. Strict Skip, Move or Replace may be claimed for an operation only when the integrating client establishes that no relevant series is truncated. That covers every existing recurring event in the destination account that can occur in the evaluated window, and every proposed recurring event: the series' occurrence count from its start to the end of the evaluated window must not exceed the deployed limit, which the integration configuration mirrors from the operator. An unbounded series whose window end lies beyond the limit, or any case the client cannot establish, must not be represented as strict; it is ineligible (section 9a).

## 7. Availability and conflict detection

- Free/busy: JMAP `Principal/getAvailability` (preferred) and CalDAV `free-busy-query` REPORT. **[native]**
- CE has **no** write-time conflict detection and does not reject overlapping events. Conflict detection and conflict policies (for example Replace, Coexist, Move and Skip) are owned by the integrating client/policy layer:
  1. Query occurrences in the window (section 6) or availability.
  2. Apply the policy.
  3. Write with `ifInState` (section 9; for a multi-object unit also `epchronos:allOrNothing`) so that any concurrent change since step 1 fails the write; on `stateMismatch`, nothing from that request is committed (§9). The client must never re-send blindly with a refreshed state. It re-reads, has the policy layer revalidate, and continues only if the operations are unchanged; otherwise it stops or obtains new approval.
- Event priority never authorizes overwriting. Replace requires the policy to be explicitly selected for the operation.

## 8. Batch operations

- Batch = one JMAP request with `CalendarEvent/set` carrying multiple `create`, `update` and `destroy` entries. **[native]**
- Maximum objects per `/set`: the server's `maxObjectsInSet` from the JMAP session `core` capability. The client must read it and chunk.
- Semantics are **per-object, not atomic by default** (an opt-in atomic unit exists for one `CalendarEvent/set`: section 9): each entry either succeeds or appears in `notCreated` / `notUpdated` / `notDestroyed` with a `SetError`. The client must report partial failure explicitly.
- Batch cancellation of a series: `destroy` the master event, or set the `recurrenceRule` object's `until` earlier (keeps past occurrences). Cancellation of specific occurrences: section 6.

## 9. Revision and concurrency

IMPLEMENTED and accepted (commit-time `ifInState`, branch a1; opt-in `epchronos:allOrNothing`, AN1/AN1b/AN1c).

### Commit-time `ifInState`

- `ifInState` on `CalendarEvent/set` is the CalendarEvent state of the target account (the single formula of section 9a).
  - At the start of the request CE samples the account's Calendar change counter, loads the calendar cache at that counter, and compares the supplied state against the wire state (`jmap/src/calendar_event/set.rs:253-318`). A mismatch fails the whole call with method-level `stateMismatch`.
  - The same counter value is appended to the commit batch as an expected change id (`set.rs:1709-1715`, `batch.expect_change_id`). Inside the single RocksDB transaction the store re-reads the counter, and a difference returns `stateMismatch` (`store/src/backend/rocksdb/write.rs:213,251-270`). That check runs before the per-object assertions (`write.rs:~408`).
  - So a write whose guarded state was overtaken by any Calendar-log change, from JMAP or CalDAV, to the same or a different event, commits nothing and returns `stateMismatch`. This closes W-1: a different event created or moved into the window between the pre-check and the commit makes the guarded write fail. **[CE-change, verified]** with the a1 build: batch 14 (parallel updates with one state: one wins, the rest `stateMismatch`), 14b (competing JMAP create, CalDAV PUT new, CalDAV PUT update, CalDAV DELETE of another event: `stateMismatch`, nothing committed), 14c (50 racing iterations: violations 0, partial 0), 14d (unguarded behaviour unchanged).
- Scope and limits:
  - Scope is one account. It says nothing about other accounts or object types. CE gives no cross-account or cross-type atomicity. The conflict scope is the destination account only; everything else is advisory (section 9a).
  - RocksDB only: any other store returns `invalidArguments` (`set.rs:254-258`). **[CE-change, unverified]** black-box.
  - Split batches are refused: a guarded request whose batch exceeds the store's per-commit limits returns `requestTooLarge` (`store/src/dispatch/store.rs:331-333`). **[CE-change, unverified]** black-box; the client must chunk.
  - The guard is the Calendar change counter, while the wire state is the CalendarEvent state (section 9a). Calendar-container or metadata edits can therefore cause a `stateMismatch` that the CalendarEvent state alone would not predict. The client treats every `stateMismatch` as "re-read and revalidate".
  - Default-calendar provisioning on a cold cache is account initialisation, not part of the guarded `/set`: it also runs on reads, it can occur inside a guarded `/set` only after all calendars were deleted (which changes the state, so the request gets `stateMismatch` anyway), and no event mutation of a rejected request commits.
  - Without `epchronos:allOrNothing` a `/set` is not all-or-nothing (below).
- Per-object protection at commit (also without `ifInState`):
  - Updates and destroys assert the stored object's current value (`common/src/storage/index/presence.rs:78`). Two concurrent writes to the same event cannot both commit; the loser aborts the whole commit transaction and none of its creates persist (batch 14e, commit-stage abort: aborted-clean 5, partial 0 on build 29b519fc3). **[native, verified]**
  - Without `allOrNothing`, a guarded request whose per-object assertion fails after the counter check passed reports its pending objects as `forbidden` ("Another process modified this calendar event, please try again.", `set.rs:1731-1738`). That a1 behaviour is unchanged by AN1c. **[CE-change, unverified]** black-box.
  - Creates are serialised per `uid` by create locks (`set.rs:216-239`); parallel creates of one `uid` give exactly one event (batch 14).
- Commit shape: `CalendarEvent/set` builds one batch for the whole request (`set.rs`, `apply_calendar_event_set`). Objects that fail validation are skipped and reported in `notCreated`/`notUpdated`/`notDestroyed`; the rest still commit, in one transaction unless the store splits it. Past the store's commit-point limit the batch is written as several sequential transactions (`store/src/dispatch/store.rs:336-340`) and earlier ones stay committed if a later one fails. Hence a plain `/set` is **not all-or-nothing**, and a guarded request is never split (it is refused instead).

### Opt-in atomic unit: `epchronos:allOrNothing`

A CE extension, narrowly scoped to `CalendarEvent/set` (not a general atomic-batch API).

- Request: add `urn:epchronos:jmap:set-unit` to `using` and pass `"epchronos:allOrNothing": true` together with `ifInState`. The capability is advertised in the session only where the calendar scope applies (`jmap/src/api/session.rs:173,191,216`).
- Rejected with method-level `invalidArguments`, nothing committed **[CE-change, verified]** (replace r6, r7):
  - the argument without `ifInState`, or without the capability in `using` (`set.rs:206-212`);
  - a non-boolean value (r6);
  - the result-reference form `#epchronos:allOrNothing`, alone or together with the direct form, rejected before any mutation (`jmap-proto/src/object/calendar_event.rs:281-285`; r7). Result references to the argument are therefore unsupported; the value must be a literal.
  - `false` is the same as absent (r8). Behaviour without the argument is unchanged (r8).
- Guarantee when the unit is aborted: nothing commits, `created`/`updated`/`destroyed` are empty and `newState` equals `oldState`.
  - Objects that failed validation keep their own `SetError` in `notCreated`/`notUpdated`/`notDestroyed`. Every other object is reported in the matching `not*` map with `SetError` type `epchronos:notApplied` and a description naming the abort (`set.rs:1675-1710`, `jmap-proto/src/error/set.rs:133`). **[CE-change, verified]** (replace r2, r3).
  - No scheduling effect of an aborted unit: no iTIP is sent, no alarm task is scheduled, no push or state notification is emitted, because all of them are queued in the same commit batch, which is discarded. **[CE-change, verified]** for alarm and iTIP delivery (replace r9, with a positive control); push and state notifications: code-read.
- Success: all objects take effect in one transaction and `newState` is the state read back afterwards (r1). A single occurrence is excluded exactly, leaving the series rule, other overrides and other series untouched (r4; the client must send the whole `recurrenceOverrides` object when none exists, section 5a).
- Concurrent change: `stateMismatch` as above, nothing committed (r5).
- Commit-time assertion failure inside the unit (after the counter check passed): the store does not identify the failed object, so every object is reported `epchronos:notApplied` with the description "aborted at commit"; `stateMismatch` is returned only when the counter check itself failed, so storage failures are never turned into retryable state conflicts (`set.rs:1720-1745`). **[CE-change, unverified]** black-box (not injectable; code-read, review ACCEPT).
- Limits: same as commit-time `ifInState` (RocksDB only, one account, split batches refused with `requestTooLarge`). CE applies no participant or conflict policy; participant-related eligibility is the integrating policy layer's responsibility. Blobs are not rolled back (none are involved in JSCalendar event writes).

### Conflict policy

- CE gives no write-time overlap detection (section 7). A strict "no overlapping event at commit" guarantee is obtained by the integrating client with `ifInState` (and `allOrNothing` for multi-object units) under the ownership rule of section 9a: any write by anyone to the account's calendars between the read and the commit makes the guarded write fail.
- This guards against concurrent change only. It does not establish that the analysed input was complete: the per-series index limit (section 6) can omit occurrences silently, and strict semantics additionally require the completeness condition stated there.

- CalDAV: per-object `ETag` with `If-Match` (412 on mismatch). **[native, unverified]**
- `/set` results are per object (§8). Do not report HTTP 200 as success of every operation; read `created`/`updated`/`destroyed` and `notCreated`/`notUpdated`/`notDestroyed`.

## 5a. JSCalendar property forms CE implements (black-box verified 2026-12-07)

- **Protocol version.** CE implements the JSCalendar 2.0 Internet-Draft, which is the version referenced by the current JMAP for Calendars draft. It does not implement the older RFC 8984 forms. CE accepts one format only. There is no dual-format compatibility, and none will be added.
- **Serialization.** Clients must serialize deterministically, in exactly the forms in this section.
- **Recurrence rules use the singular `recurrenceRule` object** (`calcard/src/jscalendar/types.rs:144`).
  - A plural `recurrenceRules` array is **accepted without error but stored as an opaque property**. No RRULE is indexed and the event does not recur (M1-DIAG).
  - Producers MUST emit `recurrenceRule`.
- **Adding an occurrence override to an event with no `recurrenceOverrides` requires setting the whole `recurrenceOverrides` object.** A JSON-pointer patch to `recurrenceOverrides/<rid>` returns `invalidPatch` when the parent does not exist (RFC 8620 §5.3).
  - Unverified inference: a pointer patch is valid once the object exists.
  - When a Replace unit excludes an occurrence of an event that has no overrides, it must set the full object, carrying any existing entries.
  - Every Replace operation must preserve all unrelated existing overrides, and every exclusion already committed. This includes exclusions made by earlier Replace units on the same series.

## 9a. Strict-protection scope and state basis (decided 2026-12-07)

- **State domain.** CalendarEvent `state`, `queryState`, `oldState` and the value compared by `ifInState` all use one formula: max(the newest item change in the account's Calendar log, the caller's private revision) (`jmap/src/changes/state.rs:118-151`). Calendar-container changes, such as ACL grants and default alerts, do not advance it.
- **Strict write-time conflict prevention applies only when the authenticated caller OWNS the destination account.**
  - The owner signal is fixed by this contract (code-read: `jmap/src/api/session.rs:41,99-107`). In the JMAP session fetched with the caller's own token, the destination account id must equal `primaryAccounts["urn:ietf:params:jmap:calendars"]`. That account's `accounts[id].isPersonal` must be `true`.
    - Both values come from the authenticated principal (`access_token.account_id()`, i.e. the section 2 account mapping). Neither can be supplied by the client.
    - Group accounts the caller is a member of, and shared accounts, have `isPersonal: false`. They are not owned.
  - Everything else is advisory: other accounts, shared calendars, other users' availability, and delegated writes into another user's account.
  - The integrating policy layer marks each conflict `strict` or `advisory`. An operation that needs strict protection but cannot have it is reported as ineligible, never silently downgraded.
- **The read basis for strict evaluation:**
  - All reads come from the owned destination account.
  - Every response reports the same `state` S.
  - The guarded `/set` uses `ifInState` = S. Later units chain with `ifInState` = the previous `newState`.
- **Reads are not atomic snapshots** (code-read). The state is taken from the cache, then the data from the store. A response can pair newer data with an older state, but never the reverse. The only effect is a needless `stateMismatch`.
- **Default alerts.** Event `alerts` derived from calendar default alerts are not conflict-relevant, and the policy layer must not use them in conflict decisions.

## 9b. Outcome certainty for writes (F6)

- **Authoritative outcome:** CE returned a parseable JMAP response whose `methodResponses` contains an entry for the exact method call id of the `/set`. This covers:
  - a set result (`created`, `updated`, `destroyed` and the `not*` maps, with `newState`);
  - `stateMismatch`;
  - `requestTooLarge`;
  - any other method-level error.
  Accepted limitation (closure F6): CE guarantees the standard JMAP response shape only, as verified by the black-box suite (`created`/`updated`/`destroyed`, the `not*` maps, `oldState`/`newState`, method errors; replace r1-r5, batch 14). It guarantees no further properties beyond echoing the call id, and clients must not depend on any.
- **Ambiguous outcome:** everything else:
  - no response, or a timeout;
  - a proxy or gateway error, or a body that is not from CE;
  - HTTP 200 that does not parse as JMAP or lacks the call id;
  - the executor crashing before it persisted the response.
- **Recovery from an ambiguous outcome:**
  - Never re-send blindly. Re-read the account, then the client classifies.
  - A deterministic uid alone never proves success, especially for updates, removals and Replace units.
  - Confirmed partial results are preserved.

## 10. Idempotency

- The idempotency key is the event **`uid`**. The client MUST generate a deterministic `uid` per logical event (e.g. from import batch id + source row) and MUST NOT let CE generate it.
- CE rejects a second event with the same `uid` in the same calendar: JMAP returns it in `notCreated` with `SetError` type `invalidProperties` and a description naming the existing UID; CalDAV returns `no-uid-conflict` (403). **[native, verified]** for the rejection and the single resulting event (batch 12, 14 `uid` race); the exact JMAP error type is `invalidProperties` on `uid` with description "An event with UID <uid> already exists." (`crates/jmap/src/calendar_event/mod.rs:207-211`, code-read; batch 12 records the type but does not assert it), and the CalDAV `no-uid-conflict` 403 is **[native, unverified]** black-box.
- The deterministic `uid` prevents duplicate creation: CE rejects a second create with the same `uid` in a calendar. That is **not** proof of success. A duplicate-uid error, or the existence of an event with that `uid`, says nothing about whether an earlier update, removal or Replace unit was applied, nor whether the existing event matches the intended content.
- After an ambiguous outcome (§9b), the client never re-sends blindly. It re-reads the account and classifies each operation against the intended result. Confirmed partial results are preserved.
- CE does not provide request-level idempotency keys in v0.1. Execution records belong to the client.

## 11. Error semantics

- HTTP: 401 invalid, expired or wrong-audience token, missing or unknown tenant; 403 authenticated but not permitted; 404 unknown resource or disabled protocol path.
- JMAP: standard method-level errors (`stateMismatch`, `forbidden`, `invalidArguments`, `unknownMethod`, `requestTooLarge`, `accountNotFound`) and per-object `SetError` (`notFound`, `forbidden`, `invalidProperties`, `overQuota`, `tooLarge`). Clients must not parse `description` text except for the UID-conflict detection in section 10.
- CalDAV: RFC 4791 preconditions (`no-uid-conflict`, `valid-calendar-data`) and 412 for revision mismatch.

## 12. Reminder events

Alarm scheduling is native and persistent: each alert is a stored task that survives restart and is re-armed for the next occurrence. **[native, verified]** (reminders 15, 18 restart recovery, 19b) CE delivers no email. **[CE-change]**

- An alert with `action: "email"` emits one **reminder event** per firing, instead of an email. Alerts with `action: "display"` keep the native JMAP push / CalDAV client behaviour and emit no reminder event.
- Delivery: durable at-least-once HTTP `POST` from CE to one operator-configured endpoint (for example a messaging adapter). Configuration (CE process environment): `EPCHRONOS_REMINDER_URL`, `EPCHRONOS_REMINDER_SECRET`, and `EPCHRONOS_REMINDER_ALLOW_INTERNAL=true`, which is required for a private, loopback or plain-`http` destination; otherwise only public `https` destinations are allowed. Redirects are not followed. If the URL or secret is unset, email alerts are logged as failed and not retried. Each attempt carries the same `id`. Non-2xx responses or timeouts are retried by the persistent task with backoff. Delivery is never lost on CE restart. Consumers MUST deduplicate on `id`. After an alert fires, the next alert of the same event is scheduled no earlier than the operator-configured minimum interval (`CalendarAlarm.minTriggerInterval`, default 1 h), so recurring occurrences closer together than that get no reminder for the intermediate occurrences. **[native]** Retries start 30–60 s after a failure and back off up to 6 h. A reminder still undelivered 24 h after it was due (native alarm grace) is dropped. `id` is stable across retries unless the tenant domain is renamed, or a floating-time trigger's time zone changes, between attempts. **[native]**
- Authentication: header `X-EPChronos-Signature: sha256=<hex HMAC-SHA256 of the raw body with the shared secret>`.
- Cancel a reminder without deleting the event: remove the alert from the event or occurrence (`alerts/<id>`: null, or in a `recurrenceOverrides` patch), or acknowledge it (`alerts/<id>/acknowledged`). For one occurrence of a series, set the acknowledgement in that occurrence's override, at creation or by a later update: `"alerts/<id>/acknowledged"` within the override, or the alert itself with `acknowledged` set. That occurrence then does not fire; the other occurrences are unaffected. **[CE-change]** JMAP patch paths require every parent to exist (RFC 8620 §5.3): if the event has no `recurrenceOverrides` yet, set the whole property instead of patching `recurrenceOverrides/<recurrenceId>`. Removed or acknowledged alerts do not fire. An acknowledgement on the master alert silences only occurrences due at or before its timestamp. **[native]**
- Body (`Content-Type: application/json`):

```json
{
  "schema": "epchronos.calendar.reminder/1",
  "id": "<stable: hex SHA-256 of tenant|accountId|eventId|recurrenceId|alertId|scheduledAt>",
  "tenant": "tenant-a.example",
  "recipient": { "accountId": "<JMAP account id>", "subject": "<the account's claimUsername value (section 2); the token sub when claimUsername = sub>" },
  "calendarEvent": { "id": "<JMAP CalendarEvent id>", "uid": "<event uid>", "title": "<title>" },
  "occurrence": { "recurrenceId": "2027-03-08T08:00:00 | null", "start": "2027-03-08T08:00:00", "timeZone": "Europe/Berlin" },
  "alert": { "id": "<JSCalendar alert id>", "trigger": "<offset or absolute>" },
  "scheduledAt": "2027-03-08T06:50:00Z",
  "firedAt": "2027-03-08T06:50:01Z"
}
```

- `schema` is the version. Additive fields may appear within `/1`; consumers must ignore unknown fields.

## 13. Out of scope for v0.1

- Email invitations (iMIP) to any recipient, and any outbound email: CE runs no outbound SMTP queue. Invitations to external addresses are logged and skipped. iTIP scheduling between accounts in the same tenant is native.
- Conflict detection in CE (owned by the integrating client/policy layer, section 7).
- Advanced RBAC, tenant administration UI, request-level idempotency keys, per-object JMAP revisions.
- Multi-node deployment. See section 14.

## 14. Deployment boundary (decided 2026-12-07)

- v0.1 supports a **single-node** CE deployment only. The tenant-isolation and authorisation guarantees in this contract are verified for single-node deployments only.
- **Multi-node limitation.** Upstream cluster capabilities remain in the code, but multi-node deployments are not covered by these guarantees.
  - The authorisation epoch used to gate push delivery is process-local.
  - Notifications that arrive from another node are stamped on receipt.
  - So a backlog on one node can be delivered after access is restored on another node.
  - Multi-node authorisation consistency is outside v0.1.
- **Durable push delivery boundary.**
  - The final authorisation check for a webhook delivery runs after the connection to the endpoint is established, synchronised with authorisation changes.
  - Residual: a single delivery attempt per delivery task, admitted after connection establishment but not yet transmitted, can still be sent after a concurrent revocation.
  - No zero post-revocation transmission and no time bound are claimed.
- **Queued notification drops.** Undelivered push notifications for an owner, published before an actual authorisation change affecting that owner, are dropped, even if access is restored later. Grant eviction and unrelated configuration reloads do not cause drops.
- **Local scheduling.**
  - Invitations between local accounts are delivered natively, without mail, only if both domains are unbound or both carry the same tenantBinding.
  - Automatic responses (REFRESH answers, resource-booking replies) are queued in a separate commit after ingestion. If that enqueue fails, the response can be lost. The calendar change itself is kept.

## 15. Acceptance status (v0.1 freeze, 2026-12-07)

Final acceptance build: source commit `afd0b068b` (F1c plus the P0R security corrections), built from a clean tree in the dedicated acceptance worktree and target (`cargo +stable build -p stalwart --no-default-features --features rocks`, rustc 1.100.0); binary sha256 `ebac8ff2a5426e64dd832c54b3efb8214623029ac26a40bd08e09579333a3101`. All black-box results below were obtained on that binary unless stated.

| Area (sections) | Implemented | Independent review | Black-box verified | Code-read only |
|---|---|---|---|---|
| Calendar-only surface (1) | CE-change | accepted | surface 7-9 (no mail ports, removed endpoints 404, no mail/contacts/sieve capabilities) | registry MailRule forbidden and no `addressbook-home-set` (reviewed, not black-box); the Exchange feature must not be enabled in CE builds |
| Token validation, audience (2) | native + CE config | accepted | auth 1-6 (incl. wrong audience → 401) | `nbf` |
| DPoP (2) | CE-change | accepted after fixes | d1-d8 | `iat` window, restart rule, per-key cap, WebSocket/EventSource proofs (unit tests) |
| Tenant binding and isolation (3) | CE-change | accepted after fixes | tenant security t1-t4, t6, t7; auth; directory unit test `tenant_identity`; binding vs first login p2a, p2b, p2c (20 concurrent iterations, 0 violations) | opaque-token binding (unit test only); account-creation path inventory |
| Authorisation-change revocation (3, 14) | CE-change | accepted after fixes | first-party downgrade p3 (downgraded client refused and its socket denied; a retained first-party client works after revalidation) | ACL-reduction cutoff and revoke→restore (unit test and review; push to a grantee for a shared account is not observable black-box) |
| Recurrence, expansion (5, 6) | native | n/a | calendar 10, 11; batch 13 | floating, all-day, midnight-crossing, `byDay`, expansion limits, per-series index limit |
| Commit-time `ifInState`, `allOrNothing` (9) | CE-change | accepted | batch 14-14d, 14e (aborted-clean 3, partial 0); replace r1-r9 | allOrNothing commit-time assertion path; RocksDB-only and split-batch refusals; initialisation exception |
| Duplicate `uid` (10) | native | n/a | batch 12, 14 | exact JMAP error type; CalDAV `no-uid-conflict` |
| Local scheduling, no outbound email (13, 14) | CE-change | accepted after fixes | scheduling s1-s6, s3b | auto-response enqueue failure |
| Reminders (12) | CE-change | accepted after fixes | reminders 15-20d (signature, retry, restart, exclusion, per-occurrence acknowledgement at creation and by update) | 24 h drop, id-stability edges |

Accepted limitations (decided): single node only (14); the push send-boundary residual (14); conservative drop of queued notifications for an owner on an actual reduction of that owner's access (14); after a first-party client downgrade, every external OAuth session re-authenticates, because the client is not retained per session (2); loss of a local auto-response when its separate enqueue fails (14); reminder drop 24 h after due and the minimum interval between alerts of one event (12); `id` instability on domain rename or floating-trigger time-zone change (12); DPoP proofs rejected during the first 10 s after CE start, and no `cnf` visibility under UserInfo-only validation (2); guaranteed response properties limited to the standard JMAP shape (9b); the silent per-series index limit and the resulting completeness condition for strict conflict semantics (6, 9).

Unresolved evidence gaps (not claimed as verified): t5 (an opaque bearer token cannot be minted by the test provider; covered by a unit test only); t8 (webhook push delivery to a local receiver is refused by the unchanged public-only egress policy for user push subscriptions, so durable webhook revocation is code-read and reviewed only); commit-stage storage I/O failure (not injectable); ACL revoke→restore push suppression (p1, not observable black-box); dual-audience token issuance (deployment prerequisite, 2).

PROVISIONAL (cross-project, not frozen): the calendar scope and provider prerequisites (2); integration with EE and EPClaw, including reminder consumption.
