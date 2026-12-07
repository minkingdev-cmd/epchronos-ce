# EPChronos CE M1 black-box suite

Black-box acceptance tests for `docs/contracts/calendar-v0.1.md` (DRAFT). Python 3 `unittest` + `requests` only.
Each test docstring cites the contract section. Several tests are EXPECTED to fail until the CE changes land
(sub@t<tid> mapping, tid handling, tenant isolation, surface gating, reminder webhook).

## Run

    tests/blackbox/run.sh                  # Keycloak up, CE bootstrap+provision+start, all tests, teardown
    tests/blackbox/run.sh test_auth        # any unittest selector
    CE_BIN=/path/to/stalwart tests/blackbox/run.sh

Needs `sudo -n docker` with a local Keycloak image (default `quay.io/keycloak/keycloak:26.8.2`, never pulled)
and a built CE binary (default `target/debug/stalwart`). Reminder tests take 1-4 minutes each.

## Layout

- `keycloak/` realm `epchronos-test` (`realm.json`), `up.sh`/`down.sh` (container `epchronos-ce-kc-t1`, 127.0.0.1:18190).
  Clients `ce-test`, `wrong-aud`, `no-cal-scope`; users alice/bob (tid 101), carol (202), dave (none), erin (303).
  Passwords are generated per run into `.run/secrets.json` (gitignored).
- `ce/` `up.sh`/`down.sh`, `provision.py`: bootstrap mode -> `x:Bootstrap/set`; recovery mode -> OIDC directory,
  Authentication, tenant-bound OIDC directory (claimTenant=tid) with domains tenant-a.example (binding 101) and tenant-b.example (binding 202), HTTP listener 127.0.0.1:18191; then a normal start with
  `EPCHRONOS_REMINDER_URL`/`EPCHRONOS_REMINDER_SECRET`. State in `.run/ce/`; delete it for a fresh bootstrap.
- `lib.py` shared helpers; `test_auth.py` (1-6), `test_surface.py` (7-9), `test_calendar.py` (10-11),
  `test_batch.py` (12-14), `test_reminders.py` (15-18), `test_perf.py` (19, prints latencies).

## Assumptions

- OI-3 proposal: access tokens carry scope `urn:ietf:params:oauth:scope:calendars`; CE uses `unscopedTokens = Reject`.
- Test 2 simulates expiry by tampering `exp` (rejected on signature), not by waiting out a real expiry.
- Ports 18190/18191/18192 are used; ports 25/465/587/143/993/110/995/4190 are checked by PID with `ss -ltnp`.
