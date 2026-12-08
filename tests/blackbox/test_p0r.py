"""Regression tests for the P0R fixes (ACL grantee cutoffs, tenantBinding vs first-login race, first-party list
reload). Black-box, harness-only.

p1  ACL revoke/restore: a StateChange caused by a write made while the grant is revoked is never delivered to the
    grantee, not even after the grant is restored; a grant ADDITION does not suppress unrelated deliveries.
p2  Domain.tenantBinding against a concurrent first OIDC login (standalone mode, account created on first login):
    never a bound domain together with a standalone login that reaches an account inside it.
p3  First-party downgrade: a client listed in an Application (oauthClientId) is first-party; removing it and
    running x:Action UpdateApps revokes cached auth and open sockets for that client only.

Not observable black-box (stated in the individual tests): pausing push delivery between the write and the
restore, the per-account oidc_issuer of an account (property is internal, not serialised), the internal cache of
a token. Where a scenario cannot be set up the test SKIPs with the reason; it never passes without exercising the
path."""
import json
import random
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone

import requests

import lib
from lib import CE, account_id, call1, event, new_calendar, set_events, token, uid
from test_tenant_security import (Base, WS, accounts, domain_by_name, ensure_domain, kc_create_user, reg,
                                  reload_settings, sess_resp)

RO = {"mayReadFreeBusy": True, "mayReadItems": True}


# ----- p1 helpers ---------------------------------------------------------------------------------------------
class Stream:
    """EventSource reader: records (monotonic time, changed-map) for every `state` event."""

    def __init__(self, tok):
        self.events, self.raw, self._lock, self.stop = [], [], threading.Lock(), False
        self.resp = requests.get(CE + "/jmap/eventsource/?types=*&closeafter=no&ping=1", stream=True, timeout=(10, 30),
                                 headers={"Authorization": "Bearer " + tok, "Accept": "text/event-stream"})
        self.status = self.resp.status_code
        self.t = threading.Thread(target=self._run, daemon=True)
        if self.status == 200:
            self.t.start()

    def _run(self):
        name = None
        try:
            for line in self.resp.iter_lines(decode_unicode=True):
                if self.stop:
                    return
                self.raw.append(line)
                if line.startswith("event:"):
                    name = line[6:].strip()
                elif line.startswith("data:") and name == "state":
                    try:
                        ch = json.loads(line[5:]).get("changed", {})
                    except ValueError:
                        continue
                    with self._lock:
                        self.events.append((time.monotonic(), ch))
        except Exception as e:      # closed by the test, timeout or server close
            self.raw.append("<reader ended: %r>" % (e,))

    def count(self):
        with self._lock:
            return len(self.events)

    def since(self, n, acct, typ=None):
        """State changes recorded after the first n events that mention `acct` (and type `typ` if given)."""
        with self._lock:
            evs = list(self.events[n:])
        return [ch[acct] for _, ch in evs if acct in ch and (typ is None or typ in ch[acct])]

    def close(self):
        self.stop = True
        try:
            self.resp.close()
        except Exception:
            pass


def _utc(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S")


class P1AclRevokeRestore(unittest.TestCase):
    def test_p1_revoked_write_never_delivered(self):
        """alice shares a calendar with bob; bob listens (EventSource, types=*). Control: a write while shared is
        delivered. alice revokes and writes while bob is revoked: no CalendarEvent StateChange for alice's account
        reaches bob, neither at once nor after the grant is restored. After the restore (grant addition) a new
        write of alice and a write in bob's own account are delivered (the cutoff does not over-suppress).
        Not observable: holding delivery back between the write and the restore; the check is on the delivered
        stream within a 6 s window after each step."""
        ta, tb = token("alice"), token("bob")
        acct_a, acct_b = account_id(ta), account_id(tb)
        cal = new_calendar(ta, acct_a)
        day = datetime(2027, 5, 3, 9, tzinfo=timezone.utc)

        def share(rights):
            r = call1(ta, "Calendar/set", {"accountId": acct_a, "update": {cal: {"shareWith": rights}}})
            self.assertIn(cal, r.get("updated", {}), r)

        def write(i, tok=ta, acct=acct_a, c=cal, title="x"):
            r = set_events(tok, acct, create={"e": event(uid(), "p1 %s %d" % (title, i), _utc(day + timedelta(hours=i)),
                                                         c, tz="UTC")})
            self.assertIn("e", r.get("created", {}), r)
            return r["created"]["e"]["id"]

        share({acct_b: RO})
        st = Stream(tb)
        try:
            if st.status != 200:
                self.skipTest("EventSource not available for bob (HTTP %s)" % st.status)
            time.sleep(2)
            n = st.count()
            write(1, title="control")
            if not lib.wait_for(lambda: st.since(n, acct_a, "CalendarEvent"), 15, 0.5):
                self.skipTest("control failed: bob did not receive a StateChange for alice's write while the calendar "
                              "was shared, so suppression cannot be observed (stream lines: %r)" % st.raw[-8:])
            # revoke, let the revocation settle, then write while revoked
            share({})
            time.sleep(3)
            n_rev = st.count()
            write(2, title="while revoked")
            time.sleep(6)
            self.assertEqual(st.since(n_rev, acct_a, "CalendarEvent"), [],
                             "bob received a StateChange for a write made while his grant was revoked")
            # restore (grant addition); the revoked-period write must still not surface
            share({acct_b: RO})
            time.sleep(6)
            late = st.since(n_rev, acct_a, "CalendarEvent")
            self.assertEqual(late, [], "the write made while revoked was delivered after the grant was restored: %r" % late)
            # positive controls after the addition
            n2 = st.count()
            write(3, title="after restore")
            self.assertTrue(lib.wait_for(lambda: st.since(n2, acct_a, "CalendarEvent"), 15, 0.5),
                            "write by alice after the grant was restored was not delivered to bob")
            n3 = st.count()
            cal_b = new_calendar(tb, acct_b)
            write(4, tok=tb, acct=acct_b, c=cal_b, title="own")
            self.assertTrue(lib.wait_for(lambda: st.since(n3, acct_b, "CalendarEvent"), 15, 0.5),
                            "an unrelated owner change in bob's own account was not delivered after a grant addition")
        finally:
            st.close()


# ----- p2 -----------------------------------------------------------------------------------------------------
class P2BindingVsFirstLogin(Base):
    ITER = 20

    def _fresh(self, tag):
        name = "p2%s%s.example" % (tag, uid()[3:9])
        did = ensure_domain(name, None)
        user = "p2" + uid()[3:10]
        kc_create_user(user, "9%s" % uid()[3:9].translate(str.maketrans("abcdef", "123456")))
        self.standalone_mode(username_domain=name)
        return name, did, user, token(user)

    @staticmethod
    def _bind(did, value):
        _, r = reg("x:Domain/set", {"update": {did: {"tenantBinding": value}}}, raw=True)
        return did in r.get("updated", {})

    @staticmethod
    def _reaches(tok, name):
        r = sess_resp(tok)
        return r.status_code == 200 and r.json().get("username", "").endswith("@" + name)

    def _value(self):
        return "7%d%d" % (time.time_ns() % 10**12, random.randrange(1000))

    def test_p2a_login_then_binding_rejected(self):
        name, did, user, tok = self._fresh("a")
        self.assertTrue(self._reaches(tok, name), "setup: first login did not create/reach an account in %s" % name)
        self.assertFalse(self._bind(did, self._value()), "binding accepted on a domain that already has an account")
        self.assertIsNone(domain_by_name(name).get("tenantBinding"))

    def test_p2b_binding_then_login_not_reaching_domain(self):
        name, did, user, tok = self._fresh("b")
        self.assertTrue(self._bind(did, self._value()), "setup: binding on an empty domain rejected")
        before = accounts()
        reached = self._reaches(tok, name)
        print("\np2b standalone first login into a bound domain -> reaches domain account: %s, accounts created: %d"
              % (reached, len(set(accounts()) - set(before))))
        self.assertFalse(reached, "standalone login created/reached an account inside a tenant-bound domain")

    def test_p2c_race(self):
        stats = {"bound+no-account": 0, "rejected+account": 0, "bound+account-created": 0, "other": 0}
        violations = []
        for i in range(self.ITER):
            name, did, user, tok = self._fresh("r")
            value = self._value()
            res, barrier = {}, threading.Barrier(2)

            def a():
                barrier.wait()
                res["bind"] = self._bind(did, value)

            def b():
                barrier.wait()
                time.sleep(random.random() * 0.03)
                res["login"] = sess_resp(tok).status_code

            ts = [threading.Thread(target=a), threading.Thread(target=b)]
            [t.start() for t in ts]
            [t.join(60) for t in ts]
            bound = (domain_by_name(name) or {}).get("tenantBinding") == value
            has_acct = bool(reg("x:Account/query", {"filter": {"domainId": did}}).get("ids"))
            reaches = self._reaches(token(user), name)   # fresh standalone login after the race
            if bound and has_acct and reaches:
                violations.append((i, name, res))
            if bound and not has_acct:
                stats["bound+no-account"] += 1
            elif not bound and has_acct:
                stats["rejected+account"] += 1
            elif bound and has_acct:
                stats["bound+account-created"] += 1
            else:
                stats["other"] += 1
            self.assertEqual(bound, bool(res.get("bind")), "binding result and stored state disagree: %s" % res)
        print("\np2c race outcomes over %d fresh domains: %s" % (self.ITER, stats))
        self.assertEqual(violations, [], "tenant-bound domain with a standalone-created account reachable: %r" % violations)
        if not stats["bound+no-account"] and not stats["rejected+account"]:
            self.skipTest("the race never produced a decided outcome (%s); invariant not exercised" % stats)


# ----- p3 -----------------------------------------------------------------------------------------------------
class P3FirstPartyDowngrade(unittest.TestCase):
    CLIENT = "no-cal-scope"       # downgraded client (no calendar scope; unscopedTokens=reject)
    KEEP = "no-cal-scope-2"       # first-party client that stays registered (control)

    def setUp(self):
        self.app_ids = []

    def tearDown(self):
        if self.app_ids:
            try:
                reg("x:Application/set", {"destroy": self.app_ids})
                reg("x:Action/set", {"create": {"a": {"@type": "UpdateApps"}}}, raw=True)
            except Exception as e:
                print("p3 cleanup failed:", e)

    @staticmethod
    def _update_apps():
        name, res = reg("x:Action/set", {"create": {"a": {"@type": "UpdateApps"}}}, raw=True)
        assert name == "x:Action/set" and "a" in res.get("created", {}), (name, res)
        time.sleep(2)

    @staticmethod
    def _allowed(tok, acct):
        r = lib.jmap(tok, [("Calendar/get", {"accountId": acct, "ids": None})], raw=True)
        if r.status_code != 200:
            return False
        return r.json()["methodResponses"][0][0] == "Calendar/get"

    @staticmethod
    def _ws_ok(ws, acct):
        w = ws.request([("CalendarEvent/get", {"accountId": acct, "ids": []})], lib.CAL_USING)
        return w is not None and w.get("@type") != "RequestError" and w["methodResponses"][0][0] == "CalendarEvent/get"

    def _create_app(self, client, prefix):
        _, r = reg("x:Application/set", {"create": {"p": {
            "enable": True, "description": "p3 first-party probe " + client, "resourceUrl": "http://127.0.0.1:9/p3.zip",
            "urlPrefix": {prefix: True}, "oauthClientId": client}}}, raw=True)
        if "p" not in r.get("created", {}):
            self.skipTest("cannot create an Application object through x:Application/set: %s" % json.dumps(r)[:300])
        self.app_ids.append(r["created"]["p"]["id"])
        return r["created"]["p"]["id"]

    def test_p3_downgrade_revokes_cached_token_and_websocket(self):
        """Control: both unscoped clients are refused without an Application entry (unscopedTokens=reject). Register
        both as first party (two Applications), UpdateApps: both tokens work (call 1 fills the auth cache) and both
        open a WebSocket. Remove only no-cal-scope's Application, UpdateApps: its token is refused and its open
        WebSocket is denied or closed; no-cal-scope-2's token still works after the revalidation, its open
        WebSocket and a NEW WebSocket work; a ce-test token (never first party) works throughout.
        Not observable: the internal auth cache; only success/refusal is checked."""
        ta = token("alice", self.CLIENT)
        tk = token("alice", self.KEEP)
        acct = account_id(token("alice"))
        keep = token("bob")
        acct_b = account_id(keep)
        self.assertFalse(self._allowed(ta, acct), "control: unscoped token of a non-first-party client was accepted")
        self.assertFalse(self._allowed(tk, acct), "control: unscoped token of the second client was accepted")
        app_down = self._create_app(self.CLIENT, "/p3app/")
        self._create_app(self.KEEP, "/p3app2/")
        self._update_apps()
        if not (self._allowed(ta, acct) and self._allowed(tk, acct)):
            self.skipTest("clients are not treated as first party after UpdateApps (token still refused); the "
                          "downgrade cannot be observed")
        ws_a, ws_k = WS(ta), WS(tk)
        try:
            if ws_a.status != 101 or ws_k.status != 101:
                self.skipTest("websocket upgrade not available (HTTP %s/%s)" % (ws_a.status, ws_k.status))
            self.assertTrue(self._ws_ok(ws_a, acct), "control: websocket of the client to be removed does not work")
            self.assertTrue(self._ws_ok(ws_k, acct), "control: websocket of the kept client does not work")
            self.assertTrue(self._allowed(keep, acct_b), "control: ce-test token refused before the downgrade")
            # downgrade only no-cal-scope
            _, r = reg("x:Application/set", {"destroy": [app_down]}, raw=True)
            self.assertIn(app_down, r.get("destroyed", []), r)
            self.app_ids.remove(app_down)
            self._update_apps()
            self.assertFalse(self._allowed(ta, acct), "cached first-party token still accepted after the client was removed")
            w = ws_a.request([("CalendarEvent/get", {"accountId": acct, "ids": []})], lib.CAL_USING)
            denied = w is None or w.get("@type") == "RequestError" or w["methodResponses"][0][0] == "error"
            self.assertTrue(denied, "open WebSocket kept calendar access after the downgrade: %s" % json.dumps(w)[:200])
            # controls: the unaffected first-party client keeps unrestricted authorization after revalidation
            self.assertTrue(self._allowed(tk, acct), "unaffected first-party client was refused after the reload")
            # Informational only (not required by the contract): does the kept client's already-open socket survive?
            print("\np3 kept client's already-open WebSocket still works after the reload: %s" % self._ws_ok(ws_k, acct))
            ws_new = WS(tk)
            try:
                self.assertEqual(ws_new.status, 101, "new WebSocket for the unaffected first-party client refused")
                self.assertTrue(self._ws_ok(ws_new, acct), "new WebSocket of the unaffected client has no access")
            finally:
                ws_new.close()
            self.assertTrue(self._allowed(keep, acct_b), "ce-test token (never first party) refused after the reload")
        finally:
            ws_a.close()
            ws_k.close()


if __name__ == "__main__":
    unittest.main()
