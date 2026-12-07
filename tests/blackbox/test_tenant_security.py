"""Tenant / identity security regression tests for the C1-C5 changes (claimTenant, Domain.tenantBinding,
per-account issuer, group tenant checks, session and durable-push revocation).

Specs: orchestration/ce/tasks/C2.md..C5.md, logs/R-C1.last.txt, R-C3b.last.txt, R-C4.last.txt.

Method: the suite's CE starts in tenant-bound mode (OIDC directory with claimTenant=tid, domains tenant-a.example
and tenant-b.example bound to 101/202; see ce/provision.py). Each test works from that bound baseline and switches the
live directory (for example to standalone mode) through the registry API as the recovery
admin (HTTP basic, same credentials provision.py uses), reloads (x:Action ReloadSettings) or restarts CE
(ce/down.sh + ce/up.sh), runs, and restores the original directory configuration in tearDown.
Tests use their own domains (tenant-c/tenant-d, bound to 505/606) and Keycloak users with tid=505 created here, so they
do not disturb the tenants used by the other suites. A second issuer is a second Keycloak realm created
through the admin REST API. Requires the C1-C5 build; scenarios that the harness cannot set up are skipped with
the exact reason."""
import json
import os
import socket
import struct
import time
import unittest
from base64 import b64encode
from urllib.parse import quote, urlsplit

import requests

import lib
from lib import (CE, KC, Receiver, account_id, call1, ce_script, dav, event, jmap, new_calendar, secrets, session,
                 set_events, token, uid)

REG = ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"]
BOUND_DOMAIN, BOUND_VALUE = "tenant-c.example", "505"   # created by these tests; no suite user shares this tenant
OTHER_DOMAIN, OTHER_VALUE = "tenant-d.example", "606"
PLAIN_DOMAIN = "standalone.example"                     # unbound domain used for standalone-mode logins
USER = "tsa"                                            # Keycloak user (tid 505) created by setUpClass
ISSUER_X = lib.REALM
REALM_Y = "epchronos-test-y"
ISSUER_Y = KC + "/realms/" + REALM_Y


# ----- registry admin ------------------------------------------------------------------------------------------
def _auth():
    with open(os.path.join(lib.STATE, "ce", "admin_password")) as f:
        return ("admin", f.read().strip())


def reg(method, args=None, raw=False):
    a = _auth()
    sess = requests.get(CE + "/.well-known/jmap", auth=a, timeout=30)
    sess.raise_for_status()
    sess = sess.json()
    acct = sess.get("primaryAccounts", {}).get("urn:stalwart:jmap") or next(iter(sess["accounts"]))
    r = requests.post(CE + "/jmap", auth=a, timeout=120, json={
        "using": REG, "methodCalls": [[method, {"accountId": acct, **(args or {})}, "c0"]]})
    r.raise_for_status()
    name, res, _ = r.json()["methodResponses"][0]
    if raw:
        return name, res
    assert name == method, (method, name, res)
    return res


def reload_settings():
    name, res = reg("x:Action/set", {"create": {"a": {"@type": "ReloadSettings"}}}, raw=True)
    assert name == "x:Action/set" and "a" in res.get("created", {}), (name, res)
    time.sleep(1)


def restart():
    ce_script("down.sh")
    ce_script("up.sh")


def oidc_directory():
    for d in reg("x:Directory/get", {"ids": None})["list"]:
        if d.get("@type") == "Oidc":
            return d
    raise unittest.SkipTest("no OIDC directory registered")


def domain_by_name(name):
    for d in reg("x:Domain/get", {"ids": None})["list"]:
        if d["name"] == name:
            return d
    return None


def ensure_domain(name, binding):
    d = domain_by_name(name)
    if d:
        return d["id"]
    r = reg("x:Domain/set", {"create": {"d": {
        "name": name, "enable": True, **({"tenantBinding": binding} if binding else {}),
        "certificateManagement": {"@type": "Manual"}, "dkimManagement": {"@type": "Manual"},
        "dnsManagement": {"@type": "Manual"}}}})
    assert "d" in r.get("created", {}), r
    return r["created"]["d"]["id"]


def accounts():
    return sorted(reg("x:Account/query", {})["ids"])


def sess_resp(tok):
    """Final response of RFC 8620 discovery (/.well-known/jmap -> session resource) for a bearer token."""
    r = lib.get("/.well-known/jmap", tok)
    if r.status_code in (301, 302, 307, 308):
        r = lib.get(r.headers["Location"], tok)
    return r


def is_allowed(tok):
    """True when the bearer token still authenticates."""
    try:
        return sess_resp(tok).status_code == 200
    except requests.RequestException:
        return False


# ----- Keycloak helpers ----------------------------------------------------------------------------------------
def kc_token_admin():
    r = requests.post(KC + "/realms/master/protocol/openid-connect/token", timeout=30, data={
        "grant_type": "password", "client_id": "admin-cli", "username": "admin",
        "password": secrets()["kc_admin_password"]})
    r.raise_for_status()
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def kc_create_user(username, tid):
    h = kc_token_admin()
    body = {"username": username, "enabled": True, "email": username + "@example.test", "emailVerified": True,
            "firstName": username, "lastName": "T", "attributes": {"tid": [str(tid)]},
            "credentials": [{"type": "password", "value": secrets()["user_password"], "temporary": False}]}
    r = requests.post(KC + "/admin/realms/epchronos-test/users", headers=h, json=body, timeout=30)
    assert r.status_code in (201, 409), (r.status_code, r.text)


def kc_create_realm_y(user_id, username="erin"):
    """Second issuer: copy of the test realm with only `username`, carrying the SAME `sub` (preset user id)."""
    h = kc_token_admin()
    if requests.get(KC + "/realms/" + REALM_Y, timeout=30).status_code == 200:
        return
    with open(os.path.join(lib.HERE, "keycloak", "realm.json")) as f:
        realm = json.load(f)
    realm["realm"] = REALM_Y
    realm["users"] = [u for u in realm["users"] if u["username"] == username]
    # Keycloak user ids are globally unique, so the same `sub` is produced by a hardcoded-claim mapper that
    # replaces the standard sub mapper of the basic scope.
    realm["users"][0].pop("id", None)
    realm["users"][0]["attributes"] = {"tid": [BOUND_VALUE]}
    for sc in realm["clientScopes"]:
        if sc["name"] == "basic":
            sc["protocolMappers"] = [{"name": "sub", "protocol": "openid-connect",
                                      "protocolMapper": "oidc-hardcoded-claim-mapper", "config": {
                                          "claim.name": "sub", "claim.value": user_id, "jsonType.label": "String",
                                          "access.token.claim": "true", "id.token.claim": "true",
                                          "introspection.token.claim": "true", "userinfo.token.claim": "true"}}]
    realm["users"][0]["credentials"] = [{"type": "password", "value": secrets()["user_password"], "temporary": False}]
    r = requests.post(KC + "/admin/realms", headers=h, json=realm, timeout=120)
    assert r.status_code == 201, (r.status_code, r.text[:300])


def token_y(user="erin"):
    r = requests.post(ISSUER_Y + "/protocol/openid-connect/token", timeout=30, data={
        "grant_type": "password", "client_id": "ce-test", "username": user, "password": secrets()["user_password"]})
    r.raise_for_status()
    return r.json()["access_token"]


# ----- minimal WebSocket client (no third-party dependency) ----------------------------------------------------
class WS:
    def __init__(self, tok, path="/jmap/ws"):
        u = urlsplit(CE)
        self.s = socket.create_connection((u.hostname, u.port), timeout=20)
        key = b64encode(os.urandom(16)).decode()
        self.s.sendall(("GET %s HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: jmap\r\n"
                        "Authorization: Bearer %s\r\n\r\n" % (path, u.hostname, u.port, key, tok)).encode())
        head = b""
        while b"\r\n\r\n" not in head:
            c = self.s.recv(1)
            if not c:
                break
            head += c
        self.status = int(head.split(b" ", 2)[1]) if head else 0

    def send(self, text):
        data = text.encode()
        n = len(data)
        hdr = b"\x81" + (bytes([0x80 | n]) if n < 126 else b"\xfe" + struct.pack(">H", n))
        mask = os.urandom(4)
        self.s.sendall(hdr + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _read(self, n):
        buf = b""
        while len(buf) < n:
            c = self.s.recv(n - len(buf))
            if not c:
                raise EOFError
            buf += c
        return buf

    def recv(self, timeout=15):
        """Next text frame as str; None when the socket is closed (close frame, EOF or reset)."""
        self.s.settimeout(timeout)
        try:
            while True:
                b0, b1 = self._read(2)
                n = b1 & 0x7F
                if n == 126:
                    n = struct.unpack(">H", self._read(2))[0]
                elif n == 127:
                    n = struct.unpack(">Q", self._read(8))[0]
                payload = self._read(n)
                op = b0 & 0x0F
                if op == 8:
                    return None
                if op == 1:
                    return payload.decode()
        except (EOFError, ConnectionError):
            return None

    def request(self, calls, using, timeout=15):
        self.send(json.dumps({"@type": "Request", "id": uid(), "using": using,
                              "methodCalls": [[n, a, "c%d" % i] for i, (n, a) in enumerate(calls)]}))
        m = self.recv(timeout)
        return None if m is None else json.loads(m)

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


# ----- fixtures -------------------------------------------------------------------------------------------------
class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.dirobj = oidc_directory()
        except requests.RequestException as e:
            raise unittest.SkipTest("registry admin API not reachable with the recovery admin in normal mode: %s" % e)
        cls.orig = {k: cls.dirobj.get(k) for k in ("issuerUrl", "claimTenant", "claimUsername", "usernameDomain")}
        cls.dir_id = cls.dirobj["id"]
        kc_create_user(USER, BOUND_VALUE)
        cls.plain_id = ensure_domain(PLAIN_DOMAIN, None)
        cls.bound_id = ensure_domain(BOUND_DOMAIN, BOUND_VALUE)
        cls.other_id = ensure_domain(OTHER_DOMAIN, OTHER_VALUE)

    def set_dir(self, **props):
        r = reg("x:Directory/set", {"update": {self.dir_id: props}})
        self.assertIn(self.dir_id, r.get("updated", {}), r)

    def standalone_mode(self, username_domain=PLAIN_DOMAIN, claim_username="sub"):
        """Switch the live directory to upstream-style standalone mode (no claimTenant) and reload."""
        self.set_dir(claimTenant=None, claimUsername=claim_username, usernameDomain=username_domain)
        reload_settings()

    def bound_mode(self, restart_ce=False):
        self.set_dir(claimTenant="tid")
        restart() if restart_ce else reload_settings()

    def tearDown(self):
        try:
            self.set_dir(issuerUrl=self.orig["issuerUrl"], claimTenant=self.orig["claimTenant"],
                         claimUsername=self.orig["claimUsername"], usernameDomain=self.orig["usernameDomain"])
            reg("x:Domain/set", {"update": {self.bound_id: {"enable": True}, self.other_id: {"enable": True}}})
            restart()
        except Exception as e:  # keep the suite usable; the next test's setup will fail loudly if this matters
            print("tearDown restore failed:", e)


class TenantSecurity(Base):
    def test_t1_issuer_isolation(self):
        """Bound mode: erin provisioned via issuer X; directory repointed to issuer Y; a Y token with the same
        sub and tid gets 401 and no account is created."""
        self.bound_mode()
        tx = token(USER)
        self.assertTrue(is_allowed(tx), "bound-mode login for erin failed")
        sub = lib.payload(tx)["sub"]
        before = accounts()
        kc_create_realm_y(sub)
        ty = token_y()
        self.assertEqual(lib.payload(ty)["sub"], sub)
        self.set_dir(issuerUrl=ISSUER_Y)
        restart()
        r = sess_resp(ty)
        self.assertEqual(r.status_code, 401, "same sub+tid via a different issuer was accepted (%s)" % r.status_code)
        self.assertEqual(accounts(), before, "an account was created or changed")
        self.assertFalse(is_allowed(tx), "issuer X token still accepted after the directory moved to Y")

    def test_t2_tenant_binding_immutable(self):
        """x:Domain/set: change/removal of an existing binding rejected; initial binding on a domain with
        accounts rejected; creating a domain with a binding works."""
        self.bound_mode()
        self.assertTrue(is_allowed(token(USER)))      # ensures the bound domain has an account
        _, r = reg("x:Domain/set", {"update": {self.bound_id: {"tenantBinding": "999"}}}, raw=True)
        self.assertIn(self.bound_id, r.get("notUpdated", {}), "binding change accepted: %s" % r)
        _, r = reg("x:Domain/set", {"update": {self.bound_id: {"tenantBinding": None}}}, raw=True)
        self.assertIn(self.bound_id, r.get("notUpdated", {}), "binding removal accepted: %s" % r)
        # initial binding on an unbound domain that already has an account must be rejected
        r = reg("x:Account/set", {"create": {"u": {"@type": "User", "name": "occupant" + uid()[3:9],
                                                    "domainId": self.plain_id}}})
        self.assertIn("u", r.get("created", {}), "setup: cannot create an account in the unbound domain: %s" % r)
        _, r = reg("x:Domain/set", {"update": {self.plain_id: {"tenantBinding": "7001"}}}, raw=True)
        self.assertIn(self.plain_id, r.get("notUpdated", {}), "initial binding on a domain with accounts accepted: %s" % r)
        name, value = "created-%s.example" % uid()[3:11], "8%d" % int(time.time())
        _, r = reg("x:Domain/set", {"create": {"n": {
            "name": name, "enable": True, "tenantBinding": value,
            "certificateManagement": {"@type": "Manual"}, "dkimManagement": {"@type": "Manual"},
            "dnsManagement": {"@type": "Manual"}}}}, raw=True)
        self.assertIn("n", r.get("created", {}), r)
        self.assertEqual(domain_by_name(name)["tenantBinding"], value)

    def test_t3_unsetting_claim_tenant_does_not_expose_bound_accounts(self):
        """FINDING-CANDIDATE (not weakened): accounts created in bound mode; claimTenant is unset; the directory
        is pointed so a standalone resolution (claimUsername=sub, usernameDomain=<bound domain>) targets the bound
        account. The same user's login must NOT reach it. The test prints what actually happens."""
        self.bound_mode()
        te = token(USER)
        self.assertTrue(is_allowed(te))
        bound_acct = account_id(te)
        self.set_dir(claimTenant=None, usernameDomain=BOUND_DOMAIN)
        reload_settings()
        te2 = token(USER)
        r = sess_resp(te2)
        outcome = "HTTP %d" % r.status_code
        reached = False
        if r.status_code == 200:
            reached = r.json()["primaryAccounts"].get(lib.CAL) == bound_acct or bound_acct in r.json()["accounts"]
            outcome += ", session reaches bound account: %s" % reached
        print("\nT3 standalone login after unsetting claimTenant ->", outcome)
        self.assertFalse(reached, "standalone login reached a tenant-bound account (%s)" % outcome)
        # email resolution path
        self.set_dir(claimUsername="email", usernameDomain=None)
        reload_settings()
        r = sess_resp(token(USER))
        reached = r.status_code == 200 and bound_acct in r.json()["accounts"]
        print("T3 claimUsername=email ->", r.status_code, "reaches bound account:", reached)
        self.assertFalse(reached, "email-resolved login reached a tenant-bound account")

    def test_t4_standalone_login_unchanged(self):
        """Standalone mode (claimTenant unset): a plain OIDC login works as upstream, account <sub>@<usernameDomain>."""
        self.standalone_mode()
        ta = token("alice")
        s = session(ta)
        self.assertEqual(s["username"], lib.payload(ta)["sub"] + "@" + PLAIN_DOMAIN)
        new_calendar(ta, account_id(ta))

    def test_t5_opaque_token_path(self):
        """Opaque tokens (userinfo/introspection mode) with a missing or wrong binding get 401."""
        self.skipTest("Keycloak 26.8 start-dev issues only JWT access tokens for the ce-test client; no opaque "
                      "bearer can be minted without new infrastructure, so introspection/userinfo binding "
                      "cannot be exercised end to end. Covered by code review (lookup.rs routing of non-JWT bearers).")

    def test_t6_cross_tenant_group_calendar(self):
        """A group in tenant 505 whose member (erin) sees its calendar via CalDAV principal-match and
        calendar-query; after the group moves to another tenant's domain the same credentials see nothing."""
        self.bound_mode()
        te = token(USER)
        self.assertTrue(is_allowed(te))
        gname = "grp" + uid()[3:9]
        r = reg("x:Account/set", {"create": {"g": {"@type": "Group", "name": gname, "domainId": self.bound_id}}})
        if "g" not in r.get("created", {}):
            self.skipTest("cannot create a group account through x:Account/set: %s" % r)
        gid = r["created"]["g"]["id"]
        sess = session(te)
        my_id = next((k for k, v in sess["accounts"].items() if v.get("isPersonal")), None)
        u = reg("x:Account/set", {"update": {my_id: {"memberGroupIds": {gid: True}}}})
        if my_id not in u.get("updated", {}):
            self.skipTest("cannot add erin to the group: %s" % u)
        reload_settings()
        te = token(USER)
        gacct = next((k for k, v in session(te)["accounts"].items() if gname in v.get("name", "")), None)
        if not gacct:
            self.skipTest("group account is not visible in erin's JMAP session; cannot create a group calendar")
        cal = new_calendar(te, gacct, "groupcal")
        set_events(te, gacct, create={"e": event(uid(), "group meeting", "2027-03-01T10:00:00", cal)})
        user = quote(session(te)["username"])
        pm = ('<?xml version="1.0"?><d:principal-match xmlns:d="DAV:"><d:self/><d:prop><d:displayname/></d:prop>'
              '</d:principal-match>')
        cq = ('<?xml version="1.0"?><c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:"><d:prop>'
              '<d:getetag/></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"/>'
              '</c:comp-filter></c:filter></c:calendar-query>')

        def view(tok, group_user):
            a = dav(tok, "REPORT", "/dav/cal/", headers={"Depth": "1", "Content-Type": "application/xml"}, data=pm)
            try:
                path = lib.dav_calendar_path(tok, "groupcal", user=group_user)
            except AssertionError:
                return a, None   # the group's calendar is not even listed
            b = dav(tok, "REPORT", path, headers={"Depth": "1", "Content-Type": "application/xml"}, data=cq)
            return a, b
        a, b = view(te, gname + "@" + BOUND_DOMAIN)
        self.assertIsNotNone(b, "group calendar not listed for the member (control)")
        self.assertIn(gname, a.text, "member does not see the group calendar via principal-match (control): %d" % a.status_code)
        self.assertIn("<D:response>", b.text, "member does not see the group event via calendar-query (control): %d" % b.status_code)
        r = reg("x:Account/set", {"update": {gid: {"domainId": self.other_id}}}, raw=True)[1]
        if gid not in r.get("updated", {}):
            self.skipTest("the server refuses to move a group to another domain: %s" % r)
        reload_settings()
        te = token(USER)
        a, b = view(te, gname + "@" + OTHER_DOMAIN)
        old = view(te, gname + "@" + BOUND_DOMAIN)[1]
        print("\nT6 after move: principal-match %d, calendar-query new path %s, old path %s" % (
            a.status_code, "not listed" if b is None else b.status_code, "not listed" if old is None else old.status_code))
        self.assertNotIn(gname, a.text, "principal-match still shows the moved group's calendar")
        for resp in (b, old):
            self.assertTrue(resp is None or "<D:response>" not in resp.text, "calendar-query still returns the moved group's events")

    def test_t7_open_websocket_and_eventsource_after_claim_tenant_enabled(self):
        """A WebSocket (and EventSource) opened in standalone mode (claimTenant unset) by a user whose account is in an
        unbound domain (erin, tid 303; standalone domain standalone.example): after enable + reload, the next request on the socket is denied or the socket is
        closed; the stream is closed."""
        self.standalone_mode()      # claimTenant unset: erin (tid 303, which has no bound domain) logs in as upstream
        ta = token("erin")
        acct = account_id(ta)
        ws = WS(ta)
        if ws.status != 101:
            self.skipTest("websocket upgrade not available (HTTP %s)" % ws.status)
        first = ws.request([("CalendarEvent/get", {"accountId": acct, "ids": []})], lib.CAL_USING)
        self.assertIsNotNone(first)
        self.assertEqual(first["methodResponses"][0][0], "CalendarEvent/get", first)
        es = requests.get(CE + "/jmap/eventsource/?types=*&closeafter=no&ping=1", stream=True, timeout=30,
                          headers={"Authorization": "Bearer " + ta, "Accept": "text/event-stream"})
        self.assertEqual(es.status_code, 200)
        lines = es.iter_lines()
        self.assertEqual(len([1 for _ in zip(range(2), lines)]), 2, "no event-stream pings (control)")
        self.bound_mode()
        r = ws.request([("CalendarEvent/get", {"accountId": acct, "ids": []})], lib.CAL_USING)
        ok = r is None or r.get("@type") == "RequestError" or r["methodResponses"][0][0] == "error"
        print("\nT7 websocket after enable+reload ->", "closed" if r is None else json.dumps(r)[:200])
        self.assertTrue(ok, "open websocket kept working after claimTenant was enabled: %s" % (r,))
        ws.close()
        got = 0
        try:
            for _ in zip(range(6), lines):   # ping=1: a live stream yields data every second
                got += 1
        except (requests.RequestException, ValueError):
            pass
        closed = got < 6
        print("T7 eventsource closed after enable+reload:", closed)
        self.assertTrue(closed, "open EventSource stream kept delivering after claimTenant was enabled")

    def test_t8_durable_push_after_domain_disable(self):
        """Durable PushSubscription webhook (RFC 8620 7.2 verification) for erin; after the domain is disabled,
        an event change in erin's account must not reach the receiver."""
        self.bound_mode()
        te = token(USER)
        acct = account_id(te)
        erin_name = session(te)["username"]
        hook = Receiver()
        try:
            core = ["urn:ietf:params:jmap:core"]
            r = call1(te, "PushSubscription/set", {"create": {"p": {
                "deviceClientId": "dev-" + uid()[3:9], "url": "http://127.0.0.1:%d/push" % lib.HOOK_PORT,
                "types": None}}}, using=core)
            if "p" not in r.get("created", {}):
                self.skipTest("PushSubscription create refused: %s" % r)
            pid = r["created"]["p"]["id"]
            self.assertTrue(hook.wait(1, 30), "no PushVerification POST received")
            code = hook.bodies()[0]["verificationCode"]
            r = call1(te, "PushSubscription/set", {"update": {pid: {"verificationCode": code}}}, using=core)
            self.assertIn(pid, r.get("updated", {}), r)
            cal = new_calendar(te, acct)
            n0 = len(hook.posts)
            set_events(te, acct, create={"e": event(uid(), "before disable", "2027-03-01T10:00:00", cal)})
            if not lib.wait_for(lambda: len(hook.posts) > n0, 30):
                self.skipTest("control failed: no StateChange delivered while the domain was enabled")
            reg("x:Domain/set", {"update": {self.bound_id: {"enable": False}}})
            reload_settings()
            time.sleep(2)
            n1 = len(hook.posts)
            # The change must come from someone other than erin (whose token is now dead): the recovery admin.
            rr = requests.put(CE + "/dav/cal/%s/default/%s.ics" % (quote(erin_name), uid()), auth=_auth(),
                              headers={"Content-Type": "text/calendar"}, data=lib.ics(uid(), "after disable"),
                              timeout=30)
            if rr.status_code not in (200, 201, 204):
                self.skipTest("cannot change erin's calendar after the disable (admin CalDAV PUT -> %s); the "
                              "post-disable delivery check was not exercised" % rr.status_code)
            time.sleep(8)
            self.assertEqual(len(hook.posts), n1, "durable push delivered after the domain was disabled: %r" %
                             [b[1][:200] for b in hook.posts[n1:]])
        finally:
            hook.close()


if __name__ == "__main__":
    unittest.main()
