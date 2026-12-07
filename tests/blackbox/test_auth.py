"""Authentication and tenant isolation (contract sections 2, 3, 4)."""
import base64
import json
import time
import unittest
from datetime import datetime, timedelta, timezone

import requests

from lib import (CAL, CE, call1, event, get, jmap, kc_admin, new_calendar, ok, payload,
                 session, set_events, token, uid, account_id)

RW = {"mayReadFreeBusy": True, "mayReadItems": True}
WRITE = {**RW, "mayWriteAll": True, "mayWriteOwn": True, "mayUpdatePrivate": True, "mayRSVP": True}


def b64(d):
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


def utc(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S")


class Auth(unittest.TestCase):
    def test_01_alice_opens_jmap_session(self):
        """Sections 2, 3: a valid alice token opens the JMAP session and exposes a calendars account."""
        s = session(token("alice"))
        self.assertIn(CAL, s["capabilities"])
        self.assertIn(CAL, s["primaryAccounts"])

    def test_02_rejected_tokens_get_401(self):
        """Sections 2, 3, 11: wrong audience, tampered exp (fails on signature), tampered signature,
        missing tid and unknown tenant are all rejected with 401."""
        good = token("alice")
        h, p, s = good.split(".")
        claims = payload(good)
        expired = ".".join([h, b64({**claims, "exp": int(time.time()) - 3600}), s])
        bad_sig = ".".join([h, p, ("A" if s[0] != "A" else "B") + s[1:]])
        self.assertEqual(get("/.well-known/jmap", good).status_code, 200)  # server is up and accepts alice
        for name, tok in [("wrong audience", token("alice", "wrong-aud")), ("expired/tampered exp", expired),
                          ("tampered signature", bad_sig), ("missing tid", token("dave")),
                          ("unknown tenant", token("erin"))]:
            with self.subTest(name):
                self.assertEqual(get("/.well-known/jmap", tok).status_code, 401)
                self.assertEqual(jmap(tok, [("Calendar/get", {"accountId": "x"})], raw=True).status_code, 401)

    def test_03_no_calendar_scope_cannot_use_calendar_methods(self):
        """Sections 2, 4: a token without the calendars scope gets no calendar method response."""
        acct = account_id(token("alice"))
        r = jmap(token("alice", "no-cal-scope"), [("Calendar/get", {"accountId": acct, "ids": None})], raw=True)
        answered = r.status_code == 200 and r.json()["methodResponses"][0][0] == "Calendar/get"
        self.assertFalse(answered, r.text[:300])

    def test_04_same_sub_same_account_after_email_change(self):
        """Section 2: the account is keyed by sub; changing the email in Keycloak keeps the CE account."""
        before = session(token("alice"))
        user = kc_admin("GET", "/users", params={"username": "alice", "exact": "true"}).json()[0]
        try:
            user["email"] = "alice.renamed@example.test"
            self.assertEqual(kc_admin("PUT", "/users/" + user["id"], json=user).status_code, 204)
            tok = token("alice")
            self.assertEqual(payload(tok)["email"], "alice.renamed@example.test")
            after = session(tok)
            self.assertEqual(after["primaryAccounts"][CAL], before["primaryAccounts"][CAL])
            self.assertEqual(after["username"], before["username"])
        finally:
            user["email"] = "alice@example.test"
            kc_admin("PUT", "/users/" + user["id"], json=user)

    def test_05_share_enforces_read_and_write(self):
        """Section 4: no access without a share; Read share allows read only; Write share allows write."""
        tb, ta = token("bob"), token("alice")
        acct_b, acct_a = account_id(tb), account_id(ta)
        cal = new_calendar(tb, acct_b)
        theirs = uid()
        self.assertIn("e", set_events(tb, acct_b, create={"e": event(theirs, "bob", "2027-03-01T10:00:00", cal)})["created"])

        def can_read():
            r = ok(ta, "CalendarEvent/query", {"accountId": acct_b, "filter": {"inCalendars": [cal]}})
            return bool(r and r["ids"])

        def can_write():
            r = ok(ta, "CalendarEvent/set", {"accountId": acct_b, "create": {"w": event(
                uid(), "alice-in-bob", "2027-03-02T10:00:00", cal)}})
            return bool(r and "w" in r.get("created", {}))

        def share(rights):
            r = call1(tb, "Calendar/set", {"accountId": acct_b, "update": {cal: {"shareWith": {acct_a: rights}}}})
            self.assertIn(cal, r.get("updated", {}), r)

        self.assertFalse(can_read(), "alice reads bob's calendar without a share")
        self.assertFalse(can_write(), "alice writes bob's calendar without a share")
        share(RW)
        self.assertTrue(can_read(), "alice cannot read after a Read share")
        self.assertFalse(can_write(), "alice writes with only a Read share")
        share(WRITE)
        self.assertTrue(can_write(), "alice cannot write after a Write share")

    def test_06_other_tenant_is_invisible(self):
        """Section 3: carol (tenant 202) cannot see alice (tenant 101) via Principal/*, CalDAV, or shares."""
        ta, tc = token("alice"), token("carol")
        acct_a, acct_c = account_id(ta), account_id(tc)
        cal = new_calendar(ta, acct_a)
        day = datetime(2027, 3, 3, 9, tzinfo=timezone.utc)
        set_events(ta, acct_a, create={"e": event(uid(), "busy", utc(day), cal, tz="UTC")})

        r = ok(tc, "Principal/get", {"accountId": acct_c, "ids": [acct_a]})
        self.assertFalse(r and r.get("list"), "Principal/get returned alice")
        r = ok(tc, "Principal/query", {"accountId": acct_c})
        self.assertNotIn(acct_a, (r or {}).get("ids", []), "Principal/query returned alice")
        r = ok(tc, "Principal/getAvailability", {"accountId": acct_c, "id": acct_a, "utcStart": utc(day) + "Z",
                                                  "utcEnd": utc(day + timedelta(hours=2)) + "Z"})
        self.assertFalse(r and r.get("list"), "getAvailability returned alice's busy time")

        pf = requests.request("PROPFIND", CE + "/dav/pal/", timeout=60, headers={
            "Authorization": "Bearer " + tc, "Depth": "1", "Content-Type": "application/xml"},
            data='<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:displayname/></d:prop></d:propfind>')
        sub, alice_name = payload(ta)["sub"], session(ta)["username"]
        self.assertNotIn(sub, pf.text)
        self.assertNotIn(alice_name, pf.text)

        r = call1(ta, "Calendar/set", {"accountId": acct_a, "update": {cal: {"shareWith": {acct_c: RW}}}})
        self.assertIn(cal, r.get("notUpdated", {}), "sharing with another tenant was accepted: %s" % r)
        self.assertEqual(r["notUpdated"][cal]["type"], "invalidProperties")


if __name__ == "__main__":
    unittest.main()
