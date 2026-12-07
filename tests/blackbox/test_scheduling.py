"""Local iTIP delivery and tenant isolation (S1 native local delivery, S1b matching tenant bindings).

Rule under test: iTIP between two local accounts is delivered directly into the attendee's RFC 6638 schedule inbox
(no mail). If either domain is tenant-bound, both must be bound with equal bindings; unbound <-> unbound is upstream
behaviour. Scheduling is driven two ways: JMAP CalendarEvent/set (JSCalendar-bis `organizerCalendarAddress` and
participant `calendarAddress`, sendSchedulingMessages=true) and a CalDAV PUT with ORGANIZER/ATTENDEE.
Delivery is observed in the attendee's schedule inbox (resource count) and calendar (uid visible). Attendees that
cannot log in (admin-created accounts in unbound domains) are observed with the recovery-admin basic credentials.
Uses the helpers and the bound baseline of test_tenant_security (tenant-a=101, tenant-b=202)."""
import re
import time
import unittest
from urllib.parse import quote

import requests

import lib
from lib import CE, CORE, account_id, call1, event, jmap, new_calendar, session, token, uid
from test_tenant_security import Base, _auth, ensure_domain, reg, reload_settings

XML = {"Content-Type": "application/xml"}
WAIT = 20          # seconds to wait for a delivery that is expected
QUIET = 12         # seconds to wait before declaring that nothing arrived
UNBOUND_A, UNBOUND_B = "standalone.example", "standalone-two.example"


def req(method, path, tok=None, basic=None, **kw):
    """DAV request: bearer token when given, else the account's own basic credentials, else the recovery admin."""
    h = dict(kw.pop("headers", {}))
    auth = None
    if tok:
        h["Authorization"] = "Bearer " + tok
    else:
        auth = basic or _auth()
    return requests.request(method, CE + path, headers=h, auth=auth, timeout=60, allow_redirects=False, **kw)


class Party:
    """A scheduling participant: address (account name) and how to look at its inbox and calendar."""

    def __init__(self, name, tok=None, basic=None):
        self.name, self.tok, self.basic = name, tok, basic
        self.acct = account_id(tok) if tok else None

    @property
    def inbox(self):
        return "/dav/itip/%s/inbox/" % quote(self.name)

    def readable(self):
        """True only if the observer can read the inbox: 207 and the collection's own response is returned."""
        r = req("PROPFIND", self.inbox, self.tok, self.basic, headers={**XML, "Depth": "0"},
                data='<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:getetag/></d:prop></d:propfind>')
        return r.status_code == 207 and "<D:response>" in r.text, "PROPFIND %s -> HTTP %d" % (self.inbox, r.status_code)

    def inbox_count(self):
        r = req("PROPFIND", self.inbox, self.tok, self.basic, headers={**XML, "Depth": "1"},
                data='<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:getetag/></d:prop></d:propfind>')
        return r.text.count("<D:response>") - 1 if r.status_code == 207 else 0    # minus the collection itself

    def calendar_has(self, u):
        """uid visible in a CalDAV calendar of this party (default calendar, depth 1 REPORT by uid)."""
        r = req("REPORT", "/dav/cal/%s/default/" % quote(self.name), self.tok, self.basic, headers={**XML, "Depth": "1"}, data=(
            '<?xml version="1.0"?><c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
            '<d:prop><d:getetag/></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT">'
            '<c:prop-filter name="UID"><c:text-match>%s</c:text-match></c:prop-filter></c:comp-filter>'
            '</c:comp-filter></c:filter></c:calendar-query>' % u))
        return r.status_code == 207 and "<D:response>" in r.text

    def snapshot(self):
        return self.inbox_count()

    def delivered(self, before, u):
        return self.inbox_count() > before or self.calendar_has(u)


def basic_jmap(basic, calls):
    """JMAP request authenticated with the account's own basic credentials; returns the method responses."""
    r = requests.post(CE + "/jmap", auth=basic, timeout=60, json={
        "using": lib.CAL_USING, "methodCalls": [[n, a, "c%d" % i] for i, (n, a) in enumerate(calls)]})
    r.raise_for_status()
    return r.json()["methodResponses"]


def basic_account_id(basic):
    r = requests.get(CE + "/.well-known/jmap", auth=basic, timeout=30, allow_redirects=False)
    if r.status_code in (301, 302, 307, 308):
        r = requests.get(r.headers["Location"], auth=basic, timeout=30)
    r.raise_for_status()
    return r.json()["primaryAccounts"][lib.CAL]


def ics(u, org, att):
    return ("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//bb//EN\r\nBEGIN:VEVENT\r\nUID:%s\r\nDTSTAMP:20261201T000000Z\r\n"
            "DTSTART:20270701T100000Z\r\nDURATION:PT1H\r\nSUMMARY:sched\r\nORGANIZER:mailto:%s\r\n"
            "ATTENDEE;PARTSTAT=ACCEPTED:mailto:%s\r\nATTENDEE;RSVP=TRUE;PARTSTAT=NEEDS-ACTION:mailto:%s\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n" % (u, org, org, att))


class Scheduling(Base):
    # ----- drivers: each returns the uid used; the organizer's own event must be created normally ------------
    def via_jmap(self, org_tok, org_name, att_name, basic=None):
        if basic:
            acct = basic_account_id(basic)
            name, r, _ = basic_jmap(basic, [("Calendar/set", {"accountId": acct, "create": {"k": {"name": uid()}}})])[0]
            cal = r["created"]["k"]["id"]
        else:
            acct = account_id(org_tok)
            cal = new_calendar(org_tok, acct)
        u = uid()
        e = event(u, "sched", "2027-07-01T10:00:00", cal, tz="UTC")
        e["organizerCalendarAddress"] = "mailto:" + org_name
        e["participants"] = {
            "o": {"@type": "Participant", "name": "org", "calendarAddress": "mailto:" + org_name,
                  "roles": {"owner": True, "attendee": True}, "participationStatus": "accepted"},
            "a": {"@type": "Participant", "name": "att", "calendarAddress": "mailto:" + att_name,
                  "roles": {"attendee": True}, "participationStatus": "needs-action", "expectReply": True}}
        args = {"accountId": acct, "sendSchedulingMessages": True, "create": {"c": e}}
        if basic:
            name, r, _ = basic_jmap(basic, [("CalendarEvent/set", args)])[0]
            self.assertEqual(name, "CalendarEvent/set", r)
        else:
            r = call1(org_tok, "CalendarEvent/set", args)
        self.assertIn("c", r.get("created", {}), "organizer's own event was not created: %s" % r)
        return u

    def via_caldav(self, org_tok, org_name, att_name, basic=None):
        u = uid()
        r = req("PUT", "/dav/cal/%s/default/%s.ics" % (quote(org_name), u), org_tok, basic,
                headers={"Content-Type": "text/calendar"}, data=ics(u, org_name, att_name))
        self.assertIn(r.status_code, (200, 201, 204), "organizer's own event was not created: %s" % r.text[:200])
        return u

    DRIVERS = (("JMAP", "via_jmap"), ("CalDAV", "via_caldav"))

    def expect(self, org_tok, org_name, att, delivered, org_basic=None):
        ok, why = att.readable()
        if not ok:   # a non-delivery check on an unreadable inbox would pass vacuously
            self.skipTest("observer cannot read %s's schedule inbox (%s); non-delivery would be unprovable" % (
                att.name, why))
        for label, drv in self.DRIVERS:
            with self.subTest(driver=label):
                before = att.snapshot()
                u = getattr(self, drv)(org_tok, org_name, att.name, basic=org_basic)
                if delivered:
                    ok = lib.wait_for(lambda: att.delivered(before, u), WAIT, 1.0)
                    print("\n[%s] delivered: inbox grew=%s, calendar=%s" % (
                        label, att.inbox_count() > before, att.calendar_has(u)))
                    self.assertTrue(ok, "%s: no iTIP delivery to %s" % (label, att.name))
                else:
                    time.sleep(QUIET)
                    self.assertEqual(att.inbox_count(), before, "%s: an iTIP message reached %s" % (label, att.name))
                    self.assertFalse(att.calendar_has(u), "%s: the event reached %s's calendar" % (label, att.name))

    def party(self, user):
        tok = token(user)
        return tok, Party(session(tok)["username"], tok)

    # ----- tests -------------------------------------------------------------------------------------------
    def test_s1_same_tenant_delivers(self):
        """tenant-a -> tenant-a (alice -> bob): delivery arrives (inbox and/or calendar), via JMAP and CalDAV."""
        ta, alice = self.party("alice")
        _, bob = self.party("bob")
        self.expect(ta, alice.name, bob, delivered=True)

    def test_s2_cross_tenant_never_delivers(self):
        """tenant-a -> tenant-b (alice -> carol): nothing arrives via JMAP or CalDAV; the organizer's event is
        created normally (asserted by the drivers)."""
        ta, alice = self.party("alice")
        _, carol = self.party("carol")
        self.expect(ta, alice.name, carol, delivered=False)

    def test_s3_bound_to_unbound_never_delivers(self):
        """tenant-a (bound) -> an account in an unbound domain: nothing arrives. The recipient is created through
        the registry with a password and observed with its own basic credentials (admin credentials as a fallback).
        Every non-delivery check first proves the observer can read the inbox, else it SKIPs."""
        ta, alice = self.party("alice")
        name = "unbound" + uid()[3:9]
        pw = "Pw-" + uid()[3:15]
        r = reg("x:Account/set", {"create": {"u": {"@type": "User", "name": name, "domainId": self.plain_id,
                                                    "credentials": [{"@type": "Password", "secret": pw}]}}})
        creds = "u" in r.get("created", {})
        if not creds:   # fall back to an account without a password, observed with the admin credentials
            r = reg("x:Account/set", {"create": {"u": {"@type": "User", "name": name, "domainId": self.plain_id}}})
        self.assertIn("u", r.get("created", {}), "setup: cannot create the unbound-domain account: %s" % r)
        full = "%s@%s" % (name, UNBOUND_A)
        target = Party(full, basic=(full, pw) if creds else None)
        self.expect(ta, alice.name, target, delivered=False)

    def test_s3b_unbound_to_bound_never_delivers(self):
        """Reverse of s3: an unbound-domain organizer invites a bound tenant-a attendee (bob): nothing arrives via
        JMAP or CalDAV. Accounts in an external (OIDC) directory cannot hold passwords, so the organizer is alice
        logged in through standalone mode (account <sub>@standalone.example, unbound); bob's tenant-a account is
        created first in bound mode and observed with the admin credentials. The observer must prove it can read
        bob's schedule inbox, else SKIP."""
        _, bob = self.party("bob")                        # bound-mode login: bob@tenant-a account exists
        bob = Party(bob.name)                             # observed with admin credentials from here on
        self.standalone_mode(username_domain=UNBOUND_A)
        ta = token("alice")
        alice_name = session(ta)["username"]
        self.assertTrue(alice_name.endswith("@" + UNBOUND_A), alice_name)
        self.expect(ta, alice_name, bob, delivered=False)

    def test_s4_unbound_to_unbound_delivers(self):
        """Two accounts in two unbound domains (standalone mode, upstream behaviour): delivery arrives. The
        recipient is observed with admin credentials. SKIPs if standalone logins cannot be provisioned."""
        ensure_domain(UNBOUND_B, None)
        self.standalone_mode(username_domain=UNBOUND_B)
        tb = token("bob")
        try:
            bob = Party(session(tb)["username"])
        except AssertionError as e:
            self.skipTest("cannot provision a standalone account in %s: %s" % (UNBOUND_B, e))
        self.assertTrue(bob.name.endswith("@" + UNBOUND_B), bob.name)
        self.standalone_mode(username_domain=UNBOUND_A)
        ta = token("alice")
        alice_name = session(ta)["username"]
        self.assertTrue(alice_name.endswith("@" + UNBOUND_A), alice_name)
        self.expect(ta, alice_name, bob, delivered=True)

    def test_s5_no_mail_is_stored(self):
        """After a same-tenant delivery the attendee has no Email objects: Email/* is unavailable on the
        calendar-only build (error response) or returns zero ids."""
        ta, alice = self.party("alice")
        tb, bob = self.party("bob")
        before = bob.snapshot()
        u = self.via_jmap(ta, alice.name, bob.name)
        self.assertTrue(lib.wait_for(lambda: bob.delivered(before, u), WAIT, 1.0), "control: no delivery")
        r = jmap(tb, [("Email/query", {"accountId": bob.acct})], using=[CORE, "urn:ietf:params:jmap:mail"], raw=True)
        if r.status_code != 200:
            print("\nEmail/query rejected: HTTP", r.status_code, "(Email not available)")
            return
        name, res, _ = r.json()["methodResponses"][0]
        print("\nEmail/query ->", name, str(res)[:160])
        self.assertTrue(name == "error" or res.get("ids") == [], "attendee has Email objects: %s" % (res,))

    def test_s6_external_attendee_queues_nothing(self):
        """An EXTERNAL attendee (no local account) must not produce any outbound message: there is no SMTP, so the
        registry outbound queue (x:QueuedMessage) must stay empty after JMAP and CalDAV scheduling. The organizer's
        event is created normally. SKIPs if the queue object is not exposed (then nothing is observable)."""
        ta, alice = self.party("alice")
        name, res = reg("x:QueuedMessage/query", {}, raw=True)
        if name != "x:QueuedMessage/query":
            self.skipTest("outbound queue not observable: x:QueuedMessage/query -> %s %s" % (name, str(res)[:120]))
        before = sorted(res.get("ids", []))
        external = "someone@external-example.org"
        for label, drv in self.DRIVERS:
            with self.subTest(driver=label):
                getattr(self, drv)(ta, alice.name, external)
        time.sleep(QUIET)
        name, res = reg("x:QueuedMessage/query", {}, raw=True)
        self.assertEqual((name, sorted(res.get("ids", []))), ("x:QueuedMessage/query", before),
                         "scheduling an external attendee queued outbound mail")


if __name__ == "__main__":
    unittest.main()
