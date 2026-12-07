"""Atomic Replace unit: CalendarEvent/set with `epchronos:allOrNothing` (+ ifInState + capability
urn:epchronos:jmap:set-unit). Specs: orchestration/ce/tasks/AN1.md, AN1b.md, AN1c.md and
decisions/2026-12-07-Replace-semantics.md. Needs a CE build that contains a1 and allOrNothing."""
import time
import unittest
from datetime import datetime, timedelta, timezone

import lib
from lib import (CAL_USING, Receiver, account_id, call1, dav, event, jmap, new_calendar, session, set_events,
                 token, uid)

UNIT = "urn:epchronos:jmap:set-unit"
AON = "epchronos:allOrNothing"
NOT_APPLIED = "epchronos:notApplied"
WEEKLY = {"@type": "RecurrenceRule", "frequency": "weekly", "count": 6}
# Series R: Wednesdays 10:00 Europe/Berlin from 2027-03-03 (03-03, 03-10, 03-17, 03-24, 03-31, 04-07).
OCC = ["2027-03-03T10:00:00", "2027-03-10T10:00:00", "2027-03-17T10:00:00", "2027-03-24T10:00:00",
       "2027-03-31T10:00:00", "2027-04-07T10:00:00"]


def state(tok, acct):
    return call1(tok, "CalendarEvent/get", {"accountId": acct, "ids": [], "properties": ["id"]})["state"]


def eid(tok, acct, u):
    ids = call1(tok, "CalendarEvent/query", {"accountId": acct, "filter": {"uid": u}})["ids"]
    return ids[0] if ids else None


def get_event(tok, acct, event_id, props):
    lst = call1(tok, "CalendarEvent/get", {"accountId": acct, "ids": [event_id], "properties": props})["list"]
    return lst[0] if lst else None


def unit_set(tok, acct, args, using=None, calls_before=()):
    """CalendarEvent/set as the last call; returns (method name, arguments) of that call's response."""
    calls = list(calls_before) + [("CalendarEvent/set", {"accountId": acct, **args})]
    r = jmap(tok, calls, using=using or CAL_USING + [UNIT])
    name, res, _ = r[-1]
    return name, res


class Fixture:
    """Calendar with: series R (weekly x6, override on 03-24 with a new title, 03-17 already excluded),
    a plain event D, an unrelated plain event U, and a second series Q that must never be touched."""

    def __init__(self):
        self.tok = token("alice")
        self.acct = account_id(self.tok)
        self.cal = new_calendar(self.tok, self.acct)
        self.u = {n: uid() for n in ("R", "D", "U", "Q", "C")}
        t, a = self.tok, self.acct
        r = event(self.u["R"], "series", OCC[0], self.cal, recurrenceRule=WEEKLY, recurrenceOverrides={
            OCC[2]: {"excluded": True}, OCC[3]: {"title": "moved lesson"}})
        q = event(self.u["Q"], "other series", OCC[0], self.cal, recurrenceRule=WEEKLY)
        made = set_events(t, a, create={
            "R": r, "Q": q,
            "D": event(self.u["D"], "plain D", "2027-03-10T10:00:00", self.cal),
            "U": event(self.u["U"], "plain U", "2027-03-11T10:00:00", self.cal)})
        assert sorted(made["created"]) == ["D", "Q", "R", "U"], made
        self.id = {k: v["id"] for k, v in made["created"].items()}

    def candidate(self, **extra):
        return event(self.u["C"], "candidate", "2027-03-10T10:00:00", self.cal, **extra)

    def exclude(self, rid):
        return {self.id["R"]: {"recurrenceOverrides/%s" % rid: {"excluded": True}}}

    def snapshot(self):
        t, a = self.tok, self.acct
        return {"state": state(t, a),
                "R": get_event(t, a, self.id["R"], ["recurrenceRule", "recurrenceOverrides", "title"]),
                "Q": get_event(t, a, self.id["Q"], ["recurrenceRule", "recurrenceOverrides", "title"]),
                "D": get_event(t, a, self.id["D"], ["title", "start"]),
                "U": get_event(t, a, self.id["U"], ["title", "start"]),
                "C": eid(t, a, self.u["C"])}


class Replace(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()
        self.tok, self.acct = self.f.tok, self.f.acct

    def assert_unchanged(self, before):
        self.assertEqual(self.f.snapshot(), before)

    def test_r1_success_applies_all_three(self):
        """Create candidate + destroy plain event + exclude one occurrence, in one call: all take effect and
        newState is the state read back afterwards."""
        f = self.f
        s = state(self.tok, self.acct)
        name, res = unit_set(self.tok, self.acct, {
            "ifInState": s, AON: True,
            "create": {"c": f.candidate()}, "destroy": [f.id["D"]], "update": f.exclude(OCC[1])})
        self.assertEqual(name, "CalendarEvent/set", res)
        self.assertEqual(res["oldState"], s)
        self.assertIn("c", res["created"])
        self.assertEqual(res["destroyed"], [f.id["D"]])
        self.assertIn(f.id["R"], res["updated"])
        for k in ("notCreated", "notUpdated", "notDestroyed"):
            self.assertFalse(res.get(k), (k, res))
        self.assertEqual(res["newState"], state(self.tok, self.acct))
        self.assertNotEqual(res["newState"], s)
        self.assertIsNone(get_event(self.tok, self.acct, f.id["D"], ["title"]))
        self.assertIsNotNone(eid(self.tok, self.acct, f.u["C"]))
        self.assertTrue(get_event(self.tok, self.acct, f.id["R"], ["recurrenceOverrides"])
                        ["recurrenceOverrides"][OCC[1]]["excluded"])

    def test_r2_invalid_candidate_keeps_originals(self):
        """Invalid candidate + valid removals: the create keeps its own error, the removals get
        epchronos:notApplied, nothing changes, newState == oldState."""
        f = self.f
        before = f.snapshot()
        bad = f.candidate()
        bad["timeZone"] = "Nope/Zone"
        name, res = unit_set(self.tok, self.acct, {
            "ifInState": before["state"], AON: True,
            "create": {"c": bad}, "destroy": [f.id["D"]], "update": f.exclude(OCC[1])})
        self.assertEqual(name, "CalendarEvent/set", res)
        self.assertIn("c", res["notCreated"])
        self.assertNotEqual(res["notCreated"]["c"]["type"], NOT_APPLIED, "the failing create must keep its own error")
        self.assertEqual(res["notDestroyed"][f.id["D"]]["type"], NOT_APPLIED)
        self.assertEqual(res["notUpdated"][f.id["R"]]["type"], NOT_APPLIED)
        for k in ("created", "updated", "destroyed"):
            self.assertFalse(res.get(k), (k, res))
        self.assertEqual(res["newState"], res["oldState"])
        self.assert_unchanged(before)

    def test_r3_failing_removal_blocks_everything(self):
        """A removal that fails (nonexistent id) keeps its own error; the valid candidate and the valid removal
        get epchronos:notApplied; nothing commits."""
        f = self.f
        before = f.snapshot()
        ghost = "does-not-exist"
        name, res = unit_set(self.tok, self.acct, {
            "ifInState": before["state"], AON: True,
            "create": {"c": f.candidate()}, "destroy": [ghost, f.id["D"]], "update": f.exclude(OCC[1])})
        self.assertEqual(name, "CalendarEvent/set", res)
        self.assertIn(ghost, res["notDestroyed"])
        self.assertNotEqual(res["notDestroyed"][ghost]["type"], NOT_APPLIED)
        self.assertEqual(res["notDestroyed"][f.id["D"]]["type"], NOT_APPLIED)
        self.assertEqual(res["notCreated"]["c"]["type"], NOT_APPLIED)
        self.assertEqual(res["notUpdated"][f.id["R"]]["type"], NOT_APPLIED)
        for k in ("created", "updated", "destroyed"):
            self.assertFalse(res.get(k), (k, res))
        self.assertEqual(res["newState"], res["oldState"])
        self.assert_unchanged(before)

    def test_r4_exact_occurrence_exclusion(self):
        """Excluding one occurrence changes only that occurrence: series rule, the neighbouring occurrences,
        the unrelated override (03-24), the earlier exclusion (03-17) and the other series stay as they were."""
        f = self.f
        before = f.snapshot()
        name, res = unit_set(self.tok, self.acct, {
            "ifInState": before["state"], AON: True, "create": {"c": f.candidate()}, "update": f.exclude(OCC[1])})
        self.assertEqual(name, "CalendarEvent/set", res)
        self.assertIn(f.id["R"], res["updated"], res)
        after = f.snapshot()
        want = dict(before["R"])
        want["recurrenceOverrides"] = {**before["R"]["recurrenceOverrides"], OCC[1]: {"excluded": True}}
        self.assertEqual(after["R"]["recurrenceRule"], before["R"]["recurrenceRule"])
        self.assertEqual(after["R"]["recurrenceOverrides"], want["recurrenceOverrides"])
        self.assertEqual(after["R"]["recurrenceOverrides"][OCC[2]], {"excluded": True})
        self.assertEqual(after["R"]["recurrenceOverrides"][OCC[3]]["title"], "moved lesson")
        for k in ("Q", "D", "U"):
            self.assertEqual(after[k], before[k], k)
        # Occurrence level: exactly 03-10 disappeared from the expanded series.
        occ = sorted(o["start"] for o in call1(self.tok, "CalendarEvent/get", {
            "accountId": self.acct, "ids": call1(self.tok, "CalendarEvent/query", {
                "accountId": self.acct, "filter": {"uid": f.u["R"], "after": "2027-03-01T00:00:00",
                                                   "before": "2027-05-01T00:00:00"},
                "expandRecurrences": True, "timeZone": "UTC"})["ids"]})["list"])
        self.assertEqual(len(occ), 6 - 2, occ)  # 03-17 and 03-10 excluded
        self.assertNotIn("2027-03-10T09:00:00", occ)
        self.assertNotIn("2027-03-17T09:00:00", occ)

    def test_r5_stale_state_commits_nothing(self):
        """A competing commit after S: method-level stateMismatch and nothing from the unit commits."""
        f = self.f
        s = state(self.tok, self.acct)
        set_events(self.tok, self.acct, create={"x": event(uid(), "competitor", "2027-05-01T10:00:00", f.cal)})
        before = f.snapshot()
        name, res = unit_set(self.tok, self.acct, {
            "ifInState": s, AON: True,
            "create": {"c": f.candidate()}, "destroy": [f.id["D"]], "update": f.exclude(OCC[1])})
        self.assertEqual((name, res.get("type")), ("error", "stateMismatch"), (name, res))
        self.assert_unchanged(before)

    def test_r6_allornothing_requires_ifinstate_and_capability(self):
        """allOrNothing without ifInState, and without the capability in `using`: rejected (invalidArguments)
        and nothing commits."""
        f = self.f
        before = f.snapshot()
        body = {"create": {"c": f.candidate()}, "destroy": [f.id["D"]], AON: True}
        name, res = unit_set(self.tok, self.acct, dict(body))
        self.assertEqual((name, res.get("type")), ("error", "invalidArguments"), "no ifInState: %s" % (res,))
        self.assert_unchanged(before)
        name, res = unit_set(self.tok, self.acct, {**body, "ifInState": before["state"]}, using=CAL_USING)
        self.assertEqual((name, res.get("type")), ("error", "invalidArguments"), "no capability: %s" % (res,))
        self.assert_unchanged(before)
        # Non-boolean values are rejected too.
        name, res = unit_set(self.tok, self.acct, {**body, "ifInState": before["state"], AON: "yes"})
        self.assertEqual((name, res.get("type")), ("error", "invalidArguments"), "string value: %s" % (res,))
        self.assert_unchanged(before)

    def test_r7_referenced_form_rejected(self):
        """"#epchronos:allOrNothing" (result reference) alone, and together with the direct form:
        invalidArguments, nothing commits (never silently non-atomic)."""
        f = self.f
        before = f.snapshot()
        pre = [("CalendarEvent/get", {"accountId": self.acct, "ids": [], "properties": ["id"]})]
        ref = {"resultOf": "c0", "name": "CalendarEvent/get", "path": "/list"}
        for label, extra in (("referenced only", {"#" + AON: ref}), ("direct + referenced", {AON: True, "#" + AON: ref})):
            name, res = unit_set(self.tok, self.acct, {
                "ifInState": before["state"], "create": {"c": f.candidate()}, "destroy": [f.id["D"]], **extra},
                calls_before=pre)
            self.assertEqual((name, res.get("type")), ("error", "invalidArguments"), "%s: %s" % (label, res))
            self.assert_unchanged(before)

    def test_r8_false_or_omitted_is_ordinary_partial_set(self):
        """allOrNothing false or omitted behaves as today: the invalid object fails, the others commit."""
        for label, extra, using in (("omitted", {}, CAL_USING), ("false+capability", {AON: False}, None),
                                    ("false, no capability, no ifInState", {AON: False}, CAL_USING)):
            with self.subTest(label):
                f = Fixture()
                bad = f.candidate()
                bad["timeZone"] = "Nope/Zone"
                good = event(uid(), "good", "2027-06-01T10:00:00", f.cal)
                args = {"create": {"bad": bad, "good": good}, "destroy": [f.id["D"]], **extra}
                if label != "omitted" and "no ifInState" not in label:
                    args["ifInState"] = state(f.tok, f.acct)
                name, res = unit_set(f.tok, f.acct, args, using=using)
                self.assertEqual(name, "CalendarEvent/set", res)
                self.assertIn("bad", res["notCreated"])
                self.assertNotEqual(res["notCreated"]["bad"]["type"], NOT_APPLIED)
                self.assertIn("good", res["created"])
                self.assertEqual(res["destroyed"], [f.id["D"]])
                self.assertFalse(res.get("notDestroyed"))

    def _itip_observer(self, bob_tok, bob_acct):
        """Returns a function giving (schedule-inbox resource count, uids visible in bob's calendars is queried
        separately). Inbox = RFC 6638 schedule-inbox-URL of bob's CalDAV home, found by PROPFIND."""
        import re
        from urllib.parse import quote
        user = quote(session(bob_tok)["username"])
        xml = {"Content-Type": "application/xml"}
        r = dav(bob_tok, "PROPFIND", "/dav/cal/%s/" % user, headers={**xml, "Depth": "0"}, data=(
            '<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop>'
            '<c:schedule-inbox-URL/></d:prop></d:propfind>'))
        m = re.search(r"schedule-inbox-URL>\s*<[^>]*href>([^<]+)<", r.text)
        inbox = m.group(1) if m else None

        def observe(u):
            n = None
            if inbox:
                rr = dav(bob_tok, "PROPFIND", inbox, headers={**xml, "Depth": "1"}, data=(
                    '<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:getetag/></d:prop></d:propfind>'))
                n = rr.text.count("<D:response>") if rr.status_code == 207 else None
            in_cal = bool(call1(bob_tok, "CalendarEvent/query", {"accountId": bob_acct, "filter": {"uid": u}})["ids"])
            return n, in_cal
        return observe, inbox

    def _with_attendee(self, cand, org, bob):
        # CE speaks JSCalendar-bis: ORGANIZER comes only from the event's organizerCalendarAddress and each
        # ATTENDEE from the participant's calendarAddress. The RFC 8984 replyTo/sendTo/email form is accepted
        # but carries no scheduling information, so no iTIP message would ever be built from it.
        cand["organizerCalendarAddress"] = "mailto:" + org
        cand["participants"] = {
            "o": {"@type": "Participant", "name": "org", "calendarAddress": "mailto:" + org,
                  "roles": {"owner": True, "attendee": True}, "participationStatus": "accepted"},
            "a": {"@type": "Participant", "name": "att", "calendarAddress": "mailto:" + bob,
                  "roles": {"attendee": True}, "participationStatus": "needs-action", "expectReply": True}}
        return cand

    def test_r9_aborted_unit_has_no_alarm_or_scheduling_effect(self):
        """An aborted unit must have no alarm and no iTIP effect. CE has no SMTP; it delivers iTIP to LOCAL
        attendees internally (RFC 6638 inbox/calendar), so the attendee is a second user (bob, same tenant).
        Positive control: a successful unit with the participant candidate delivers to bob (schedule inbox count
        grows or the uid appears in bob's calendar within 30 s; otherwise SKIP "internal iTIP not observable").
        Aborted unit (same shape + a failing destroy; candidate also has an email alert ~45 s ahead): bob's inbox
        and calendar get nothing and the reminder webhook (lib.Receiver) stays silent for 100 s.
        CE applies no participant policy, so accepting such a candidate is expected."""
        f = self.f
        bob = token("bob")
        bob_acct = account_id(bob)
        org = session(self.tok)["username"]
        att = session(bob)["username"]
        observe, inbox = self._itip_observer(bob, bob_acct)

        # positive control
        ctl_uid = uid()
        n0, _ = observe(ctl_uid)
        ctl = self._with_attendee(event(ctl_uid, "control", "2027-07-01T10:00:00", f.cal), org, att)
        name, res = unit_set(self.tok, self.acct, {"ifInState": state(self.tok, self.acct), AON: True,
                                                    "sendSchedulingMessages": True, "create": {"c": ctl}})
        self.assertEqual((name, "c" in res.get("created", {})), ("CalendarEvent/set", True), res)

        def channels():
            n, in_cal = observe(ctl_uid)
            return {"inbox": n is not None and n0 is not None and n > n0, "calendar": in_cal}
        proven = lib.wait_for(lambda: any(channels().values()) and channels(), 30, 1.0)
        if not proven:
            self.skipTest("internal iTIP not observable (inbox=%s, initial count=%s): no channel showed delivery "
                          "to the local attendee after a successful unit" % (inbox, n0))
        proven = channels()
        print("\nr9 control: delivery observed via", {k: v for k, v in proven.items()},
              "-> asserting only on", [k for k, v in proven.items() if v])

        # aborted unit
        hook = Receiver()
        try:
            n_before, _ = observe(f.u["C"])
            when = datetime.now(timezone.utc) + timedelta(seconds=45)
            alert = {"@type": "Alert", "action": "email",
                     "trigger": {"@type": "AbsoluteTrigger", "when": when.strftime("%Y-%m-%dT%H:%M:%SZ")}}
            cand = event(f.u["C"], "ghost", (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime(
                "%Y-%m-%dT%H:%M:%S"), f.cal, tz="UTC", alerts={"a": alert})
            self._with_attendee(cand, org, att)
            before = f.snapshot()
            name, res = unit_set(self.tok, self.acct, {
                "ifInState": before["state"], AON: True, "sendSchedulingMessages": True, "create": {"c": cand}, "destroy": ["does-not-exist"]})
            self.assertEqual(name, "CalendarEvent/set", res)
            self.assertEqual(res["notCreated"]["c"]["type"], NOT_APPLIED)
            self.assertFalse(hook.wait(1, 100), "alarm fired for an aborted unit: %r" % hook.bodies())
            n_after, in_cal = observe(f.u["C"])
            if proven["calendar"]:
                self.assertFalse(in_cal, "aborted unit's candidate reached the attendee's calendar")
            else:
                print("r9: attendee calendar channel not observed (control showed nothing there); not asserted")
            if proven["inbox"]:
                self.assertEqual(n_after, n_before, "aborted unit delivered an iTIP message to the attendee inbox")
            else:
                print("r9: attendee inbox channel not observed (count None or no increase in control); not asserted")
            self.assert_unchanged(before)
        finally:
            hook.close()


if __name__ == "__main__":
    unittest.main()
