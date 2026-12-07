"""Reminder events (contract section 12). Real-time tests: each takes 1-4 minutes."""
import time
import unittest
from datetime import datetime, timedelta, timezone

from lib import (Receiver, account_id, call1, ce_script, event, new_calendar, payload, set_events, signature_ok,
                 token, uid)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S")


def alert(action, when):
    return {"@type": "Alert", "action": action, "trigger": {"@type": "AbsoluteTrigger", "when": iso(when) + "Z"}}


def reminder_event(tok, acct, cal, alerts, title=None):
    """Event in UTC starting 10 minutes from now with the given alerts; returns (uid, event id)."""
    u = uid()
    start = datetime.now(timezone.utc) + timedelta(minutes=10)
    r = set_events(tok, acct, create={"e": event(u, title or u, iso(start), cal, tz="UTC", alerts=alerts)})
    assert "e" in r.get("created", {}), r
    return u, r["created"]["e"]["id"]


def fresh():
    tok = token("alice")
    acct = account_id(tok)
    return tok, acct, new_calendar(tok, acct)


class Reminders(unittest.TestCase):
    def setUp(self):
        self.hook = None

    def tearDown(self):
        if self.hook:
            self.hook.close()

    def receiver(self, *statuses):
        self.hook = Receiver(statuses or (200,))
        return self.hook

    def test_15_email_alert_posts_once_display_does_not(self):
        """Section 12: an email alert ~90 s ahead gives exactly one signed POST with the contract body;
        a display alert on the same event gives none."""
        hook = self.receiver()
        tok, acct, cal = fresh()
        when = datetime.now(timezone.utc) + timedelta(seconds=90)
        u, eid = reminder_event(tok, acct, cal, {"mail": alert("email", when), "disp": alert("display", when)})
        self.assertTrue(hook.wait(1, 200), "no reminder POST within 200 s")
        time.sleep(30)  # any duplicate or display POST would show up here
        self.assertEqual(len(hook.posts), 1)
        headers, body = hook.posts[0]
        self.assertTrue(signature_ok(headers, body))
        self.assertTrue(headers.get("Content-Type", "").startswith("application/json"))
        m = hook.bodies()[0]
        self.assertEqual(m["schema"], "epchronos.calendar.reminder/1")
        self.assertRegex(m["id"], r"^[0-9a-f]{64}$")
        self.assertEqual(m["tenant"], "tenant-a.example")
        self.assertEqual(m["recipient"], {"accountId": acct, "subject": payload(tok)["sub"]})
        self.assertEqual((m["calendarEvent"]["id"], m["calendarEvent"]["uid"], m["calendarEvent"]["title"]), (eid, u, u))
        self.assertEqual(m["alert"]["id"], "mail")
        self.assertIsNone(m["occurrence"]["recurrenceId"])
        self.assertEqual(m["occurrence"]["timeZone"], "UTC")
        self.assertEqual(m["scheduledAt"], iso(when) + "Z")
        self.assertRegex(m["firedAt"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_16_retry_redelivers_same_id(self):
        """Section 12: after a 500 the same reminder id is redelivered and accepted with 200."""
        hook = self.receiver(500, 200)
        tok, acct, cal = fresh()
        reminder_event(tok, acct, cal, {"mail": alert("email", datetime.now(timezone.utc) + timedelta(seconds=45))})
        self.assertTrue(hook.wait(2, 300), "no redelivery after the 500 (got %d POSTs)" % len(hook.posts))
        ids = [m["id"] for m in hook.bodies()[:2]]
        self.assertEqual(ids[0], ids[1])
        self.assertTrue(all(signature_ok(h, b) for h, b in hook.posts[:2]))

    def test_17_removed_or_acknowledged_alert_does_not_fire(self):
        """Section 12: removing an alert, or acknowledging it, cancels the reminder without deleting the event.
        A third, untouched event proves delivery works."""
        hook = self.receiver()
        tok, acct, cal = fresh()
        when = datetime.now(timezone.utc) + timedelta(seconds=75)
        u1, e1 = reminder_event(tok, acct, cal, {"a": alert("email", when)})
        u2, e2 = reminder_event(tok, acct, cal, {"a": alert("email", when)})
        u3, e3 = reminder_event(tok, acct, cal, {"a": alert("email", when)})
        r = set_events(tok, acct, update={
            e1: {"alerts/a": None},
            e2: {"alerts/a/acknowledged": iso(datetime.now(timezone.utc)) + "Z"}})
        self.assertEqual(sorted(r.get("updated", {})), sorted([e1, e2]), r)
        self.assertTrue(hook.wait(1, 200), "control reminder never arrived")
        time.sleep(30)
        self.assertEqual([m["calendarEvent"]["uid"] for m in hook.bodies()], [u3])
        got = call1(tok, "CalendarEvent/get", {"accountId": acct, "ids": [e1, e2], "properties": ["uid"]})
        self.assertEqual(sorted(e["uid"] for e in got["list"]), sorted([u1, u2]))

    def test_18_restart_recovery(self):
        """Section 12: CE stopped before the alarm and started after it still delivers the reminder."""
        hook = self.receiver()
        tok, acct, cal = fresh()
        when = datetime.now(timezone.utc) + timedelta(seconds=60)
        u, _ = reminder_event(tok, acct, cal, {"mail": alert("email", when)})
        ce_script("down.sh")
        time.sleep(max(0, (when - datetime.now(timezone.utc)).total_seconds()) + 10)
        self.assertEqual(hook.posts, [])
        ce_script("up.sh")
        self.assertTrue(hook.wait(1, 180), "no reminder after restart")
        self.assertEqual(hook.bodies()[0]["calendarEvent"]["uid"], u)
        self.assertTrue(signature_ok(*hook.posts[0]))

    # ----- recurring events: per-occurrence behaviour (F8b exclusion, F1b acknowledgement) ----------------------
    def _recurring(self, tok, acct, cal, overrides=None):
        """UTC event every 2 minutes (3 occurrences) with an email alert at the start of each occurrence.
        First occurrence ~90 s from now, on a whole minute. Returns (uid, event id, [recurrence ids])."""
        first = (datetime.now(timezone.utc) + timedelta(seconds=150)).replace(second=0, microsecond=0)
        rids = [iso(first + timedelta(minutes=2 * i)) for i in range(3)]
        u = uid()
        trigger = {"@type": "OffsetTrigger", "offset": "PT0S", "relativeTo": "start"}
        extra = {"recurrenceRule": {"@type": "RecurrenceRule", "frequency": "minutely", "interval": 2, "count": 3},
                 "alerts": {"mail": {"@type": "Alert", "action": "email", "trigger": trigger}}}
        if overrides:
            extra["recurrenceOverrides"] = {rids[i]: v for i, v in overrides.items()}
        r = set_events(tok, acct, create={"e": event(u, u, rids[0], cal, tz="UTC", duration="PT1M", **extra)})
        self.assertIn("e", r.get("created", {}), r)
        return u, r["created"]["e"]["id"], rids

    def _collect(self, hook, rids, last_index, grace=150):
        """Wait until `grace` s after occurrence `last_index` was due; return the recurrenceIds posted, in order."""
        due = datetime.strptime(rids[last_index], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
        time.sleep(max(0, (due - datetime.now(timezone.utc)).total_seconds()) + grace)
        return [m["occurrence"]["recurrenceId"] for m in hook.bodies()]

    def _judge(self, got, rids, expected_idx, skipped_idx):
        want = [rids[i] for i in expected_idx]
        if not got:
            self.skipTest("recurring reminders unobservable: no POST at all within the bounded wait (the "
                          "control occurrences %s never arrived), so the suppression of %s proves nothing" % (
                              want, rids[skipped_idx]))
        self.assertEqual(got, want, "recurrenceIds posted %s, expected exactly %s (suppressed: %s)" % (
            got, want, rids[skipped_idx]))

    def test_19_excluded_occurrence_does_not_fire(self):
        """F8b: recurring event (every 2 min, UTC) with an email alert and recurrenceOverrides {excluded:true} for
        the 2nd occurrence: POST for occurrence 1, NONE for occurrence 2, POST for occurrence 3. About 6 minutes.
        SKIPs (never passes) if no occurrence is delivered at all."""
        hook = self.receiver()
        tok, acct, cal = fresh()
        u, eid, rids = self._recurring(tok, acct, cal, overrides={1: {"excluded": True}})
        got = self._collect(hook, rids, 2)
        self._judge(got, rids, [0, 2], 1)
        self.assertTrue(all(m["calendarEvent"]["uid"] == u for m in hook.bodies()))

    def test_19b_recurring_control_all_occurrences_fire(self):
        """Control for 19/20: the same recurring event with no override posts occurrences 1, 2 and 3. Without this,
        a missing occurrence 3 in the other tests could not be attributed to the exclusion/acknowledgement."""
        hook = self.receiver()
        tok, acct, cal = fresh()
        u, eid, rids = self._recurring(tok, acct, cal)
        got = self._collect(hook, rids, 2)
        self.assertEqual(got, rids[:3], "recurring control posted %s, expected %s" % (got, rids[:3]))

    def test_20_per_occurrence_acknowledgement_only_silences_that_occurrence(self):
        """F1b: same recurring event with recurrenceOverrides {<occ2>: {"alerts/mail/acknowledged": <now>}} set at
        creation (before occurrence 2 is due): POST for occurrence 1, NONE for occurrence 2, POST for occurrence 3
        (an acknowledgement of one occurrence must not silence later ones). About 6 minutes."""
        hook = self.receiver()
        tok, acct, cal = fresh()
        u, eid, rids = self._recurring(tok, acct, cal, overrides={
            1: {"alerts/mail/acknowledged": iso(datetime.now(timezone.utc)) + "Z"}})
        got = self._collect(hook, rids, 2)
        self._judge(got, rids, [0, 2], 1)

    def _assert_override_stored(self, tok, acct, eid, rid):
        stored = call1(tok, "CalendarEvent/get", {"accountId": acct, "ids": [eid], "properties": [
            "recurrenceOverrides"]})["list"][0].get("recurrenceOverrides") or {}
        self.assertIn(rid, stored, "the new occurrence override was not stored: %s" % (stored,))

    def _acked_alert(self):
        trigger = {"@type": "OffsetTrigger", "offset": "PT0S", "relativeTo": "start"}
        return {"@type": "Alert", "action": "email", "trigger": trigger,
                "acknowledged": iso(datetime.now(timezone.utc)) + "Z"}

    def test_20b_acknowledgement_by_update_whole_property(self):
        """F1b via update, shape 1: the event has no recurrenceOverrides, so the whole property is set, with the
        occurrence carrying its own alert: {<occ2>: {"alerts/mail": <alert with acknowledged>}}. (A deeper patch
        path would be invalidPatch, RFC 8620 5.3.) Expect POST for 1 and 3, NONE for 2."""
        hook = self.receiver()
        tok, acct, cal = fresh()
        u, eid, rids = self._recurring(tok, acct, cal)
        r = set_events(tok, acct, update={eid: {"recurrenceOverrides": {rids[1]: {"alerts/mail": self._acked_alert()}}}})
        self.assertIn(eid, r.get("updated", {}), "update was not accepted: %s" % (r,))
        self._assert_override_stored(tok, acct, eid, rids[1])
        got = self._collect(hook, rids, 2)
        self._judge(got, rids, [0, 2], 1)

    def test_20c_acknowledgement_by_update_patch_into_existing_overrides(self):
        """F1b via update, shape 2: the event is created with an unrelated override (occurrence 3 retitled), then
        "recurrenceOverrides/<occ2>" is patched with {"alerts/mail": <alert with acknowledged>}. Expect POST for 1
        and 3, NONE for 2."""
        hook = self.receiver()
        tok, acct, cal = fresh()
        u, eid, rids = self._recurring(tok, acct, cal, overrides={2: {"title": "x"}})
        r = set_events(tok, acct, update={eid: {"recurrenceOverrides/%s" % rids[1]: {"alerts/mail": self._acked_alert()}}})
        self.assertIn(eid, r.get("updated", {}), "acknowledgement patch was not accepted: %s" % (r,))
        self._assert_override_stored(tok, acct, eid, rids[1])
        got = self._collect(hook, rids, 2)
        self._judge(got, rids, [0, 2], 1)

    def test_20d_acknowledgement_pointer_by_update(self):
        """F1b/F1c via update, shape 3 (the original 20b observation): the whole property is set with the
        occurrence patch {"alerts/mail/acknowledged": <now>} on the inherited alert. Before F1c the server accepted
        the update but dropped the new override, so occurrence 2 fired. Expect POST for 1 and 3, NONE for 2."""
        hook = self.receiver()
        tok, acct, cal = fresh()
        u, eid, rids = self._recurring(tok, acct, cal)
        r = set_events(tok, acct, update={eid: {"recurrenceOverrides": {
            rids[1]: {"alerts/mail/acknowledged": iso(datetime.now(timezone.utc)) + "Z"}}}})
        self.assertIn(eid, r.get("updated", {}), "update was not accepted: %s" % (r,))
        self._assert_override_stored(tok, acct, eid, rids[1])
        got = self._collect(hook, rids, 2)
        self._judge(got, rids, [0, 2], 1)

if __name__ == "__main__":
    unittest.main()
