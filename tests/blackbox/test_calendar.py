"""Calendar: recurrence and occurrence handling (contract sections 5, 6)."""
import unittest
from collections import defaultdict

from lib import (account_id, bulk_import, event, lessons, new_calendar, query_expanded, set_events, token,
                 uid)

WINDOW = ("2027-02-01T00:00:00", "2027-07-15T00:00:00")  # UTC, under maxExpandedQueryDuration (1 year)


class Calendar(unittest.TestCase):
    def test_10_bulk_import_recurring_lessons(self):
        """Sections 5, 6, 8: 36 weekly/biweekly Europe/Berlin lessons imported in chunks; occurrence counts and
        local wall-clock starts are right over the semester, across the 2027-03-28 DST change."""
        tok = token("alice")
        acct = account_id(tok)
        cal = new_calendar(tok, acct)
        events, expected = lessons(cal, uid())
        created, failed = bulk_import(tok, acct, events)
        self.assertEqual((len(created), failed), (36, {}))

        occ = query_expanded(tok, acct, *WINDOW, cal_id=cal)
        got = defaultdict(list)
        for o in occ:
            got[o["uid"]].append(o["start"])
            self.assertEqual(o["timeZone"], "Europe/Berlin")
        self.assertEqual(len(occ), sum(len(v) for v in expected.values()))
        for u, starts in expected.items():
            self.assertEqual(sorted(got[u]), starts, u)

        # UTC instant check across DST: lesson 0 is Monday 08:00 Berlin weekly (07:00Z before, 06:00Z after 03-28).
        def at(day):
            return [o["start"] for o in query_expanded(tok, acct, "%sT06:00:00" % day, "%sT06:01:00" % day,
                                                       cal_id=cal, uid=list(events)[0])]
        self.assertEqual(at("2027-03-22"), [])
        self.assertEqual(at("2027-03-29"), ["2027-03-29T08:00:00"])

    def test_11_single_occurrence_override_and_exclusion(self):
        """Section 6: recurrenceOverrides changes one occurrence; excluded:true cancels one; both show in
        expandRecurrences results."""
        tok = token("alice")
        acct = account_id(tok)
        cal = new_calendar(tok, acct)
        u = uid()
        r = set_events(tok, acct, create={"e": event(u, "series", "2027-03-01T08:00:00", cal, recurrenceRule={
            "@type": "RecurrenceRule", "frequency": "weekly", "count": 6})})
        eid = r["created"]["e"]["id"]
        r = set_events(tok, acct, update={eid: {"recurrenceOverrides": {  # RFC 8620 PatchObject: a "recurrenceOverrides/<key>" pointer needs the parent to exist
            "2027-03-08T08:00:00": {"title": "moved", "start": "2027-03-08T09:00:00"},
            "2027-03-15T08:00:00": {"excluded": True}}}})
        self.assertIn(eid, r.get("updated", {}), r)

        occ = {o["recurrenceId"]: o for o in query_expanded(tok, acct, *WINDOW, cal_id=cal)}
        self.assertEqual(sorted(occ), ["2027-03-01T08:00:00", "2027-03-08T08:00:00", "2027-03-22T08:00:00",
                                       "2027-03-29T08:00:00", "2027-04-05T08:00:00"])
        self.assertEqual((occ["2027-03-08T08:00:00"]["title"], occ["2027-03-08T08:00:00"]["start"]),
                         ("moved", "2027-03-08T09:00:00"))
        self.assertEqual(occ["2027-03-22T08:00:00"]["title"], "series")


if __name__ == "__main__":
    unittest.main()
