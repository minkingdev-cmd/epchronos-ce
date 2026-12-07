"""Batch and consistency (contract sections 8, 9, 10)."""
import threading
import unittest

from lib import account_id, call1, event, new_calendar, query_expanded, set_events, token, uid, jmap


class Batch(unittest.TestCase):
    def test_12_duplicate_import_protection(self):
        """Sections 8, 10: re-sending existing uids yields per-object notCreated (batch not atomic) and no
        second event. The SetError type is recorded, not asserted."""
        tok = token("alice")
        acct = account_id(tok)
        cal = new_calendar(tok, acct)
        uids = [uid() for _ in range(3)]
        first = {"a%d" % i: event(u, "dup", "2027-03-01T10:00:00", cal) for i, u in enumerate(uids)}
        self.assertEqual(sorted(set_events(tok, acct, create=first)["created"]), sorted(first))
        fresh = uid()
        again = {"b%d" % i: event(u, "dup", "2027-03-01T10:00:00", cal) for i, u in enumerate(uids)}
        again["fresh"] = event(fresh, "new", "2027-03-02T10:00:00", cal)
        r = set_events(tok, acct, create=again)
        print("\nduplicate-uid SetError:", {k: (v.get("type"), v.get("description")) for k, v in r["notCreated"].items()})
        self.assertEqual(sorted(r["notCreated"]), ["b0", "b1", "b2"])
        self.assertEqual(list(r["created"]), ["fresh"])
        for u in uids:
            q = call1(tok, "CalendarEvent/query", {"accountId": acct, "filter": {"uid": u}})
            self.assertEqual(len(q["ids"]), 1, u)

    def test_13_occurrence_window_is_the_conflict_primitive(self):
        """Sections 6, 7: a window query for a candidate slot returns exactly the overlapping occurrences;
        events that only touch the slot boundaries are not returned."""
        tok = token("alice")
        acct = account_id(tok)
        cal = new_calendar(tok, acct)
        u = {n: uid() for n in "ABCDEF"}
        weekly = [{"@type": "RecurrenceRule", "frequency": "weekly", "count": 6}]
        events = {  # candidate slot: 2027-03-10 (Wed) 10:00-11:00 Europe/Berlin = 09:00-10:00Z
            "A": event(u["A"], "overlaps", "2027-03-10T09:00:00", cal, duration="PT90M"),
            "B": event(u["B"], "starts at slot end", "2027-03-10T11:00:00", cal),
            "C": event(u["C"], "weekly overlaps", "2027-03-03T10:30:00", cal, recurrenceRules=weekly),
            "D": event(u["D"], "weekly later", "2027-03-03T12:00:00", cal, recurrenceRules=weekly),
            "E": event(u["E"], "other day", "2027-03-11T10:00:00", cal),
            "F": event(u["F"], "ends at slot start", "2027-03-10T08:30:00", cal, duration="PT90M"),
        }
        self.assertEqual(sorted(set_events(tok, acct, create=events)["created"]), sorted(events))
        got = sorted((o["uid"], o["start"]) for o in
                     query_expanded(tok, acct, "2027-03-10T09:00:00", "2027-03-10T10:00:00", cal_id=cal))
        self.assertEqual(got, sorted([(u["A"], "2027-03-10T09:00:00"), (u["C"], "2027-03-10T10:30:00")]))

    def test_14_concurrent_writes(self):
        """Section 9: N parallel updates with the same ifInState give one success and stateMismatch for the
        rest, per state; N parallel creates of one uid give exactly one event."""
        tok = token("alice")
        acct = account_id(tok)
        cal = new_calendar(tok, acct)
        eid = set_events(tok, acct, create={"e": event(uid(), "t", "2027-03-01T10:00:00", cal)})["created"]["e"]["id"]
        n = 4  # CE default maxConcurrentRequests is 4 per account

        def race(make_call):
            out, barrier = [None] * n, threading.Barrier(n)

            def run(i):
                barrier.wait()
                out[i] = jmap(tok, [make_call(i)])[0]
            ts = [threading.Thread(target=run, args=(i,)) for i in range(n)]
            [t.start() for t in ts]
            [t.join() for t in ts]
            return out

        for _ in range(2):  # two consecutive states
            state = call1(tok, "CalendarEvent/get", {"accountId": acct, "ids": [eid], "properties": ["id"]})["state"]
            res = race(lambda i: ("CalendarEvent/set", {"accountId": acct, "ifInState": state,
                                                        "update": {eid: {"title": "w%d" % i}}}))
            won = [r for r in res if r[0] == "CalendarEvent/set" and eid in r[1].get("updated", {})]
            lost = [r[1].get("type") for r in res if r[0] == "error"]
            self.assertEqual((len(won), lost), (1, ["stateMismatch"] * (n - 1)), res)

        shared = uid()
        res = race(lambda i: ("CalendarEvent/set", {"accountId": acct, "create": {
            "k": event(shared, "same uid %d" % i, "2027-03-05T10:00:00", cal)}}))
        self.assertEqual(sum(1 for r in res if r[0] == "CalendarEvent/set" and "k" in r[1].get("created", {})), 1, res)
        self.assertEqual(len(call1(tok, "CalendarEvent/query", {"accountId": acct, "filter": {"uid": shared}})["ids"]), 1)


if __name__ == "__main__":
    unittest.main()
