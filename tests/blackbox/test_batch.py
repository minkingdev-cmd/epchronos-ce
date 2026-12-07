"""Batch and consistency (contract sections 8, 9, 10)."""
import threading
import unittest

from lib import (account_id, call1, dav_calendar_path, dav_delete, dav_put, event, jmap, new_calendar,
                 query_expanded, set_events, token, uid)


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
        weekly = {"@type": "RecurrenceRule", "frequency": "weekly", "count": 6}
        events = {  # candidate slot: 2027-03-10 (Wed) 10:00-11:00 Europe/Berlin = 09:00-10:00Z
            "A": event(u["A"], "overlaps", "2027-03-10T09:00:00", cal, duration="PT90M"),
            "B": event(u["B"], "starts at slot end", "2027-03-10T11:00:00", cal),
            "C": event(u["C"], "weekly overlaps", "2027-03-03T10:30:00", cal, recurrenceRule=weekly),
            "D": event(u["D"], "weekly later", "2027-03-03T12:00:00", cal, recurrenceRule=weekly),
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


    # ---- W-1 targeted cases (guarded CalendarEvent/set must commit all-or-nothing vs. other events' writes) ----

    def _w1_setup(self):
        tok = token("alice")
        acct = account_id(tok)
        name = uid()
        cal = new_calendar(tok, acct, name)
        return tok, acct, cal, dav_calendar_path(tok, name)

    def _state(self, tok, acct):
        return call1(tok, "CalendarEvent/get", {"accountId": acct, "ids": [], "properties": ["id"]})["state"]

    def _titles(self, tok, acct, uids):
        """uid -> title (None when the uid does not exist)."""
        out = {}
        for u in uids:
            ids = call1(tok, "CalendarEvent/query", {"accountId": acct, "filter": {"uid": u}})["ids"]
            out[u] = (call1(tok, "CalendarEvent/get", {"accountId": acct, "ids": ids[:1], "properties": ["title"]})
                      ["list"][0]["title"] if ids else None)
        return out

    def test_14b_stale_state_from_distinct_event(self):
        """W-1 guarantee, deterministic part: state S is read, a competing write to a DIFFERENT event commits
        (A1 JMAP create, A2 CalDAV PUT new, A3 CalDAV PUT update of another event, A4 CalDAV DELETE of another
        event), then a guarded set (ifInState=S: create new uid + update a third event) must return method-level
        stateMismatch, create nothing, leave the third event unchanged; the competing write stays visible."""
        tok, acct, cal, cpath = self._w1_setup()
        ev = {n: uid() for n in ("third", "other", "doomed")}
        for n in ev:  # created over CalDAV so the resource name is <uid>.ics and can be addressed later
            self.assertIn(dav_put(tok, cpath, ev[n], n).status_code, (200, 201, 204))

        def a1():
            u = uid()
            set_events(tok, acct, create={"c": event(u, "a1", "2027-03-02T10:00:00", cal)})
            return u, "a1"

        def a2():
            u = uid()
            self.assertIn(dav_put(tok, cpath, u, "a2").status_code, (200, 201, 204))
            return u, "a2"

        def a3():
            self.assertIn(dav_put(tok, cpath, ev["other"], "a3").status_code, (200, 201, 204))
            return ev["other"], "a3"

        def a4():
            self.assertIn(dav_delete(tok, cpath, ev["doomed"]).status_code, (200, 204))
            return ev["doomed"], None

        for case in (a1, a2, a3, a4):
            with self.subTest(case=case.__name__):
                state = self._state(tok, acct)
                comp_uid, comp_title = case()
                self.assertNotEqual(self._state(tok, acct), state)
                third_id = call1(tok, "CalendarEvent/query", {"accountId": acct, "filter": {"uid": ev["third"]}})["ids"][0]
                new_uid = uid()
                name, res, _ = jmap(tok, [("CalendarEvent/set", {
                    "accountId": acct, "ifInState": state,
                    "create": {"n": event(new_uid, "new", "2027-03-03T10:00:00", cal)},
                    "update": {third_id: {"title": "CHANGED"}}})])[0]
                self.assertEqual((name, res.get("type")), ("error", "stateMismatch"), (name, res))
                t = self._titles(tok, acct, [new_uid, ev["third"], comp_uid])
                self.assertIsNone(t[new_uid], "guarded create leaked")
                self.assertEqual(t[ev["third"]], "third", "guarded update leaked")
                self.assertEqual(t[comp_uid], comp_title, "competing write not visible")

    def _w1_race(self, guarded, iters=20):
        tok, acct, cal, cpath = self._w1_setup()
        target = uid()
        set_events(tok, acct, create={"t": event(target, "t0", "2027-03-01T10:00:00", cal)})
        target_id = call1(tok, "CalendarEvent/query", {"accountId": acct, "filter": {"uid": target}})["ids"][0]
        counts = {"success": 0, "stateMismatch": 0}
        cur = "t0"
        for i in range(iters):
            state = self._state(tok, acct)
            u1, u2, uc = uid(), uid(), uid()
            args = {"accountId": acct,
                    "create": {"a": event(u1, "g1", "2027-04-01T10:00:00", cal),
                               "b": event(u2, "g2", "2027-04-02T10:00:00", cal)},
                    "update": {target_id: {"title": "t%d" % (i + 1)}}}
            if guarded:
                args["ifInState"] = state
            out, barrier = {}, threading.Barrier(2)

            def g():
                barrier.wait()
                out["g"] = jmap(tok, [("CalendarEvent/set", args)])[0]

            def w():
                barrier.wait()
                if i % 2 == 0:
                    out["w"] = dav_put(tok, cpath, uc, "w").status_code in (200, 201, 204)
                else:
                    r = set_events(tok, acct, create={"c": event(uc, "w", "2027-04-03T10:00:00", cal)})
                    out["w"] = "c" in r.get("created", {})
            ts = [threading.Thread(target=f) for f in (g, w)]
            [t.start() for t in ts]
            [t.join() for t in ts]
            self.assertTrue(out["w"], "unguarded competing write failed (iteration %d)" % i)
            name, res, _ = out["g"]
            t = self._titles(tok, acct, [u1, u2, target, uc])
            self.assertEqual(t[uc], "w", "competing write missing")
            if name == "CalendarEvent/set" and not res.get("notCreated") and not res.get("notUpdated"):
                counts["success"] += 1
                self.assertEqual((t[u1], t[u2], t[target]), ("g1", "g2", "t%d" % (i + 1)), "partial: %s" % (res,))
                cur = "t%d" % (i + 1)
            elif guarded and name == "error" and res.get("type") == "stateMismatch":
                counts["stateMismatch"] += 1
                self.assertEqual((t[u1], t[u2]), (None, None), "PARTIAL: creates leaked after stateMismatch")
                self.assertEqual(t[target], cur, "PARTIAL: update leaked after stateMismatch")
            else:
                self.fail("unexpected guarded result (iteration %d): %s %s" % (i, name, res))
        return counts

    def test_14c_racing_distinct_event_writers_guarded(self):
        """W-1 guarantee, racing part: 20 iterations of a guarded set (2 creates + 1 update, ifInState=S) racing
        an unguarded write of a different new event (alternating CalDAV PUT / JMAP create). Per iteration the
        competing write succeeds and the guarded result is all-applied or stateMismatch with nothing applied.
        Black-box timing cannot force the commit-window interleaving (staleness arising after the request-start
        check but before commit); that window is covered by the independent code review, not by this test.
        Outcome counts are printed."""
        counts = self._w1_race(True)
        print("\nW-1 racing guarded outcomes (20 iterations):", counts)

    def test_14d_racing_unguarded_unchanged(self):
        """W-1 regression: the same racing pattern WITHOUT ifInState; every write succeeds and nothing
        returns stateMismatch."""
        counts = self._w1_race(False)
        print("\nW-1 racing unguarded outcomes (20 iterations):", counts)
        self.assertEqual(counts["stateMismatch"], 0)
        self.assertEqual(counts["success"], 20)


if __name__ == "__main__":
    unittest.main()
