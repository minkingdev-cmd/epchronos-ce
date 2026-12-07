"""Batch and consistency (contract sections 8, 9, 10)."""
import threading
import time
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

    def _created_since(self, tok, acct, since):
        """All ids reported as created by CalendarEvent/changes since `since`, following paging."""
        ids = set()
        for _ in range(1000):
            name, res, _ = jmap(tok, [("CalendarEvent/changes", {"accountId": acct, "sinceState": since,
                                                                   "maxChanges": 20})])[0]
            self.assertEqual(name, "CalendarEvent/changes", "changes failed (%s): cannot evaluate ordering" % (res,))
            ids.update(res.get("created", []))
            if not res.get("hasMoreChanges"):
                return ids
            since = res["newState"]
        self.fail("changes paging did not terminate")

    def _w1_race(self, guarded, iters=50, n_creates=50):
        tok, acct, cal, cpath = self._w1_setup()
        target = uid()
        set_events(tok, acct, create={"t": event(target, "t0", "2027-03-01T10:00:00", cal)})
        target_id = call1(tok, "CalendarEvent/query", {"accountId": acct, "filter": {"uid": target}})["ids"][0]
        counts = {"success-before": 0, "success-after(VIOLATION)": 0, "stateMismatch": 0, "partial": 0,
                  "unguarded-ok": 0, "jmap-iterations": 0}
        cur = "t0"
        for i in range(iters):
            state = self._state(tok, acct)
            guids = [uid() for _ in range(n_creates)]
            uc = uid()
            use_jmap = i % 2 == 1
            args = {"accountId": acct,
                    "create": {"g%d" % k: event(u, "g", "2027-04-01T10:00:00", cal) for k, u in enumerate(guids)},
                    "update": {target_id: {"title": "t%d" % (i + 1)}}}
            if guarded:
                args["ifInState"] = state
            out = {}

            def g():
                out["g"] = jmap(tok, [("CalendarEvent/set", args)])[0]

            def w():
                time.sleep(0.003)  # start a few ms after the guarded request is sent
                if use_jmap:
                    r = set_events(tok, acct, create={"c": event(uc, "w", "2027-04-03T10:00:00", cal)})
                    out["w"] = "c" in r.get("created", {})
                    out["Y"] = r.get("newState")
                else:
                    out["w"] = dav_put(tok, cpath, uc, "w").status_code in (200, 201, 204)
            ts = [threading.Thread(target=f) for f in (g, w)]
            [t.start() for t in ts]
            [t.join() for t in ts]
            self.assertTrue(out["w"], "unguarded competing write failed (iteration %d)" % i)
            name, res, _ = out["g"]
            counts["unguarded-ok"] += 1
            counts["jmap-iterations"] += use_jmap
            titles = self._titles(tok, acct, guids + [target, uc])
            self.assertEqual(titles[uc], "w", "competing write missing")
            n_present = sum(1 for u in guids if titles[u] is not None)
            full = (res.get("created") and len(res["created"]) == n_creates and not res.get("notCreated")
                    and not res.get("notUpdated")) if name == "CalendarEvent/set" else False
            if full:
                if n_present != n_creates or titles[target] != "t%d" % (i + 1):
                    counts["partial"] += 1
                    continue
                cur = "t%d" % (i + 1)
                if use_jmap and out.get("Y"):
                    created = self._created_since(tok, acct, out["Y"])
                    gids = {v["id"] for v in res["created"].values()}
                    if created & gids:
                        counts["success-after(VIOLATION)"] += 1
                        continue
                counts["success-before"] += 1
            elif guarded and name == "error" and res.get("type") == "stateMismatch":
                if n_present != 0 or titles[target] != cur:
                    counts["partial"] += 1
                else:
                    counts["stateMismatch"] += 1
            else:
                counts["partial"] += 1
                print("unexpected guarded result (iteration %d): %s %s" % (i, name, str(res)[:300]))
        return counts

    def test_14c_racing_distinct_event_writers_guarded(self):
        """W-1 guarantee, racing part: 50 iterations; a guarded set (ifInState=S, 50 creates + 1 update) races an
        unguarded write of a different new event (alternating CalDAV PUT / JMAP create) started ~3 ms later.
        Invariant: guarded result is all-applied or stateMismatch with nothing applied (no partial). On JMAP-
        competitor iterations with a guarded success, CalendarEvent/changes since the competitor's newState Y
        must not list any guarded-created id: if it does, the guarded commit landed after a competing commit that
        followed S, which a correct atomic ifInState check forbids (VIOLATION). Black-box timing cannot force
        the commit-window interleaving; counts show how often it was hit. The window itself is covered by the
        independent code review."""
        counts = self._w1_race(True)
        print("\nW-1 racing guarded outcomes:", counts)
        self.assertEqual(counts["success-after(VIOLATION)"], 0, counts)
        self.assertEqual(counts["partial"], 0, counts)

    def test_14d_racing_unguarded_unchanged(self):
        """W-1 regression: the same racing pattern WITHOUT ifInState; every write succeeds, none returns
        stateMismatch, nothing is partial."""
        counts = self._w1_race(False)
        print("\nW-1 racing unguarded outcomes:", counts)
        self.assertEqual(counts["stateMismatch"], 0, counts)
        self.assertEqual(counts["partial"], 0, counts)
        self.assertEqual(counts["success-before"] + counts["success-after(VIOLATION)"], 50, counts)

    def test_14e_commit_stage_abort_leaves_no_partial_creates(self):
        """W-1 commit-stage failure, no fault injection: an UNGUARDED set (50 creates + update of X) races a small
        concurrent update of X (JMAP, alternating with CalDAV PUT). If the per-object assertion on X fails inside
        the commit transaction the whole transaction aborts and none of the 50 uids may exist. Outcomes:
        aborted-clean, aborted-PARTIAL (violation, asserted 0), committed. If aborted-clean is 0 the abort was
        never hit: a coverage gap, not a pass."""
        tok, acct, cal, cpath = self._w1_setup()
        x = uid()
        self.assertIn(dav_put(tok, cpath, x, "x0").status_code, (200, 201, 204))
        x_id = call1(tok, "CalendarEvent/query", {"accountId": acct, "filter": {"uid": x}})["ids"][0]
        counts = {"aborted-clean": 0, "aborted-PARTIAL": 0, "committed": 0}
        for i in range(30):
            guids = [uid() for _ in range(50)]
            args = {"accountId": acct,
                    "create": {"g%d" % k: event(u, "g", "2027-04-01T10:00:00", cal) for k, u in enumerate(guids)},
                    "update": {x_id: {"title": "big%d" % i}}}
            out = {}
            delay = (i % 10) * 0.002

            def big():
                out["big"] = jmap(tok, [("CalendarEvent/set", args)])[0]

            def small():
                time.sleep(delay)
                if i % 2:
                    r = jmap(tok, [("CalendarEvent/set", {"accountId": acct,
                                                          "update": {x_id: {"title": "small%d" % i}}})])[0]
                    out["small"] = r[0] == "CalendarEvent/set"
                else:
                    out["small"] = dav_put(tok, cpath, x, "small%d" % i).status_code in (200, 201, 204, 412)
            ts = [threading.Thread(target=f) for f in (big, small)]
            [t.start() for t in ts]
            [t.join() for t in ts]
            name, res, _ = out["big"]
            present = sum(1 for u in guids if self._titles(tok, acct, [u])[u] is not None)
            if name != "CalendarEvent/set":
                counts["aborted-PARTIAL" if present else "aborted-clean"] += 1
                print("iteration %d: method error %s" % (i, res))
                continue
            aborted = x_id in res.get("notUpdated", {}) or bool(res.get("notCreated"))
            if aborted:
                counts["aborted-PARTIAL" if present else "aborted-clean"] += 1
                if i < 40:
                    print("iteration %d aborted: notUpdated=%s notCreated=%d created=%d present=%d" % (
                        i, str(res.get("notUpdated"))[:200], len(res.get("notCreated", {})),
                        len(res.get("created", {})), present))
            elif len(res.get("created", {})) == 50 and present == 50:
                counts["committed"] += 1
            else:
                counts["aborted-PARTIAL"] += 1
        print("\n14e commit-stage outcomes (30 iterations):", counts)
        self.assertEqual(counts["aborted-PARTIAL"], 0, counts)
        if counts["aborted-clean"] == 0:
            self.skipTest("commit-stage abort never exercised (coverage gap, not a pass): %s" % counts)

if __name__ == "__main__":
    unittest.main()
