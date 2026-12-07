"""Performance: measured latencies, no thresholds."""
import time
import unittest

from lib import account_id, bulk_import, call1, kc_admin, lessons, new_calendar, query_expanded, secrets, token, uid


def perf_user():
    """Dedicated tenant-101 user, so the whole-account getAvailability query only sees this test's events and does
    not depend on the data other tests left in alice's account (max_ical_instances)."""
    r = kc_admin("POST", "/users", json={
        "username": "perf", "enabled": True, "email": "perf@example.test", "emailVerified": True,
        "firstName": "perf", "lastName": "user", "attributes": {"tid": ["101"]},
        "credentials": [{"type": "password", "value": secrets()["user_password"], "temporary": False}]})
    assert r.status_code in (201, 409), (r.status_code, r.text)
    return token("perf")


class Perf(unittest.TestCase):
    def test_19_print_latencies(self):
        """Sections 6, 7, 8: latency of the 36-lesson bulk import, the expanded semester query and
        Principal/getAvailability (printed; only correctness is asserted)."""
        tok = perf_user()
        acct = account_id(tok)
        cal = new_calendar(tok, acct)
        events, _ = lessons(cal, uid())
        t0 = time.perf_counter()
        created, failed = bulk_import(tok, acct, events)
        t1 = time.perf_counter()
        occ = query_expanded(tok, acct, "2027-02-01T00:00:00", "2027-07-15T00:00:00", cal_id=cal)
        t2 = time.perf_counter()
        avail = call1(tok, "Principal/getAvailability", {"accountId": acct, "id": acct,
                                                          "utcStart": "2027-02-15T00:00:00Z",
                                                          "utcEnd": "2027-06-30T00:00:00Z"})
        t3 = time.perf_counter()
        print("\nlatency: bulk import of %d events %.0f ms | expanded semester query (%d occurrences, query+get) "
              "%.0f ms | getAvailability (%d busy periods) %.0f ms"
              % (len(created), (t1 - t0) * 1000, len(occ), (t2 - t1) * 1000, len(avail["list"]), (t3 - t2) * 1000))
        self.assertEqual((len(created), failed), (36, {}))
        self.assertTrue(occ and avail["list"])


if __name__ == "__main__":
    unittest.main()
