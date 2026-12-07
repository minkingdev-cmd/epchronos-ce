"""DPoP (RFC 9449) sender-constrained access tokens (contract: DPoP-bound tokens only as `Authorization: DPoP`
plus exactly one `DPoP` proof header).

Uses the Keycloak client ce-test-dpop (dpop.bound.access.tokens=true, see keycloak/realm.json; the realm must be
re-imported, for example by a fresh keycloak/up.sh state, for the client to exist). The proof htu is CE's configured
public https URL (url_https) plus the request path, NOT the URL the harness connects to (http://127.0.0.1:18191):
default https://localhost, override with BB_DPOP_ORIGIN. CE rejects proofs with iat < CE start + 10 s, so setUpClass
waits until CE has been up for 15 s. If Keycloak cannot issue a bound token, every test is skipped with the reason."""
import time
import unittest

import requests

from lib import (CAL, CAL_USING, CE, CE_DPOP_ORIGIN, ce_start_time, dpop_key, dpop_proof, dpop_token, jkt,
                 new_calendar, account_id, token, payload)

SESSION = "/jmap/session"
WARMUP = 15


def dget(tok, proof, path=SESSION, scheme="DPoP", headers=None):
    h = {"Authorization": "%s %s" % (scheme, tok)}
    if proof is not None:
        h["DPoP"] = proof
    h.update(headers or {})
    return requests.get(CE + path, headers=h, timeout=60, allow_redirects=False)


def url(path=SESSION):
    return CE_DPOP_ORIGIN + path


def challenge(r):
    return r.headers.get("WWW-Authenticate", "")


class Dpop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.tok, cls.key = dpop_token("alice")
        except Exception as e:
            raise unittest.SkipTest("Keycloak cannot issue a DPoP-bound token for client ce-test-dpop: %s" % e)
        try:
            wait = ce_start_time() + WARMUP - time.time()
        except Exception as e:
            raise unittest.SkipTest("cannot determine CE start time (needed to avoid the CE start+10 s proof "
                                    "window): %s" % e)
        if wait > 0:
            time.sleep(wait)

    def fresh(self, tok=None, key=None, **kw):
        return dpop_proof(key or self.key, kw.pop("method", "GET"), kw.pop("url", url()), tok or self.tok, **kw)

    def test_d1_valid_dpop_gives_200(self):
        """Bound token + DPoP scheme + valid proof opens the JMAP session."""
        r = dget(self.tok, self.fresh())
        self.assertEqual(r.status_code, 200, (r.status_code, challenge(r), r.text[:300],
                                              "htu origin used: " + CE_DPOP_ORIGIN))
        self.assertIn(CAL, r.json()["capabilities"])

    def test_d2_bound_token_as_bearer_gives_401(self):
        """A bound token sent as Bearer (with or without a proof) is rejected."""
        self.assertEqual(dget(self.tok, None, scheme="Bearer").status_code, 401)
        r = dget(self.tok, self.fresh(), scheme="Bearer")
        self.assertEqual(r.status_code, 401, r.text[:200])

    def test_d3_replayed_proof_gives_401(self):
        """The same proof (same jti) is accepted once and refused the second time."""
        proof = self.fresh()
        first = dget(self.tok, proof)
        self.assertEqual(first.status_code, 200, (first.status_code, challenge(first)))
        second = dget(self.tok, proof)
        self.assertEqual(second.status_code, 401)
        self.assertTrue(challenge(second).startswith("DPoP"), challenge(second))

    def test_d4_wrong_htu_gives_401(self):
        """A proof made for a different path is rejected with a DPoP challenge."""
        r = dget(self.tok, self.fresh(url=url("/jmap/other")))
        self.assertEqual(r.status_code, 401)
        self.assertTrue(challenge(r).startswith("DPoP"), challenge(r))
        self.assertIn("invalid_dpop_proof", challenge(r))

    def test_d5_wrong_ath_gives_401(self):
        """A proof whose ath belongs to another access token is rejected."""
        other, _ = dpop_token("alice", key=self.key)
        self.assertNotEqual(other, self.tok)
        r = dget(self.tok, self.fresh(tok=other))
        self.assertEqual(r.status_code, 401)
        self.assertTrue(challenge(r).startswith("DPoP"), challenge(r))

    def test_d6_proof_from_other_key_gives_401(self):
        """A proof signed by a key whose thumbprint differs from cnf.jkt is rejected (otherwise valid)."""
        k2 = dpop_key()
        self.assertNotEqual(jkt(k2), jkt(self.key))
        r = dget(self.tok, self.fresh(key=k2))
        self.assertEqual(r.status_code, 401)
        self.assertTrue(challenge(r).startswith("DPoP"), challenge(r))

    def test_d7_unbound_token_with_dpop_scheme_gives_401(self):
        """An unbound ce-test token presented with the DPoP scheme is rejected, even with a valid-looking proof."""
        unbound = token("alice")
        self.assertNotIn("cnf", payload(unbound))
        self.assertEqual(dget(unbound, None, scheme="Bearer").status_code, 200)  # the token itself is good
        r = dget(unbound, self.fresh(tok=unbound))
        self.assertEqual(r.status_code, 401, r.text[:200])

    def test_d8_jmap_post_under_dpop(self):
        """A JMAP POST (Calendar/get) with a fresh proof (htm POST) works and returns real calendar data."""
        unbound = token("alice")                       # same sub => same account; used only to arrange the data
        acct = account_id(unbound)
        cal = new_calendar(unbound, acct)
        r = requests.post(CE + "/jmap", timeout=60, json={
            "using": CAL_USING, "methodCalls": [["Calendar/get", {"accountId": acct, "ids": None}, "c0"]]},
            headers={"Authorization": "DPoP " + self.tok, "DPoP": self.fresh(method="POST", url=url("/jmap"))})
        self.assertEqual(r.status_code, 200, (r.status_code, challenge(r), r.text[:300]))
        name, res, _ = r.json()["methodResponses"][0]
        self.assertEqual(name, "Calendar/get", res)
        self.assertIn(cal, [c["id"] for c in res["list"]])


if __name__ == "__main__":
    unittest.main()
