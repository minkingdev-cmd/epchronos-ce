"""Surface (contract section 1)."""
import re
import subprocess
import unittest

import requests

from lib import CAL_USING, CE, account_id, ce_pid, jmap, session, token

MAIL_PORTS = {25, 465, 587, 143, 993, 110, 995, 4190}


class Surface(unittest.TestCase):
    def test_07_mail_ports_not_listening(self):
        """Section 1: the CE process listens on none of the SMTP/IMAP/POP3/ManageSieve ports."""
        pid = ce_pid()
        out = subprocess.run(["ss", "-ltnp"], capture_output=True, text=True, check=True).stdout
        mine = [l for l in out.splitlines() if "pid=%d," % pid in l]
        self.assertTrue(any(":18191 " in l for l in mine), "CE pid %d is not listening on 18191:\n%s" % (pid, out))
        ports = {int(re.search(r":(\d+)\s", l.split()[3] + " ").group(1)) for l in mine}
        self.assertEqual(ports & MAIL_PORTS, set(), "CE listens on %s" % sorted(ports))

    def test_08_removed_endpoints_are_404(self):
        """Section 1: CardDAV, WebDAV files, autodiscover, MTA-STS and autoconfig endpoints return 404."""
        tok = token("alice")
        for path, method in [("/.well-known/carddav", "GET"), ("/dav/card/", "PROPFIND"), ("/dav/file/", "PROPFIND"),
                             ("/autodiscover/autodiscover.xml", "GET"), ("/.well-known/mta-sts.txt", "GET"),
                             ("/mail/config-v1.1.xml", "GET")]:
            with self.subTest(path):
                r = requests.request(method, CE + path, headers={"Authorization": "Bearer " + tok, "Depth": "0"},
                                     timeout=60, allow_redirects=False)
                self.assertEqual(r.status_code, 404)

    def test_09_no_mail_contacts_sieve(self):
        """Section 1: no mail/contacts/sieve capabilities; Email/get and Mailbox/get are unknownMethod."""
        tok = token("alice")
        caps = session(tok)["capabilities"]
        self.assertEqual([c for c in caps if re.search(r"mail|contacts|sieve", c)], [])
        using = CAL_USING + ["urn:ietf:params:jmap:mail"]
        acct = account_id(tok)
        resp = jmap(tok, [("Email/get", {"accountId": acct, "ids": []}),
                          ("Mailbox/get", {"accountId": acct, "ids": None})], using)
        self.assertEqual([(r[0], r[1].get("type")) for r in resp], [("error", "unknownMethod")] * 2)


if __name__ == "__main__":
    unittest.main()
