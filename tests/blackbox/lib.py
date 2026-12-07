"""Shared helpers for the M1 black-box suite (stdlib unittest + requests only)."""
import base64
import hashlib
import hmac
import json
import os
import subprocess
import threading
import time
import uuid
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
STATE = os.environ.get("BB_STATE", os.path.join(HERE, ".run"))
KC = "http://127.0.0.1:18190"
REALM = KC + "/realms/epchronos-test"
CE = "http://127.0.0.1:18191"
HOOK_PORT = 18192
CAL = "urn:ietf:params:jmap:calendars"
CORE = "urn:ietf:params:jmap:core"
PRINCIPALS = "urn:ietf:params:jmap:principals"
AVAIL = "urn:ietf:params:jmap:principals:availability"
CAL_USING = [CORE, CAL, PRINCIPALS, AVAIL]


def secrets():
    with open(os.path.join(STATE, "secrets.json")) as f:
        return json.load(f)


def token(user, client="ce-test"):
    r = requests.post(REALM + "/protocol/openid-connect/token", timeout=30, data={
        "grant_type": "password", "client_id": client, "username": user,
        "password": secrets()["user_password"]})
    r.raise_for_status()
    return r.json()["access_token"]


# --- DPoP (RFC 9449) helpers -------------------------------------------------------------------------------
# CE builds the expected htu from its configured public https URL (url_https), not from the Host header. The suite's
# CE sets no STALWART_PUBLIC_URL and defaultHostname=localhost, so that is https://localhost (https://127.0.0.1 in a
# dev_mode/stalwart_tests build). Override with BB_DPOP_ORIGIN.
CE_DPOP_ORIGIN = os.environ.get("BB_DPOP_ORIGIN", "https://localhost")


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def dpop_key():
    from cryptography.hazmat.primitives.asymmetric import ec
    return ec.generate_private_key(ec.SECP256R1())


def dpop_jwk(key):
    n = key.public_key().public_numbers()
    return {"kty": "EC", "crv": "P-256", "x": b64u(n.x.to_bytes(32, "big")), "y": b64u(n.y.to_bytes(32, "big"))}


def jkt(key):
    """RFC 7638 thumbprint of the key's public JWK."""
    j = dpop_jwk(key)
    canon = json.dumps({k: j[k] for k in ("crv", "kty", "x", "y")}, separators=(",", ":"), sort_keys=True)
    return b64u(hashlib.sha256(canon.encode()).digest())


def ath(access_token):
    return b64u(hashlib.sha256(access_token.encode()).digest())


def dpop_proof(key, method, url, access_token=None, jti=None, iat=None, typ="dpop+jwt"):
    """Build a DPoP proof JWT (ES256) signed with `key`; `ath` is included when access_token is given."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    header = {"typ": typ, "alg": "ES256", "jwk": dpop_jwk(key)}
    claims = {"jti": jti or uuid.uuid4().hex, "htm": method, "htu": url, "iat": int(time.time()) if iat is None else iat}
    if access_token is not None:
        claims["ath"] = ath(access_token)
    signing = b64u(json.dumps(header, separators=(",", ":")).encode()) + "." + \
        b64u(json.dumps(claims, separators=(",", ":")).encode())
    r, s = decode_dss_signature(key.sign(signing.encode(), ec.ECDSA(hashes.SHA256())))
    return signing + "." + b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def dpop_token(user, key=None, client="ce-test-dpop"):
    """Password-grant token from the DPoP-bound client; the token request carries a proof (htm POST, htu = token
    endpoint). Returns (access_token, key); raises if Keycloak does not issue a token bound to `key`."""
    key = key or dpop_key()
    url = REALM + "/protocol/openid-connect/token"
    r = requests.post(url, timeout=30, headers={"DPoP": dpop_proof(key, "POST", url)}, data={
        "grant_type": "password", "client_id": client, "username": user,
        "password": secrets()["user_password"]})
    r.raise_for_status()
    tok = r.json()["access_token"]
    got = (payload(tok).get("cnf") or {}).get("jkt")
    if got != jkt(key):
        raise RuntimeError("Keycloak issued a token with cnf.jkt=%r, expected %r (token_type %r)"
                           % (got, jkt(key), r.json().get("token_type")))
    return tok, key


def payload(tok):
    p = tok.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def kc_admin(method, path, **kw):
    """Keycloak admin REST call in realm epchronos-test (path relative to /admin/realms/epchronos-test)."""
    r = requests.post(KC + "/realms/master/protocol/openid-connect/token", timeout=30, data={
        "grant_type": "password", "client_id": "admin-cli", "username": "admin",
        "password": secrets()["kc_admin_password"]})
    r.raise_for_status()
    h = {"Authorization": "Bearer " + r.json()["access_token"]}
    return requests.request(method, KC + "/admin/realms/epchronos-test" + path, headers=h, timeout=30, **kw)


def get(path, tok=None, **kw):
    h = dict(kw.pop("headers", {}))
    if tok:
        h["Authorization"] = "Bearer " + tok
    return requests.get(CE + path, headers=h, timeout=60, allow_redirects=False, **kw)


def session(tok):
    # RFC 8620 discovery: /.well-known/jmap redirects (307) to the session resource.
    d = get("/.well-known/jmap", tok)
    assert d.status_code == 307, d.status_code
    r = get(d.headers["Location"], tok)
    r.raise_for_status()
    return r.json()


def account_id(tok):
    return session(tok)["primaryAccounts"][CAL]


def jmap(tok, calls, using=None, raw=False):
    """POST one JMAP request; return the list of method responses (or the Response if raw)."""
    r = requests.post(CE + "/jmap", timeout=120, headers={"Authorization": "Bearer " + tok}, json={
        "using": using or CAL_USING,
        "methodCalls": [[n, a, "c%d" % i] for i, (n, a) in enumerate(calls)]})
    if raw:
        return r
    r.raise_for_status()
    return r.json()["methodResponses"]


def call1(tok, name, args, using=None):
    """Single method call; returns its arguments, failing loudly on a JMAP-level error response."""
    name_r, res, _ = jmap(tok, [(name, args)], using)[0]
    assert name_r == name, "%s -> %s %s" % (name, name_r, res)
    return res


def ok(tok, name, args, using=None):
    """Like call1 but returns None when the server answers with a method-level error or non-200."""
    r = jmap(tok, [(name, args)], using, raw=True)
    if r.status_code != 200:
        return None
    name_r, res, _ = r.json()["methodResponses"][0]
    return res if name_r == name else None


def new_calendar(tok, acct, name=None):
    r = call1(tok, "Calendar/set", {"accountId": acct, "create": {"k": {"name": name or uid()}}})
    assert "k" in r.get("created", {}), r
    return r["created"]["k"]["id"]


def event(uid, title, start, cal_id, tz="Europe/Berlin", duration="PT1H", **extra):
    e = {"@type": "Event", "uid": uid, "title": title, "start": start, "duration": duration,
         "timeZone": tz, "calendarIds": {cal_id: True}}
    e.update(extra)
    return e


def set_events(tok, acct, create=None, update=None, destroy=None, **extra):
    args = {"accountId": acct, **extra}
    if create is not None:
        args["create"] = create
    if update is not None:
        args["update"] = update
    if destroy is not None:
        args["destroy"] = destroy
    return call1(tok, "CalendarEvent/set", args)


def query_expanded(tok, acct, after, before, cal_id=None, uid=None):
    """Expanded occurrence query (UTC window); returns the occurrence objects from CalendarEvent/get."""
    flt = {"after": after, "before": before}
    if cal_id:
        flt["inCalendar"] = cal_id
    if uid:
        flt["uid"] = uid
    q = call1(tok, "CalendarEvent/query", {"accountId": acct, "filter": flt, "expandRecurrences": True,
                                           "timeZone": "UTC", "limit": 5000})
    out = []
    for i in range(0, len(q["ids"]), 200):
        out += call1(tok, "CalendarEvent/get", {"accountId": acct, "ids": q["ids"][i:i + 200]})["list"]
    return out


SEM_START, SEM_END = date(2027, 2, 15), date(2027, 6, 25)   # Monday of an odd ISO week; Europe/Berlin DST change 2027-03-28


def lessons(cal_id, prefix):
    """36 recurring lesson events (weekly, biweekly odd weeks, biweekly even weeks) until semester end.
    Returns (events keyed by uid, expected local start strings keyed by uid)."""
    events, expected = {}, {}
    for i in range(36):
        interval = 1 if i % 3 == 0 else 2
        first = SEM_START + timedelta(days=i % 5 + (7 if i % 3 == 2 else 0))
        start = "%sT%02d:00:00" % (first, 8 + i % 8)
        u = "%s-%02d" % (prefix, i)
        events[u] = event(u, "lesson %d" % i, start, cal_id, recurrenceRule={
            "@type": "RecurrenceRule", "frequency": "weekly", "interval": interval,
            "until": "%sT23:59:59" % SEM_END})
        expected[u] = ["%sT%s" % (first + timedelta(days=7 * interval * k), start[11:])
                       for k in range(100) if first + timedelta(days=7 * interval * k) <= SEM_END]
    return events, expected


def bulk_import(tok, acct, events):
    """Create events (dict key -> event) in chunks of the server's maxObjectsInSet; returns (created, notCreated)."""
    size = session(tok)["capabilities"][CORE]["maxObjectsInSet"]
    keys, created, failed = list(events), {}, {}
    for i in range(0, len(keys), size):
        r = set_events(tok, acct, create={k: events[k] for k in keys[i:i + size]})
        created.update(r.get("created") or {})
        failed.update(r.get("notCreated") or {})
    return created, failed


def ce_pid():
    with open(os.path.join(STATE, "ce", "pid")) as f:
        return int(f.read())


def ce_start_time():
    """Unix start time of the CE process (from /proc)."""
    pid = ce_pid()
    with open("/proc/%d/stat" % pid) as f:
        start_ticks = int(f.read().rsplit(")", 1)[1].split()[19])
    with open("/proc/stat") as f:
        btime = next(int(l.split()[1]) for l in f if l.startswith("btime"))
    return btime + start_ticks / os.sysconf("SC_CLK_TCK")


def ce_script(name):
    subprocess.run([os.path.join(HERE, "ce", name)], check=True, timeout=300)


def wait_for(cond, timeout, step=1.0):
    end = time.time() + timeout
    while time.time() < end:
        v = cond()
        if v:
            return v
        time.sleep(step)
    return None


def reminder_secret():
    with open(os.path.join(STATE, "ce", "reminder_secret")) as f:
        return f.read().strip()


class Receiver:
    """Webhook receiver on 127.0.0.1:18192. `statuses` is a list of status codes to answer with, in order
    (the last one repeats). Every POST is recorded in `.posts` as (headers, raw body)."""

    def __init__(self, statuses=(200,)):
        self.posts, self.statuses, self._lock = [], list(statuses), threading.Lock()
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                with outer._lock:
                    outer.posts.append((dict(self.headers), body))
                    n = len(outer.posts)
                code = outer.statuses[min(n, len(outer.statuses)) - 1]
                self.send_response(code)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass

        self.httpd = HTTPServer(("127.0.0.1", HOOK_PORT), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def bodies(self):
        with self._lock:
            return [json.loads(b) for _, b in self.posts]

    def wait(self, n, timeout):
        return wait_for(lambda: len(self.posts) >= n, timeout, 0.5)


def signature_ok(headers, body):
    want = "sha256=" + hmac.new(reminder_secret().encode(), body, hashlib.sha256).hexdigest()
    got = next((v for k, v in headers.items() if k.lower() == "x-epchronos-signature"), "")
    return hmac.compare_digest(want, got)


def uid():
    return "bb-" + uuid.uuid4().hex


def dav(tok, method, path, **kw):
    """Minimal CalDAV request with the same Bearer token as JMAP; path is relative to the server root."""
    h = {"Authorization": "Bearer " + tok}
    h.update(kw.pop("headers", {}))
    return requests.request(method, CE + path, headers=h, timeout=60, allow_redirects=False, **kw)


def dav_calendar_path(tok, display_name, user=None):
    """CalDAV collection href (with trailing slash) of the calendar whose displayName is display_name
    (in the CalDAV home of `user`, default: the token's own account)."""
    import re
    from urllib.parse import quote
    user = quote(user or session(tok)["username"])
    r = dav(tok, "PROPFIND", "/dav/cal/%s/" % user, headers={"Depth": "1", "Content-Type": "application/xml"},
            data='<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:displayname/></d:prop></d:propfind>')
    assert r.status_code == 207, (r.status_code, r.text[:300])
    for href, name in re.findall(r"<D:href>([^<]*)</D:href>.*?<D:displayname>([^<]*)</D:displayname>", r.text):
        if name == display_name:
            return href
    raise AssertionError("calendar %s not found over CalDAV: %s" % (display_name, r.text[:500]))


def ics(u, summary, start="20270301T100000Z"):
    return ("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//bb//EN\r\nBEGIN:VEVENT\r\nUID:%s\r\nDTSTAMP:20270101T000000Z\r\n"
            "DTSTART:%s\r\nDURATION:PT1H\r\nSUMMARY:%s\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n" % (u, start, summary))


def dav_put(tok, cal_path, u, summary, start="20270301T100000Z"):
    return dav(tok, "PUT", "%s%s.ics" % (cal_path, u), headers={"Content-Type": "text/calendar"},
               data=ics(u, summary, start))


def dav_delete(tok, cal_path, u):
    return dav(tok, "DELETE", "%s%s.ics" % (cal_path, u))
