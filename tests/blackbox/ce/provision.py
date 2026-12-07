#!/usr/bin/env python3
"""Provision CE through the supported registry JMAP API (urn:stalwart:jmap) as the recovery admin.

  provision.py bootstrap   server in bootstrap mode: x:Bootstrap/set (data store, default domain default.example)
  provision.py configure   server in recovery mode: tenant-bound OIDC directory (claimTenant), authentication,
                            domains tenant-a.example (binding 101) and tenant-b.example (binding 202), HTTP listener
"""
import json
import os
import sys

import requests

STATE = os.environ.get("BB_STATE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".run"))
CE = "http://127.0.0.1:18191"
ISSUER = "http://127.0.0.1:18190/realms/epchronos-test"
USING = ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"]
workdir = os.path.join(STATE, "ce")
auth = ("admin", open(os.path.join(workdir, "admin_password")).read().strip())


def call(method, args):
    sess = requests.get(CE + "/.well-known/jmap", auth=auth, timeout=30)
    sess.raise_for_status()
    sess = sess.json()
    acct = sess.get("primaryAccounts", {}).get("urn:stalwart:jmap") or next(iter(sess["accounts"]))
    r = requests.post(CE + "/jmap", auth=auth, timeout=120,
                      json={"using": USING, "methodCalls": [[method, {"accountId": acct, **args}, "c0"]]})
    r.raise_for_status()
    name, res, _ = r.json()["methodResponses"][0]
    if name != method:
        sys.exit("%s failed: %s %s" % (method, name, json.dumps(res)))
    return res


def set_ok(method, args, key):
    res = call(method, args)
    bad = {**res.get("notCreated", {}), **res.get("notUpdated", {})}
    if bad:
        sys.exit("%s failed: %s" % (method, json.dumps(bad)))
    return res


def singleton_id(obj):
    # Registry singletons use the fixed id "singleton"; an unset singleton is not returned by ids:null
    # (crates/jmap/src/registry/get.rs:357).
    return call("x:%s/get" % obj, {"ids": ["singleton"]})["list"][0]["id"]


def bootstrap():
    sid = singleton_id("Bootstrap")
    res = set_ok("x:Bootstrap/set", {"update": {sid: {
        "defaultDomain": "default.example",
        "defaultHostname": "localhost",
        "dataStore": {"@type": "RocksDb", "path": os.path.join(workdir, "data")},
        "directory": {"@type": "Internal"},
        "generateDkimKeys": False,
        "requestTlsCertificate": False,
        "tracer": {"@type": "Log", "path": os.path.join(workdir, "logs")},
    }}}, sid)
    print("bootstrap ok:", sorted(res.get("updated", {})))


def configure():
    d = set_ok("x:Directory/set", {"create": {"d": {
        "@type": "Oidc",
        "description": "epchronos-test realm",
        "issuerUrl": ISSUER,
        "acceptedAudiences": {"epchronos-ce": True},
        "unscopedTokens": "reject",
        # Tenant-bound mode: account = <claimUsername value>@<domain whose tenantBinding equals the claimTenant value>.
        "claimUsername": "sub",
        "claimTenant": "tid",
    }}}, "d")
    dir_id = d["created"]["d"]["id"]
    sid = singleton_id("Authentication")
    set_ok("x:Authentication/set", {"update": {sid: {"directoryId": dir_id}}}, sid)
    # Bound domains are created with their binding (a binding cannot be added to a domain that already has accounts;
    # the bootstrap default domain already holds the admin account, so it stays unbound and unused by tokens).
    for key, name, binding in (("a", "tenant-a.example", "101"), ("b", "tenant-b.example", "202")):
        set_ok("x:Domain/set", {"create": {key: {
            "name": name, "enable": True, "tenantBinding": binding,
            "certificateManagement": {"@type": "Manual"},
            "dkimManagement": {"@type": "Manual"},
            "dnsManagement": {"@type": "Manual"},
        }}}, key)
    # Operator setting: the native alarm scheduler computes the next alarm no earlier than now + minTriggerInterval
    # (default 1 h). The recurring-reminder tests use occurrences 2 minutes apart, so lower it to 30 s.
    alarm = singleton_id("CalendarAlarm")
    set_ok("x:CalendarAlarm/set", {"update": {alarm: {"minTriggerInterval": 30000}}}, alarm)
    set_ok("x:NetworkListener/set", {"create": {"http": {
        "name": "http", "protocol": "http", "bind": {"127.0.0.1:18191": True}, "useTls": False, "implicitTls": False,
    }}}, "http")
    print("configure ok: directory %s, domains tenant-a (101) / tenant-b (202), listener 127.0.0.1:18191" % dir_id)


if __name__ == "__main__":
    {"bootstrap": bootstrap, "configure": configure}[sys.argv[1]]()
