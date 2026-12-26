#!/usr/bin/env python3
"""The Wazuh 5.0 content in a real indexer, after install-wazuh5.py.

    test_wazuh5.py --indexer https://wazuh.indexer:9200 --ca-file ca.pem --password-file pw

Sends samples through logtest in the custom space. Stores nothing.
"""
import importlib.util
import json
import pathlib
import sys
from concurrent.futures import ThreadPoolExecutor

spec = importlib.util.spec_from_file_location("i", pathlib.Path(__file__).with_name("install-wazuh5.py"))
inst = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inst)
RULE = {k: r["metadata"]["title"] for k, r in zip(
    ("notice", "deviation", "hard_limit", "denied", "tamper", "guard", "feed", "audit", "login", "protection", "account"),
    inst.CONTENT["rules"])}


def alert(verdict, **more):
    return {"alert": {"id": 1, "kind": "endpoint", "at": "2026-12-24T10:00:00.123456Z", "origin": "pc-ü", "user": "anna",
                      "path": "C:\\Finance", "process": "curl", "files": 2, "bytes": 10, "verdict": verdict, **more}}


def audit(action):
    return {"audit": {"id": 7, "user": "admin", "action": action, "detail": {"x": 1}, "seal": "ab"}}


GUARD = {"via": "LLM guard: 1 × prompt injection in the result of tool web_extract, rules x, model m"}
NULLS = dict.fromkeys(("user", "path", "process", "remote", "via", "reason", "rule", "link"))
CASES = [
    (alert("new"), "notice", {}), (alert("something_new"), "notice", {}),
    (alert("deviation"), "deviation", {"user.name": "anna", "host.name": "pc-ü", "file.path": "C:\\Finance", "event.id": "1"}),
    (alert("hard_limit"), "hard_limit", {}),
    (alert("denied", remote="203.0.113.9:443"), "denied", {"destination.ip": "203.0.113.9", "destination.port": 443}),
    (alert("denied", remote="[2001:db8::1]:443"), "denied", {"destination.ip": "2001:db8::1", "destination.port": 443}),
    (alert("denied", remote="2001:db8::1"), "denied", {"destination.ip": "2001:db8::1", "destination.port": None}),
    (alert("denied", remote="203.0.113.9"), "denied", {"destination.ip": "203.0.113.9"}),
    (alert("denied", remote="https://drive.example/up?x=1:2"), "denied", {"destination.address": "https://drive.example/up?x=1:2", "destination.ip": None}),
    (alert("denied", **NULLS), "denied", {"user.name": None, "event.action": "denied"}),
    (alert("tamper"), "tamper", {"event.action": "tamper"}),
    (alert("denied", **GUARD), "guard", {}), (alert("flagged", **GUARD), "guard", {"message": GUARD["via"]}),
    ({"feed": {"error": "URLError: refused"}}, "feed", {}),
    (audit("alert_ack"), "audit", {}), (audit("rule_create"), "audit", {}), (audit("agent_revoke"), "protection", {}),
    (audit("siem_update"), "protection", {}), (audit("agent_maintenance"), "protection", {}), (audit("user_create"), "account", {}), (audit("login_failed"), "login", {}),
]


def field(doc, path):
    for part in path.split("."):
        doc = doc.get(part) if isinstance(doc, dict) else None
    return doc


def main():
    p = inst.argparse.ArgumentParser()
    p.add_argument("--indexer", default="https://localhost:9200")
    p.add_argument("--user", default="admin")
    p.add_argument("--password-file", required=True)
    p.add_argument("--ca-file", required=True)
    call = inst.Indexer(p.parse_args())
    ours = inst.installed(call, "custom") or sys.exit("not installed")

    def logtest(event):
        return call("POST", f"{inst.CM}/logtest", {"integration": ours["id"], "space": "custom", "queue": 1,
                                                    "location": "t", "event": event, "trace_level": "NONE"})["message"]

    def check(case):
        sample, want, fields = case
        problems = []
        for sep in ((", ", ": "), (",", ":")):  # the script's spacing and the connector's
            answer = logtest(json.dumps({"dlprevent": sample}, separators=sep, ensure_ascii=sep[1] == ": "))
            got = [m["rule"]["title"] for m in answer.get("detection", {}).get("matches", [])]
            out = answer["normalization"].get("output", {})
            problems += [f"want {RULE[want]!r}, got {got}"] if got != [RULE[want]] else []
            problems += [f"{k}: want {v!r}, got {field(out, k)!r}" for k, v in fields.items() if field(out, k) != v]
            valid = answer["normalization"].get("validation", {})
            problems += [] if valid.get("valid") else [f"schema: {valid}"]
        return problems and f"{json.dumps(sample, ensure_ascii=False)}\n   " + "\n   ".join(problems)

    with ThreadPoolExecutor(4) as pool:
        bad = [b for b in pool.map(check, CASES) if b]
    other = logtest('Dec 24 10:00:00 host sshd[1]: Failed password for root from 10.0.0.1 port 22 ssh2')
    if "dlprevent" in json.dumps(other["normalization"].get("output", {}).get("wazuh", {}).get("integration", {})):
        bad.append("a foreign event was taken for ours")
    print("\n".join([*bad, f"{len(CASES) + 1 - len(bad)} of {len(CASES) + 1} ok"]))
    sys.exit(bool(bad))


if __name__ == "__main__":
    main()
