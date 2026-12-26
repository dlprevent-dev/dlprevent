#!/usr/bin/env python3
"""The rules in a real Wazuh: test_rules.py <container of wazuh/wazuh-manager 4.x>

Copies the rules in, then sends samples through wazuh-logtest. One session,
so the frequency rules see what came before.
"""
import json
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).parent
box = sys.argv[1]


def alert(verdict, user="anna", **more):
    return {"alert": {"id": 1, "origin": "pc01", "process": "curl", "path": "/Finance", "verdict": verdict,
                      **({"user": user} if user != "absent" else {}), **more}}


def audit(action):
    return {"audit": {"id": 7, "user": "admin", "action": action, "detail": {"x": 1}}}


guard = "LLM guard: 1 × prompt injection in the result of tool web_extract, rules x, model m"
CASES = [
    (alert("new"), 100500), (alert("flagged"), 100500), (alert("something_new"), 100500),
    (alert("deviation", "a"), 100501), (alert("hard_limit", "b"), 100502), (alert("denied", "c"), 100503),
    (alert("tamper", "t"), 100505),
    (alert("denied", "d", via=guard), 100504), (alert("flagged", "d", via=guard), 100504),
    (alert("deviation", "e"), 100501), (alert("denied", "e"), 100503), (alert("hard_limit", "e"), 100510),
    *[(alert("denied", None), 100503)] * 4,
    *[(alert("denied", "absent"), 100503)] * 4,
    ({"feed": {"error": "URLError: refused"}}, 100520),
    (audit("alert_ack"), 100530), (audit("agent_revoke"), 100533), (audit("siem_update"), 100533), (audit("agent_maintenance"), 100533),
    (audit("rule_create"), 100530), (audit("user_create"), 100534),
    *[(audit("login_failed"), 100531)] * 4, (audit("login_failed"), 100532),
]


def sh(*cmd, **kw):
    return subprocess.run(["docker", "exec", *cmd], capture_output=True, text=True, **kw)


subprocess.run(["docker", "cp", "-q", HERE / "dlprevent_rules.xml", f"{box}:/var/ossec/etc/rules/"], check=True)
sh(box, "chown", "wazuh:wazuh", "/var/ossec/etc/rules/dlprevent_rules.xml", check=True)
r = sh(box, "/var/ossec/bin/wazuh-analysisd", "-t")
assert r.returncode == 0 and "WARNING" not in r.stderr, r.stderr

lines = "\n".join(json.dumps({"dlprevent": c}) for c, _ in CASES) + "\n"
r = sh("-i", box, "/var/ossec/bin/wazuh-logtest", input=lines)
blocks = (r.stdout + r.stderr).split("**Phase 1:")[1:]
assert len(blocks) == len(CASES), f"{len(blocks)} answers for {len(CASES)} samples\n{r.stderr[-2000:]}"
bad = 0
for (sample, want), block in zip(CASES, blocks):
    ids = re.findall(r"^\s*id: '(\d{6})'", block.split("**Phase 3:")[-1], re.M)
    if ids != [str(want)]:
        bad += 1
        print(f"want {want}, got {ids}: {json.dumps(sample)}")
print(f"{len(CASES) - bad} of {len(CASES)} ok")
sys.exit(bool(bad))
