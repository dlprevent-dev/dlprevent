#!/usr/bin/env python3
"""Install or remove the DLPrevent decoder, rules and monitors in Wazuh 5.0.

    install-wazuh5.py --ca-file root-ca.pem --password-file admin.pw
    install-wazuh5.py --ca-file root-ca.pem --password-file admin.pw --remove

Talks to the Wazuh indexer only. The content goes the documented way, draft ->
test -> custom, and a sample alert has to be recognised in the test space
before it goes live. Changes of your own that still wait in the draft or test
space would be promoted along with it, so the script stops if there are any.
Update: remove, then install. Standard library only.
"""
import argparse
import base64
import json
import pathlib
import ssl
import sys
import time
import urllib.error
import urllib.request

CONTENT = json.loads(pathlib.Path(__file__).with_name("wazuh5-content.json").read_text(encoding="utf-8"))
TITLE = CONTENT["integration"]["metadata"]["title"]
CM = "/_plugins/_content_manager"
SA = "/_plugins/_security_analytics"
MONITORS = "/_plugins/_alerting/monitors"
SAMPLE = {"dlprevent": {"alert": {"id": 0, "kind": "endpoint", "at": "2026-01-01T00:00:00Z", "origin": "install-test",
                                  "user": "test", "process": "test", "path": "/test", "verdict": "denied"}}}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):  # the password stays with the indexer
        return None


class Indexer:
    def __init__(self, args):
        if not args.indexer.startswith("https://"):
            sys.exit("--indexer must start with https://")
        self.url = args.indexer.rstrip("/")
        with open(args.password_file) as f:
            login = f"{args.user}:{f.read().strip()}"
        self.auth = "Basic " + base64.b64encode(login.encode()).decode()
        tls = ssl.create_default_context(cafile=args.ca_file)
        self.http = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=tls))

    def __call__(self, method, path, body=None):
        request = urllib.request.Request(
            self.url + path, method=method, data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": self.auth, "Content-Type": "application/json"})
        try:
            with self.http.open(request, timeout=120) as response:
                return json.load(response)
        except urllib.error.HTTPError as e:
            sys.exit(f"{method} {path}: {e.code} {e.read().decode(errors='replace')[:800]}")
        except urllib.error.URLError as e:
            sys.exit(f"{self.url}: {e.reason}")

    def search(self, path, query, size=1000):
        return self("POST", path, {"size": size, "query": query})["hits"]["hits"]


def documents(call, kind, space):
    """What a space holds of a kind; the index also has records without a space."""
    rows = call.search(f"/wazuh-threatintel-{kind}/_search", {"match_all": {}})
    return [r["_source"]["document"] for r in rows if r["_source"].get("space", {}).get("name") == space]


def policy(call):
    return documents(call, "policies", "draft")[0]


def set_root(call, decoder):
    keep = ("metadata", "integrations", "filters", "enrichments", "enabled",
            "index_unclassified_events", "index_discarded_events")
    now = policy(call)
    call("PUT", f"{CM}/policy/draft", {"resource": {**{k: now[k] for k in keep}, "root_decoder": decoder}})


def installed(call, space="draft"):
    """Our integration in a space, or None."""
    return next((d for d in documents(call, "integrations", space) if d["metadata"]["title"] == TITLE), None)


def pending(call, space):
    changes = call("GET", f"{CM}/promote?space={space}")["changes"]
    return changes, {c["id"] for kind, rows in changes.items() if kind != "policy" for c in rows}


def refuse_foreign(call, ours):
    for space in ("draft", "test"):
        changes, ids = pending(call, space)
        if ids - ours or (changes["policy"] and not ids):
            sys.exit(f"The {space} space holds changes that are not from this script. "
                     "Promote or discard them in the Wazuh dashboard first, then run this again.")


def promote(call, space, ours):
    for _ in range(10):  # a preview right after a write can lag behind the index
        changes, ids = pending(call, space)
        if ids <= ours:
            break
        time.sleep(2)
    else:
        sys.exit(f"Somebody else changed the {space} space meanwhile, stopped before promoting it.")
    if any(changes.values()):
        call("POST", f"{CM}/promote", {"space": space, "changes": changes})


def install(call):
    if installed(call) or installed(call, "custom"):
        sys.exit("Already there, complete or not. Run it with --remove first.")
    refuse_foreign(call, set())

    integration = call("POST", f"{CM}/integrations", {"resource": CONTENT["integration"]})["message"]
    decoder = call("POST", f"{CM}/decoders", {"integration": integration, "resource": CONTENT["decoder"]})["message"]
    rules = [call("POST", f"{CM}/rules", {"integration": integration, "resource": r})["message"]
             for r in CONTENT["rules"]]
    ours = {integration, decoder, *rules}
    # A space needs a root decoder. Yours stays if there is one, ours then runs
    # below it; otherwise ours is the root and ignores everything else.
    if not policy(call).get("root_decoder"):
        set_root(call, decoder)

    time.sleep(2)
    promote(call, "draft", ours)
    result = call("POST", f"{CM}/logtest", {"integration": integration, "space": "test", "queue": 1,
                                            "location": "dlprevent", "event": json.dumps(SAMPLE), "trace_level": "NONE"})
    if result["message"].get("detection", {}).get("rules_matched") != 1:
        sys.exit("The sample alert was not recognised in the test space, nothing went live. "
                 "If you have a root decoder of your own, it must let JSON events pass. "
                 f"Undo with --remove. Answer: {json.dumps(result)[:800]}")
    promote(call, "test", ours)

    time.sleep(2)
    call("POST", f"{SA}/detectors", {
        "type": "detector", "name": TITLE, "detector_type": TITLE, "enabled": True, "threat_intel_enabled": False,
        "schedule": {"period": {"interval": 1, "unit": "MINUTES"}}, "triggers": [],
        "inputs": [{"detector_input": {"description": "DLPrevent", "indices": ["wazuh-events-v5-security"],
                                       "custom_rules": [{"id": i} for i in rules], "pre_packaged_rules": []}}]})
    for monitor in CONTENT["monitors"]:
        call("POST", MONITORS, monitor)
    print(f"Installed: 1 decoder, {len(rules)} rules, 1 detector, {len(CONTENT['monitors'])} monitors.")


def remove(call):
    ours = set()
    for space in ("draft", "test", "custom"):
        found = installed(call, space)
        if found:
            ours |= {found["id"], *found["rules"], *found["decoders"]}
    refuse_foreign(call, ours)
    names = {m["name"] for m in CONTENT["monitors"]}
    for row in call.search(f"{MONITORS}/_search", {"match_all": {}}):
        monitor = row["_source"].get("monitor", row["_source"])
        if monitor.get("name") in names:
            call("DELETE", f"{MONITORS}/{row['_id']}")
    for row in call.search(f"{SA}/detectors/_search", {"match_all": {}}):
        if row["_source"].get("name") == TITLE and row["_source"].get("detector_type") == TITLE:
            call("DELETE", f"{SA}/detectors/{row['_id']}")

    if not ours:
        print("Nothing left to remove.")
        return
    draft = installed(call)
    if draft:
        if policy(call).get("root_decoder") in draft["decoders"]:
            set_root(call, "")
        for rule in draft["rules"]:
            call("DELETE", f"{CM}/rules/{rule}")
        for decoder in draft["decoders"]:
            call("DELETE", f"{CM}/decoders/{decoder}")
        call("DELETE", f"{CM}/integrations/{draft['id']}")
    for space in ("draft", "test"):
        time.sleep(2)
        promote(call, space, ours)
    print("Removed. Events and findings that are already stored stay.")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--indexer", default="https://localhost:9200", help="default: https://localhost:9200")
    p.add_argument("--user", default="admin", help="default: admin")
    p.add_argument("--password-file", required=True, help="file holding the password (mode 0600)")
    p.add_argument("--ca-file", required=True, help="CA certificate of the indexer")
    p.add_argument("--remove", action="store_true", help="take everything out again")
    args = p.parse_args()
    (remove if args.remove else install)(Indexer(args))


if __name__ == "__main__":
    main()
