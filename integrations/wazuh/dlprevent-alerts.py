#!/usr/bin/env python3
"""Fetch new DLPrevent alerts and print one JSON line each, for Wazuh.

Run by the Wazuh `command` module, see README.md. Standard library only.

An alert is printed when it is first seen and again when its verdict changes.
The first run prints nothing: it only notes what is already there. State is
saved after printing, so a crash repeats alerts instead of losing them.
"""
import argparse
import json
import os
import sys
import urllib.parse
import urllib.request

PAGE = 500  # the most the server returns at once


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib would carry the API key along to wherever a redirect points."""

    def redirect_request(self, *_):
        return None


def fetch(args):
    """Every alert of the last --hours, newest first."""
    import ssl

    if not args.url.startswith("https://"):
        raise ValueError("--url must start with https://")
    with open(args.key_file) as f:
        key = f.read().strip()
    tls = ssl.create_default_context(cafile=args.ca_file)
    http = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=tls))
    rows = []
    while True:
        query = urllib.parse.urlencode({
            "category": "all" if args.notices else "alerts",
            "hours": args.hours, "sort": "at", "dir": "desc",
            "limit": PAGE, "offset": len(rows),
        })
        request = urllib.request.Request(
            f"{args.url.rstrip('/')}/api/alerts?{query}",
            headers={"Authorization": f"Bearer {key}"})
        with http.open(request, timeout=20) as response:
            page = json.load(response)
        rows += page
        if len(page) < PAGE:
            return rows


def event(row, url):
    """The same fields the Enterprise syslog connector sends."""
    via = (row.get("detail") or {}).get("via") or ""
    alert = {
        "id": row["id"], "kind": row["kind"], "at": row["at"],
        "origin": row["origin_name"],
        "user": row["user_display"] or row["user_key"],
        "path": row["path"], "process": row["process"],
        "files": row["file_count"], "bytes": row["bytes"],
        "remote": row["remote"],
        "via": via if via.startswith("LLM guard:") else None,
        "verdict": row["verdict"], "reason": row["reason"],
        "link": f"{url.rstrip('/')}/alerts?alert={row['id']}",
    }
    return {"dlprevent": {"alert": {k: v for k, v in alert.items() if v is not None}}}


def fresh(rows, seen):
    """Rows not reported with this verdict yet, oldest first."""
    out = {}
    for row in rows:  # a row can sit on two pages if the list moved
        if row["verdict"] != "learning" and seen.get(str(row["id"])) != row["verdict"]:
            out[row["id"]] = row
    return [out[i] for i in sorted(out)]


def load(path):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def save(path, seen):
    # ponytail: keeps the newest 100000 ids; a database if that is ever too few
    newest = sorted(seen, key=int)[-100_000:]
    with open(path + ".tmp", "w") as f:
        json.dump({i: seen[i] for i in newest}, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + ".tmp", path)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", required=True, help="dashboard address, https://central:8443")
    p.add_argument("--key-file", required=True, help="file holding the API key (mode 0600)")
    p.add_argument("--state", required=True, help="file that remembers what was reported")
    p.add_argument("--ca-file", help="CA certificate of the dashboard; default: the system's")
    p.add_argument("--hours", type=int, default=168, help="how far back an offline agent may report (default 168)")
    p.add_argument("--notices", action="store_true", help="also notices, not only alarms")
    args = p.parse_args()
    try:
        os.umask(0o077)
        seen = load(args.state)
        rows = fetch(args)
        if seen is not None:
            for row in fresh(rows, seen):
                print(json.dumps(event(row, args.url)), flush=True)
        save(args.state, {**(seen or {}), **{str(r["id"]): r["verdict"] for r in rows}})
    except Exception as e:  # a feed that dies silently looks like a quiet day
        print(json.dumps({"dlprevent": {"feed": {"error": f"{type(e).__name__}: {e}"}}}))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
