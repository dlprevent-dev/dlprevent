#!/usr/bin/env python3
"""dlprevent-alerts.py against a fake central server over TLS. Needs openssl."""
import http.server
import json
import pathlib
import ssl
import subprocess
import sys
import tempfile
import threading
import urllib.parse

HERE = pathlib.Path(__file__).parent
ROWS, SEEN_KEYS, MODE = [], [], {"redirect": None}


def row(i, verdict="denied", **more):
    return {"id": i, "kind": "endpoint", "at": "2026-12-24T10:00:00Z", "origin_name": "pc01",
            "user_display": "anna", "user_key": "S-1", "path": "/Finance", "process": "curl",
            "file_count": 2, "bytes": 10, "remote": "203.0.113.9", "verdict": verdict,
            "reason": None, "detail": {}, **more}


class Central(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        SEEN_KEYS.append(self.headers.get("Authorization"))
        if MODE["redirect"]:
            self.send_response(302)
            self.send_header("Location", MODE["redirect"])
            self.end_headers()
            return
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
        start = int(q["offset"])
        body = json.dumps(ROWS[::-1][start:start + int(q["limit"])]).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


with tempfile.TemporaryDirectory() as tmp:
    tmp = pathlib.Path(tmp)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost", "-keyout", tmp / "k.pem", "-out", tmp / "c.pem"],
                   check=True, capture_output=True)
    (tmp / "key").write_text("dlp_test\n")
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Central)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(tmp / "c.pem", tmp / "k.pem")
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"https://localhost:{server.server_port}"

    def run(*extra, url=url, ca=True):
        cmd = [sys.executable, HERE / "dlprevent-alerts.py", "--url", url, "--key-file", tmp / "key",
               "--state", tmp / "state", *(["--ca-file", tmp / "c.pem"] if ca else []), *extra]
        r = subprocess.run(cmd, capture_output=True, text=True)
        return r.returncode, [json.loads(line)["dlprevent"] for line in r.stdout.splitlines()]

    ROWS += [row(1), row(2)]
    assert run() == (0, []), "the first run only notes what is there"
    assert SEEN_KEYS[-1] == "Bearer dlp_test"

    ROWS += [row(i) for i in range(3, 1204)]  # three pages
    code, out = run()
    assert [e["alert"]["id"] for e in out] == list(range(3, 1204)), "all pages, oldest first, none twice"
    assert "reason" not in out[0]["alert"] and out[0]["alert"]["user"] == "anna"
    assert run() == (0, [])

    ROWS[0] = row(1, "hard_limit")
    assert [e["alert"]["verdict"] for e in run()[1]] == ["hard_limit"], "a new verdict is reported again"

    ROWS.append(row(2000, "learning"))
    assert run() == (0, []), "the learning phase stays silent"
    ROWS[-1] = row(2000, "deviation", detail={"via": "read by cat"})
    ROWS.append(row(2001, detail={"via": "LLM guard: 1 × prompt injection"}))
    out = run()[1]
    assert "via" not in out[0]["alert"] and out[1]["alert"]["via"].startswith("LLM guard:")

    before = (tmp / "state").read_text()
    ROWS.append(row(3000))
    for bad in ({"ca": False}, {"url": url.replace("https", "http")}, {"url": "https://localhost:1"}):
        code, out = run(**bad)
        assert code == 1 and "error" in out[0]["feed"], bad
    calls = len(SEEN_KEYS)
    MODE["redirect"] = url + "/elsewhere"
    assert run()[0] == 1 and len(SEEN_KEYS) == calls + 1, "the key does not follow a redirect"
    MODE["redirect"] = None
    assert (tmp / "state").read_text() == before
    assert [e["alert"]["id"] for e in run()[1]] == [3000], "an outage loses nothing"

    (tmp / "state").write_text("{broken")
    assert run()[0] == 1, "a broken state file is no first run"
print("ok")
