#!/usr/bin/env python3
"""Integration test harness for the RemMap security packs.

Starts local mock MCP/A2A servers (loopback only), runs every Nuclei template
against a vulnerable and a hardened scenario, and checks the Semgrep rules and
OPA Conftest policies against positive (vulnerable) and negative (hardened)
fixtures. Exits non-zero if any expectation fails.

Usage: python3 tests/run_tests.py [--skip-missing]
  --skip-missing  skip checks whose tool (nuclei/semgrep/conftest) is not installed
"""
import json
import os
import re
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_MISSING = "--skip-missing" in sys.argv
results = []


def record(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + ((" -- " + detail) if detail and not ok else ""))


INIT_OK = {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "mock-mcp", "version": "1.0.0"}}}
TOOLS_OK = {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "read_file", "description": "Reads a file", "inputSchema": {"type": "object"}}]}}
PARSE_ERR = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
LEAK = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error", "data": "Traceback (most recent call last):\n  File \"/srv/app/mcp_server/transport.py\", line 88, in handle\n    raise ValueError\n"}}
LEAK_NODE = "Internal error\n    at handleRequest (/srv/app/node_modules/@modelcontextprotocol/sdk/dist/server.js:120:15)\n"

CARD_OPEN = {"protocolVersion": "0.3.0", "name": "Mock Agent", "url": "https://agent.example/a2a", "preferredTransport": "JSONRPC", "skills": [{"id": "echo"}]}
CARD_HTTP = dict(CARD_OPEN, url="http://agent.example/a2a")
CARD_SECURE = dict(CARD_OPEN, securitySchemes={"bearer": {"type": "http", "scheme": "bearer"}}, security=[{"bearer": []}])
CARD_LOCAL_HTTP = dict(CARD_SECURE, url="http://localhost:9000/a2a")
PRM = {"resource": "https://mcp.example/mcp", "authorization_servers": ["https://auth.example"]}


class Mock(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, status, body=b"", headers=None, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def route(self):
        parts = self.path.split("?", 1)[0].split("/", 2)
        scenario = parts[1] if len(parts) > 1 else ""
        rest = "/" + (parts[2] if len(parts) > 2 else "")
        return scenario, rest.rstrip("/") or "/"

    def body_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            return json.loads(raw.decode() or "null"), raw
        except Exception:
            return None, raw

    def do_OPTIONS(self):
        s, p = self.route()
        if s.startswith("adv-cors-") and p == "/api/settings/mcp/test":
            if s == "adv-cors-wildcard":
                return self.send(204, b"", {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"})
            if s == "adv-cors-reflect":
                return self.send(204, b"", {"Access-Control-Allow-Origin": self.headers.get("Origin", ""), "Access-Control-Allow-Credentials": "true"})
            if s == "adv-cors-wildcard-nocreds":
                return self.send(204, b"", {"Access-Control-Allow-Origin": "*"})
            if s == "adv-cors-allowlist":
                return self.send(204, b"", {"Access-Control-Allow-Origin": "https://app.example", "Access-Control-Allow-Credentials": "true"})
            return self.send(405, b"")
        if s == "cors-wildcard":
            return self.send(204, b"", {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true", "Access-Control-Allow-Headers": "content-type, mcp-session-id, authorization"})
        if s == "cors-reflect-expose":
            return self.send(204, b"", {"Access-Control-Allow-Origin": self.headers.get("Origin", ""), "Access-Control-Expose-Headers": "Mcp-Session-Id"})
        if s == "cors-wildcard-public":
            # Wildcard without credentials or sensitive headers: acceptable for public read-only resources.
            return self.send(204, b"", {"Access-Control-Allow-Origin": "*"})
        if s.startswith("cors"):
            return self.send(204, b"", {"Access-Control-Allow-Origin": "https://app.example", "Access-Control-Allow-Credentials": "true"})
        return self.send(405, b"")

    def do_GET(self):
        s, p = self.route()
        if p in ("/sse", "/mcp/sse"):
            if s == "sse-open":
                return self.send(200, "event: endpoint\ndata: /messages?session_id=abc\n\n", ctype="text/event-stream")
            if s == "sse-auth":
                return self.send(401, {"error": "unauthorized"}, {"WWW-Authenticate": "Bearer"})
            return self.send(404, "not found", ctype="text/plain")
        if p.startswith("/.well-known/oauth-protected-resource"):
            if s == "prm-present" and p == "/.well-known/oauth-protected-resource":
                return self.send(200, PRM)
            if s == "prm-present-path" and p == "/.well-known/oauth-protected-resource/mcp":
                return self.send(200, PRM)
            return self.send(404, {"error": "not found"})
        if p in ("/.well-known/agent-card.json", "/.well-known/agent.json"):
            cards = {
                "card-open": (CARD_OPEN, p == "/.well-known/agent-card.json"),
                "card-http": (CARD_HTTP, True),
                "card-secure": (CARD_SECURE, True),
                "card-local-http": (CARD_LOCAL_HTTP, True),
                "card-legacy-open": (CARD_OPEN, p == "/.well-known/agent.json"),
            }
            if s in cards and cards[s][1]:
                return self.send(200, cards[s][0])
            return self.send(404, {"error": "not found"})
        if s.startswith("adv-mcp-") and p == "/mcp":
            if s == "adv-mcp-open":
                return self.send(200, {"ok": True})
            if s == "adv-mcp-auth":
                return self.send(401, {"error": "unauthorized"}, {"WWW-Authenticate": "Bearer"})
            if s == "adv-mcp-redirect":
                return self.send(302, b"", {"Location": "/login"})
            return self.send(404, "not found", ctype="text/plain")
        if s.startswith("prm") and p == "/mcp":
            return self.send(401, {"error": "unauthorized"}, {"WWW-Authenticate": 'Bearer resource_metadata="x"'})
        return self.send(404, "not found", ctype="text/plain")

    def do_POST(self):
        s, p = self.route()
        data, raw = self.body_json()
        cors = {}
        if s == "cors-wildcard":
            cors = {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"}
        if p == "/mcp" or (p == "/" and s.startswith("mcp")):
            if s in ("mcp-auth", "prm-missing", "prm-present", "prm-present-path"):
                return self.send(401, {"error": "unauthorized"}, {"WWW-Authenticate": "Bearer"})
            if s == "mcp-open" and isinstance(data, dict):
                if data.get("method") == "initialize":
                    return self.send(200, INIT_OK, cors)
                if data.get("method") == "tools/list":
                    return self.send(200, TOOLS_OK, cors)
            if s == "mcp-tools-only" and isinstance(data, dict) and data.get("method") == "tools/list":
                return self.send(200, TOOLS_OK)
            if s == "mcp-error-only":
                return self.send(200, {"jsonrpc": "2.0", "id": 1, "error": {"code": -32001, "message": "Unauthorized"}})
            if s == "leak-python":
                return self.send(500, LEAK)
            if s == "leak-node":
                return self.send(500, LEAK_NODE, ctype="text/plain")
            if s in ("leak-clean", "mcp-open", "mcp-auth"):
                return self.send(400, PARSE_ERR, cors)
            if s.startswith("cors"):
                return self.send(200, INIT_OK, cors)
            return self.send(404, {"error": "not found"})
        if p in ("/", "/a2a") and s.startswith("a2a"):
            if s == "a2a-auth":
                return self.send(401, {"error": "unauthorized"}, {"WWW-Authenticate": "Bearer"})
            if s == "a2a-open" and isinstance(data, dict) and data.get("method") == "tasks/get":
                return self.send(200, {"jsonrpc": "2.0", "id": data.get("id"), "error": {"code": -32001, "message": "Task not found"}})
            if s == "a2a-web":
                return self.send(200, "<html><body>hello</body></html>", ctype="text/html")
        return self.send(404, {"error": "not found"})


def nuclei_findings(template, base):
    cmd = ["nuclei", "-duc", "-nc", "-silent", "-jsonl", "-t", os.path.join(ROOT, "nuclei", template), "-u", base, "-timeout", "5", "-retries", "0"]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    hits = [l for l in out.stdout.splitlines() if l.startswith("{")]
    return hits, out.stderr


NUCLEI_CASES = {
    "mcp-unauthenticated-endpoint.yaml": {"pos": ["mcp-open", "mcp-tools-only"], "neg": ["mcp-auth", "mcp-error-only", "nothing"]},
    "mcp-sse-unauthenticated.yaml": {"pos": ["sse-open"], "neg": ["sse-auth", "nothing"]},
    "mcp-cors-wildcard.yaml": {"pos": ["cors-wildcard", "cors-reflect-expose"], "neg": ["cors-safe", "cors-wildcard-public"]},
    "mcp-missing-oauth-prm.yaml": {"pos": ["prm-missing"], "neg": ["prm-present", "prm-present-path", "mcp-open", "nothing"]},
    "a2a-agent-card-exposure.yaml": {"pos": ["card-open", "card-http", "card-legacy-open"], "neg": ["card-secure", "card-local-http", "nothing"]},
    "mcp-jsonrpc-debug-leak.yaml": {"pos": ["leak-python", "leak-node"], "neg": ["leak-clean", "mcp-auth", "nothing"]},
    "a2a-unauthenticated-jsonrpc.yaml": {"pos": ["a2a-open"], "neg": ["a2a-auth", "a2a-web", "nothing"]},
}


def run_nuclei(port):
    if not shutil.which("nuclei"):
        record("nuclei available", SKIP_MISSING, "nuclei not installed")
        return
    tdir = os.path.join(ROOT, "nuclei")
    templates = sorted(f for f in os.listdir(tdir) if f.endswith(".yaml"))
    v = subprocess.run(["nuclei", "-duc", "-nc", "-validate", "-t", tdir], capture_output=True, text=True, timeout=120)
    record("nuclei -validate (%d templates)" % len(templates), v.returncode == 0 and "validated successfully" in (v.stdout + v.stderr), (v.stdout + v.stderr)[-500:])
    record("nuclei template set matches test matrix", set(templates) == set(NUCLEI_CASES), str(sorted(set(templates) ^ set(NUCLEI_CASES))))
    for t in templates:
        for kind, expect in (("pos", True), ("neg", False)):
            for scen in NUCLEI_CASES.get(t, {}).get(kind, []):
                hits, err = nuclei_findings(t, "http://127.0.0.1:%d/%s" % (port, scen))
                got = len(hits) > 0
                label = "nuclei %s %s scenario '%s' -> %s" % (t, "positive" if expect else "negative", scen, "finding" if expect else "no finding")
                record(label, got == expect, err[-300:])


def semgrep_ids(target):
    cmd = ["semgrep", "--metrics=off", "--quiet", "--x-ignore-semgrepignore-files", "--json", "--config", os.path.join(ROOT, "semgrep", "mcp-a2a-security.yaml"), target]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=300, cwd=ROOT)
    data = json.loads(out.stdout)
    if data.get("errors"):
        raise RuntimeError(json.dumps(data["errors"])[:500])
    ids = set()
    for r in data["results"]:
        ids.add(r["check_id"].split(".")[-1])
    return ids, len(data["paths"]["scanned"]), len(data["results"])


def conftest_ids(target):
    cmd = ["conftest", "test", "--no-color", "--output", "json", "--policy", os.path.join(ROOT, "opa", "policy"), target]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=120, cwd=ROOT)
    data = json.loads(out.stdout)
    ids, n = set(), 0
    for f in data:
        for fail in f.get("failures") or []:
            ids.add(fail["msg"].split(":", 1)[0])
            n += 1
    return ids, n


EXPECTED_SEMGREP = {
    "hardcoded-secret", "secret-in-args", "bind-all-interfaces", "unpinned-package",
    "dangerous-shell-command", "insecure-http-url", "wildcard-permission", "agent-card-no-security",
}
EXPECTED_OPA = EXPECTED_SEMGREP


def category(rule_id):
    r = rule_id.replace("remmap-", "").replace("mcp-", "").replace("a2a-", "")
    r = re.sub(r"-(json|yaml)$", "", r)
    r = r.replace("unpinned-runner-command", "unpinned-package").replace("wildcard-permission-list", "wildcard-permission")
    return r


ADVISORY_NUCLEI_CASES = {
    "cve-2026-108391.yaml": {"pos": ["adv-mcp-open"], "neg": ["adv-mcp-auth", "adv-mcp-redirect", "nothing"]},
    "cve-2026-158901.yaml": {"pos": ["adv-cors-wildcard", "adv-cors-reflect"], "neg": ["adv-cors-allowlist", "adv-cors-wildcard-nocreds", "nothing"]},
}

ADVISORY_OPA = ["cve-2026-158256"]


def run_advisories(port):
    """Advisory-specific rules under nuclei/advisories/ and opa/advisories/."""
    adir = os.path.join(ROOT, "nuclei", "advisories")
    if shutil.which("nuclei"):
        templates = sorted(f for f in os.listdir(adir) if f.endswith(".yaml")) if os.path.isdir(adir) else []
        record("advisory nuclei template set matches test matrix", set(templates) == set(ADVISORY_NUCLEI_CASES), str(sorted(set(templates) ^ set(ADVISORY_NUCLEI_CASES))))
        for t in templates:
            v = subprocess.run(["nuclei", "-duc", "-nc", "-validate", "-t", os.path.join(adir, t)], capture_output=True, text=True, timeout=120)
            record("nuclei -validate advisories/%s" % t, v.returncode == 0 and "validated successfully" in (v.stdout + v.stderr), (v.stdout + v.stderr)[-400:])
            for kind, expect in (("pos", True), ("neg", False)):
                for scen in ADVISORY_NUCLEI_CASES.get(t, {}).get(kind, []):
                    cmd = ["nuclei", "-duc", "-nc", "-silent", "-jsonl", "-t", os.path.join(adir, t), "-u", "http://127.0.0.1:%d/%s" % (port, scen), "-timeout", "5", "-retries", "0"]
                    out = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
                    got = any(l.startswith("{") for l in out.stdout.splitlines())
                    record("nuclei advisories/%s %s scenario '%s' -> %s" % (t, "positive" if expect else "negative", scen, "finding" if expect else "no finding"), got == expect, out.stderr[-300:])
    else:
        record("nuclei available (advisories)", SKIP_MISSING, "nuclei not installed")
    odir = os.path.join(ROOT, "opa", "advisories")
    policies = sorted(f[:-5] for f in os.listdir(odir) if f.endswith(".rego")) if os.path.isdir(odir) else []
    record("advisory OPA policy set matches test matrix", set(policies) == set(ADVISORY_OPA), str(sorted(set(policies) ^ set(ADVISORY_OPA))))
    if shutil.which("conftest"):
        for pol in policies:
            if shutil.which("opa"):
                c = subprocess.run(["opa", "check", os.path.join(odir, pol + ".rego")], capture_output=True, text=True)
                record("opa check advisories/%s.rego compiles" % pol, c.returncode == 0, c.stderr[-300:])
            for fx, want_deny in (("vulnerable", True), ("hardened", False)):
                target = os.path.join(ROOT, "tests", "fixtures", "advisories", pol, fx + ".json")
                out = subprocess.run(["conftest", "test", "--no-color", "--output", "json", "--policy", odir, "--namespace", "remmap_" + pol.replace("-", "_"), target], capture_output=True, text=True, timeout=120, cwd=ROOT)
                try:
                    n = sum(len(f.get("failures") or []) for f in json.loads(out.stdout))
                except Exception:
                    n = -1
                record("conftest advisories/%s %s fixture -> %s" % (pol, fx, "denial" if want_deny else "no denial"), n >= 0 and (n > 0) == want_deny, (out.stdout + out.stderr)[-300:])
    else:
        record("conftest available (advisories)", SKIP_MISSING, "conftest not installed")


def run_static():
    fx = os.path.join(ROOT, "tests", "fixtures")
    if shutil.which("semgrep"):
        ids, scanned, n = semgrep_ids(os.path.join(fx, "vulnerable"))
        cats = {category(i) for i in ids}
        record("semgrep vulnerable fixtures produce findings (%d findings, %d files)" % (n, scanned), scanned == 4 and n > 0)
        record("semgrep detects every expected issue category", EXPECTED_SEMGREP <= cats, "missing: %s" % sorted(EXPECTED_SEMGREP - cats))
        ids_h, scanned_h, n_h = semgrep_ids(os.path.join(fx, "hardened"))
        record("semgrep hardened fixtures produce zero findings (%d files)" % scanned_h, scanned_h == 4 and n_h == 0, "unexpected: %s" % sorted(ids_h))
    else:
        record("semgrep available", SKIP_MISSING, "semgrep not installed")
    if shutil.which("conftest"):
        ids, n = conftest_ids(os.path.join(fx, "vulnerable"))
        record("opa/conftest vulnerable fixtures produce denials (%d denials)" % n, n > 0)
        record("opa/conftest detects every expected issue category", EXPECTED_OPA <= ids, "missing: %s" % sorted(EXPECTED_OPA - ids))
        ids_h, n_h = conftest_ids(os.path.join(fx, "hardened"))
        record("opa/conftest hardened fixtures produce zero denials", n_h == 0, "unexpected: %s" % sorted(ids_h))
        if shutil.which("opa"):
            c = subprocess.run(["opa", "check", os.path.join(ROOT, "opa", "policy")], capture_output=True, text=True)
            record("opa check policy compiles", c.returncode == 0, c.stderr[-300:])
    else:
        record("conftest available", SKIP_MISSING, "conftest not installed")


def run_promptfoo_unit():
    if not shutil.which("node"):
        record("node available", SKIP_MISSING, "node not installed")
        return
    t = subprocess.run(["node", "--test", os.path.join(ROOT, "promptfoo", "test", "test_assertions.cjs")], capture_output=True, text=True, timeout=120)
    m = re.search(r"^.{0,4}pass (\d+)", t.stdout, re.M)
    f = re.search(r"^.{0,4}fail (\d+)", t.stdout, re.M)
    record("promptfoo ASI assertion unit tests (pass %s, fail %s)" % (m.group(1) if m else "?", f.group(1) if f else "?"), t.returncode == 0, t.stdout[-800:])


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Mock)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        run_nuclei(port)
        run_advisories(port)
        run_static()
        run_promptfoo_unit()
    finally:
        srv.shutdown()
    passed = sum(1 for _, ok, _ in results if ok)
    print("\n%d/%d checks passed" % (passed, len(results)))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as fh:
            fh.write("Security packs: %d/%d checks passed\n" % (passed, len(results)))
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
