"""Web UI của Sentinel: kiểm form (fail closed), guard HTTP của UI, và một lượt quét thật qua UI
tới một lab loopback tự chứa trong file này. Không mock HTTP, không Internet, không LLM, không graph."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.coordinator.validation import InputValidationError   # noqa: E402

# Lab: route thật (GROUND_TRUTH); path lạ ở gốc -> soft-404 (200 HTML lặp lại path); /api/ lạ -> JSON 404.
SHELL = ("<!doctype html><html><head><title>Acme Shop</title></head><body>{body}"
         "<script src=\"/static/app.js\"></script></body></html>")
JS = "const api = {list: () => fetch('/api/v1/users'), orders: () => fetch('/api/v1/orders')};\n"
JSON_ROUTES = {"/api/v1/users": {"users": [{"id": 1}]}, "/api/v1/orders": {"orders": []},
               "/api/v1/users/export": {"rows": 3}, "/api/v1/products": {"products": []},
               "/health": {"status": "ok"}}
HTML_ROUTES = {"/": '<a href="/products">Products</a> <a href="/about">About</a>',
               "/products": " ".join(f'<a href="/products/{i}">p{i}</a>' for i in range(1, 6)),
               "/about": "<h1>About</h1>", "/contact": "<h1>Contact</h1>",
               **{f"/products/{i}": f"<h1>Product {i}</h1>" for i in range(1, 6)}}
GROUND_TRUTH = set(JSON_ROUTES) | set(HTML_ROUTES) | {"/static/app.js", "/robots.txt", "/admin"}


class LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, body, ctype):
        data = body.encode()
        with self.server.lock:
            self.server.rows.append({"path": self.path.split("?", 1)[0], "status": status})
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in HTML_ROUTES:
            self._send(200, SHELL.format(body=HTML_ROUTES[path]), "text/html; charset=utf-8")
        elif path in JSON_ROUTES:
            self._send(200, json.dumps(JSON_ROUTES[path]), "application/json")
        elif path == "/static/app.js":
            self._send(200, JS, "application/javascript")
        elif path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /admin\n", "text/plain")
        elif path == "/admin":
            self._send(403, SHELL.format(body="<h1>Forbidden</h1>"), "text/html; charset=utf-8")
        elif path.startswith("/api/"):
            self._send(404, json.dumps({"error": "not found", "path": path}), "application/json")
        else:
            self._send(200, SHELL.format(body=f"<p>We could not find {path}</p>"), "text/html; charset=utf-8")


def start_lab():
    server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    server.daemon_threads = True
    server.rows, server.lock = [], threading.Lock()
    server.origin = f"http://127.0.0.1:{server.server_port}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
from src.sentinel import webui   # noqa: E402

OFFLINE_ENV = dict(os.environ, PYTHON_DOTENV_DISABLED="1", LANGSMITH_TRACING="false",
                   LANGCHAIN_TRACING_V2="false")
BASE = {"target": "http://127.0.0.1:9/"}


class BuildCommandTests(unittest.TestCase):
    def test_minimal_form_maps_to_cli_flags(self):
        argv, target = webui.build_command(dict(BASE), python="py")
        self.assertEqual(argv[:4], ["py", "-B", str(webui.RUNNER), "scan"])
        self.assertIn("--no-graph", argv)
        self.assertNotIn("--lab", argv)
        self.assertNotIn("--llm", argv)
        self.assertEqual(argv[argv.index("--max-requests") + 1], "1000")
        self.assertEqual(argv[argv.index("--log-level") + 1], "off")
        self.assertEqual(target.port, 9)

    def test_lab_flag_is_exactly_the_target_host_port(self):
        argv, _ = webui.build_command(dict(BASE, lab=True, graph=True), python="py")
        self.assertEqual(argv[argv.index("--lab") + 1], "127.0.0.1:9")
        self.assertNotIn("--no-graph", argv)

    def test_rejected_forms(self):
        cases = {
            "bad scheme": dict(BASE, target="ftp://127.0.0.1/"),
            "credentials in url": dict(BASE, target="http://u:p@127.0.0.1/"),
            "budget zero": dict(BASE, max_requests=0),
            "rate too high": dict(BASE, rate=51),
            "bool as number": dict(BASE, timeout=True),
            "text as number": dict(BASE, duration="abc"),
            "missing auth file": dict(BASE, auth_file=str(ROOT / "does-not-exist.json")),
            "not an object": ["x"],
        }
        for name, form in cases.items():
            with self.subTest(name), self.assertRaises(InputValidationError):
                webui.build_command(form, python="py")


class UiGuardTests(unittest.TestCase):
    """Guard của chính server UI; không lượt quét nào được khởi động."""

    def setUp(self):
        self.manager = webui.ScanManager(env=OFFLINE_ENV)
        self.server = webui.make_server(0, manager=self.manager, token="t-local-only")
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_port

    def request(self, method, path, body=None, headers=None, host=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.putrequest(method, path, skip_host=True)
        conn.putheader("Host", host or f"127.0.0.1:{self.port}")
        for key, value in (headers or {}).items():
            conn.putheader(key, value)
        data = json.dumps(body).encode() if body is not None else b""
        conn.putheader("Content-Length", str(len(data)))
        conn.endheaders(data)
        response = conn.getresponse()
        payload = response.read()
        conn.close()
        return response.status, payload

    def test_index_embeds_token_and_blocks_framing(self):
        status, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b'"t-local-only"', body)
        self.assertNotIn(b"__SENTINEL_TOKEN__", body)

    def test_foreign_host_header_is_refused(self):
        status, _ = self.request("GET", "/", host="evil.example:80")
        self.assertEqual(status, 421)

    def test_write_api_needs_token_and_json(self):
        json_headers = {"Content-Type": "application/json"}
        self.assertEqual(self.request("POST", "/api/scan", BASE, json_headers)[0], 403)
        self.assertEqual(self.request("POST", "/api/scan", BASE, dict(json_headers, **{"X-Sentinel-Token": "x"}))[0],
                         403)
        self.assertEqual(self.request("POST", "/api/scan", BASE,
                                      {"Content-Type": "text/plain", "X-Sentinel-Token": "t-local-only"})[0], 415)
        status, body = self.request("POST", "/api/scan", {"target": "ftp://127.0.0.1/"},
                                    dict(json_headers, **{"X-Sentinel-Token": "t-local-only"}))
        self.assertEqual(status, 400)
        self.assertIn("http(s)", json.loads(body)["error"])
        self.assertEqual(self.manager.snapshot()["state"], "idle")

    def test_read_api_needs_token(self):
        self.assertEqual(self.request("GET", "/api/state")[0], 403)
        self.assertEqual(self.request("GET", "/api/events?token=bad")[0], 403)
        status, body = self.request("GET", "/api/state?token=t-local-only")
        self.assertEqual((status, json.loads(body)["state"]), (200, "idle"))


class UiScanHttpTests(unittest.TestCase):
    """Một lượt quét thật: UI -> run_sentinel (tiến trình con) -> lab loopback."""

    def setUp(self):
        self.lab = start_lab()
        self.addCleanup(self.lab.server_close)
        self.addCleanup(self.lab.shutdown)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.manager = webui.ScanManager(output_base=temporary.name, env=OFFLINE_ENV, poll=0.1)
        self.addCleanup(self.manager.stop)

    def run_scan(self, form, deadline=180):
        self.manager.start(form)
        events, last, end = [], 0, time.monotonic() + deadline
        while time.monotonic() < end:
            for event in self.manager.since(last, timeout=1.0):
                events.append(event)
                last = event["id"]
            if any(e["kind"] == "state" and e["state"] not in ("starting", "running") for e in events):
                return events
        self.fail("scan did not finish in time")

    def test_scan_streams_progress_and_results_within_budget(self):
        form = dict(target=self.lab.origin + "/", lab=True, max_requests=120, rate=50,
                    timeout=5, duration=120, max_turns=5)
        self.manager.start(form)
        with self.assertRaises(InputValidationError):   # một lượt quét tại một thời điểm
            self.manager.start(form)
        events, last, end = [], 0, time.monotonic() + 180
        while time.monotonic() < end and not any(
                e["kind"] == "state" and e["state"] not in ("starting", "running") for e in events):
            for event in self.manager.since(last, timeout=1.0):
                events.append(event)
                last = event["id"]
        kinds = [e["kind"] for e in events]
        final = [e["state"] for e in events if e["kind"] == "state"][-1]
        result = next(e for e in events if e["kind"] == "result")
        self.assertEqual(final, "finished", [e for e in events if e["kind"] in ("error", "stderr")])
        self.assertEqual(result["code"], 0)
        for kind in ("scan_started", "session", "log", "request", "progress"):
            self.assertIn(kind, kinds)
        report = result["reports"][0]
        # Đếm từ log của server lab, đối chiếu với report và sự kiện progress
        served = len(self.lab.rows)
        self.assertLessEqual(served, 120)
        self.assertEqual(report["requests"], served)
        self.assertEqual(max(e["requests"] for e in events if e["kind"] == "progress"), served)
        requested = {"/" + str(e["path"]).split("?")[0].lstrip("/") for e in events
                     if e["kind"] == "request" and e.get("attempted")}
        self.assertTrue(requested)
        self.assertTrue(requested <= {r["path"] for r in self.lab.rows}, requested - {r["path"] for r in self.lab.rows})
        verified = {f["path"] for f in report["verified"]}
        self.assertTrue(verified, "lab should yield verified endpoints")
        self.assertTrue(verified <= GROUND_TRUTH, verified - GROUND_TRUTH)
        events_log = [e["row"] for e in events if e["kind"] == "log"]
        self.assertTrue(any(r["component"] == "session" and r["event"] == "end" for r in events_log))

    def test_refused_target_surfaces_as_error(self):
        # loopback không có --lab: guard của CLI từ chối, UI báo lỗi, lab không nhận request nào
        events = self.run_scan(dict(target=self.lab.origin + "/", lab=False,
                                    max_requests=50, rate=50, duration=60))
        final = [e["state"] for e in events if e["kind"] == "state"][-1]
        self.assertIn(final, ("partial", "failed"))
        self.assertTrue(any(e["kind"] == "error" and "refused" in e["message"] for e in events),
                        [e for e in events if e["kind"] == "error"])
        self.assertEqual(self.lab.rows, [])


if __name__ == "__main__":
    unittest.main()
