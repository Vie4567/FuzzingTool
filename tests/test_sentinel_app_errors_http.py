"""Ứng dụng trả 500 nhanh, đồng nhất cho path lạ (kiểu Juice Shop "500 Unexpected path").

Bằng chứng sống (Juice Shop 20261210): engine của profile auth không có sentinel nên breaker
không bao giờ được bác bỏ, mở 5 lần và đẩy host thành `unreachable` ở 1.575/20.000 request.
Fix: engine profile cũng có sentinel; khi sentinel chứng minh host khỏe sau một lần mở do 5xx,
trang 500 lặp lại (bỏ path) được nhớ là câu trả lời của ứng dụng -> `app_error`, không tính lỗi.

Server lab chạy trên 127.0.0.1; không LLM, không ra Internet, không mock HTTP.
"""
import html
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import tempfile
import threading
import time
from urllib.parse import urlsplit
import unittest

from src.sentinel import session
from src.sentinel.debuglog import DebugLog
from src.sentinel.hostrun import Params

LOGIN_PATH = "/rest/user/login"
REAL = {"/api/Cards", "/api/Addresss", "/rest/basket/1"}
GUESSED = [f"/api/Thing{i}" for i in range(12)] + [f"/rest/thing{i}" for i in range(8)]


def _send(handler, status, body, ctype):
    data = body.encode()
    handler.send_response(status)
    handler.send_header("Content-Type", ctype)
    handler.send_header("Content-Length", str(len(data)))
    handler.end_headers()
    handler.wfile.write(data)


class AppErrorShop(BaseHTTPRequestHandler):
    hits = []
    lock = threading.Lock()

    def log_message(self, *a):
        pass

    def do_POST(self):
        if urlsplit(self.path).path != LOGIN_PATH:
            return _send(self, 404, "{}", "application/json")
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        if body.get("email") != "lab@example.test" or body.get("password") != "pw-lab":
            return _send(self, 401, '{"error":"invalid"}', "application/json")
        return _send(self, 200, json.dumps({"authentication": {"token": "tok-lab"}}), "application/json")

    def do_GET(self):
        path = urlsplit(self.path).path
        with AppErrorShop.lock:
            AppErrorShop.hits.append(path)
        authed = self.headers.get("Authorization") == "Bearer tok-lab"
        if path == "/":
            return _send(self, 200, "<html><body><a href='/about'>about</a> shop</body></html>", "text/html")
        if path == "/about":
            return _send(self, 200, "<html><body>about the shop</body></html>", "text/html")
        if path in REAL:
            if authed:
                return _send(self, 200, json.dumps({"status": "success", "data": [{"id": 1}]}),
                             "application/json")
            return _send(self, 401, '{"error":"No Authorization header was found"}', "application/json")
        if path.startswith(("/api/", "/rest/")):
            # trang lỗi express: nhanh, giống hệt nhau trừ path được chèn lại
            return _send(self, 500, f"<html><title>Error: Unexpected path: {html.escape(path)}</title>"
                                    f"<body><h1>Unexpected path: {html.escape(path)}</h1>"
                                    "<ul id='stacktrace'><li>at router (/app/server.ts:1)</li></ul></body></html>",
                         "text/html")
        return _send(self, 404, "<html>not found</html>", "text/html")


class AppErrorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), AppErrorShop)
        cls.server.daemon_threads = True
        cls.origin = f"http://127.0.0.1:{cls.server.server_port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def test_app_500s_do_not_make_the_auth_profile_unreachable(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        AppErrorShop.hits = []
        session.write_json(d / "hosts.json", [{"url": self.origin + "/", "host": "127.0.0.1", "approved": True}])
        seeded = sorted(REAL) + GUESSED + [LOGIN_PATH]
        (d / "h.har").write_text(json.dumps({"log": {"entries": [
            {"request": {"method": "GET", "url": self.origin + p}, "response": {"content": {}}}
            for p in seeded]}}), encoding="utf-8")
        (d / "a.json").write_text(json.dumps({
            "profiles": {"shop": {"type": "login", "url": self.origin + LOGIN_PATH, "format": "json",
                                  "fields": {"email": {"env": "U"}, "password": {"env": "P"}},
                                  "token_path": "authentication.token"}},
            "hosts": {"127.0.0.1": ["shop"]}}), encoding="utf-8")
        config = {"http_max_requests": 500, "http_rate_limit": 50, "http_timeout_seconds": 3,
                  "pipeline_timeout_seconds": 90}
        started = time.monotonic()
        result = session.scan(d, config=config, log=DebugLog(console="off"),
                              params=Params(agents=1, max_turns=4, har=str(d / "h.har")),
                              lab=[f"127.0.0.1:{self.server.server_port}"],
                              auth_file=d / "a.json", env={"U": "lab@example.test", "P": "pw-lab"})[0]
        elapsed = time.monotonic() - started
        journal = next(d.glob("hosts/*/journal.jsonl")).read_text(encoding="utf-8")
        report = json.loads(next(d.glob("hosts/*/report.json")).read_text(encoding="utf-8"))
        events = [json.loads(line) for line in journal.splitlines() if line.strip()]
        names = [e.get("type") or e.get("event") or e.get("kind") for e in events]

        self.assertEqual(result["status"], "done")
        self.assertNotEqual(report.get("stop_reason"), "unreachable", report.get("stop_reason"))
        self.assertNotIn("engine.breaker_unreachable", names)
        self.assertIn("engine.app_error_learned", names)
        # không có backoff 30 s nào của breaker: cả run xong nhanh
        self.assertLess(elapsed, 60)
        # token vẫn mở được endpoint thật
        unlocked = {f["path"] for f in report.get("unlocked_by_auth", [])}
        self.assertTrue(REAL & unlocked, report.get("unlocked_by_auth"))
        # budget giữ nguyên: server không nhận nhiều GET hơn trần
        self.assertLessEqual(len(AppErrorShop.hits), config["http_max_requests"])


class ResolveIncidentTests(unittest.TestCase):
    def test_dismissed_breaker_open_is_removed_for_its_profile_only(self):
        from src.sentinel.hostrun import HostRun
        run = HostRun.__new__(HostRun)
        run._incident_lock = threading.Lock()
        run.log = DebugLog(console="off")
        run._incidents = [{"event": "breaker_open", "profile": None}, {"event": "cooldown", "profile": "shop"},
                          {"event": "breaker_open", "profile": "shop"}]
        run._resolve_incident("breaker_open", "shop")
        self.assertEqual(run._incidents, [{"event": "breaker_open", "profile": None},
                                          {"event": "cooldown", "profile": "shop"}])
        run._resolve_incident("breaker_open", "shop")   # không còn gì của profile này: không đụng gì
        self.assertEqual(len(run._incidents), 2)
        run._resolve_incident("breaker_open", None)
        self.assertEqual(run._incidents, [{"event": "cooldown", "profile": "shop"}])


if __name__ == "__main__":
    unittest.main()
