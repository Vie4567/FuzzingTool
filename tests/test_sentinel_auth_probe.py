"""Dò endpoint và tham số có token trên một gateway trả 401 đồng nhất (mô phỏng cab.vn).

Thật: lab loopback là một API gateway. Đường dẫn thật cần token mới trả 200; mọi
đường khác, kể cả đường thật khi thiếu token, đều trả 401 giống hệt nhau. Đó là
kiến trúc khiến dò ẩn danh bị mù. Fake transport không dùng; mọi request qua engine
thật. Không LLM, không ra Internet.
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import tempfile
import threading
from urllib.parse import urlsplit
import unittest

from src.sentinel import session
from src.sentinel.debuglog import DebugLog
from src.sentinel.hostrun import Params

TOKEN = "lab-probe-token-7f3a"
REAL = {"/v1/user-service/me", "/v1/order-service/orders", "/v1/order-service/orders/history"}
PUBLIC = "/v1/public/config"
SENSITIVE = "/v1/auth-service/logout"
FAKE = "/v1/order-service/archived"
SEEDED = sorted(REAL | {PUBLIC, FAKE, SENSITIVE}) + ["/v1/order-service/orders?status=active"]


class Gateway(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        authed = self.headers.get("Authorization") == "Bearer " + self.server.token
        with self.server.lock:
            self.server.rows.append((path, authed))

        def out(status, obj):
            body = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        if path == "/":
            return out(200, {"service": "gateway"})
        if path == PUBLIC:
            return out(200, {"config": True, "region": "vn"})
        if authed and path in REAL:
            if path == "/v1/order-service/orders" and "status=" in parts.query:
                return out(200, {"resource": path, "filtered": True,
                                 "items": [{"id": i, "name": f"order-{i}"} for i in range(8)]})
            return out(200, {"resource": path, "data": [1, 2, 3]})
        if authed and path == SENSITIVE:
            return out(200, {"logged_out": True})      # không bao giờ được chạm tới
        return out(401, {"error": "unauthorized"})     # tường 401 đồng nhất


class AuthProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gw = ThreadingHTTPServer(("127.0.0.1", 0), Gateway)
        cls.gw.daemon_threads = True
        cls.gw.token, cls.gw.rows, cls.gw.lock = TOKEN, [], threading.Lock()
        cls.origin = f"http://127.0.0.1:{cls.gw.server_port}"
        cls.thread = threading.Thread(target=cls.gw.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.gw.shutdown()
        cls.gw.server_close()
        cls.thread.join(timeout=2)

    def run_scan(self, *, auth=True, token_value=TOKEN, budget=500, turns=3):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        session.write_json(d / "hosts.json",
                           [{"url": self.origin + "/", "host": "127.0.0.1", "approved": True}])
        (d / "h.har").write_text(json.dumps({"log": {"entries": [
            {"request": {"method": "GET", "url": self.origin + p}, "response": {"content": {}}}
            for p in SEEDED]}}), encoding="utf-8")
        kw = {}
        if auth:
            (d / "a.json").write_text(json.dumps({"profiles": {"client": {"type": "bearer", "env": "PROBE_TOK"}},
                                                  "hosts": {"127.0.0.1": ["client"]}}), encoding="utf-8")
            kw = dict(auth_file=d / "a.json", env={"PROBE_TOK": token_value})
        config = {"http_max_requests": budget, "http_rate_limit": 50, "http_timeout_seconds": 3,
                  "pipeline_timeout_seconds": 60}
        with self.gw.lock:
            self.gw.rows.clear()
        result = session.scan(d, config=config, log=DebugLog(console="off"),
                              params=Params(agents=1, max_turns=turns, har=str(d / "h.har")),
                              lab=[f"127.0.0.1:{self.gw.server_port}"], **kw)[0]
        report = json.loads(next(d.glob("hosts/*/report.json")).read_text(encoding="utf-8"))
        with self.gw.lock:
            rows = list(self.gw.rows)
        return result, report, rows

    def paths(self, report, *keys):
        return {f["path"] for key in keys for f in report.get(key, [])}

    def test_token_reveals_endpoint_hidden_behind_uniform_401(self):
        result, report, rows = self.run_scan(auth=True)
        self.assertEqual(result["status"], "done")
        self.assertIn("/v1/user-service/me", self.paths(report, "verified"))
        self.assertIn("/v1/user-service/me", self.paths(report, "unlocked_by_auth"))
        self.assertTrue(any(path == "/v1/user-service/me" and authed for path, authed in rows))

    def test_anonymous_cannot_find_the_token_gated_endpoint(self):
        result, report, rows = self.run_scan(auth=False)
        self.assertEqual(result["status"], "done")
        self.assertNotIn("/v1/user-service/me", self.paths(report, "verified", "auth_required"))
        self.assertEqual(report.get("unlocked_by_auth", []), [])
        self.assertFalse(any(authed for _, authed in rows))

    def test_fake_seeded_path_is_not_claimed_even_with_token(self):
        _, report, _ = self.run_scan(auth=True)
        self.assertNotIn(FAKE, self.paths(report, "verified", "auth_required", "unlocked_by_auth"))

    def test_public_endpoint_is_found_anonymously_not_as_unlocked(self):
        _, report, _ = self.run_scan(auth=True)
        self.assertIn(PUBLIC, self.paths(report, "verified"))
        self.assertNotIn(PUBLIC, self.paths(report, "unlocked_by_auth"))

    def test_sensitive_path_is_never_probed_with_the_token(self):
        _, report, rows = self.run_scan(auth=True)
        self.assertFalse(any("logout" in path and authed for path, authed in rows))
        self.assertNotIn(SENSITIVE, self.paths(report, "unlocked_by_auth"))

    def test_parameter_on_token_gated_endpoint_needs_the_token(self):
        _, report, _ = self.run_scan(auth=True)
        with_token = {(p["endpoint"], p["name"]) for p in report["parameters"]}
        self.assertIn(("/v1/order-service/orders", "status"), with_token)
        self.assertTrue(any(p.get("profile") == "client" and p["name"] == "status"
                            for p in report["parameters"]))
        _, anon, _ = self.run_scan(auth=False)
        self.assertNotIn(("/v1/order-service/orders", "status"),
                         {(p["endpoint"], p["name"]) for p in anon["parameters"]})

    def test_authenticated_probing_stays_within_budget(self):
        result, _, rows = self.run_scan(auth=True, budget=60)
        self.assertEqual(result["status"], "done")
        self.assertLessEqual(len(rows), 60)

    def test_wrong_token_unlocks_nothing_and_still_completes(self):
        result, report, _ = self.run_scan(auth=True, token_value="not-the-real-token")
        self.assertEqual(result["status"], "done")
        self.assertEqual(report.get("unlocked_by_auth", []), [])
        self.assertNotIn("/v1/user-service/me", self.paths(report, "verified"))


if __name__ == "__main__":
    unittest.main()
