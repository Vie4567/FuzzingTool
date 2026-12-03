"""Pha xác thực chạy SỚM (trước vòng fuzz ẩn danh).

Bằng chứng sống (run cab.vn 20261202): gateway trả 401 đồng nhất, vòng fuzz ẩn danh kích
breaker ở ~79 request và tiêu hết deadline TRƯỚC khi pha auth (vốn nằm cuối) kịp chạy ->
token không bao giờ được dùng, unlocked_by_auth rỗng. Fix: gửi token lên các endpoint client
đã lộ NGAY sau plan, trước `_loop`. Hai tầng kiểm chứng:

  * OrderingTests: ghim bất biến thứ tự — `_probe_with_token` chạy trước `_loop`.
  * HostileGatewayTests: gateway hoá thù địch (rớt kết nối -> breaker) sau một đợt fuzz;
    token vẫn mở được endpoint vì auth đã chạy trước khi host chết.

Server lab chạy trên 127.0.0.1; không LLM, không ra Internet, không mock HTTP.
"""
import base64
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import tempfile
import threading
import time
from urllib.parse import urlsplit
import unittest
from unittest import mock

from src.sentinel import session
import src.sentinel.hostrun as hostrun_mod
from src.sentinel.debuglog import DebugLog
from src.sentinel.hostrun import Params

ACCOUNT = {"username": "alice", "password": "s3cr3t-pw"}
REAL = {"/v1/user-service/me", "/v1/order-service/orders"}
LOGIN_PATH = "/v1/identity-service/auth/login"
WELL_KNOWN = {"/", "/robots.txt", "/sitemap.xml", "/favicon.ico"}


def _b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def make_jwt(exp):
    head = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64url(json.dumps({"sub": "alice", "exp": exp}).encode())
    return f"{head}.{body}.signature-is-the-reusable-part"


def _out(handler, status, obj):
    data = json.dumps(obj).encode()
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(data)))
    handler.end_headers()
    handler.wfile.write(data)


def _setup_session(d, origin, port):
    """hosts.json + HAR seed REAL/login + auth.json (login profile). Trả về config/kwargs chung."""
    session.write_json(d / "hosts.json",
                       [{"url": origin + "/", "host": "127.0.0.1", "approved": True}])
    seeded = sorted(REAL) + [LOGIN_PATH]
    (d / "h.har").write_text(json.dumps({"log": {"entries": [
        {"request": {"method": "GET", "url": origin + p}, "response": {"content": {}}}
        for p in seeded]}}), encoding="utf-8")
    (d / "a.json").write_text(json.dumps({
        "profiles": {"client": {"type": "login", "url": origin + LOGIN_PATH, "format": "json",
                                "fields": {"username": {"env": "U"}, "password": {"env": "P"}},
                                "token_path": "data.accessToken"}},
        "hosts": {"127.0.0.1": ["client"]}}), encoding="utf-8")


class PlainGateway(BaseHTTPRequestHandler):
    """Gateway 401 đồng nhất, lành tính: login đúng creds -> token mở REAL. Dùng cho test thứ tự."""

    def log_message(self, *a):
        pass

    def do_POST(self):
        if urlsplit(self.path).path != LOGIN_PATH:
            return _out(self, 404, {"error": "not_found"})
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        if body.get("username") != ACCOUNT["username"] or body.get("password") != ACCOUNT["password"]:
            return _out(self, 401, {"error": "invalid_credentials"})
        return _out(self, 200, {"data": {"accessToken": make_jwt(time.time() + 3600)}})

    def do_GET(self):
        path = urlsplit(self.path).path
        authed = self.headers.get("Authorization", "").startswith("Bearer ")
        if path == "/":
            return _out(self, 200, {"service": "gateway"})
        if authed and path in REAL:
            return _out(self, 200, {"resource": path, "data": [1, 2, 3]})
        if path in REAL:
            return _out(self, 401, {"error": "unauthorized"})
        return _out(self, 404, {"error": "not_found"})


class OrderingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gw = ThreadingHTTPServer(("127.0.0.1", 0), PlainGateway)
        cls.gw.daemon_threads = True
        cls.origin = f"http://127.0.0.1:{cls.gw.server_port}"
        cls.thread = threading.Thread(target=cls.gw.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.gw.shutdown()
        cls.gw.server_close()
        cls.thread.join(timeout=2)

    def test_auth_probe_runs_before_the_fuzz_loop(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        _setup_session(d, self.origin, self.gw.server_port)
        order = []
        real_probe = hostrun_mod.HostRun._probe_with_token
        real_loop = hostrun_mod.HostRun._loop

        def probe(self, *a, **k):
            order.append("probe")
            return real_probe(self, *a, **k)

        def loop(self, *a, **k):
            order.append("loop")
            return real_loop(self, *a, **k)

        config = {"http_max_requests": 400, "http_rate_limit": 50, "http_timeout_seconds": 3,
                  "pipeline_timeout_seconds": 60}
        with mock.patch.object(hostrun_mod.HostRun, "_probe_with_token", probe), \
                mock.patch.object(hostrun_mod.HostRun, "_loop", loop):
            result = session.scan(d, config=config, log=DebugLog(console="off"),
                                  params=Params(agents=1, max_turns=3, har=str(d / "h.har")),
                                  lab=[f"127.0.0.1:{self.gw.server_port}"],
                                  auth_file=d / "a.json", env={"U": "alice", "P": "s3cr3t-pw"})[0]
        self.assertEqual(result["status"], "done")
        self.assertIn("probe", order)
        self.assertIn("loop", order)
        self.assertLess(order.index("probe"), order.index("loop"),
                        f"pha auth phải chạy trước vòng fuzz; thứ tự quan sát: {order}")
        report = json.loads(next(d.glob("hosts/*/report.json")).read_text(encoding="utf-8"))
        unlocked = {f["path"] for f in report.get("unlocked_by_auth", [])}
        self.assertTrue(REAL & unlocked, f"token phải mở được endpoint: {report.get('unlocked_by_auth')}")


class HostileGateway(BaseHTTPRequestHandler):
    """Gateway hoá thù địch sau `burst` request fuzz: rớt mọi kết nối (kể cả login + REAL),
    mô phỏng WAF/breaker của cab.vn. REAL chỉ mở khi có token VÀ host còn sống."""

    def log_message(self, *a):
        pass

    def _drop(self):
        with self.server.lock:
            self.server.dropped += 1
        self.close_connection = True
        try:
            self.connection.close()
        except OSError:
            pass

    def _note_fuzz(self, path):
        """Đếm path fuzz (không phải well-known/REAL/login); vượt ngưỡng -> thù địch."""
        if path in WELL_KNOWN or path in REAL or path == LOGIN_PATH:
            return
        with self.server.lock:
            self.server.fuzz.add(path)
            if len(self.server.fuzz) >= self.server.burst:
                self.server.hostile = True

    def do_POST(self):
        if self.server.hostile:
            return self._drop()
        if urlsplit(self.path).path != LOGIN_PATH:
            return _out(self, 404, {"error": "not_found"})
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        if body.get("username") != ACCOUNT["username"] or body.get("password") != ACCOUNT["password"]:
            return _out(self, 401, {"error": "invalid_credentials"})
        with self.server.lock:
            self.server.logins += 1
        return _out(self, 200, {"data": {"accessToken": make_jwt(time.time() + 3600)}})

    def do_GET(self):
        if self.server.hostile:
            return self._drop()
        path = urlsplit(self.path).path
        authed = self.headers.get("Authorization", "").startswith("Bearer ")
        if path == "/":
            return _out(self, 200, {"service": "gateway"})
        if path in REAL:
            if authed:
                with self.server.lock:
                    self.server.authed_real.add(path)
                return _out(self, 200, {"resource": path, "data": [1, 2, 3]})
            return _out(self, 401, {"error": "unauthorized"})
        self._note_fuzz(path)
        if self.server.hostile:          # vừa vượt ngưỡng ở chính request này
            return self._drop()
        return _out(self, 404, {"error": "not_found"})


class HostileGatewayTests(unittest.TestCase):
    def setUp(self):
        self.gw = ThreadingHTTPServer(("127.0.0.1", 0), HostileGateway)
        self.gw.daemon_threads = True
        self.gw.lock = threading.Lock()
        self.gw.fuzz = set()
        self.gw.hostile = False
        # Ngưỡng đủ cao để grounding (~11 path fuzz) hoàn tất và auth_early kịp đăng nhập, nhưng
        # baseline (50) + vòng fuzz sẽ vượt qua -> host hoá thù địch SAU khi token đã được dùng.
        # Chứng minh auth sống sót cả khi baseline/loop ẩn danh giết host (giống cab.vn: breaker
        # nổ ở 79 request = baseline + loop).
        self.gw.burst = 30
        self.gw.dropped = 0
        self.gw.logins = 0
        self.gw.authed_real = set()
        self.origin = f"http://127.0.0.1:{self.gw.server_port}"
        self.thread = threading.Thread(target=self.gw.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)

    def _stop(self):
        self.gw.shutdown()
        self.gw.server_close()
        self.thread.join(timeout=2)

    def test_token_unlocks_even_though_fuzz_loop_later_kills_the_host(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        _setup_session(d, self.origin, self.gw.server_port)
        config = {"http_max_requests": 400, "http_rate_limit": 50, "http_timeout_seconds": 3,
                  "pipeline_timeout_seconds": 60}
        result = session.scan(d, config=config, log=DebugLog(console="off"),
                              params=Params(agents=1, max_turns=8, har=str(d / "h.har")),
                              lab=[f"127.0.0.1:{self.gw.server_port}"],
                              auth_file=d / "a.json", env={"U": "alice", "P": "s3cr3t-pw"})[0]
        self.assertEqual(result["status"], "done")
        # vòng fuzz PHẢI làm host hoá thù địch trong run này (nếu không thì test vô nghĩa)
        self.assertTrue(self.gw.hostile, "gateway chưa kịp thù địch — tăng fuzzing hoặc giảm burst")
        # và token VẪN mở được endpoint, vì auth chạy trước khi host chết
        report = json.loads(next(d.glob("hosts/*/report.json")).read_text(encoding="utf-8"))
        unlocked = {f["path"] for f in report.get("unlocked_by_auth", [])}
        self.assertTrue(REAL & unlocked,
                        f"auth sớm phải mở được endpoint trước khi breaker nổ: {report.get('unlocked_by_auth')}")
        self.assertTrue(self.gw.authed_real, "server chưa từng nhận request REAL có token")


if __name__ == "__main__":
    unittest.main()
