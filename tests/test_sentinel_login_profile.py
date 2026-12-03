"""Profile type `login` (kiểu Burp: nhập account thay vì token) và pha dò endpoint login.

`login` POST thông tin đăng nhập (lấy từ env, không nằm trong file config) tới endpoint
do operator chỉ định, đọc token theo `token_path`, giải mã `exp` để tự re-login khi hết
hạn — đi qua đúng bộ máy headers()/refresh() sẵn có. `find_login_endpoints` quét quan sát
recon tìm ứng viên endpoint đăng nhập, KHÔNG gửi thêm HTTP (tránh khoá tài khoản).

Server lab chạy trên 127.0.0.1; không LLM, không ra Internet.
"""
import base64
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import tempfile
import threading
import time
from urllib.parse import parse_qsl, urlsplit
import unittest
from unittest import mock

from src.sentinel import session
from src.sentinel.auth import (AuthError, Profile, jwt_expiry, login_profile_config,
                               profiles_from_config)
from src.sentinel.debuglog import DebugLog
from src.sentinel.hostrun import Params, find_login_endpoints

ACCOUNT = {"username": "alice", "password": "s3cr3t-pw"}
TOKEN_USER, TOKEN_PASS = "LAB_USER", "LAB_PASS"
REAL = {"/v1/user-service/me", "/v1/order-service/orders"}
LOGIN_PATH = "/v1/identity-service/auth/login"


def _b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def make_jwt(exp):
    head = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64url(json.dumps({"sub": "alice", "exp": exp}).encode())
    return f"{head}.{body}.signature-is-the-reusable-part"


class LoginOnly(BaseHTTPRequestHandler):
    """Chỉ phục vụ endpoint đăng nhập: creds đúng -> token; sai -> 401."""

    def log_message(self, *a):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        with self.server.lock:
            self.server.calls += 1
        if "json" in (self.headers.get("Content-Type") or ""):
            body = json.loads(raw or b"{}")
        else:
            body = dict(parse_qsl(raw.decode()))
        self.server.last_body = body

        def out(status, obj):
            data = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        if body.get("username") != ACCOUNT["username"] or body.get("password") != ACCOUNT["password"]:
            return out(401, {"error": "invalid_credentials"})
        token = make_jwt(self.server.exp)
        return out(200, {"data": {"accessToken": token, "refreshToken": "rt-" + token[:8]}})


class LoginProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), LoginOnly)
        cls.srv.daemon_threads = True
        cls.srv.lock, cls.srv.calls, cls.srv.exp, cls.srv.last_body = threading.Lock(), 0, 0, None
        cls.origin = f"http://127.0.0.1:{cls.srv.server_port}"
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.thread.join(timeout=2)

    def setUp(self):
        with self.srv.lock:
            self.srv.calls = 0
        self.srv.exp = time.time() + 3600

    def profile(self, **over):
        spec = {"type": "login", "url": self.origin + LOGIN_PATH, "format": "json",
                "fields": {"username": {"env": TOKEN_USER}, "password": {"env": TOKEN_PASS}},
                "token_path": "data.accessToken", "refresh_token_path": "data.refreshToken"}
        spec.update(over)
        env = {TOKEN_USER: ACCOUNT["username"], TOKEN_PASS: ACCOUNT["password"]}
        return Profile("client", spec, "127.0.0.1", env=env)

    # -- cơ chế login ---------------------------------------------------------------
    def test_login_fetches_token_and_sets_authorization(self):
        p = self.profile()
        headers = p.headers()
        self.assertTrue(headers["Authorization"].startswith("Bearer "))
        token = headers["Authorization"].split(" ", 1)[1]
        self.assertIsNotNone(jwt_expiry(token))
        self.assertEqual(self.srv.calls, 1)
        self.assertEqual(self.srv.last_body, ACCOUNT)

    def test_token_is_cached_until_near_expiry(self):
        p = self.profile()
        p.headers()
        p.headers()
        p.headers()
        self.assertEqual(self.srv.calls, 1)   # không đăng nhập lại khi token còn hạn

    def test_expiry_in_the_past_forces_relogin_each_time(self):
        self.srv.exp = time.time() - 10
        p = self.profile()
        p.headers()
        p.headers()
        self.assertGreaterEqual(self.srv.calls, 2)
        self.assertTrue(p.expired())

    def test_refresh_relogins(self):
        p = self.profile()
        p.headers()
        self.assertEqual(self.srv.calls, 1)
        self.assertTrue(p.refresh())
        self.assertEqual(self.srv.calls, 2)

    def test_form_format_sends_urlencoded(self):
        p = self.profile(format="form")
        p.headers()
        self.assertEqual(self.srv.last_body, ACCOUNT)
        self.assertEqual(self.srv.calls, 1)

    def test_top_level_token_path(self):
        # server luôn trả data.accessToken; token_path sai sẽ không tìm thấy -> lỗi
        p = self.profile(token_path="data.accessToken")
        self.assertIn("Authorization", p.headers())

    def test_missing_env_fails_closed(self):
        spec = {"type": "login", "url": self.origin + LOGIN_PATH,
                "fields": {"username": {"env": "NOPE_USER"}, "password": {"env": "NOPE_PASS"}},
                "token_path": "data.accessToken"}
        p = Profile("client", spec, "127.0.0.1", env={})
        with self.assertRaises(AuthError):
            p.headers()
        self.assertEqual(self.srv.calls, 0)   # không gửi gì khi thiếu secret

    def test_wrong_credentials_fail_closed(self):
        spec = {"type": "login", "url": self.origin + LOGIN_PATH,
                "fields": {"username": {"env": TOKEN_USER}, "password": {"env": TOKEN_PASS}},
                "token_path": "data.accessToken"}
        p = Profile("client", spec, "127.0.0.1",
                    env={TOKEN_USER: "alice", TOKEN_PASS: "wrong"})
        with self.assertRaises(AuthError):
            p.headers()

    def test_token_path_not_found_fails_closed(self):
        p = self.profile(token_path="data.noSuchField")
        with self.assertRaises(AuthError):
            p.headers()

    def test_non_loopback_http_url_rejected_without_opening_a_connection(self):
        # guard phải chặn TRƯỚC khi mở opener: nếu không, mutant bỏ guard sẽ thực sự
        # gửi request ra api.example.com. assertRaises(AuthError) một mình không phân biệt
        # được "bị guard chặn" với "đã gửi rồi lỗi kết nối", nên theo dõi build_opener.
        import src.sentinel.auth as auth_mod
        spec = {"type": "login", "url": "http://api.example.com/login",
                "fields": {"username": {"env": TOKEN_USER}, "password": {"env": TOKEN_PASS}},
                "token_path": "accessToken"}
        p = Profile("client", spec, "api.example.com",
                    env={TOKEN_USER: "a", TOKEN_PASS: "b"})
        opened = []
        with mock.patch.object(auth_mod, "build_opener",
                               side_effect=lambda *a, **k: opened.append(1)):
            with self.assertRaises(AuthError):
                p.headers()
        self.assertEqual(opened, [])          # không hề mở kết nối
        self.assertEqual(self.srv.calls, 0)

    def test_forbidden_header_name_rejected(self):
        p = self.profile(header="Host")
        with self.assertRaises(AuthError):
            p.headers()

    def test_literal_field_value_is_sent(self):
        p = self.profile(fields={"username": {"env": TOKEN_USER}, "password": {"env": TOKEN_PASS},
                                 "deviceId": {"value": "sentinel-probe"}})
        p.headers()
        self.assertEqual(self.srv.last_body.get("deviceId"), "sentinel-probe")

    def test_profiles_from_config_builds_working_login(self):
        # dựng profile từ cấu hình trong bộ nhớ (đường --login-url), không cần file
        config = login_profile_config(
            self.origin + LOGIN_PATH, {"username": TOKEN_USER, "password": TOKEN_PASS},
            token_path="data.accessToken")
        profiles = profiles_from_config(config, "127.0.0.1",
                                        env={TOKEN_USER: ACCOUNT["username"], TOKEN_PASS: ACCOUNT["password"]})
        self.assertEqual([p.name for p in profiles], ["login"])
        self.assertIn("Authorization", profiles[0].headers())

    def test_profiles_from_config_empty_for_other_host(self):
        config = login_profile_config(self.origin + LOGIN_PATH,
                                      {"username": TOKEN_USER, "password": TOKEN_PASS})
        self.assertEqual(profiles_from_config(config, "other.example.com", env={}), [])

    def test_load_profiles_accepts_login_type(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        (d / "a.json").write_text(json.dumps({
            "profiles": {"client": {"type": "login", "url": self.origin + LOGIN_PATH,
                                    "fields": {"username": {"env": TOKEN_USER},
                                               "password": {"env": TOKEN_PASS}},
                                    "token_path": "data.accessToken"}},
            "hosts": {"127.0.0.1": ["client"]}}), encoding="utf-8")
        from src.sentinel.auth import load_profiles
        profiles = load_profiles(d / "a.json", "127.0.0.1",
                                 env={TOKEN_USER: "alice", TOKEN_PASS: "s3cr3t-pw"})
        self.assertEqual([p.name for p in profiles], ["client"])
        self.assertIn("Authorization", profiles[0].headers())


class LoginProfileConfigTests(unittest.TestCase):
    def test_builds_login_spec_with_env_field_mapping(self):
        config = login_profile_config("https://api.beta.cab.vn/v1/identity-service/auth/login",
                                      {"username": "CAB_USER", "password": "CAB_PASS"},
                                      token_path="data.accessToken", fmt="json")
        self.assertEqual(config["hosts"], {"api.beta.cab.vn": ["login"]})
        spec = config["profiles"]["login"]
        self.assertEqual(spec["type"], "login")
        self.assertEqual(spec["url"], "https://api.beta.cab.vn/v1/identity-service/auth/login")
        self.assertEqual(spec["format"], "json")
        self.assertEqual(spec["token_path"], "data.accessToken")
        self.assertEqual(spec["fields"], {"username": {"env": "CAB_USER"},
                                          "password": {"env": "CAB_PASS"}})

    def test_refresh_token_path_only_when_given(self):
        without = login_profile_config("https://x.test/login", {"u": "U"})
        self.assertNotIn("refresh_token_path", without["profiles"]["login"])
        got = login_profile_config("https://x.test/login", {"u": "U"},
                                   refresh_token_path="data.refreshToken")
        self.assertEqual(got["profiles"]["login"]["refresh_token_path"], "data.refreshToken")

    def test_no_host_in_url_fails_closed(self):
        with self.assertRaises(AuthError):
            login_profile_config("/relative/login", {"u": "U"})


class FindLoginEndpointTests(unittest.TestCase):
    def obs(self, mapping):
        return {p: {"sources": set(s), "evidence": [], "methods": set(m)}
                for p, (s, m) in mapping.items()}

    def test_flags_auth_paths_and_skips_noise(self):
        observations = self.obs({
            LOGIN_PATH: ({"javascript"}, {"POST"}),
            "/oauth/token": ({"javascript"}, set()),
            "/auth": ({"html"}, set()),
            "/users/sign-in": ({"crawl"}, {"POST"}),
            "/api/author/list": ({"crawl"}, set()),        # 'author' không phải 'auth'
            "/products": ({"html"}, set()),                # không có gợi ý
            "/static/app.js": ({"javascript"}, set()),     # tĩnh, loại
            "/js/login.min.js": ({"javascript"}, set()),   # tĩnh dù chứa 'login' -> loại
        })
        found = find_login_endpoints(observations)
        paths = [e["path"] for e in found]
        self.assertIn(LOGIN_PATH, paths)
        self.assertIn("/oauth/token", paths)
        self.assertIn("/auth", paths)
        self.assertIn("/users/sign-in", paths)
        self.assertNotIn("/api/author/list", paths)
        self.assertNotIn("/products", paths)
        self.assertNotIn("/static/app.js", paths)
        self.assertNotIn("/js/login.min.js", paths)

    def test_strong_hint_and_post_rank_above_bare_auth(self):
        observations = self.obs({
            "/auth": ({"html"}, set()),
            LOGIN_PATH: ({"javascript"}, {"POST"}),
        })
        paths = [e["path"] for e in find_login_endpoints(observations)]
        self.assertLess(paths.index(LOGIN_PATH), paths.index("/auth"))

    def test_entry_shape(self):
        found = find_login_endpoints(self.obs({LOGIN_PATH: ({"javascript", "har"}, {"POST"})}))
        self.assertEqual(len(found), 1)
        entry = found[0]
        self.assertEqual(entry["path"], LOGIN_PATH)
        self.assertEqual(entry["sources"], ["har", "javascript"])
        self.assertEqual(entry["methods"], ["POST"])
        # strong(login)=5 + từ 'login' +1 + POST +1 = 7: ghim đúng công thức điểm
        self.assertEqual(entry["score"], 7)

    def test_empty_observations(self):
        self.assertEqual(find_login_endpoints({}), [])


class Gateway(BaseHTTPRequestHandler):
    """Gateway 401 đồng nhất CÓ endpoint đăng nhập: creds đúng -> token mở REAL."""

    def log_message(self, *a):
        pass

    def _out(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if urlsplit(self.path).path != LOGIN_PATH:
            return self._out(404, {"error": "not_found"})
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        if body.get("username") != ACCOUNT["username"] or body.get("password") != ACCOUNT["password"]:
            return self._out(401, {"error": "invalid_credentials"})
        return self._out(200, {"data": {"accessToken": make_jwt(time.time() + 3600)}})

    def do_GET(self):
        path = urlsplit(self.path).path
        authed = self.headers.get("Authorization", "").startswith("Bearer ")
        if path == "/":
            return self._out(200, {"service": "gateway"})
        if authed and path in REAL:
            return self._out(200, {"resource": path, "data": [1, 2, 3]})
        return self._out(401, {"error": "unauthorized"})


class LoginIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gw = ThreadingHTTPServer(("127.0.0.1", 0), Gateway)
        cls.gw.daemon_threads = True
        cls.origin = f"http://127.0.0.1:{cls.gw.server_port}"
        cls.thread = threading.Thread(target=cls.gw.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.gw.shutdown()
        cls.gw.server_close()
        cls.thread.join(timeout=2)

    def test_account_login_unlocks_hidden_endpoint_and_login_is_discovered(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        session.write_json(d / "hosts.json",
                           [{"url": self.origin + "/", "host": "127.0.0.1", "approved": True}])
        seeded = sorted(REAL) + [LOGIN_PATH]
        (d / "h.har").write_text(json.dumps({"log": {"entries": [
            {"request": {"method": "GET", "url": self.origin + p}, "response": {"content": {}}}
            for p in seeded]}}), encoding="utf-8")
        (d / "a.json").write_text(json.dumps({
            "profiles": {"client": {"type": "login", "url": self.origin + LOGIN_PATH, "format": "json",
                                    "fields": {"username": {"env": "U"}, "password": {"env": "P"}},
                                    "token_path": "data.accessToken"}},
            "hosts": {"127.0.0.1": ["client"]}}), encoding="utf-8")
        config = {"http_max_requests": 400, "http_rate_limit": 50, "http_timeout_seconds": 3,
                  "pipeline_timeout_seconds": 60}
        result = session.scan(d, config=config, log=DebugLog(console="off"),
                              params=Params(agents=1, max_turns=3, har=str(d / "h.har")),
                              lab=[f"127.0.0.1:{self.gw.server_port}"],
                              auth_file=d / "a.json", env={"U": "alice", "P": "s3cr3t-pw"})[0]
        self.assertEqual(result["status"], "done")
        report = json.loads(next(d.glob("hosts/*/report.json")).read_text(encoding="utf-8"))
        unlocked = {f["path"] for f in report.get("unlocked_by_auth", [])}
        self.assertTrue(REAL & unlocked, f"login không mở được endpoint nào: {report.get('unlocked_by_auth')}")
        discovered = {e["path"] for e in report.get("login_endpoints", [])}
        self.assertIn(LOGIN_PATH, discovered)
        records = [json.loads(line) for line in (next(d.glob("hosts/*/journal.jsonl"))).read_text(
            encoding="utf-8").splitlines()]
        self.assertTrue(any(r["kind"] == "login_discovery" for r in records))


if __name__ == "__main__":
    unittest.main()
