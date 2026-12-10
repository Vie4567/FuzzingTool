"""Đăng nhập kiểu storefront (CSRF form_key + cookie phiên), công thức `auth.recipe`, sự cố `auth_lost`.

Lab kiểu Magento trên 127.0.0.1: GET trang login đặt cookie phiên và in `form_key` ẩn; POST
loginPost chỉ nhận khi form_key khớp phiên, xoay session id rồi 302 về /customer/account; trang
cần đăng nhập 302 về trang login khi phiên chưa/không còn đăng nhập. `expire_after` làm phiên
hết hạn MỘT lần giữa chừng để thử phát hiện mất phiên + re-login; trần re-login thử ở unit test.

Kiểm: prefetch + hidden + result=cookie; profile `auto` chỉ cần trang login + env; bản tóm tắt
gửi planner không chứa giá trị (form_key, cookie, mật khẩu); công thức sai bị set_recipe từ
chối; trần re-login và khoảng nghỉ; đường tất định (LLM tắt) và đường LLM giả (drop).
Không ra Internet, không LLM thật.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import shutil
import tempfile
import threading
import time
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlsplit
import unittest
from unittest.mock import patch

from src.sentinel import session
from src.sentinel.auth import AuthError, Profile
from src.sentinel.debuglog import DebugLog
from src.sentinel.hostrun import Params
from src.sentinel.tools import ToolServers

USER, PASSWORD = "shopper@lab.test", "pw-Very-Secret-42"
ENV = {"SHOP_USER": USER, "SHOP_PASS": PASSWORD}
LOGIN_PAGE, LOGIN_POST = "/customer/account/login", "/customer/account/loginPost"
REAL = ("/customer/account", "/customer/address", "/wishlist", "/sales/order/history", "/review/customer")
LOGOUT = "/customer/account/logout"
CONFIG = {"http_max_requests": 300, "http_rate_limit": 50, "http_timeout_seconds": 3,
          "pipeline_timeout_seconds": 90}

PAGE = """<html><body>
<form id="search" action="/catalogsearch/result" method="get"><input name="q" type="text"></form>
<form class="form-login" action="/customer/account/loginPost/" method="post">
  <input name="form_key" type="hidden" value="{key}">
  <input name="login[username]" type="email" value="">
  <input name="login[password]" type="password">
  <input name="persistent_remember_me" type="checkbox" value="1">
  <button type="submit" name="send">Sign in</button>
</form></body></html>"""


class Shop(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _sid(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "PHPSESSID":
                return value
        return None

    def _send(self, status, body=b"", headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _html(self, text, extra=()):
        self._send(200, text.encode(), [("Content-Type", "text/html")] + list(extra))

    def do_GET(self):
        path = urlsplit(self.path).path.rstrip("/") or "/"
        server = self.server
        with server.lock:
            server.paths.append(path)
            sid = self._sid()
            state = server.sessions.get(sid)
            if path == LOGIN_PAGE:
                server.page_views += 1
                server.agents.append(self.headers.get("User-Agent") or "")
                if server.block_urllib and server.agents[-1].startswith("Python-urllib"):
                    return self._send(403, b"blocked", [("Server", "cloudflare")])   # như elise.vn
                if state is None:
                    sid = secrets.token_hex(12)
                    state = server.sessions[sid] = {"key": secrets.token_hex(8), "user": False, "hits": 0}
                return self._html(PAGE.format(key=state["key"]), [("Set-Cookie", f"PHPSESSID={sid}; Path=/")])
            if path == "/":
                return self._html("<html><script src='/static/v1/common.js'></script>"
                                  "<a href='/catalog'>shop</a><a href='/customer/account'>My account</a>"
                                  "<a href='/customer/account/login'>Sign in</a></html>")
            if path.startswith("/static/v1/"):
                kind = "text/css" if path.endswith(".css") else "application/javascript"
                body = "var r='/rest/V1/customers/me/orders';" if path.endswith("account.js") else "/*x*/"
                return self._send(200, body.encode(), [("Content-Type", kind)])
            if path == LOGOUT:
                server.logouts += 1
                if state:
                    state["user"] = False
                return self._send(302, headers=[("Location", "/")])
            if path in REAL:
                if state and state["user"]:
                    state["hits"] += 1
                    if server.expire_after and not server.expired and state["hits"] > server.expire_after:
                        server.expired = True            # MỘT lần hết hạn giữa chừng
                        state["user"] = False
                    else:
                        server.authed.add(path)
                        menu = "".join(f"<a href='{p}'>{p}</a>" for p in REAL + (LOGOUT,))   # chỉ sau login
                        menu += ("<link rel='stylesheet' href='/static/v1/theme.css'>"
                                 "<script src='/static/v1/common.js'></script>"
                                 "<script src='/static/v1/account.js'></script>")
                        body = (f"<html><h1>{path}</h1>{menu}<form action='/customer/address/formPost' "
                                f"method='post'><input name='street_line'></form>"
                                f"{'x' * (200 + 37 * REAL.index(path))}</html>")
                        return self._html(body)
                return self._send(302, headers=[("Location", LOGIN_PAGE + "/referer/abc/")])
        return self._send(404, b"not found", [("Content-Type", "text/plain")])

    def do_POST(self):
        path = urlsplit(self.path).path.rstrip("/")
        length = int(self.headers.get("Content-Length") or 0)
        form = dict(parse_qsl(self.rfile.read(length).decode()))
        server = self.server
        with server.lock:
            if path != LOGIN_POST:
                return self._send(404)
            server.logins += 1
            server.bodies.append(sorted(form))
            state = server.sessions.get(self._sid())
            ok = (state is not None and form.get("form_key") == state["key"]
                  and form.get("login[username]") == USER and form.get("login[password]") == PASSWORD)
            if not ok:
                return self._send(302, headers=[("Location", LOGIN_PAGE + "/")])
            server.sessions.pop(self._sid())
            sid = secrets.token_hex(12)
            server.sessions[sid] = {"key": state["key"], "user": True, "hits": 0}
            server.issued.append(sid)
            return self._send(302, headers=[("Location", "/customer/account/"),
                                            ("Set-Cookie", f"PHPSESSID={sid}; Path=/; HttpOnly")])


def start_shop(expire_after=0):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Shop)
    server.daemon_threads = True
    server.lock = threading.Lock()
    server.sessions, server.paths, server.authed, server.bodies, server.issued = {}, [], set(), [], []
    server.logins = server.page_views = server.logouts = 0
    server.agents, server.block_urllib = [], True
    server.expire_after, server.expired = expire_after, False
    server.origin = f"http://127.0.0.1:{server.server_port}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def shop_spec(origin, **extra):
    return dict({"type": "login", "url": origin + LOGIN_POST + "/", "prefetch": origin + LOGIN_PAGE + "/",
                 "format": "form", "result": "cookie", "relogin_gap": 0,
                 "fields": {"form_key": {"hidden": "form_key"}, "login[username]": {"env": "SHOP_USER"},
                            "login[password]": {"env": "SHOP_PASS"}}}, **extra)


def auto_spec(origin, **extra):
    return dict({"type": "auto", "login_page": origin + LOGIN_PAGE + "/", "user_env": "SHOP_USER",
                 "password_env": "SHOP_PASS", "relogin_gap": 0}, **extra)


class _ShopCase(unittest.TestCase):
    expire_after = 0

    def setUp(self):
        self.shop = start_shop(self.expire_after)
        self.addCleanup(self.shop.server_close)
        self.addCleanup(self.shop.shutdown)


class LoginCookieTests(_ShopCase):
    def test_prefetch_hidden_field_and_session_cookie(self):
        profile = Profile("shop", shop_spec(self.shop.origin), "127.0.0.1", env=ENV)
        headers = profile.headers()
        self.assertEqual(list(headers), ["Cookie"])
        self.assertEqual(headers["Cookie"], "PHPSESSID=" + self.shop.issued[-1])   # cookie SAU khi xoay
        self.assertEqual(self.shop.logins, 1)
        self.assertEqual(self.shop.bodies[-1], ["form_key", "login[password]", "login[username]"])

    def test_login_requests_carry_the_engine_user_agent(self):
        # live elise.vn: Cloudflare trả 403 cho User-Agent mặc định của urllib
        Profile("shop", shop_spec(self.shop.origin), "127.0.0.1", env=ENV).headers()
        Profile("auto", auto_spec(self.shop.origin), "127.0.0.1", env=ENV).inspect()
        self.assertEqual(len(self.shop.agents), 2)
        for agent in self.shop.agents:
            self.assertTrue(agent.startswith("FuzzingTool-Discovery/"), agent)

    def test_without_prefetch_the_csrf_check_rejects_the_login(self):
        spec = shop_spec(self.shop.origin)
        del spec["prefetch"]
        spec["fields"]["form_key"] = {"value": "guess"}
        with self.assertRaisesRegex(AuthError, "rejected"):
            Profile("shop", spec, "127.0.0.1", env=ENV).headers()

    def test_wrong_password_is_rejected_without_leaking_it(self):
        env = dict(ENV, SHOP_PASS="wrong-password-xyz")
        with self.assertRaises(AuthError) as caught:
            Profile("shop", shop_spec(self.shop.origin), "127.0.0.1", env=env).headers()
        self.assertNotIn("wrong-password-xyz", str(caught.exception))

    def test_relogin_limit_and_gap(self):
        profile = Profile("shop", shop_spec(self.shop.origin, max_relogins=2, relogin_gap=0.3),
                          "127.0.0.1", env=ENV)
        profile.headers()
        self.assertEqual(profile.relogins_left(), 2)
        started = time.monotonic()
        self.assertTrue(profile.refresh())
        self.assertGreaterEqual(time.monotonic() - started, 0.25)   # khoảng nghỉ giữa hai lần đăng nhập
        self.assertTrue(profile.refresh())
        self.assertFalse(profile.can_relogin())
        with self.assertRaisesRegex(AuthError, "relogin limit"):
            profile.refresh()
        self.assertEqual(self.shop.logins, 3)                        # lần thứ 4 không được gửi

    def test_relogin_options_are_validated(self):
        for bad in ({"max_relogins": 9}, {"max_relogins": "3"}, {"relogin_gap": -1}):
            with self.subTest(bad=bad), self.assertRaises(AuthError):
                Profile("shop", shop_spec(self.shop.origin, **bad), "127.0.0.1", env=ENV)


class AutoRecipeTests(_ShopCase):
    def test_summary_for_the_planner_has_names_but_no_values(self):
        profile = Profile("auto", auto_spec(self.shop.origin), "127.0.0.1", env=ENV)
        summary = profile.inspect()
        text = json.dumps(summary)
        key = next(iter(self.shop.sessions.values()))["key"]
        sid = next(iter(self.shop.sessions))
        for secret in (key, sid, USER, PASSWORD):
            self.assertNotIn(secret, text)
        login = summary["forms"][1]
        self.assertEqual(login["action_path"], LOGIN_POST + "/")
        self.assertIn({"name": "form_key", "type": "hidden", "has_value": True}, login["fields"])
        self.assertEqual(summary["cookie_names_set"], ["PHPSESSID"])
        self.assertNotIn("send", {f["name"] for f in login["fields"]})   # nút submit không phải field

    def test_default_recipe_logs_in_with_only_page_and_env(self):
        profile = Profile("auto", auto_spec(self.shop.origin), "127.0.0.1", env=ENV)
        self.assertTrue(profile.needs_recipe)
        self.assertEqual(profile.default_recipe(), {
            "form": 1, "format": "form", "result": "cookie",
            "fields": {"form_key": "hidden", "login[username]": "username", "login[password]": "password"}})
        self.assertTrue(profile.headers()["Cookie"].startswith("PHPSESSID="))
        self.assertFalse(profile.needs_recipe)
        self.assertIn(LOGIN_PAGE + "/", profile.login_paths())

    def test_set_recipe_rejects_what_the_form_does_not_allow(self):
        profile = Profile("auto", auto_spec(self.shop.origin), "127.0.0.1", env=ENV)
        good = {"form": 1, "format": "form", "result": "cookie",
                "fields": {"form_key": "hidden", "login[username]": "username", "login[password]": "password"}}
        bad = {
            "unknown field": dict(good, fields=dict(good["fields"], **{"admin": "static:1"})),
            "hidden on visible": dict(good, fields=dict(good["fields"], **{"login[username]": "hidden",
                                                                           "persistent_remember_me": "username"})),
            "password role on non-password": dict(good, fields={"form_key": "hidden", "login[username]": "password",
                                                                "persistent_remember_me": "username"}),
            "GET search form": dict(good, form=0, fields={"q": "username"}),
            "form out of range": dict(good, form=7),
            "token without path": dict(good, result="token"),
            "bad static": dict(good, fields=dict(good["fields"], persistent_remember_me="static:<script>")),
        }
        for label, recipe in bad.items():
            with self.subTest(label), self.assertRaises(AuthError):
                profile.set_recipe(recipe)
        self.assertIsNone(profile.recipe)
        profile.set_recipe(dict(good, fields=dict(good["fields"], persistent_remember_me="static:1")))
        self.assertIn("Cookie", profile.headers())

    def test_auto_requires_https_or_loopback_and_env_names(self):
        with self.assertRaises(AuthError):
            Profile("a", auto_spec("http://shop.example"), "shop.example", env=ENV)
        with self.assertRaises(AuthError):
            Profile("a", {"type": "auto", "login_page": "https://x/login"}, "x", env=ENV)


class ToolSchemaTests(unittest.TestCase):
    def setUp(self):
        self.tools = ToolServers(DebugLog(console="off"))

    def call(self, action, args):
        return self.tools.call("planner", {"action": action, "why": "form 1 has a password field",
                                           "expected": {}, "args": args})

    def test_auth_recipe_shape(self):
        args = {"form": 1, "format": "form", "result": "cookie",
                "fields": {"form_key": "hidden", "login[username]": "username", "login[password]": "password"}}
        self.assertEqual(self.call("auth.recipe", args)["args"], args)
        token = self.call("auth.recipe", dict(args, result="token", token_path="data.accessToken"))
        self.assertEqual(token["args"]["token_path"], "data.accessToken")
        for bad in (dict(args, form=-1), dict(args, result="token"), dict(args, format="xml"),
                    dict(args, fields={"a": "username"}), dict(args, fields=dict(args["fields"], x="secret")),
                    dict(args, fields=dict(args["fields"], **{"x y": "hidden"}))):
            with self.subTest(bad=bad):
                self.assertIsNone(self.call("auth.recipe", bad))

    def test_incident_auth_choice(self):
        self.assertEqual(self.call("incident.respond", {"auth": "drop"})["args"]["auth"], "drop")
        self.assertNotIn("auth", self.call("incident.respond", {})["args"])
        self.assertIsNone(self.call("incident.respond", {"auth": "switch_user"}))

    def test_fuzz_position_shape(self):
        ok = {"assignments": [{"endpoint": "/users/1", "position": "path", "locator": "1", "type": "numeric_id"},
                              {"endpoint": "/search", "position": "query", "locator": "email", "type": "email"},
                              {"endpoint": "/x", "position": "query", "locator": "q", "type": "sqli"},   # loại lạ -> bỏ
                              {"endpoint": "bad", "position": "path", "locator": "0", "type": "slug"}]}  # endpoint xấu -> bỏ
        got = self.call("fuzz.position", ok)["args"]["assignments"]
        self.assertEqual([(a["position"], a["type"]) for a in got], [("path", "numeric_id"), ("query", "email")])
        self.assertIsNone(self.call("fuzz.position", {"assignments": []}))
        self.assertIsNone(self.call("fuzz.position", {"assignments": [{"endpoint": "/x", "position": "body",
                                                                       "locator": "a", "type": "email"}]}))

    def test_slot_classify_shape(self):
        got = self.call("slot.classify", {"labels": [
            {"locator": "token", "type": "hash_token", "regex": r"[a-f0-9]{32}"},
            {"locator": "ref", "type": "nope"},                 # loại lạ -> bỏ
            {"locator": "bad", "type": "email", "regex": "x" * 500}]})["args"]["labels"]  # regex quá dài -> bỏ regex
        self.assertEqual(got[0], {"locator": "token", "type": "hash_token", "regex": r"[a-f0-9]{32}"})
        self.assertEqual(got[1], {"locator": "bad", "type": "email"})
        self.assertIsNone(self.call("slot.classify", {"labels": [{"locator": "x", "type": "nope"}]}))


class AuthLLM:
    """LLM giả: auth.recipe theo `recipe`, incident.respond theo `incident`; còn lại trung tính."""

    def __init__(self, recipe, incident):
        self.recipe, self.incident, self.states = recipe, incident, {}

    def invoke(self, messages, *args, **kwargs):
        offered = json.loads(messages[-1][1].split("\n", 1)[0][len("TOOLS: "):])
        state = messages[-1][1].split("\n")[2]
        if "auth.recipe" in offered:
            self.states["auth.recipe"] = state
            action, args = "auth.recipe", self.recipe
        elif "incident.respond" in offered:
            self.states.setdefault("incident.respond", []).append(state)
            action, args = "incident.respond", self.incident
        elif "plan.write" in offered:
            action, args = "plan.write", {"branches": []}
        elif "budget.allocate" in offered:
            action, args = "budget.allocate", {}
        elif "plan.revise" in offered:
            action, args = "plan.revise", {"decision": "keep"}
        elif "wordlist.rank" in offered:
            action, args = "wordlist.rank", {"scores": {}}
        elif "run.tune" in offered:
            action, args = "run.tune", {}
        else:
            action, args = "fuzz.endpoints", {"batch": 20}
        return SimpleNamespace(content=json.dumps(
            {"action": action, "args": args, "why": "form 1 has 1 password field", "expected": {"requests": 1}}))


class SessionLossScanTests(_ShopCase):
    expire_after = 2

    def scan(self, har=True, **kwargs):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        origin = self.shop.origin
        session.write_json(d / "hosts.json", [{"url": origin + "/", "host": "127.0.0.1", "approved": True}])
        (d / "h.har").write_text(json.dumps({"log": {"entries": [
            {"request": {"method": "GET", "url": origin + p}, "response": {"content": {}}}
            for p in REAL + (LOGIN_PAGE,)]}}), encoding="utf-8")
        (d / "a.json").write_text(json.dumps({"profiles": {"shop": auto_spec(origin)},
                                              "hosts": {"127.0.0.1": ["shop"]}}), encoding="utf-8")
        env = patch.dict("os.environ", {"LLM_RESPONSE_LOG_PATH": str(d / "llm.jsonl")})
        env.start()
        self.addCleanup(env.stop)
        result = session.scan(d, config=CONFIG, log=DebugLog(console="off"),
                              params=Params(agents=1, max_turns=2, har=str(d / "h.har") if har else None),
                              lab=[f"127.0.0.1:{self.shop.server_port}"], auth_file=d / "a.json",
                              env=ENV, **kwargs)[0]
        self.assertEqual(result["status"], "done", result)
        host = next(d.glob("hosts/*"))
        report = json.loads((host / "report.json").read_text(encoding="utf-8"))
        written = "".join(p.read_text(encoding="utf-8", errors="replace") for p in host.rglob("*") if p.is_file())
        for secret in [USER, PASSWORD] + self.shop.issued:
            self.assertNotIn(secret, written, "secret lọt vào artifact")
        self.journal = [json.loads(line) for line in (host / "journal.jsonl").read_text(
            encoding="utf-8").splitlines()]
        return report

    def test_offline_recipe_detects_expiry_and_relogs_in_within_the_cap(self):
        report = self.scan()
        events = report["auth_sessions"]
        self.assertEqual(events[0]["event"], "recipe")
        self.assertEqual(events[0]["source"], "code")
        lost = [e for e in events if e["event"] == "auth_lost"]
        self.assertTrue(lost, f"phải phát hiện phiên hết hạn: {events}")
        self.assertEqual(lost[0]["signal"], "login_redirect")
        self.assertEqual(lost[0]["action"], "relogin")
        unlocked = {f["path"] for f in report["unlocked_by_auth"]}
        self.assertEqual(unlocked, set(REAL), f"re-login phải giúp mở đủ trang: {report['unlocked_by_auth']}")
        self.assertEqual(self.shop.logins, 2)                         # hết hạn một lần -> re-login một lần

    def test_llm_recipe_and_drop_choice(self):
        recipe = {"form": 1, "format": "form", "result": "cookie",
                  "fields": {"form_key": "hidden", "login[username]": "username", "login[password]": "password"}}
        llm = AuthLLM(recipe, {"auth": "drop"})
        report = self.scan(llm=llm)
        self.assertNotIn("value", llm.states["auth.recipe"].replace("has_value", ""))
        for secret in [USER, PASSWORD] + self.shop.issued:
            self.assertNotIn(secret, json.dumps(llm.states))
        events = report["auth_sessions"]
        self.assertEqual((events[0]["event"], events[0]["source"]), ("recipe", "llm"))
        lost = [e for e in events if e["event"] == "auth_lost"]
        self.assertEqual([(e["action"], e["source"]) for e in lost], [("drop", "llm")])
        self.assertEqual(report["auth_dropped"], ["shop"])
        self.assertEqual(self.shop.logins, 1)                         # bỏ credential: không re-login


class AuthCrawlTests(SessionLossScanTests):
    """Không HAR: chỉ crawl. Trang con của tài khoản chỉ lộ ra trong menu SAU đăng nhập."""
    expire_after = 0

    test_offline_recipe_detects_expiry_and_relogs_in_within_the_cap = None
    test_llm_recipe_and_drop_choice = None

    def test_authenticated_crawl_adds_context_and_never_logs_out(self):
        report = self.scan(har=False)
        crawl = [e for e in report["auth_sessions"] if e["event"] == "auth_crawl"]
        self.assertEqual(len(crawl), 1, report["auth_sessions"])
        self.assertGreater(crawl[0]["new_paths"], 0)
        hidden = set(REAL) - {"/customer/account"}          # chỉ thấy trong menu sau đăng nhập
        unlocked = {f["path"] for f in report["unlocked_by_auth"]}
        self.assertTrue(hidden <= unlocked, f"crawl có auth phải mở trang trong menu: {unlocked}")
        self.assertEqual(self.shop.logouts, 0, "không bao giờ gửi logout khi crawl có đăng nhập")
        crawled = [r["payload"]["path"] for r in self.journal
                   if r["kind"] == "reserved" and r["payload"]["kind"] == "auth_crawl"]
        self.assertNotIn("/static/v1/theme.css", crawled)        # file tĩnh: như nhau khi ẩn danh
        self.assertNotIn("/static/v1/common.js", crawled)        # JS đã tải ẩn danh
        self.assertIn("/static/v1/account.js", crawled)          # JS chỉ có sau login: vẫn đọc
        self.assertEqual(len(unlocked), len({p.rstrip("/") for p in unlocked}), f"trùng /a và /a/: {unlocked}")
        sent = [r["payload"]["path"] for r in self.journal if r["kind"] == "reserved"]
        self.assertNotIn(LOGOUT, sent)
        self.assertGreaterEqual(crawl[0]["parameters"], 1)   # field form chỉ có trên trang sau login
        reserved_crawl = sum(1 for r in self.journal if r["kind"] == "reserved"
                             and r["payload"]["kind"] == "auth_crawl")
        self.assertLessEqual(reserved_crawl, int(CONFIG["http_max_requests"] * 0.15))


if __name__ == "__main__":
    unittest.main()
