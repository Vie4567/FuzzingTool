"""F-9: credential profile theo host.

File cấu hình KHÔNG chứa secret: mỗi profile trỏ tới biến môi trường hoặc một file
HAR của phiên đăng nhập thủ công. Giá trị chỉ nằm trong bộ nhớ, đi thẳng vào
transport của đúng origin; LLM, journal, log và graph chỉ thấy tên profile.

{"profiles": {"user":  {"type": "bearer", "env": "TOKEN_USER"},
              "admin": {"type": "cookie", "env": "COOKIE_ADMIN"},
              "basic": {"type": "basic", "user_env": "U", "password_env": "P"},
              "key":   {"type": "header", "name": "X-Api-Key", "env": "KEY"},
              "svc":   {"type": "oauth2", "token_url": "https://auth.x/token",
                        "client_id_env": "CID", "client_secret_env": "CS",
                        "refresh_token_env": "RT"},
              "me":    {"type": "har", "file": "login.har"},
              "shop":  {"type": "login", "url": "https://x/customer/account/loginPost/",
                        "prefetch": "https://x/customer/account/login/", "format": "form",
                        "fields": {"form_key": {"hidden": "form_key"},
                                   "login[username]": {"env": "U"}, "login[password]": {"env": "P"}},
                        "result": "cookie"},
              "auto":  {"type": "auto", "login_page": "https://x/customer/account/login/",
                        "user_env": "U", "password_env": "P"}},
 "hosts": {"api.example.com": ["user", "admin"]}}

oauth2 gửi MỘT loại request POST: lấy/làm mới token tại token_url do người điều
hành ghi. Đó không phải request fuzz tới target.

`login` (kiểu Burp): POST tới URL operator ghi; tuỳ chọn `prefetch` GET trang login trước để
lấy trường ẩn chống CSRF (`{"hidden": "form_key"}`) và cookie phiên; `result: "cookie"` giữ
cookie phiên làm credential thay vì đọc token trong JSON.
`auto`: operator chỉ ghi trang login + env user/password. Profile GET trang login, tóm tắt form
(CHỈ tên field, kiểu, có giá trị ẩn hay không; không giá trị, không cookie) để planner chọn
công thức (`auth.recipe`); `set_recipe` kiểm công thức: POST đúng form action của trang đó, cùng
host, chỉ field có trong form. Không LLM thì dùng `default_recipe` (heuristic tất định).
Đăng nhập lại bị giới hạn (`max_relogins`, `relogin_gap`) để công thức sai không khoá tài khoản.
Module KHÔNG quyết khi nào phiên mất (HostRun làm) và không gửi request fuzz.
"""
import base64
from html.parser import HTMLParser
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import re
import time
from urllib.parse import urlencode, urljoin, urlsplit
from urllib.request import HTTPCookieProcessor, HTTPRedirectHandler, ProxyHandler, Request, build_opener

from src.engine.pinned_transport import DEFAULT_UA_V2
from src.tools.http_fuzzing import _SPOOF_HEADERS

TYPES = ("bearer", "cookie", "basic", "header", "oauth2", "login", "har", "auto")
LOGIN_TYPES = ("login", "auto")
RECIPE_ROLES = ("username", "password", "hidden", "static")
MAX_RELOGINS, RELOGIN_GAP = 3, 10.0   # [CS] mặc định; spec ghi đè trong 0..5 và 0..300 giây
_STATIC = re.compile(r"[A-Za-z0-9 _.@:-]{0,64}")
_USER_HINT = re.compile(r"user|email|login|account|phone", re.I)
_LOGIN_SEGMENT = re.compile(r"(?i)/(log-?in|sign-?in)(/|$)")   # redirect về trang login = bị từ chối


# Header do transport giữ, hoặc giả IP client (cùng danh sách với phiên bản 1).
_FORBIDDEN_HEADERS = _SPOOF_HEADERS | {"host", "proxy-authorization"}


class AuthError(ValueError):
    """Thông báo cố định, không chứa giá trị secret."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def jwt_expiry(token):
    try:
        payload = token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        return float(data["exp"])
    except (IndexError, KeyError, ValueError, TypeError):
        return None


class _Forms(HTMLParser):
    """Gom <form> và field của chúng. Giá trị chỉ giữ cho input ẩn (để điền CSRF), không lộ ra ngoài."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms, self._current = [], None

    def handle_starttag(self, tag, attrs):
        attrs = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._current = {"action": attrs.get("action", ""), "method": (attrs.get("method") or "get").lower(),
                             "fields": []}
            self.forms.append(self._current)
        elif tag in ("input", "select", "textarea", "button") and self._current is not None and attrs.get("name"):
            kind = (attrs.get("type") or ("text" if tag == "input" else tag)).lower()
            if tag == "button" or kind in ("submit", "button", "image", "reset", "file"):
                return
            self._current["fields"].append({"name": attrs["name"][:80], "type": kind[:20],
                                            "value": attrs.get("value", "") if kind == "hidden" else ""})

    def handle_endtag(self, tag):
        if tag == "form":
            self._current = None


def _user_agent():
    """User-Agent của phiên (scope file) nếu đang trong runtime, không thì mặc định của engine."""
    try:
        from src.coordinator.runtime import current_runtime
        agent = getattr(current_runtime().execution_authorization, "user_agent", None)
    except Exception:
        agent = None
    return agent or DEFAULT_UA_V2


def _same_path(a, b):
    return (a or "/").rstrip("/") == (b or "/").rstrip("/")


def _dig(payload, dotted):
    """Lần theo đường chấm 'a.b.c' trong JSON; None nếu không tới được."""
    value = payload
    for key in dotted.split("."):
        if isinstance(value, dict):
            value = value.get(key)
        else:
            return None
    return value


class Profile:
    def __init__(self, name, spec, host, *, env=None, base=None):
        if spec.get("type") not in TYPES:
            raise AuthError(f"profile {name}: type must be one of {', '.join(TYPES)}")
        self.name, self.spec, self.host = name, spec, host
        self.env = os.environ if env is None else env
        self.base = Path(base or ".")
        self._headers, self._expires = None, None
        self._logins = []                  # thời điểm mỗi lần đăng nhập (login/auto)
        self.landing = None                # path server chuyển tới sau khi đăng nhập (điểm crawl có auth)
        self.recipe, self._page = None, None   # auto: công thức đã kiểm + form trang login (riêng tư)
        if spec["type"] in LOGIN_TYPES:
            self.max_relogins = spec.get("max_relogins", MAX_RELOGINS)
            self.relogin_gap = spec.get("relogin_gap", RELOGIN_GAP)
            if type(self.max_relogins) is not int or not 0 <= self.max_relogins <= 5:
                raise AuthError(f"profile {name}: max_relogins must be 0..5")
            if type(self.relogin_gap) not in (int, float) or not 0 <= self.relogin_gap <= 300:
                raise AuthError(f"profile {name}: relogin_gap must be 0..300 seconds")
        if spec["type"] == "auto":
            self._check_url(spec.get("login_page", ""), "login_page")
            for key in ("user_env", "password_env"):
                if not spec.get(key):
                    raise AuthError(f"profile {name}: auto needs {key}")

    def __repr__(self):
        return f"<Profile {self.name} {self.spec['type']}>"

    def _secret(self, key):
        variable = self.spec.get(key)
        value = self.env.get(variable) if variable else None
        if not value:
            raise AuthError(f"profile {self.name}: environment variable for {key} is not set")
        return value

    def headers(self):
        if self._headers is None or (self._expires and time.time() > self._expires - 30):
            self._headers = self._build()
        return self._headers

    def refresh(self):
        """True nếu lấy được thông tin mới (oauth2 qua token_url; login/auto thì đăng nhập lại).
        login/auto: AuthError khi đã hết lượt đăng nhập lại (chống khoá tài khoản)."""
        if self.spec["type"] not in ("oauth2",) + LOGIN_TYPES:
            return False
        self._headers = None
        self.headers()
        return True

    def can_relogin(self):
        return self.spec["type"] == "oauth2" or (self.spec["type"] in LOGIN_TYPES and self.relogins_left() > 0)

    def relogins_left(self):
        if self.spec["type"] not in LOGIN_TYPES:
            return 0
        return max(0, self.max_relogins - max(0, len(self._logins) - 1))

    def login_paths(self):
        """Path của trang/endpoint đăng nhập: redirect về đây nghĩa là phiên đã mất."""
        spec = self._login_spec() if self.spec["type"] == "auto" and self.recipe else self.spec
        urls = [spec.get(k) for k in ("url", "prefetch", "login_page")] + [self.spec.get("login_page")]
        return sorted({urlsplit(u).path or "/" for u in urls if isinstance(u, str) and u})

    def expired(self):
        return bool(self._expires and time.time() > self._expires)

    def _check_url(self, url, what):
        parts = urlsplit(url if isinstance(url, str) else "")
        if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in ("127.0.0.1", "::1")):
            raise AuthError(f"profile {self.name}: {what} must be https")
        return parts

    def _opener(self, jar):
        """Opener riêng của auth: không proxy, không theo redirect, cùng User-Agent định danh với
        engine (WAF như Cloudflare trả 403 cho `Python-urllib` mặc định — live elise.vn 2026-12-07)."""
        opener = build_opener(ProxyHandler({}), _NoRedirect(), HTTPCookieProcessor(jar))
        opener.addheaders = [("User-Agent", _user_agent())]
        return opener

    def _guard_login(self):
        """Lần đăng nhập thứ 2 trở đi là re-login: tối đa max_relogins, cách nhau ít nhất relogin_gap."""
        if self._logins:
            if len(self._logins) - 1 >= self.max_relogins:
                raise AuthError(f"profile {self.name}: relogin limit reached")
            wait = self._logins[-1] + self.relogin_gap - time.monotonic()
            if wait > 0:
                time.sleep(wait)
        self._logins.append(time.monotonic())

    # ------------------------------------------------------------ auto: công thức ----------
    @property
    def needs_recipe(self):
        return self.spec["type"] == "auto" and self.recipe is None

    def inspect(self):
        """GET trang login (một request, opener riêng) và trả bản tóm tắt AN TOÀN cho planner:
        form action/method, tên + kiểu field, input ẩn có giá trị hay không. Không giá trị, không cookie."""
        url = self.spec["login_page"]
        self._check_url(url, "login_page")
        jar = CookieJar()
        try:
            with self._opener(jar).open(Request(url, method="GET"), timeout=15) as response:
                status = response.status
                html = response.read(2 * 1024 ** 2).decode("utf-8", "replace")
        except Exception as exc:
            raise AuthError(f"profile {self.name}: login page request failed ({type(exc).__name__})") from None
        parser = _Forms()
        try:
            parser.feed(html)
        except Exception:
            raise AuthError(f"profile {self.name}: login page is not parseable") from None
        self._page = parser.forms[:20]
        page_host = urlsplit(url).hostname
        forms = []
        for index, form in enumerate(self._page):
            action = urlsplit(urljoin(url, form["action"] or url))
            forms.append({"form": index, "method": form["method"], "same_host": action.hostname == page_host,
                          "action_path": action.path[:120],
                          "fields": [{"name": f["name"], "type": f["type"],
                                      **({"has_value": bool(f["value"])} if f["type"] == "hidden" else {})}
                                     for f in form["fields"][:30]]})
        return {"status": status, "login_page_path": urlsplit(url).path, "forms": forms,
                "cookie_names_set": sorted({c.name for c in jar})[:20]}

    def default_recipe(self, summary=None):
        """Heuristic tất định (LLM tắt hoặc công thức LLM bị từ chối): form có ô password đầu tiên,
        cùng host; ô password -> password, ô text/email giống tên user -> username, ẩn -> hidden;
        gửi dạng form, giữ cookie. None nếu trang không có form đăng nhập."""
        for form in (summary or self.inspect())["forms"]:
            if not form["same_host"] or form["method"] != "post":
                continue
            kinds = {f["name"]: f["type"] for f in form["fields"]}
            password = [n for n, k in kinds.items() if k == "password"]
            users = [n for n, k in kinds.items() if k in ("text", "email", "tel") and _USER_HINT.search(n)] \
                or [n for n, k in kinds.items() if k in ("text", "email")]
            if len(password) != 1 or not users:
                continue
            fields = {n: "hidden" for n, k in kinds.items() if k == "hidden"}
            fields.update({users[0]: "username", password[0]: "password"})
            return {"form": form["form"], "format": "form", "result": "cookie", "fields": fields}
        return None

    def set_recipe(self, recipe):
        """Kiểm công thức (từ LLM hoặc heuristic) theo form THẬT của trang login rồi ghi nhận.
        Sai bất kỳ điều kiện nào -> AuthError, công thức cũ (nếu có) giữ nguyên."""
        if self.spec["type"] != "auto":
            raise AuthError(f"profile {self.name}: only auto profiles take a recipe")
        if self._page is None:
            self.inspect()
        if not isinstance(recipe, dict):
            raise AuthError(f"profile {self.name}: recipe must be an object")
        index = recipe.get("form")
        if type(index) is not int or not 0 <= index < len(self._page):
            raise AuthError(f"profile {self.name}: recipe form is not on the login page")
        form = self._page[index]
        page = self.spec["login_page"]
        action = urljoin(page, form["action"] or page)
        if urlsplit(action).hostname != urlsplit(page).hostname or form["method"] != "post":
            raise AuthError(f"profile {self.name}: recipe form must POST to the login page host")
        self._check_url(action, "form action")
        if recipe.get("format", "form") not in ("form", "json"):
            raise AuthError(f"profile {self.name}: recipe format must be form or json")
        result = recipe.get("result", "cookie")
        if result not in ("cookie", "token"):
            raise AuthError(f"profile {self.name}: recipe result must be cookie or token")
        token_path = recipe.get("token_path")
        if result == "token" and not (isinstance(token_path, str) and re.fullmatch(r"[A-Za-z0-9_]{1,40}"
                                                                                   r"(\.[A-Za-z0-9_]{1,40}){0,4}",
                                                                                   token_path)):
            raise AuthError(f"profile {self.name}: recipe token_path is invalid")
        fields = recipe.get("fields")
        known = {f["name"]: f["type"] for f in form["fields"]}
        if not isinstance(fields, dict) or not fields:
            raise AuthError(f"profile {self.name}: recipe needs fields")
        roles = []
        for name, role in fields.items():
            if name not in known:
                raise AuthError(f"profile {self.name}: recipe field is not in the form")
            kind = role.split(":", 1)[0] if isinstance(role, str) else None
            if kind not in RECIPE_ROLES or (kind == "hidden" and known[name] != "hidden") \
                    or (kind == "static" and not _STATIC.fullmatch(role[7:])):
                raise AuthError(f"profile {self.name}: recipe field role is invalid")
            roles.append(kind)
        if roles.count("username") != 1 or roles.count("password") != 1 or known[
                next(n for n, r in fields.items() if r == "password")] != "password":
            raise AuthError(f"profile {self.name}: recipe needs one username and the form's password field")
        self.recipe = {"form": index, "format": recipe.get("format", "form"), "result": result,
                       "token_path": token_path if result == "token" else None, "fields": dict(fields)}
        self._headers = None
        return self.recipe

    def _login_spec(self):
        """Công thức auto -> spec kiểu `login` (secret vẫn chỉ là TÊN biến môi trường)."""
        recipe, page = self.recipe, self.spec["login_page"]
        form = self._page[recipe["form"]]
        sources = {}
        for name, role in recipe["fields"].items():
            if role == "username":
                sources[name] = {"env": self.spec["user_env"]}
            elif role == "password":
                sources[name] = {"env": self.spec["password_env"]}
            elif role == "hidden":
                sources[name] = {"hidden": name}
            else:
                sources[name] = {"value": role[7:]}
        spec = {"type": "login", "url": urljoin(page, form["action"] or page), "format": recipe["format"],
                "fields": sources, "result": recipe["result"], "prefetch": page}
        if recipe["token_path"]:
            spec["token_path"] = recipe["token_path"]
        return spec

    def _build(self):
        kind = self.spec["type"]
        if kind == "bearer":
            token = self._secret("env")
            self._expires = jwt_expiry(token)
            return {"Authorization": f"Bearer {token}"}
        if kind == "cookie":
            return {"Cookie": self._secret("env")}
        if kind == "basic":
            pair = f"{self._secret('user_env')}:{self._secret('password_env')}"
            return {"Authorization": "Basic " + base64.b64encode(pair.encode()).decode()}
        if kind == "header":
            name = self.spec.get("name")
            if not isinstance(name, str) or name.lower() in _FORBIDDEN_HEADERS:
                raise AuthError(f"profile {self.name}: invalid header name")
            return {name: self._secret("env")}
        if kind == "har":
            return self._from_har()
        if kind == "login":
            self._guard_login()
            return self._login(self.spec)
        if kind == "auto":
            if self.recipe is None:
                recipe = self.default_recipe()
                if recipe is None:
                    raise AuthError(f"profile {self.name}: login page has no usable login form")
                self.set_recipe(recipe)
            self._guard_login()
            return self._login(self._login_spec())
        return self._oauth2()

    def _from_har(self):
        try:
            data = json.loads((self.base / self.spec["file"]).read_text(encoding="utf-8-sig"))
            entries = data["log"]["entries"]
        except (OSError, ValueError, KeyError, TypeError):
            raise AuthError(f"profile {self.name}: HAR file is unreadable") from None
        found = {}
        for entry in entries:   # lấy giá trị mới nhất gửi tới đúng host
            request = entry.get("request", {})
            if urlsplit(request.get("url", "")).hostname != self.host:
                continue
            for header in request.get("headers", []):
                if header.get("name", "").lower() in ("authorization", "cookie"):
                    found[header["name"].title()] = header.get("value", "")
        if not found:
            raise AuthError(f"profile {self.name}: HAR has no credential for {self.host}")
        return found

    def _oauth2(self):
        url = self.spec.get("token_url", "")
        parts = urlsplit(url)
        if parts.scheme != "https" and parts.hostname not in ("127.0.0.1", "::1"):
            raise AuthError(f"profile {self.name}: token_url must be https")
        form = {"client_id": self._secret("client_id_env"), "client_secret": self._secret("client_secret_env")}
        if self.spec.get("refresh_token_env"):
            form.update(grant_type="refresh_token", refresh_token=self._secret("refresh_token_env"))
        else:
            form["grant_type"] = "client_credentials"
        try:
            opener = self._opener(CookieJar())
            request = Request(url, data=urlencode(form).encode(),
                              headers={"Content-Type": "application/x-www-form-urlencoded"})
            with opener.open(request, timeout=15) as response:
                data = json.loads(response.read(1024 ** 2))
            token = data["access_token"]
        except Exception as exc:
            raise AuthError(f"profile {self.name}: token request failed ({type(exc).__name__})") from None
        lifetime = data.get("expires_in")
        self._expires = time.time() + lifetime if isinstance(lifetime, (int, float)) else jwt_expiry(token)
        return {"Authorization": f"Bearer {token}"}

    def _login(self, spec):
        """F-9 (kiểu Burp): POST thông tin đăng nhập tới endpoint operator chỉ định rồi đọc token,
        hoặc (result=cookie) giữ cookie phiên server đặt. KHÔNG phải request fuzz tới target: đi qua
        opener riêng như oauth2. Làm mới = đăng nhập lại. Field lấy từ env ({"env": "VAR"}), giá trị
        tĩnh ({"value": "x"}) hoặc input ẩn của trang prefetch ({"hidden": "form_key"})."""
        url = spec.get("url", "")
        self._check_url(url, "login url")
        header_name = spec.get("header", "Authorization")
        if not isinstance(header_name, str) or header_name.lower() in _FORBIDDEN_HEADERS:
            raise AuthError(f"profile {self.name}: invalid header name")
        fmt = spec.get("format", "json")
        if fmt not in ("json", "form"):
            raise AuthError(f"profile {self.name}: login format must be json or form")
        result = spec.get("result", "token")
        if result not in ("token", "cookie"):
            raise AuthError(f"profile {self.name}: login result must be token or cookie")
        fields = spec.get("fields")
        if not isinstance(fields, dict) or not fields:
            raise AuthError(f"profile {self.name}: login needs a non-empty fields map")
        jar = CookieJar()
        opener = self._opener(jar)
        hidden = {}
        prefetch = spec.get("prefetch")
        if prefetch:   # GET trang login: cookie phiên + input ẩn chống CSRF (form_key, _token...)
            if self._check_url(prefetch, "prefetch").hostname != urlsplit(url).hostname:
                raise AuthError(f"profile {self.name}: prefetch must be on the login host")
            try:
                with opener.open(Request(prefetch, method="GET"), timeout=15) as response:
                    html = response.read(2 * 1024 ** 2).decode("utf-8", "replace")
            except Exception as exc:
                raise AuthError(f"profile {self.name}: prefetch request failed ({type(exc).__name__})") from None
            parser = _Forms()
            try:
                parser.feed(html)
            except Exception:
                html = ""
            for form in parser.forms:
                for field in form["fields"]:
                    if field["type"] == "hidden" and field["value"]:
                        hidden.setdefault(field["name"], field["value"])
        body = {}
        for name, source in fields.items():
            if not isinstance(source, dict):
                raise AuthError(f"profile {self.name}: field {name} must be a map")
            if source.get("env"):
                value = self.env.get(source["env"])
                if not value:
                    raise AuthError(f"profile {self.name}: environment variable for {name} is not set")
                body[name] = value
            elif source.get("hidden"):
                value = hidden.get(source["hidden"]) or next(
                    (c.value for c in jar if c.name == source["hidden"] and c.value), None)
                if not value:
                    raise AuthError(f"profile {self.name}: hidden field {name} not found on the prefetch page")
                body[name] = value
            elif "value" in source:
                body[name] = source["value"]
            else:
                raise AuthError(f"profile {self.name}: field {name} needs env, hidden or value")
        if fmt == "json":
            data = json.dumps(body).encode()
            content_type = "application/json"
        else:
            data = urlencode(body).encode()
            content_type = "application/x-www-form-urlencoded"
        method = str(spec.get("method", "POST")).upper()
        try:
            request = Request(url, data=data, headers={"Content-Type": content_type}, method=method)
            try:
                response = opener.open(request, timeout=15)
            except Exception as exc:
                code = getattr(exc, "code", None)   # _NoRedirect: 3xx tới đây dưới dạng HTTPError
                if code is None or not 300 <= code < 400:
                    raise
                response = exc
            with response:
                status, location = response.status, response.headers.get("Location") or ""
                raw = response.read(1024 ** 2)
        except Exception as exc:
            raise AuthError(f"profile {self.name}: login request failed ({type(exc).__name__})") from None
        try:
            payload = json.loads(raw) if raw else None
        except ValueError:
            payload = None
        if result == "cookie":
            return self._session_cookie(spec, jar, status, location, payload)
        token = _dig(payload, spec.get("token_path", "access_token")) if payload is not None else None
        if not isinstance(token, str) or not token:
            raise AuthError(f"profile {self.name}: login response has no token at the configured path")
        refresh_path = spec.get("refresh_token_path")
        if refresh_path:
            got = _dig(payload, refresh_path)
            self._refresh_token = got if isinstance(got, str) and got else None
        lifetime = payload.get("expires_in") if isinstance(payload, dict) else None
        self._expires = time.time() + lifetime if isinstance(lifetime, (int, float)) else jwt_expiry(token)
        scheme = spec.get("scheme", "Bearer")
        prefix = (str(scheme) + " ") if scheme else ""
        return {header_name: prefix + token}

    def _session_cookie(self, spec, jar, status, location, payload):
        """result=cookie: đăng nhập thành công khi không 4xx/5xx, không bị đẩy về trang login, JSON
        (nếu có) không báo lỗi, và server đặt cookie cho host. Credential = header Cookie đó."""
        back = urlsplit(urljoin(spec["url"], location)).path if location else None
        failed = status >= 400 or (back is not None and (_LOGIN_SEGMENT.search(back) or any(
            _same_path(back, urlsplit(u).path) for u in (spec["url"], spec.get("prefetch")) if u)))
        if isinstance(payload, dict) and (payload.get("errors") is True or payload.get("success") is False):
            failed = True
        if failed:
            raise AuthError(f"profile {self.name}: login was rejected")
        host = urlsplit(spec["url"]).hostname
        pairs = [f"{c.name}={c.value}" for c in jar
                 if c.value and (c.domain.lstrip(".") == host or host.endswith("." + c.domain.lstrip(".")))]
        if not pairs:
            raise AuthError(f"profile {self.name}: login set no session cookie")
        self._expires = None   # hết hạn phát hiện qua auth_lost (HostRun), không qua exp
        if back and urlsplit(urljoin(spec["url"], location)).hostname == host:
            self.landing = back
        return {"Cookie": "; ".join(pairs)}


def profiles_from_config(data, host, *, env=None, base="."):
    """Các profile áp cho `host`, từ cấu hình đã nạp (file hoặc dựng tại chỗ qua --login-url)."""
    try:
        names = data["hosts"].get(host, [])
        return [Profile(n, data["profiles"][n], host, env=env, base=Path(base)) for n in names]
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        if isinstance(exc, AuthError):
            raise
        raise AuthError("auth config is unreadable or has an unknown profile") from None


def load_profiles(path, host, *, env=None):
    """Các profile áp cho `host`, theo thứ tự trong file."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        raise AuthError("auth file is unreadable or has an unknown profile") from None
    return profiles_from_config(data, host, env=env, base=Path(path).parent)


def login_profile_config(url, fields, *, token_path="access_token", fmt="json",
                         refresh_token_path=None, header="Authorization", scheme="Bearer"):
    """Dựng cấu hình profile 'login' cho một host từ tham số CLI (--login-url). `fields` map tên
    field body -> tên biến môi trường chứa giá trị. KHÔNG chứa secret: chỉ tên biến môi trường."""
    host = urlsplit(url).hostname
    if not host:
        raise AuthError("login url has no host")
    spec = {"type": "login", "url": url, "format": fmt,
            "fields": {name: {"env": var} for name, var in fields.items()},
            "token_path": token_path, "header": header, "scheme": scheme}
    if refresh_token_path:
        spec["refresh_token_path"] = refresh_token_path
    return {"profiles": {"login": spec}, "hosts": {host: ["login"]}}
