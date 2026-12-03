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
              "me":    {"type": "har", "file": "login.har"}},
 "hosts": {"api.example.com": ["user", "admin"]}}

oauth2 gửi MỘT loại request POST: lấy/làm mới token tại token_url do người điều
hành ghi. Đó không phải request fuzz tới target.
"""
import base64
import json
import os
from pathlib import Path
import time
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from src.tools.http_fuzzing import _SPOOF_HEADERS

TYPES = ("bearer", "cookie", "basic", "header", "oauth2", "login", "har")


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
        """True nếu lấy được thông tin mới (oauth2 qua token_url; login thì đăng nhập lại)."""
        if self.spec["type"] not in ("oauth2", "login"):
            return False
        self._headers = None
        self.headers()
        return True

    def expired(self):
        return bool(self._expires and time.time() > self._expires)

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
            return self._login()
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
            opener = build_opener(ProxyHandler({}), _NoRedirect())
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

    def _login(self):
        """F-9 (kiểu Burp): POST thông tin đăng nhập tới endpoint operator chỉ định rồi đọc token.
        KHÔNG phải request fuzz tới target: đi thẳng qua opener riêng như oauth2. Làm mới = đăng nhập
        lại. Thông tin đăng nhập lấy từ env (field {"env": "VAR"}) hoặc giá trị tĩnh ({"value": "x"})."""
        url = self.spec.get("url", "")
        parts = urlsplit(url)
        if parts.scheme != "https" and parts.hostname not in ("127.0.0.1", "::1"):
            raise AuthError(f"profile {self.name}: login url must be https")
        header_name = self.spec.get("header", "Authorization")
        if not isinstance(header_name, str) or header_name.lower() in _FORBIDDEN_HEADERS:
            raise AuthError(f"profile {self.name}: invalid header name")
        fmt = self.spec.get("format", "json")
        if fmt not in ("json", "form"):
            raise AuthError(f"profile {self.name}: login format must be json or form")
        fields = self.spec.get("fields")
        if not isinstance(fields, dict) or not fields:
            raise AuthError(f"profile {self.name}: login needs a non-empty fields map")
        body = {}
        for name, source in fields.items():
            if not isinstance(source, dict):
                raise AuthError(f"profile {self.name}: field {name} must be a map")
            if source.get("env"):
                value = self.env.get(source["env"])
                if not value:
                    raise AuthError(f"profile {self.name}: environment variable for {name} is not set")
                body[name] = value
            elif "value" in source:
                body[name] = source["value"]
            else:
                raise AuthError(f"profile {self.name}: field {name} needs env or value")
        if fmt == "json":
            data = json.dumps(body).encode()
            content_type = "application/json"
        else:
            data = urlencode(body).encode()
            content_type = "application/x-www-form-urlencoded"
        method = str(self.spec.get("method", "POST")).upper()
        try:
            opener = build_opener(ProxyHandler({}), _NoRedirect())
            request = Request(url, data=data, headers={"Content-Type": content_type}, method=method)
            with opener.open(request, timeout=15) as response:
                payload = json.loads(response.read(1024 ** 2))
        except Exception as exc:
            raise AuthError(f"profile {self.name}: login request failed ({type(exc).__name__})") from None
        token = _dig(payload, self.spec.get("token_path", "access_token"))
        if not isinstance(token, str) or not token:
            raise AuthError(f"profile {self.name}: login response has no token at the configured path")
        refresh_path = self.spec.get("refresh_token_path")
        if refresh_path:
            got = _dig(payload, refresh_path)
            self._refresh_token = got if isinstance(got, str) and got else None
        lifetime = payload.get("expires_in") if isinstance(payload, dict) else None
        self._expires = time.time() + lifetime if isinstance(lifetime, (int, float)) else jwt_expiry(token)
        scheme = self.spec.get("scheme", "Bearer")
        prefix = (str(scheme) + " ") if scheme else ""
        return {header_name: prefix + token}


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
