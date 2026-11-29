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

TYPES = ("bearer", "cookie", "basic", "header", "oauth2", "har")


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
        """True nếu lấy được thông tin mới (chỉ oauth2 làm mới được)."""
        if self.spec["type"] != "oauth2":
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
            if not isinstance(name, str) or name.lower() in ("host", "proxy-authorization"):
                raise AuthError(f"profile {self.name}: invalid header name")
            return {name: self._secret("env")}
        if kind == "har":
            return self._from_har()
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


def load_profiles(path, host, *, env=None):
    """Các profile áp cho `host`, theo thứ tự trong file."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        names = data["hosts"].get(host, [])
        return [Profile(n, data["profiles"][n], host, env=env, base=Path(path).parent) for n in names]
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        if isinstance(exc, AuthError):
            raise
        raise AuthError("auth file is unreadable or has an unknown profile") from None
