"""F-8/F-10: route có điều kiện qua proxy, phát hiện chặn của WAF, canary mất mạng.

- ProxyRouter: pool do người điều hành cấu hình (`http://[user:pass@]host:port`),
  chỉ chuyển khi engine kết luận host đang chặn; sticky theo host; tối đa
  `max_switches` lần mỗi host; health check = mở CONNECT tới IP đã ghim (không
  gửi HTTP tới target).
- WafDetector: 403 vượt baseline + 3 sigma VÀ đủ số tối thiểu VÀ cùng chữ ký;
  trang challenge theo knowledge/waf_signatures.json; tarpit = chậm bất thường VÀ
  phản hồi vô ích (phần lớn không phải 2xx/3xx hoặc thân đồng dạng), nên site chậm
  thật với 200 đa dạng không bị tính là bẫy. 403/challenge chỉ tính là chặn khi
  rải trên >= 3 thư mục: WAF hay chặn riêng một path (/.git/, /wp-admin/) mà IP
  vẫn dùng được.
- canary_probes: HEAD tới URL do người điều hành đưa (cần >= 3 mới bật).
Chưa làm: proxy SOCKS/HTTPS, tự tìm proxy công cộng (cố ý).
"""
import base64
from collections import Counter, deque
import json
import math
from pathlib import Path
import posixpath
import statistics
import threading
import time
from urllib.parse import unquote, urlsplit
from urllib.request import Request, urlopen

from src.engine.pinned_transport import EngineTransport, _connect_through

ROOT = Path(__file__).resolve().parents[2]
# Asset tĩnh gần như không nhận tham số truy vấn và thường nằm ở CDN: không đại diện cho độ trễ
# trang động, không dò param, không vào mục "đường dẫn động" của báo cáo.
STATIC_EXT = (".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
              ".ico", ".bmp", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".webm", ".mp3",
              ".pdf", ".zip", ".gz", ".txt", ".xml")
CONTROL_MARK = "__sentinel_missing_"   # tên request đối chứng của verifier
REROUTABLE = ("cooldown_exhausted", "sentinel_sprt_blocked", "waf_403_burst", "waf_challenge", "tarpit")


def parse_proxy(url):
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        raise ValueError("Invalid proxy URL") from None
    if parts.scheme != "http" or not parts.hostname or not port:
        raise ValueError("Proxy must be http://[user:pass@]host:port")
    authorization = None
    if parts.username is not None:
        pair = f"{unquote(parts.username)}:{unquote(parts.password or '')}"
        authorization = "Basic " + base64.b64encode(pair.encode()).decode()
    return parts.hostname, port, authorization


def load_proxies(path):
    return [parse_proxy(line) for line in Path(path).read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")]


class ProxyRouter:
    def __init__(self, proxies=(), *, log, max_switches=3, connector=_connect_through, timeout=5.0):
        self.proxies, self.log, self.max_switches = list(proxies), log, max_switches
        self.connector, self.timeout = connector, timeout
        self.current = {}      # host -> chỉ số proxy
        self.switches = Counter()
        self.pins = {}         # host -> (ip, port)
        self._lock = threading.Lock()

    def route(self, host):
        index = self.current.get(host)
        return None if index is None else self.proxies[index]

    def switch(self, host, reason):
        """Gọi bởi engine. True nếu đã có đường mới; False thì engine dừng host."""
        if reason not in REROUTABLE or host not in self.pins:
            return False
        with self._lock:
            address, port = self.pins[host]
            index = self.current.get(host, -1)
            while self.switches[host] < self.max_switches and index + 1 < len(self.proxies):
                index += 1
                started = time.perf_counter()
                try:
                    self.connector(self.proxies[index], address, port, self.timeout).close()
                except OSError as exc:
                    self.log.warning("proxy", "unhealthy", target=host, index=index, error=type(exc).__name__)
                    continue
                self.current[host] = index
                self.switches[host] += 1
                self.log.warning("proxy", "switched", target=host, index=index, reason=reason,
                                 switches=self.switches[host],
                                 ms=round((time.perf_counter() - started) * 1000))
                return True
            self.log.error("proxy", "exhausted", target=host, reason=reason, switches=self.switches[host])
            return False


class RoutedTransport:
    """Chọn EngineTransport theo route hiện tại ở mỗi request."""

    def __init__(self, origin, *, router, tls_ca_file=None, credentials=None):
        self.origin, self.router = origin, router
        self.tls_ca_file, self.credentials = tls_ca_file, credentials
        self.host = urlsplit(origin).hostname
        self._cache = {}

    def fetch_result(self, url, timeout=10, method="GET"):
        proxy = self.router.route(self.host) if self.router else None
        transport = self._cache.get(proxy)
        if transport is None:
            transport = self._cache[proxy] = EngineTransport(self.origin, tls_ca_file=self.tls_ca_file,
                                                             credentials=self.credentials, proxy=proxy)
        return transport.fetch_result(url, timeout=timeout, method=method)


class WafDetector:
    WINDOW = 50              # [GT]
    MIN_403 = 10             # [CS] sàn: baseline 0% không biến một 403 thật thành "bị chặn"
    SAME_SHAPE = 0.8         # [TN]
    CHALLENGES = 5           # [CS]
    MIN_DIRS = 3             # [CS] dồn vào 1-2 thư mục là luật theo path (vd. /.git/), không phải chặn IP
    TARPIT_FACTOR = 3.0      # T-10.1

    def __init__(self):
        try:
            data = json.loads((ROOT / "knowledge" / "waf_signatures.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        self.patterns = [p.lower() for k, v in data.items() if not k.startswith("_") and isinstance(v, dict)
                         for p in v.get("body_patterns", []) if len(p) >= 8]
        self.reset()
        self.baseline_403 = self.baseline_latency = None

    def reset(self):
        self.window = deque(maxlen=self.WINDOW)
        # Tarpit chỉ xét trang động do target trả lời cho path có nghĩa. Hai phiên thật bc464184 và
        # ec0ef2c0 bị dừng oan vì mốc lấy từ file tĩnh và vì 404/403 của chính request đối chứng.
        self.pages = deque(maxlen=self.WINDOW)
        self._lock = threading.Lock()

    def observe(self, result):
        """Trả về mã chặn (`waf_403_burst`, `waf_challenge`, `tarpit`) hoặc None."""
        status = result.get("status_code")
        if status is None:
            return None
        body = (result.get("body") or "")[:5000].lower()
        challenge = status in (403, 429, 503) and any(p in body for p in self.patterns)
        directory = posixpath.dirname(urlsplit(result.get("url") or "").path or "/")
        path = urlsplit(result.get("url") or "").path.lower()
        row = (status, result.get("content_length") or 0, challenge, result.get("response_time") or 0.0, directory)
        with self._lock:
            self.window.append(row)
            page = CONTROL_MARK not in path and not path.endswith(STATIC_EXT)
            if page:
                self.pages.append(row)
            challenged = [r for r in self.window if r[2]]
            if len(challenged) >= self.CHALLENGES and len({r[4] for r in challenged}) >= self.MIN_DIRS:
                self.window.clear()
                return "waf_challenge"
            if len(self.window) < self.WINDOW:
                return None
            slow = self._tarpit() if page else False
            denied = [r for r in self.window if r[0] == 403]
            if self.baseline_403 is None:
                self.baseline_403 = len(denied) / self.WINDOW
                return None
            p, n = self.baseline_403, self.WINDOW
            threshold = max(self.MIN_403, n * (p + 3 * math.sqrt(p * (1 - p) / n)))
            if len(denied) > threshold and len({r[4] for r in denied}) >= self.MIN_DIRS:
                shapes = Counter(r[1] // 32 for r in denied)
                if shapes.most_common(1)[0][1] / len(denied) >= self.SAME_SHAPE:
                    self.window.clear()
                    return "waf_403_burst"
            if slow:
                self.window.clear()
                self.pages.clear()
                return "tarpit"
        return None

    def _tarpit(self):
        """Chậm thôi chưa đủ: tarpit là server cố câu giờ bằng phản hồi vô ích, tức cửa sổ phần
        lớn KHÔNG phải 2xx/3xx HOẶC thân đồng dạng. 200 với nội dung đa dạng = site chậm thật."""
        if len(self.pages) < self.WINDOW:
            return False
        latency = statistics.median(r[3] for r in self.pages)
        if self.baseline_latency is None:
            self.baseline_latency = latency
            return False
        if latency <= 1.0 or latency <= self.TARPIT_FACTOR * max(self.baseline_latency, 0.001):
            return False
        healthy = sum(1 for r in self.pages if 200 <= r[0] < 400)
        shapes = Counter(r[1] // 32 for r in self.pages)
        return healthy / self.WINDOW < 0.5 or shapes.most_common(1)[0][1] / self.WINDOW >= self.SAME_SHAPE


def canary_probes(urls, timeout=5.0):
    def make(url):
        if urlsplit(url).scheme not in ("http", "https"):
            raise ValueError("Canary must be an http(s) URL")

        def probe():
            with urlopen(Request(url, method="HEAD"), timeout=timeout) as response:
                return response.status < 500
        return probe

    return [make(url) for url in urls]
