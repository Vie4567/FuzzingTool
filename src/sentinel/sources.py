"""F-2 bổ sung cho grounding: security.txt, source map, GraphQL introspection (GET),
HAR, trình duyệt tự động, Wayback.

Mọi request tới target đi qua engine truyền vào (guard, bucket, budget, journal).
Trình duyệt KHÔNG tự ra mạng: mỗi request của nó được chặn lại; GET/HEAD/OPTIONS
cùng origin được engine tải hộ, còn lại bị huỷ (path vẫn được ghi nhận). Proxy
chết được cấu hình sẵn để request nào lọt khỏi bộ chặn cũng thất bại.
Wayback gửi tên host cho web.archive.org nên chỉ chạy khi bật cờ.
"""
import contextvars
import json
import re
from urllib.parse import quote, unquote, urljoin, urlsplit
from urllib.request import Request, urlopen

from src.coordinator.runtime import PipelineStopped
from src.engine.authorization import DispatchNotAuthorized
from src.engine.request_engine import HostUnavailable

STOPS = (PipelineStopped, HostUnavailable, DispatchNotAuthorized)
SAFE = ("GET", "HEAD", "OPTIONS")
_PATHLIKE = re.compile(r"""["'`](/(?!/)[A-Za-z0-9_\-./]{1,150})["'`]""")
_INTROSPECTION = "{__schema{types{name fields{name args{name}}}}}"
GRAPHQL_PATHS = ("/graphql", "/api/graphql")
MAX_MAPS = 10


def _same_origin(url, target):
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}".lower() == target.origin.lower()


def _observe_url(result, url, source, target, method="GET"):
    if not _same_origin(url, target):
        return
    parts = urlsplit(url)
    path = parts.path or "/"
    result.observe(path, source, target.url, method)
    for pair in parts.query.split("&"):
        if pair:
            name, _, raw = pair.partition("=")
            result.add_parameter(name, source, path, unquote(raw))


def _body(engine, url):
    response = engine.fetch(url)
    return response.get("body") if response.get("status_code") == 200 else None


def extra_http_sources(engine, target, result, log):
    """security.txt, source map của các script cùng origin, GraphQL."""
    try:
        body = _body(engine, target.origin + "/.well-known/security.txt")
        for line in (body or "").splitlines():
            name, _, value = line.partition(":")
            if value.strip().startswith(("http://", "https://")):
                _observe_url(result, value.strip(), "security_txt", target)
        scripts = [p for p, m in result.fetched.items()
                   if p.endswith(".js") and m["status_code"] == 200][:MAX_MAPS]
        for path in scripts:
            body = _body(engine, target.origin + quote(path) + ".map")
            if not body:
                continue
            try:
                data = json.loads(body)
                texts = [s for s in data.get("sourcesContent") or [] if isinstance(s, str)]
            except (ValueError, AttributeError):
                continue
            before = len(result.observations)
            for text in texts:
                for match in _PATHLIKE.finditer(text):
                    result.observe(match.group(1), "source_map", target.url)
            log.info("grounding", "source_map", script=path, new_paths=len(result.observations) - before)
        for path in GRAPHQL_PATHS:
            body = _body(engine, target.origin + path + "?query=" + quote(_INTROSPECTION))
            if body and graphql_schema(result, path, body):
                result.observe(path, "graphql", target.url)
                log.info("grounding", "graphql_introspection", path=path)
                break
    except STOPS as exc:
        log.warning("grounding", "extra_sources_stopped", reason=str(exc.args[0]))


def graphql_schema(result, path, body):
    try:
        types = json.loads(body)["data"]["__schema"]["types"]
    except (ValueError, KeyError, TypeError):
        return False
    for item in types:
        if str(item.get("name", "")).startswith("__"):
            continue
        for field in item.get("fields") or []:
            result.add_parameter(field.get("name"), "graphql", path)
            for argument in field.get("args") or []:
                result.add_parameter(argument.get("name"), "graphql", path)
    return True


def import_har(path, target, result):
    """Mọi request cùng origin trong HAR: path, tên parameter, khóa JSON của response."""
    with open(path, encoding="utf-8-sig") as handle:
        entries = json.load(handle)["log"]["entries"]
    count = 0
    for entry in entries:
        request = entry.get("request", {})
        url, method = request.get("url", ""), str(request.get("method", "GET")).upper()
        if not _same_origin(url, target):
            continue
        count += 1
        _observe_url(result, url, "har", target, method)
        try:
            keys = json.loads(entry.get("response", {}).get("content", {}).get("text") or "null")
        except ValueError:
            continue
        if isinstance(keys, dict):
            for key in keys:
                result.add_parameter(key, "har", urlsplit(url).path or "/")
    return count


def browse(engine, target, result, log, *, max_requests=150, wait_ms=3000, paths=("/",)):
    """T-2.3: chạy JS thật trong Chromium; mọi request đi qua engine."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        log.warning("browser", "unavailable", reason="playwright is not installed")
        return 0
    context_vars = contextvars.copy_context()   # handler chạy trong greenlet khác
    used = [0]

    def handle(route):
        request = route.request
        url, method = request.url, request.method.upper()
        _observe_url(result, url, "browser", target, method)
        if method not in SAFE or not _same_origin(url, target) or used[0] >= max_requests:
            log.debug("browser", "blocked", method=method, url=url)
            return route.abort()
        try:
            response = context_vars.copy().run(engine.fetch, url, method)
        except STOPS as exc:
            log.warning("browser", "stopped", reason=str(exc.args[0]))
            return route.abort()
        used[0] += 1
        status = response.get("status_code")
        if status is None:
            return route.abort()
        if 300 <= status < 400:   # không để trình duyệt tự đi theo redirect
            return route.fulfill(status=204, body="")
        content_type = next((v for k, v in response["headers"].items() if k.lower() == "content-type"), "")
        return route.fulfill(status=status, headers={"content-type": content_type},
                             body=response.get("body") or "")

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                proxy={"server": "http://127.0.0.1:9", "bypass": "<-loopback>"})
            try:
                context = browser.new_context(service_workers="block")
                context.route("**/*", handle)
                if hasattr(context, "route_web_socket"):
                    context.route_web_socket(re.compile(".*"), lambda socket: socket.close())
                page = context.new_page()
                for path in paths:
                    try:
                        page.goto(urljoin(target.origin, path), timeout=15000)
                        page.wait_for_timeout(wait_ms)
                    except Exception as exc:
                        log.warning("browser", "page_failed", path=path, error=str(exc)[:200])
            finally:
                browser.close()
    except Exception as exc:
        log.warning("browser", "failed", error=str(exc)[:300],
                    hint="cần trình duyệt: python -m playwright install chromium")
    log.info("browser", "done", requests=used[0])
    return used[0]


def wayback_paths(host, result, target, log, *, limit=500, opener=urlopen):
    url = ("https://web.archive.org/cdx/search/cdx?url=" + quote(host) +
           f"/*&output=json&fl=original&collapse=urlkey&limit={limit}")
    try:
        with opener(Request(url, headers={"User-Agent": "sentinel-recon"}), timeout=30) as response:
            rows = json.loads(response.read(5 * 1024 ** 2))
    except Exception:
        log.exception("grounding", "wayback_failed")
        return 0
    for row in rows[1:]:
        path = urlsplit(row[0]).path or "/"
        result.observe(path, "wayback", target.url)
    log.info("grounding", "wayback", urls=max(0, len(rows) - 1))
    return max(0, len(rows) - 1)


# -- Passive URL feeds (OSINT, bên thứ ba) -----------------------------------------------
# Mỗi feed gửi TÊN HOST cho một dịch vụ ngoài và KHÔNG chạm target; chỉ chạy sau cờ --passive.
# URL cùng origin -> path quan sát; URL khác origin -> đề xuất host (P0). Lỗi mạng: best-effort.
_FEED_READ_CAP = 10 * 1024 ** 2


def _passive_observe(result, target, urls, source, log):
    seen = 0
    for raw in urls:
        if not isinstance(raw, str) or not raw:
            continue
        try:
            parts = urlsplit(raw if "//" in raw else "//" + raw)
        except ValueError:
            continue
        if _same_origin(raw, target):
            result.observe(parts.path or "/", source, target.url)
            for pair in parts.query.split("&"):
                if pair:
                    name, _, raw = pair.partition("=")
                    result.add_parameter(name, source, parts.path or "/", unquote(raw))
            seen += 1
        elif parts.netloc and parts.netloc.lower() != urlsplit(target.origin).netloc.lower():
            result.observe_foreign(parts.netloc.lower(), source, target.url)
    log.info("grounding", source, urls=seen)
    return seen


def _fetch_json(url, log, event, *, opener=urlopen, timeout=30):
    try:
        with opener(Request(url, headers={"User-Agent": "sentinel-recon"}), timeout=timeout) as response:
            return json.loads(response.read(_FEED_READ_CAP))
    except Exception:
        log.exception("grounding", event)
        return None


def urlscan_paths(host, result, target, log, *, limit=1000, opener=urlopen):
    url = f"https://urlscan.io/api/v1/search/?q=domain:{quote(host)}&size={int(limit)}"
    data = _fetch_json(url, log, "urlscan_failed", opener=opener)
    rows = (data or {}).get("results", []) if isinstance(data, dict) else []
    urls = [(r.get("page") or {}).get("url") or (r.get("task") or {}).get("url")
            for r in rows if isinstance(r, dict)]
    return _passive_observe(result, target, urls, "urlscan", log)


def otx_paths(host, result, target, log, *, limit=500, opener=urlopen):
    url = (f"https://otx.alienvault.com/api/v1/indicators/hostname/{quote(host)}"
           f"/url_list?limit={int(limit)}&page=1")
    data = _fetch_json(url, log, "otx_failed", opener=opener)
    rows = (data or {}).get("url_list", []) if isinstance(data, dict) else []
    urls = [r.get("url") for r in rows if isinstance(r, dict)]
    return _passive_observe(result, target, urls, "otx", log)


def commoncrawl_paths(host, result, target, log, *, limit=1000, index="CC-MAIN-2024-33", opener=urlopen):
    url = (f"https://index.commoncrawl.org/{index}-index?url={quote(host)}%2F*"
           f"&output=json&limit={int(limit)}")
    try:
        with opener(Request(url, headers={"User-Agent": "sentinel-recon"}), timeout=45) as response:
            body = response.read(_FEED_READ_CAP).decode("utf-8", "replace")
    except Exception:
        log.exception("grounding", "commoncrawl_failed")
        return 0
    urls = []
    for line in body.splitlines():
        try:
            urls.append(json.loads(line).get("url"))
        except ValueError:
            continue
    return _passive_observe(result, target, urls, "commoncrawl", log)
