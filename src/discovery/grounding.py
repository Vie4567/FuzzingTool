"""F-2 (Architecture.md §5): grounding from the target's own responses.

Scope: T-2.1 breadth-first HTML crawl (depth <= 3, page cap) with template
collapse by the Good-Turing missing-mass rule (k_min = 5, tau = 0.05,
k_max = 20); T-2.2 same-origin JavaScript (fetch/axios/path literals via the
existing extractor, regex fallback above 5 MB, skipped above 15 MB); T-2.4
exposed OpenAPI/Swagger specs; T-2.5 JSON keys as parameter candidates; T-2.6
robots.txt and sitemap.xml. Every observation keeps evidence {source, url}.

All requests go through RequestEngine.fetch (scope, budget, AIMD, stop policy).
Deliberately NOT done: Playwright/HAR (T-2.3), Wayback/CommonCrawl (T-2.6
historical sources), GraphQL introspection, cross-origin crawling.
"""
from bisect import bisect_left
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
import json
import re
from urllib.parse import unquote, urljoin, urlsplit
from xml.etree import ElementTree

from src.coordinator.runtime import current_runtime
from src.engine.authorization import DispatchNotAuthorized
from src.engine.request_engine import HostUnavailable
from src.tools.recon_discovery import extract_javascript
from src.tools.recon_observations import parse_dom
from .fragments import template
from .http_util import header
from .lexicon import KNOWLEDGE, asset_segments, lexicon

_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_META_DESC = re.compile(r"<meta[^>]+name=[\"']description[\"'][^>]+content=[\"']([^\"']*)", re.I)
_JS_PATH = re.compile(r"""["'`](/[A-Za-z0-9_\-./{}:]{1,200})["'`]""")
# SPA bundles thường để path API tương đối (axios baseURL), dễ bị nối nhầm vào thư mục bundle.
# Bắt literal `api/<seg>/...` (có hay không có version) dù tương đối hay tuyệt đối, kể cả segment
# placeholder `<postId>`/`{id}` (thay bằng "1" khi re-root để thành id-slot). group(1) không có '/'.
_JS_API_REL = re.compile(r"""["'`]/?((?:[A-Za-z0-9_\-]+/){0,4}api/[A-Za-z0-9_\-]"""
                         r"""[A-Za-z0-9_\-./<>{}]{0,160})["'`]""")
# Hằng service-base trong bundle (`og="identity/"`, `base: "/workshop/"`): một segment + '/' cuối.
_JS_SERVICE_BASE = re.compile(r"""["'`]/?([A-Za-z][A-Za-z0-9_\-]{1,30})/["'`]""")
_JS_BASE_WINDOW = 2000   # [CS] hằng base chỉ được nhận nếu nằm trong cửa sổ này quanh một literal API
_MAX_JS_BASES = 8        # [CS]
_MAX_CROSS_BASES = 4     # [CS] literal không chỉ ra service nào -> thử dưới tối đa 4 base
_PLACEHOLDER = re.compile(r"<[^<>/]+>|\{[^{}/]+\}")
_ASSET_EXT = re.compile(r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|webp|html?)$", re.I)
_STATIC_SEGMENTS = frozenset({"static", "assets", "css", "js", "images", "img", "fonts", "media",
                              "public", "dist", "build", "_next", "vendor", "node_modules"})
_PARAM_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_\-.]{0,63}")
_JS_EXTRACT_LIMIT = 5_000_000
_MAX_FOREIGN = 200     # [CS] số host lạ tối đa ghi nhận (CSP có thể liệt kê rất nhiều)


def _foreign_netloc(raw):
    """host[:port] của một URL/host-source, hoặc None nếu không phải host cụ thể.

    Bỏ: từ khoá CSP ('self'/'none'...), scheme đơn (data:/blob:), wildcard (*),
    và tên directive (default-src...) — chỉ nhận token có dấu chấm trong host."""
    if not isinstance(raw, str):
        return None
    token = raw.strip().strip(";,").strip()
    if not token or token.startswith("'") or "*" in token:
        return None
    if re.fullmatch(r"[a-z][a-z0-9+.\-]*:", token, re.I):   # data: blob: mediastream:
        return None
    netloc = token.split("//", 1)[1] if "//" in token else token
    netloc = netloc.split("/", 1)[0].split("?", 1)[0].strip()
    host = netloc.split(":", 1)[0]
    if "." not in host or not re.fullmatch(r"[A-Za-z0-9.\-:]+", netloc):
        return None
    return netloc.lower()


@dataclass(frozen=True)
class GroundingParams:
    max_depth: int = 3                 # [TN] §5
    max_pages: int = 500               # [CS] §5
    k_min: int = 5                     # [TN] Good-Turing minimum sample
    tau_gt: float = 0.05               # [TN] missing-mass threshold
    k_max: int = 20                    # [CS]
    js_max_bytes: int = 15 * 1024 ** 2  # [CS] §5
    budget_share: float = 0.30         # [CS] grounding may use at most 30% of the HTTP budget
    max_scripts: int = 50


@dataclass
class GroundingResult:
    observations: dict = field(default_factory=dict)   # path -> {"sources": set, "evidence": [url], "methods": set}
    fetched: dict = field(default_factory=dict)        # path -> public measurement of a grounding fetch
    parameters: dict = field(default_factory=dict)     # name -> set(sources)
    parameter_samples: dict = field(default_factory=dict)  # name -> giá trị mẫu (P2 phân loại slot)
    endpoint_parameters: dict = field(default_factory=lambda: defaultdict(set))  # path -> names
    tech: Counter = field(default_factory=Counter)
    title: str = ""
    description: str = ""
    requests: int = 0
    stop_reason: str = None
    templates: dict = field(default_factory=dict)
    signatures: dict = field(default_factory=dict)     # path -> verifier.Signature (private, never reported)
    redirects: dict = field(default_factory=dict)      # path -> {origin, path, same_origin} (not checkpointed)
    foreign_origins: dict = field(default_factory=dict)  # host[:port] khác origin -> {sources, evidence, count}

    def observe_foreign(self, host, source, evidence_url):
        """Ghi nhận một host khác origin thấy trong JS/CSP/link/redirect. KHÔNG gửi request tới nó:
        chỉ gom thành đề xuất host để người điều hành duyệt (P0 — vá chỗ hụt multi-origin)."""
        if host not in self.foreign_origins and len(self.foreign_origins) >= _MAX_FOREIGN:
            return
        row = self.foreign_origins.setdefault(host, {"sources": set(), "evidence": [], "count": 0})
        row["sources"].add(source)
        row["count"] += 1
        if evidence_url and evidence_url not in row["evidence"] and len(row["evidence"]) < 5:
            row["evidence"].append(evidence_url)

    def observe(self, path, source, evidence_url, method=None):
        if not path.startswith("/"):
            return
        row = self.observations.setdefault(path, {"sources": set(), "evidence": [], "methods": set()})
        row["sources"].add(source)
        if evidence_url not in row["evidence"] and len(row["evidence"]) < 5:
            row["evidence"].append(evidence_url)
        if method:
            row["methods"].add(method)

    def export_state(self):
        """Checkpoint form (P1): lists of pairs only, so log redaction never rewrites a key."""
        # evidence URLs are same-origin: keep their path (log redaction masks IP literals in URLs)
        return {"observations": [[p, sorted(r["sources"]), [urlsplit(u).path or "/" for u in r["evidence"]],
                                  sorted(r["methods"])]
                                 for p, r in sorted(self.observations.items())],
                "fetched": [[p, m] for p, m in sorted(self.fetched.items())],
                "parameters": [[n, sorted(s)] for n, s in sorted(self.parameters.items())],
                "parameter_samples": sorted(self.parameter_samples.items()),
                "endpoint_parameters": [[p, sorted(n)] for p, n in sorted(self.endpoint_parameters.items())],
                "tech": sorted([t, c] for t, c in self.tech.items()), "title": self.title,
                "description": self.description, "requests": self.requests, "stop_reason": self.stop_reason,
                "templates": sorted([t, n] for t, n in self.templates.items()),
                "signatures": [[p, [s.status, s.length, str(s.simhash), s.content_type, s.location]]
                               for p, s in sorted(self.signatures.items())],
                "foreign_origins": [[h, sorted(r["sources"]),
                                     [urlsplit(u).path or "/" for u in r["evidence"]], r["count"]]
                                    for h, r in sorted(self.foreign_origins.items())]}

    @classmethod
    def import_state(cls, state):
        from .verifier import Signature
        result = cls(title=state["title"], description=state["description"], requests=state["requests"],
                     stop_reason=state["stop_reason"])
        for path, sources, evidence, methods in state["observations"]:
            result.observations[path] = {"sources": set(sources), "evidence": list(evidence), "methods": set(methods)}
        result.fetched = {p: dict(m) for p, m in state["fetched"]}
        result.parameters = {n: set(s) for n, s in state["parameters"]}
        result.parameter_samples = {n: v for n, v in state.get("parameter_samples", [])}
        for path, names in state["endpoint_parameters"]:
            result.endpoint_parameters[path] = set(names)
        result.tech = Counter({t: c for t, c in state["tech"]})
        result.templates = {t: n for t, n in state["templates"]}
        result.signatures = {p: Signature(s[0], s[1], int(s[2]), s[3], s[4]) for p, s in state["signatures"]}
        for host, sources, evidence, count in state.get("foreign_origins", []):
            result.foreign_origins[host] = {"sources": set(sources), "evidence": list(evidence), "count": count}
        return result

    def add_parameter(self, name, source, path=None, value=None):
        if isinstance(name, str) and _PARAM_NAME.fullmatch(name):
            self.parameters.setdefault(name, set()).add(source)
            if path:
                self.endpoint_parameters[path].add(name)
            # Giá trị mẫu đầu tiên quan sát được (để P2 phân loại slot). Chỉ giữ một mẫu ngắn,
            # không phải secret dài: cắt 120 ký tự, bỏ rỗng.
            if (isinstance(value, str) and value and name not in self.parameter_samples
                    and len(self.parameter_samples) < 2000):
                self.parameter_samples[name] = value[:120]


def _fingerprints():
    try:
        return json.loads((KNOWLEDGE / "tech_fingerprints.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _json_keys(value, out, depth=0):
    if depth > 5 or len(out) > 500:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                out.add(key)
            _json_keys(item, out, depth + 1)
    elif isinstance(value, list):
        for item in value[:20]:
            _json_keys(item, out, depth + 1)


class Grounding:
    def __init__(self, engine, target, *, params=None, on_event=None, skip_paths=(), exclude=None):
        self.engine, self.target = engine, target
        self.params = params or GroundingParams()
        self.skip_paths = frozenset(skip_paths)   # reserved by an interrupted run: never resent (P1)
        self.exclude = exclude   # regex: path never fetched (crawl có đăng nhập: logout/delete/checkout...)
        self._emit = on_event or (lambda name, payload: None)
        self._fp = _fingerprints()
        self.result = GroundingResult()
        self._template_tokens = defaultdict(list)  # template -> [set(tokens) per instance]
        self._closed_templates = set()
        self._seen_urls = set()
        self._target_netloc = urlsplit(self.target.origin).netloc.lower()
        self._api_literals = set()   # path API tương đối gom từ JS, re-root khi kết thúc grounding
        self._js_bases = {}          # hằng service-base thấy cạnh literal API trong JS (giữ thứ tự gặp)

    # -- budget / fetch ------------------------------------------------------------------
    def _budget_left(self):
        budget = current_runtime()
        return int(budget.max_requests * self.params.budget_share) - self.result.requests

    def _valid(self, url):
        """Mark a grounding fetch as real content (parsed as what it claims to be)."""
        row = self.result.fetched.get(urlsplit(url).path or "/")
        if row is not None:
            row["valid"] = True

    def _fetch(self, url, kind="crawl"):
        if url in self._seen_urls or self._budget_left() <= 0 or self.result.stop_reason:
            return None
        self._seen_urls.add(url)
        if (urlsplit(url).path or "/") in self.skip_paths:
            return None
        if self.exclude is not None and self.exclude.search(urlsplit(url).path or "/"):
            return None
        try:
            result = self.engine.fetch(url)
        except DispatchNotAuthorized:
            return None
        except HostUnavailable as exc:
            self.result.stop_reason = exc.args[0]
            return None
        if result.get("attempted"):
            self.result.requests += 1
        path = urlsplit(url).path or "/"
        if result.get("status_code") is not None:
            self.result.fetched[path] = {"status_code": result["status_code"],
                                         "content_type": header(result.get("headers"), "Content-Type"),
                                         "content_length": result.get("content_length"),
                                         "outcome": result["engine"]["outcome"], "kind": kind, "valid": False,
                                         "response_time": result.get("response_time")}
            location = header(result.get("headers"), "Location")
            if 300 <= result["status_code"] < 400 and location:
                # Redirects are never followed; keep where it points (origin + path only, no query).
                absolute = urlsplit(urljoin(url, location))
                origin = f"{absolute.scheme}://{absolute.netloc}".lower()
                self.result.fetched[path]["redirect_same_origin"] = origin == self.target.origin.lower()
                # The redirect origin itself is kept out of checkpoints (redaction masks IP literals).
                self.result.redirects[path] = {"origin": origin, "path": absolute.path or "/",
                                               "same_origin": origin == self.target.origin.lower()}
                if origin != self.target.origin.lower():
                    self._note_foreign(absolute.netloc, "redirect", url)
            self._tech(result.get("headers") or {})
            self._foreign_headers(result.get("headers") or {}, url)
            from .verifier import Signature  # local import: verifier depends on http_util only
            self.result.signatures[path] = Signature.of(result, url)
        return result

    def _same_origin(self, url):
        try:
            parts = urlsplit(url)
            return f"{parts.scheme}://{parts.netloc}".lower() == self.target.origin.lower()
        except ValueError:
            return False

    def _note_foreign(self, raw, source, evidence_url):
        netloc = _foreign_netloc(raw)
        if netloc and netloc.split(":", 1)[0] != self._target_netloc.split(":", 1)[0]:
            self.result.observe_foreign(netloc, source, evidence_url)

    def _foreign_headers(self, headers, url):
        for name in ("Content-Security-Policy", "Content-Security-Policy-Report-Only",
                     "Access-Control-Allow-Origin"):
            value = header(headers, name)
            if not value:
                continue
            tag = "cors" if name == "Access-Control-Allow-Origin" else "csp"
            for token in re.split(r"[;,\s]+", value):
                self._note_foreign(token, tag, url)

    def _tech(self, headers):
        rules = self._fp.get("headers", {})
        for header, techs in rules.items():
            value = next((str(v) for k, v in headers.items() if k.lower() == header.lower()), None)
            if not value or not isinstance(techs, dict):
                continue
            for tech, needles in techs.items():
                if any(needle.lower() in value.lower() for needle in needles):
                    self.result.tech[tech] += 1

    # -- Good-Turing template collapse (T-2.1) ---------------------------------------------
    def _template_open(self, path):
        key = template(path)
        if key in self._closed_templates:
            return False
        return len(self._template_tokens[key]) < self.params.k_max

    def _record_template(self, path, tokens):
        key = template(path)
        instances = self._template_tokens[key]
        instances.append(set(tokens))
        n = len(instances)
        if n >= self.params.k_max:
            self._closed_templates.add(key)
        elif n >= self.params.k_min:
            counts = Counter(token for instance in instances for token in instance)
            occurrences = sum(counts.values())
            f1 = sum(1 for c in counts.values() if c == 1)
            missing_mass = f1 / occurrences if occurrences else 0.0
            if missing_mass < self.params.tau_gt:
                self._closed_templates.add(key)
                self._emit("template_closed", {"template": key, "instances": n,
                                               "missing_mass": round(missing_mass, 4)})
        self.result.templates[key] = n

    # -- parsers -------------------------------------------------------------------------
    def _html(self, url, body):
        parsed = parse_dom(body, url, self._fp)
        if not self.result.title:
            match = _TITLE.search(body)
            self.result.title = re.sub(r"\s+", " ", match.group(1)).strip()[:200] if match else ""
            meta = _META_DESC.search(body)
            self.result.description = meta.group(1).strip()[:300] if meta else ""
        for hint in parsed.get("cms_hints", []):
            self.result.tech[hint] += 1
        links = []
        for row in parsed.get("observations", []):
            if not self._same_origin(row["url"]):
                self._note_foreign(row["url"], "html_link", url)
            else:
                parts = urlsplit(row["url"])
                path = parts.path or "/"
                self.result.observe(path, "html", url, row.get("method"))
                # Query của link (?color=, ?variant_sku=) là tham số GET thật, lộ ngay trên
                # trang: thu làm seed và gắn vào đúng endpoint để S5 dò tại chỗ.
                for pair in parts.query.split("&"):
                    if pair:
                        name, _, raw = pair.partition("=")
                        self.result.add_parameter(name, "html_link", path, unquote(raw))
                if (row.get("method") or "GET").upper() == "GET":
                    links.append(row["url"])
        for param in parsed.get("parameters", []):
            target_path = urlsplit(param.get("url") or url).path or None
            self.result.add_parameter(param.get("name"), "html_form", target_path)
        scripts = []
        for u in parsed.get("script_urls", []):
            absolute = urljoin(url, u)
            if self._same_origin(absolute):
                scripts.append(absolute)
            else:
                self._note_foreign(absolute, "html_script", url)
        return links, scripts

    def _javascript(self, url, body):
        size = len(body.encode("utf-8", errors="replace"))
        if size > self.params.js_max_bytes:
            return
        if size <= _JS_EXTRACT_LIMIT:
            try:
                found = extract_javascript(body, url, url)
            except ValueError:
                found = None
            if found:
                for row in found.get("observations", []):
                    if self._same_origin(row["url"]):
                        self.result.observe(urlsplit(row["url"]).path or "/", "javascript", url, row.get("method"))
                    else:
                        self._note_foreign(row["url"], "javascript", url)
                for origin in found.get("api_origins", []):   # host API khác origin (api.beta.cab.vn...)
                    self._note_foreign(origin, "js_api_origin", url)
                for param in found.get("parameters", []):
                    self.result.add_parameter(param.get("name"), "javascript")
        for match in _JS_PATH.finditer(body):  # regex pass also covers route tables
            value = match.group(1)
            if "{" in value or ":" in value or value.startswith("//"):
                continue
            self.result.observe(value.split("?")[0], "javascript", url)
        positions = []
        for match in _JS_API_REL.finditer(body):  # path API tương đối (re-root sau khi biết hết service base)
            rel = match.group(1).split("?")[0].split("#")[0].rstrip("/")
            if rel and not _ASSET_EXT.search(rel):
                self._api_literals.add(rel)
                positions.append(match.start())
        if positions:   # hằng base chỉ tính khi đứng gần literal API (cùng module cấu hình endpoint)
            for match in _JS_SERVICE_BASE.finditer(body):
                name = match.group(1)
                i = bisect_left(positions, match.start())
                near = min(abs(positions[j] - match.start()) for j in (i - 1, i) if 0 <= j < len(positions))
                if (near <= _JS_BASE_WINDOW and self._base_name_ok(name)
                        and (name in self._js_bases or len(self._js_bases) < _MAX_JS_BASES)):
                    self._js_bases.setdefault(name, url)
        return True

    @staticmethod
    def _base_name_ok(name):
        low = name.lower()
        return (low not in _STATIC_SEGMENTS and low not in asset_segments() and low != "api"
                and not re.fullmatch(r"v[0-9]+(\.[0-9]+)?", low))

    def _expand_api_literals(self):
        """SPA thường để path API tương đối (axios baseURL) nên bị nối nhầm vào thư mục bundle tĩnh.
        Re-root mỗi literal `api/...` dưới service-base CÓ BẰNG CHỨNG:
          - segment ngay trước `api/v<d>` trong một path đã quan sát (`/identity/api/v2/...`);
          - hằng base `"identity/"` khai báo trong bundle, cạnh literal API (`_JS_BASE_WINDOW`);
          - tiền tố tường minh của chính literal (`identity/api/...`).
        Gán: literal có segment trùng tên base (`api/v2/community/...` ↔ `community`) chỉ đi base đó;
        còn lại thử dưới tối đa `_MAX_CROSS_BASES` base. Không có base nào -> no-op (site khác mẫu).
        Placeholder `<id>`/`{id}` -> "1" (id-slot cho value-fuzz). Không HTTP mới: chỉ observe."""
        if not self._api_literals:
            return
        bases = []
        for path in sorted(self.result.observations):
            m = re.search(r"/([A-Za-z0-9_\-]+)/api/v[0-9]", path)
            if m and self._base_name_ok(m.group(1)):
                bases.append(m.group(1))
        literals = []
        for rel in sorted(self._api_literals):
            if "$" in rel:
                continue
            idx = 0 if rel.startswith("api/") else rel.find("/api/") + 1
            head = [s for s in rel[:idx].split("/") if s]
            tail = _PLACEHOLDER.sub("1", rel[idx:])
            if head and any(not self._base_name_ok(s) for s in head):
                head = []   # misjoin kiểu static/js/api/... -> coi như tương đối
            if head:
                bases.append(head[-1])
            literals.append((head, tail))
        bases.extend(self._js_bases)
        bases = list(dict.fromkeys(bases))
        if not bases:
            return
        lowered = {b.lower(): b for b in bases}
        placed = 0
        for head, tail in literals:
            if head:
                targets = ["/".join(head)]
            else:
                tokens = {s.lower() for s in tail.split("/")}
                targets = [lowered[t] for t in lowered if t in tokens] or bases[:_MAX_CROSS_BASES]
            for base in targets:
                self.result.observe(f"/{base}/{tail}", "js_api", self.target.url)
                placed += 1
        self._emit("api_reroot", {"literals": len(literals), "bases": bases[:_MAX_JS_BASES], "observed": placed})

    def _json(self, url, body):
        try:
            data = json.loads(body)
        except ValueError:
            return
        if isinstance(data, dict) and isinstance(data.get("paths"), dict) and ("openapi" in data or "swagger" in data):
            base = ""
            if isinstance(data.get("basePath"), str):
                base = data["basePath"].rstrip("/")
            for spec_path, operations in data["paths"].items():
                if not isinstance(spec_path, str):
                    continue
                concrete = re.sub(r"\{[^}]+\}", "1", base + spec_path)
                for method in (operations or {}):
                    if isinstance(method, str) and method.upper() in ("GET", "HEAD", "OPTIONS", "POST", "PUT",
                                                                       "PATCH", "DELETE"):
                        self.result.observe(concrete, "spec", url, method.upper())
                        for param in (operations[method] or {}).get("parameters", []) if isinstance(operations[method], dict) else []:
                            if isinstance(param, dict):
                                self.result.add_parameter(param.get("name"), "spec", concrete)
            self._valid(url)
            return
        self._valid(url)
        path = urlsplit(url).path or "/"
        if self._static_json(path):   # manifest.json, asset-manifest… là cấu hình build, key không phải query param
            return
        keys = set()
        _json_keys(data, keys)
        for key in keys:
            self.result.add_parameter(key, "json_key", path)

    @staticmethod
    def _static_json(path):
        """JSON phục vụ như asset tĩnh: file manifest build của SPA, hoặc JSON nằm dưới thư mục tài nguyên
        tĩnh. Key của chúng là cấu hình, không phải tham số truy vấn của một endpoint."""
        segments = [s.lower() for s in path.split("/") if s]
        name = segments[-1] if segments else ""
        if name in ("manifest.json", "asset-manifest.json", "browserconfig.json", "site.webmanifest"):
            return True
        return any(seg in _STATIC_SEGMENTS or seg in asset_segments() for seg in segments[:-1])

    def _robots(self, url, body):
        sitemaps = []
        for line in body.splitlines():
            name, _, value = line.partition(":")
            value = value.strip().split("#", 1)[0].strip()
            if name.strip().lower() in ("disallow", "allow") and value.startswith("/"):
                self.result.observe(value.replace("*", "").rstrip("$") or "/", "robots", url)
            elif name.strip().lower() == "sitemap" and value:
                sitemaps.append(urljoin(url, value))
            else:
                continue
            self._valid(url)
        return sitemaps

    def _sitemap(self, url, body):
        try:
            root = ElementTree.fromstring(body.encode("utf-8"))  # no external entities in ElementTree
        except ElementTree.ParseError:
            return []
        locations = [el.text.strip() for el in root.iter() if el.tag.endswith("loc") and el.text]
        if locations:
            self._valid(url)
        nested = []
        for location in locations[:5000]:
            if not self._same_origin(location):
                continue
            if location.endswith(".xml"):
                nested.append(location)
            else:
                self.result.observe(urlsplit(location).path or "/", "sitemap", url)
        return nested[:10]

    # -- main ----------------------------------------------------------------------------
    def run(self, seeds=None, auxiliary=True):
        """BFS từ `seeds` (mặc định URL target). `auxiliary=False` bỏ robots/sitemap/spec (crawl có
        đăng nhập: các file đó đã đọc ẩn danh, không đổi theo phiên)."""
        lex = lexicon()
        target = self.target
        queue = deque([(url, 0) for url in (seeds or [target.url])])
        scripts = []
        pages = 0
        while queue and pages < self.params.max_pages and self._budget_left() > 0 and not self.result.stop_reason:
            url, depth = queue.popleft()
            path = urlsplit(url).path or "/"
            if not self._template_open(path):
                continue
            result = self._fetch(url)
            if result is None:
                continue
            pages += 1
            status, body = result.get("status_code"), result.get("body") or ""
            ctype = header(result.get("headers"), "Content-Type").lower()
            if status is None or not 200 <= status < 300:
                continue
            self.result.observe(path, "crawl", url)
            if "html" in ctype:
                self._valid(url)
                links, found_scripts = self._html(url, body)
                self._record_template(path, [urlsplit(link).path for link in links])
                scripts.extend(found_scripts)
                if depth < self.params.max_depth:
                    for link in links:
                        clean = link.split("#", 1)[0]
                        if clean not in self._seen_urls and self._same_origin(clean):
                            queue.append((clean, depth + 1))
            elif "json" in ctype:
                self._json(url, body)
            elif "javascript" in ctype:
                if self._javascript(url, body):
                    self._valid(url)
        for script in list(dict.fromkeys(scripts))[: self.params.max_scripts]:
            result = self._fetch(script, "script")
            if result and result.get("status_code") == 200 and "javascript" in header(
                    result.get("headers"), "Content-Type").lower():
                if self._javascript(script, result.get("body") or ""):
                    self._valid(script)
        if not auxiliary:
            self._expand_api_literals()
            return self.result
        sitemaps = []
        for aux in lex["aux_paths"]:
            url = target.origin + aux
            result = self._fetch(url, "aux")
            if not result or result.get("status_code") != 200:
                continue
            body = result.get("body") or ""
            if aux.endswith("robots.txt"):
                sitemaps.extend(self._robots(url, body))
            else:
                sitemaps.extend(self._sitemap(url, body))
        for sitemap in dict.fromkeys(s for s in sitemaps if self._same_origin(s)):
            result = self._fetch(sitemap, "aux")
            if result and result.get("status_code") == 200:
                self._sitemap(sitemap, result.get("body") or "")
        for spec in lex["spec_paths"]:
            result = self._fetch(target.origin + spec, "spec")
            if result and result.get("status_code") == 200 and "json" in header(
                    result.get("headers"), "Content-Type").lower():
                self._json(target.origin + spec, result.get("body") or "")
        self._expand_api_literals()
        return self.result
