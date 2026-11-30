"""Lab loopback mô phỏng một website thương mại điện tử thực tế (KHÔNG phải test module).

Mục tiêu: tái hiện trên 127.0.0.1 các điều kiện đời thực mà môi trường lab thường
thiếu, để kiểm thử blackbox và so sánh với dò thủ công (ffuf/dirb) trên CÙNG một
mục tiêu mình toàn quyền:

  * Tường lửa kiểu Cloudflare: path nhạy cảm trả 403 kèm thân "Attention Required!
    | Cloudflare" + header cf-ray/server: cloudflare (khớp knowledge/waf_signatures.json).
  * Chế độ chặn burst/tarpit: dò quá nhiều path nhạy cảm trong một cửa sổ -> host vào
    trạng thái "blocked", mọi request sau đó bị 403 challenge chậm (giống phiên coolmate).
  * Rate limit: quá RATE_MAX request / RATE_WINDOW giây -> 429 kèm Retry-After.
  * Endpoint kỳ lạ + thói quen dev: .git/config lộ, backup.zip, .env.example, /debug bật
    quên tắt, /api/internal/*, swagger.json, graphql, đặt tên lẫn lộn camelCase/kebab,
    endpoint ẩn chỉ đoán được qua tổ hợp (/api/v1/orders/export) hoặc version bump (/api/v2/users).
  * Soft-404: path gốc lạ -> 200 HTML echo path (không phải 404); /api/* lạ -> JSON 404 đúng chuẩn.
  * Tham số: /search?q=, /product/<slug>?color=&size=, /api/v1/users?page=&limit=, /login?username=&password=.

Lab tự ghi ground-truth (nguồn sự thật duy nhất) để chấm precision/recall, và ghi
nhật ký truy cập độc lập (access_log.jsonl) làm bằng chứng phía máy chủ.

KHÔNG làm: không gửi traffic ra ngoài, không gọi LLM, không đụng mục tiêu thật.
Chỉ lắng nghe trên host loopback do người chạy chỉ định.

Chạy:
    .\\.venv\\Scripts\\python.exe labs\\realistic_lab.py --port 8899
Rồi (ví dụ):
    .\\.venv\\Scripts\\python.exe scripts\\run_sentinel.py scan ^
        --target http://127.0.0.1:8899/ --lab 127.0.0.1:8899 ^
        --max-requests 2000 --rate 10 --ground-truth labs\\ground_truth.txt
"""
from __future__ import annotations

import argparse
import json
import re
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).resolve().parent

# --- Danh mục sản phẩm/collection có link (crawl được) --------------------------------
PRODUCTS = [
    "ao-thun-nam-cotton-compact", "ao-polo-nam-pique", "quan-short-the-thao",
    "quan-jogger-nam", "ao-khoac-gio-windbreaker", "ao-so-mi-dai-tay",
    "quan-lot-nam-trunk-pack-3", "tat-co-trung-cotton", "ao-hoodie-nam",
    "ao-tank-top-gym", "quan-dai-kaki", "ao-bra-the-thao-nu",
]
COLLECTIONS = ["ao-nam", "quan-nam", "do-the-thao", "do-lot-nam", "sale-black-friday"]
BLOGS = ["vai-cotton-compact-la-gi", "huong-dan-chon-size", "cach-giat-do-the-thao"]

# --- Endpoint ẨN (không link ở đâu, chỉ đoán được). Giá trị = (status, kind, body) -----
# kind: real200 | leak | forbidden | redirect  (dùng để mô tả trong manifest)
HIDDEN = {
    # API ẩn - version & tổ hợp
    "/api/v1/users": (200, "real200", {"users": [{"id": 1, "name": "ann"}], "page": 1}),
    "/api/v1/orders": (200, "real200", {"orders": [{"id": 10, "total": 5}]}),
    "/api/v1/products": (200, "real200", {"products": [{"id": 1}]}),
    "/api/v1/invoices": (200, "real200", {"invoices": [{"id": 7}]}),
    "/api/v1/users/export": (200, "real200", {"export": "users", "rows": 3}),
    "/api/v1/orders/export": (200, "real200", {"export": "orders", "rows": 1}),
    "/api/v2/users": (200, "real200", {"version": 2, "users": []}),
    "/api/internal/debug": (200, "leak", {"env": "production", "db": "mysql://REDACTED", "flags": ["debug_on"]}),
    "/graphql": (200, "real200", {"data": None, "errors": [{"message": "Must provide query string."}]}),
    "/swagger.json": (200, "leak", {"swagger": "2.0", "paths": {"/api/v1/users": {}, "/api/v1/orders": {}}}),
    # Health/ops
    "/health": (200, "real200", {"status": "ok"}),
    "/healthz": (200, "real200", {"status": "ok"}),
    "/metrics": (200, "leak", "# HELP http_requests_total\nhttp_requests_total 12345\n"),
    "/status": (200, "real200", {"status": "up"}),
    # Thói quen dev: file rơi vãi
    "/.git/config": (200, "leak", "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = git@github.com:acme/shop.git\n"),
    "/.git/HEAD": (200, "leak", "ref: refs/heads/main\n"),
    "/backup.zip": (200, "leak", "PK\x03\x04 (fake backup archive bytes)"),
    "/.env.example": (200, "leak", "APP_ENV=production\nDB_HOST=localhost\nSTRIPE_KEY=sk_test_xxx\n"),
    "/config.json": (200, "leak", {"apiBase": "/api/v1", "featureFlags": {"newCheckout": True}}),
    "/TODO.txt": (200, "leak", "- [ ] xoa endpoint /debug truoc khi len production\n- [ ] doi mat khau admin\n"),
    "/debug": (200, "leak", {"debug": True, "trace": "enabled", "note": "dev quen tat"}),
    "/old/": (200, "real200", "<h1>Legacy site (old)</h1>"),
    # Đặt tên lẫn lộn: tồn tại kebab, KHÔNG tồn tại camelCase (để đo khả năng phân biệt)
    "/user-profile": (200, "real200", {"profile": {"id": 1}}),
    # Nhạy cảm -> 403 (tồn tại nhưng bị cấm = phát hiện auth_required, KHÔNG phải soft-404)
    "/admin": (403, "forbidden", None),
    "/wp-admin": (403, "forbidden", None),
    "/wp-login.php": (403, "forbidden", None),
    "/phpinfo.php": (403, "forbidden", None),
    "/.htaccess": (403, "forbidden", None),
    "/.env": (403, "forbidden", None),
    "/server-status": (403, "forbidden", None),
    "/.git/": (403, "forbidden", None),
}

# Path mà việc dò vào sẽ "chọc giận" tường lửa (tính vào ngưỡng chặn burst)
SENSITIVE_RE = re.compile(r"^/(\.git|\.env|\.htaccess|wp-|phpinfo|admin|server-status|backup|config\.|\.aws|\.ssh)")

# Tham số hợp lệ theo endpoint (để pha dò tham số có đáp án)
PARAMS = {
    "/search": {"q", "page", "sort"},
    "/api/v1/users": {"page", "limit"},
    "/login": {"username", "password"},
    "/api/filter": {"category", "gender", "price_range", "sort"},
}
for _slug in PRODUCTS:
    PARAMS[f"/product/{_slug}"] = {"color", "size"}

NEXT_SHELL = (
    "<!doctype html><html lang=\"vi\"><head><meta charset=\"utf-8\">"
    "<title>Shoplab - Thuong hieu thoi trang</title>"
    "<meta name=\"description\" content=\"Shoplab: ban ao, quan, do the thao\">"
    "<link rel=\"preload\" href=\"/_next/static/chunks/main.js\" as=\"script\"></head><body>"
    "<div id=\"__next\">{body}</div>"
    "<script src=\"/_next/static/chunks/main.js\"></script>"
    "<script id=\"__NEXT_DATA__\" type=\"application/json\">{{\"buildId\":\"abc123\"}}</script>"
    "</body></html>"
)
# Bundle JS rò rỉ vài endpoint (giống site thật lộ API trong JS)
APP_JS = (
    "const API='/api/v1';\n"
    "const routes={users:()=>fetch(API+'/users?page=1'),orders:()=>fetch(API+'/orders'),"
    "filter:(c)=>fetch('/api/filter?category='+c)};\n"
    "// TODO: remove debug route /api/internal/debug before prod\n"
    "export const flags={checkout:'/cart',login:'/login'};\n"
)


def ground_truth() -> list[str]:
    paths = {"/", "/products", "/collections", "/about", "/contact", "/cart", "/login",
             "/register", "/search", "/robots.txt", "/sitemap.xml",
             "/_next/static/chunks/main.js"}
    paths |= {f"/product/{s}" for s in PRODUCTS}
    paths |= {f"/collection/{c}" for c in COLLECTIONS}
    paths |= {f"/blog/{b}" for b in BLOGS}
    paths |= set(HIDDEN)
    return sorted(paths)


def _is_product(path: str) -> str | None:
    if path.startswith("/product/"):
        slug = path[len("/product/"):]
        if slug in PRODUCTS:
            return slug
    return None


class LabHandler(BaseHTTPRequestHandler):
    sys_version = ""

    def version_string(self):
        # WAF bật: giả server edge Cloudflare. WAF tắt (deploy sau Cloudflare thật):
        # trình bày như origin bình thường, để Cloudflare tự đặt header của nó.
        return "cloudflare" if self.server.waf else "nginx"

    def log_message(self, *args):   # tắt log stderr mặc định
        pass

    # ---- hạ tầng gửi + nhật ký ----
    def _record(self, status, path, query):
        srv = self.server
        row = {"ts": time.time(), "method": self.command, "path": path, "query": query,
               "status": status, "auth": bool(self.headers.get("Authorization")),
               "ua": self.headers.get("User-Agent", ""), "client": self.client_address[1]}
        with srv.lock:
            srv.rows.append(row)
            if srv.access_log:
                srv.access_fh.write(json.dumps(row, ensure_ascii=False) + "\n")
                srv.access_fh.flush()

    def _send(self, status, body, ctype, extra=None):
        if isinstance(body, (dict, list)):
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            ctype = "application/json; charset=utf-8"
        else:
            data = body.encode("utf-8", "replace") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if self.server.waf:
            self.send_header("CF-RAY", "%x-SGN" % (int(time.time() * 1000) & 0xffffffff))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def html(self, body, status=200, extra=None):
        self._send(status, NEXT_SHELL.format(body=body), "text/html; charset=utf-8", extra)

    def challenge(self, status=403):
        """Trang challenge kiểu Cloudflare (khớp chữ ký WAF)."""
        body = ("<!doctype html><html><head><title>Attention Required! | Cloudflare</title></head>"
                "<body><h1>Sorry, you have been blocked</h1><p>You are unable to access this site.</p>"
                "<p>Cloudflare ray ID: %x</p></body></html>" % (int(time.time() * 1e6) & 0xffffffffff))
        self._send(status, body, "text/html; charset=utf-8")

    # ---- middleware WAF + rate limit ----
    def _gate(self, path):
        """Trả True nếu đã xử lý (bị chặn/giới hạn) và handler chính nên dừng."""
        srv = self.server
        now = time.monotonic()
        with srv.lock:
            srv.hits.append(now)
            while srv.hits and now - srv.hits[0] > srv.rate_window:
                srv.hits.popleft()
            over_rate = len(srv.hits) > srv.rate_max
            if SENSITIVE_RE.match(path):
                srv.sensitive.append(now)
                while srv.sensitive and now - srv.sensitive[0] > srv.block_window:
                    srv.sensitive.popleft()
                if srv.waf and len(srv.sensitive) >= srv.block_threshold and srv.blocked_until < now:
                    srv.blocked_until = now + srv.block_cooldown
            blocked = srv.waf and now < srv.blocked_until
        if srv.waf and over_rate:
            self._record(429, path, "")
            self._send(429, {"error": "rate_limited"}, "application/json",
                       {"Retry-After": str(int(srv.rate_window))})
            return True
        if blocked:
            time.sleep(srv.tarpit_delay)   # tarpit: challenge chậm
            self._record(403, path, "")
            self.challenge(403)
            return True
        return False

    def _edge_ok(self):
        """Khi deploy sau PaaS (Render/Vercel) mà URL nền tảng vẫn public: ép request
        phải mang header bí mật do Cloudflare chèn -> gọi thẳng origin bị chặn."""
        want = getattr(self.server, "require_header", None)
        return want is None or self.headers.get(want[0]) == want[1]

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        parts = urlsplit(self.path)
        path, raw_query = parts.path, parts.query
        if len(path) > 1 and path.endswith("/") and path not in ("/old/", "/.git/"):
            path = path.rstrip("/")
        if not self._edge_ok():
            self._record(403, path, raw_query)
            self._send(403, {"error": "direct_origin_access_denied"}, "application/json")
            return
        if self.server.delay:
            time.sleep(self.server.delay)
        if self._gate(path):
            return
        status = self._route(path, parse_qs(raw_query))
        self._record(status, path, raw_query)

    # ---- bảng định tuyến chính. Trả status đã gửi (để ghi log) ----
    def _route(self, path, query):
        # endpoint ẩn / nhạy cảm
        if path in HIDDEN:
            status, kind, body = HIDDEN[path]
            if kind == "forbidden":
                # path tồn tại nhưng bị cấm: trang challenge nếu WAF bật, nếu không thì 403 thường
                self.challenge(403) if self.server.waf else self._send(403, {"error": "forbidden"}, "application/json")
                return 403
            if isinstance(body, dict) or isinstance(body, list):
                self._send(status, body, "application/json")
            elif path.endswith(".js"):
                self._send(status, body, "application/javascript")
            else:
                self._send(status, body if isinstance(body, str) else str(body), "text/plain; charset=utf-8")
            return status

        # trang tĩnh / crawl được
        if path == "/":
            links = ('<h1>Shoplab</h1>'
                     '<nav><a href="/products">San pham</a> <a href="/collections">Bo suu tap</a> '
                     '<a href="/about">Gioi thieu</a> <a href="/cart">Gio hang</a> '
                     '<a href="/login">Dang nhap</a></nav>'
                     '<form action="/search" method="get"><input name="q" placeholder="tim kiem"></form>'
                     + " ".join(f'<a href="/collection/{c}">{c}</a>' for c in COLLECTIONS)
                     + " ".join(f'<a href="/blog/{b}">{b}</a>' for b in BLOGS))
            self.html(links)
            return 200
        if path == "/_next/static/chunks/main.js":
            self._send(200, APP_JS, "application/javascript")
            return 200
        if path == "/products":
            self.html("<h1>Tat ca san pham</h1>" + " ".join(f'<a href="/product/{s}">{s}</a>' for s in PRODUCTS))
            return 200
        if path == "/collections":
            self.html("<h1>Bo suu tap</h1>" + " ".join(f'<a href="/collection/{c}">{c}</a>' for c in COLLECTIONS))
            return 200
        if path.startswith("/collection/") and path[len("/collection/"):] in COLLECTIONS:
            c = path[len("/collection/"):]
            self.html(f"<h1>{c}</h1>" + " ".join(f'<a href="/product/{s}">{s}</a>' for s in PRODUCTS[:6]))
            return 200
        if _is_product(path) is not None:
            color = (query.get("color", ["mac-dinh"])[0])
            self.html(f"<h1>{_is_product(path)}</h1><p>Mau: {color}. San pham chat luong.</p>"
                      '<a href="/products">Quay lai</a>')
            return 200
        if path.startswith("/blog/") and path[len("/blog/"):] in BLOGS:
            self.html(f"<article><h1>{path[len('/blog/'):]}</h1><p>Noi dung bai viet.</p></article>")
            return 200
        if path == "/about":
            self.html("<h1>Gioi thieu Shoplab</h1><p>Chung toi ban do.</p>")
            return 200
        if path == "/contact":
            self.html("<h1>Lien he</h1><p>email@shoplab.test</p>")
            return 200
        if path == "/cart":
            self.html("<h1>Gio hang</h1><p>Trong.</p>")
            return 200
        if path in ("/login", "/register"):
            u = query.get("username", [""])[0]
            self.html(f"<h1>{'Dang nhap' if path=='/login' else 'Dang ky'}</h1>"
                      f"<form method=get><input name=username value='{u[:20]}'><input name=password></form>")
            return 200
        if path == "/search":
            q = query.get("q", [""])[0]
            self.html(f"<h1>Ket qua cho: {q[:40]}</h1><p>Khong tim thay.</p>")
            return 200
        if path == "/api/filter":
            self._send(200, {"results": [], "filters": {k: v[0] for k, v in query.items()}}, "application/json")
            return 200
        if path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /admin\nDisallow: /old/\n"
                            f"Sitemap: {self.server.origin}/sitemap.xml\n", "text/plain; charset=utf-8")
            return 200
        if path == "/sitemap.xml":
            locs = [f"{self.server.origin}{u}" for u in
                    ["/about", "/contact", "/products", "/collections"]
                    + [f"/product/{s}" for s in PRODUCTS] + [f"/collection/{c}" for c in COLLECTIONS]]
            urls = "".join(f"<url><loc>{loc}</loc></url>" for loc in locs)
            self._send(200, '<?xml version="1.0" encoding="UTF-8"?>'
                            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' + urls + "</urlset>",
                       "application/xml; charset=utf-8")
            return 200

        # /api/* lạ -> 404 JSON đúng chuẩn (thói quen tốt: dev phân biệt được)
        if path.startswith("/api/"):
            self._send(404, {"error": "not_found", "path": path}, "application/json")
            return 404
        # còn lại -> SOFT-404: 200 HTML echo path (thói quen xấu: SPA trả 200 cho mọi path)
        self.html(f"<h1>Khong tim thay</h1><p>Trang {path} khong ton tai.</p>", status=200)
        return 200


def build_server(args):
    server = ThreadingHTTPServer((args.host, args.port), LabHandler)
    server.daemon_threads = True
    server.lock = threading.Lock()
    server.rows = []
    server.hits = deque()
    server.sensitive = deque()
    server.blocked_until = 0.0
    server.origin = f"http://{args.host}:{server.server_port}"
    server.waf = args.waf
    server.rate_max = args.rate_max
    server.rate_window = args.rate_window
    server.block_threshold = args.block_threshold
    server.block_window = args.block_window
    server.block_cooldown = args.block_cooldown
    server.tarpit_delay = args.tarpit_delay_ms / 1000.0
    server.delay = args.delay_ms / 1000.0
    server.access_log = bool(args.access_log)
    server.access_fh = open(args.access_log, "a", encoding="utf-8") if args.access_log else None
    server.require_header = getattr(args, "require_header", None)
    return server


def main():
    ap = argparse.ArgumentParser(description="Lab loopback mô phỏng website thực tế có WAF/rate-limit.")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8899)
    ap.add_argument("--waf", choices=("on", "off"), default="on")
    ap.add_argument("--rate-max", type=int, default=120, help="số request tối đa trong cửa sổ trước khi 429")
    ap.add_argument("--rate-window", type=float, default=10.0, help="cửa sổ rate-limit (giây)")
    ap.add_argument("--block-threshold", type=int, default=8, help="số path nhạy cảm trong cửa sổ -> vào chế độ chặn")
    ap.add_argument("--block-window", type=float, default=30.0)
    ap.add_argument("--block-cooldown", type=float, default=60.0, help="thời gian giữ trạng thái chặn (giây)")
    ap.add_argument("--tarpit-delay-ms", type=int, default=400, help="độ trễ mỗi challenge khi đang chặn")
    ap.add_argument("--delay-ms", type=int, default=0, help="độ trễ nền mỗi request")
    ap.add_argument("--access-log", default=str(HERE / "access_log.jsonl"), help="JSONL nhật ký truy cập; '' để tắt")
    ap.add_argument("--ground-truth-out", default=str(HERE / "ground_truth.txt"))
    ap.add_argument("--require-header", default=None, metavar="NAME:VALUE",
                    help="Chỉ phục vụ request mang header này (Cloudflare chèn); gọi thẳng origin -> 403")
    ap.add_argument("--dump-ground-truth", action="store_true", help="chỉ ghi ground-truth rồi thoát")
    args = ap.parse_args()
    args.waf = args.waf == "on"
    if args.require_header:
        name, _, value = args.require_header.partition(":")
        args.require_header = (name.strip(), value)

    gt = ground_truth()
    Path(args.ground_truth_out).write_text("\n".join(gt) + "\n", encoding="utf-8")
    if args.dump_ground_truth:
        print(f"Đã ghi {len(gt)} path ground-truth -> {args.ground_truth_out}")
        return

    server = build_server(args)
    hidden_real = sum(1 for _p, (s, k, _b) in HIDDEN.items() if s == 200)
    forbidden = sum(1 for _p, (s, _k, _b) in HIDDEN.items() if s == 403)
    print(f"Lab chạy: {server.origin}   (WAF {'ON' if args.waf else 'OFF'}, "
          f"rate {args.rate_max}/{args.rate_window:g}s, block sau {args.block_threshold} path nhạy cảm)")
    print(f"Ground-truth: {len(gt)} path ({hidden_real} ẩn-200, {forbidden} nhạy-cảm-403) -> {args.ground_truth_out}")
    if server.access_fh:
        print(f"Nhật ký truy cập: {args.access_log}")
    if server.require_header:
        print(f"Chốt edge: chỉ phục vụ request có header {server.require_header[0]} (gọi thẳng origin -> 403)")
    print("Lệnh quét gợi ý:")
    print(f'  .\\.venv\\Scripts\\python.exe scripts\\run_sentinel.py scan '
          f'--target {server.origin}/ --lab {args.host}:{server.server_port} '
          f'--max-requests 2000 --rate 10 --ground-truth {args.ground_truth_out}')
    print("Ctrl+C để dừng.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print(f"\nDừng. Đã nhận {len(server.rows)} request.")
    finally:
        if server.access_fh:
            server.access_fh.close()


if __name__ == "__main__":
    main()
