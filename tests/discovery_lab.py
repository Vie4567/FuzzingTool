"""Loopback ground-truth application for pipeline-v2 discovery tests (not a test module).

Real routes (GROUND_TRUTH) include hidden ones only reachable by combination
(/api/v1/users/export, /api/v1/orders/export, /api/v1/orders/history,
/api/v2/users) or by an advisor axis (/api/v1/invoices). Unknown root paths
return a soft-404: HTTP 200 HTML that echoes the requested path. Unknown /api/
paths return a JSON 404 that also echoes the path. /admin and /internal are 403.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from threading import Lock, Thread
import time
from urllib.parse import parse_qs, urlsplit

SHELL = ("<!doctype html><html><head><title>Acme Shop</title>"
         "<meta name=\"description\" content=\"Acme online shop: products, orders and invoices\"></head><body>{body}"
         "<script src=\"/static/app.js\"></script></body></html>")
PRODUCT_LINKS = '<a href="/products">all</a> <a href="/about">about</a> ' + " ".join(
    f'<a href="/products/{i}">p{i}</a>' for i in (1, 2, 3))
JS = ("const api = {list: () => fetch('/api/v1/users'), orders: () => axios.get('/api/v1/orders')};\n"
      "const routes = ['/api/v1/products'];\n")
USERS = {1: [{"id": 1, "name": "ann", "email": "ann@lab.test"}, {"id": 2, "name": "bob", "email": "bob@lab.test"}],
         2: [{"id": 3, "name": "cat", "email": "cat@lab.test"}]}

GROUND_TRUTH = {
    "/", "/products", "/about", "/contact", "/static/app.js", "/robots.txt", "/sitemap.xml",
    "/api/v1/users", "/api/v1/users/export", "/api/v1/orders", "/api/v1/orders/export",
    "/api/v1/orders/history", "/api/v1/products", "/api/v2/users", "/api/v1/invoices",
    "/health", "/admin", "/internal",
} | {f"/products/{i}" for i in range(1, 31)}


class LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, body, ctype):
        data = body.encode()
        with self.server.lock:
            self.server.rows.append({"t": time.perf_counter(), "path": self.path.split("?", 1)[0],
                                     "query": urlsplit(self.path).query, "status": status,
                                     "auth": bool(self.headers.get("Authorization")),
                                     "host": self.headers.get("Host"), "ua": self.headers.get("User-Agent")})
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def html(self, body, status=200):
        self._send(status, SHELL.format(body=body), "text/html; charset=utf-8")

    def json(self, value, status=200):
        self._send(status, json.dumps(value), "application/json")

    def do_GET(self):
        server = self.server
        with server.lock:
            server.arrivals.append(time.perf_counter())   # arrival time (pacing checks)
            server.in_flight += 1
            server.max_in_flight = max(server.max_in_flight, server.in_flight)
        try:
            if server.delay:
                time.sleep(server.delay)   # simulated Internet RTT (concurrency tests)
            self._get()
        finally:
            with server.lock:
                server.in_flight -= 1

    def _get(self):
        parts = urlsplit(self.path)
        path, query = parts.path, parse_qs(parts.query)
        if path == "/":
            self.html('<h1>Welcome</h1><a href="/products">Products</a> <a href="/about">About</a>'
                      '<form action="/search" method="get"><input name="q"></form>')
        elif path == "/products":
            self.html("<h1>Products</h1>" + " ".join(f'<a href="/products/{i}">p{i}</a>' for i in range(1, 31)))
        elif path.startswith("/products/") and path[10:].isdigit() and 1 <= int(path[10:]) <= 30:
            self.html(f"<h1>Product</h1><p>Fine product.</p>{PRODUCT_LINKS}")
        elif path == "/about":
            self.html("<h1>About Acme</h1><p>We sell things.</p>")
        elif path == "/contact":
            self.html("<h1>Contact</h1><p>mail us</p>")
        elif path == "/static/app.js":
            self._send(200, JS, "application/javascript")
        elif path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /internal/\nSitemap: /sitemap.xml\n", "text/plain")
        elif path == "/sitemap.xml":
            self._send(200, '<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                            f'<url><loc>{self.server.origin}/about</loc></url>'
                            f'<url><loc>{self.server.origin}/contact</loc></url></urlset>', "application/xml")
        elif path in ("/admin", "/internal", "/internal/"):
            self.html("<h1>Forbidden</h1>", status=403)
        elif path == "/health":
            self.json({"status": "ok"})
        elif path == "/api/v1/users":
            page = query.get("page", ["1"])[0]
            self.json({"page": page, "users": USERS.get(int(page) if page.isdigit() else 0, [])})
        elif path == "/api/v1/users/export":
            self.json({"export": "users", "rows": 3})
        elif path == "/api/v1/orders":
            self.json({"orders": [{"id": 10, "total": 5}]})
        elif path == "/api/v1/orders/export":
            self.json({"export": "orders", "rows": 1})
        elif path == "/api/v1/orders/history":
            self.json({"history": []})
        elif path == "/api/v1/products":
            self.json({"products": [{"id": 1}]})
        elif path == "/api/v2/users":
            self.json({"version": 2, "users": []})
        elif path == "/api/v1/invoices":
            self.json({"invoices": [{"id": 7}]})
        elif path.startswith("/api/"):
            self.json({"error": "not found", "path": path}, status=404)
        else:  # soft-404: 200 + echo of the path
            self.html(f"<h1>Oops</h1><p>We could not find {path} on this site.</p>")


def start_lab(*, ssl_context=None, hostname=None, delay=0.0):
    """Plain HTTP on 127.0.0.1 by default. With `ssl_context` it serves HTTPS and
    `origin` uses `hostname` (resolved to 127.0.0.1 by the test's resolver)."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    server.daemon_threads = True
    server.rows, server.lock = [], Lock()
    server.delay, server.in_flight, server.max_in_flight = delay, 0, 0
    server.arrivals = []
    if ssl_context is not None:
        server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
        server.origin = f"https://{hostname}:{server.server_port}"
    else:
        server.origin = f"http://127.0.0.1:{server.server_port}"
    Thread(target=server.serve_forever, daemon=True).start()
    return server
