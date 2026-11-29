"""P0 / T-0.3 + T-12.5: v2 target transport with IP pinning and the dispatch
authorization assertion.

Scope: reuses ScopedReconTransport (budget reservation, rate slot, deadline,
stop rules, no proxy, no redirects, TLS verification, body cap). On top it
(1) refuses any request unless the current runtime carries an
ExecutionAuthorization permitting this URL/method, and (2) connects to the IP
pinned at authorization time while keeping the hostname for Host/SNI/cert
checks, so DNS cannot be re-pointed mid-session.

Every request carries an identifying User-Agent: the scope file's `user_agent`
when set (so the client's SOC can recognise the assessment), else DEFAULT_UA_V2.
`tls_ca_file` adds a private CA (staging targets, lab); verification stays on.

Credentials and a CONNECT proxy are opt-in constructor arguments used by
src/sentinel (F-9, F-10); the v2 pipeline passes neither.
Deliberately NOT done: request bodies, cookie jars.
"""
from contextvars import ContextVar
import http.client
import socket
from urllib.request import HTTPHandler, HTTPSHandler, Request

from src.tools.recon_http import ScopedReconTransport
from .authorization import DispatchNotAuthorized, require_dispatch_authorization

_PINS = ContextVar("engine_pinned_hosts", default=None)
DEFAULT_UA_V2 = "FuzzingTool-Discovery/2.0 (authorized security assessment; read-only)"


def _connect_through(proxy, address, port, timeout):
    """HTTP CONNECT tunnel to the PINNED address, so a proxy never resolves the name
    and TLS stays end to end (SNI and certificate checks use the URL hostname)."""
    proxy_host, proxy_port, authorization = proxy
    sock = socket.create_connection((proxy_host, proxy_port), timeout)
    try:
        target = f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
        lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"]
        if authorization:
            lines.append(f"Proxy-Authorization: {authorization}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        reply = b""
        while b"\r\n\r\n" not in reply:
            chunk = sock.recv(1)
            if not chunk or len(reply) > 8192:
                raise OSError("proxy_connect_failed")
            reply += chunk
        status = reply.split(b"\r\n", 1)[0].split()
        if len(status) < 2 or status[1] != b"200":
            raise OSError("proxy_connect_refused")
        return sock
    except BaseException:
        sock.close()
        raise


def _pinned_connection(connection_class, pins, proxy=None):
    def factory(host, *args, **kwargs):
        connection = connection_class(host, *args, **kwargs)
        address = pins.get(connection.host.lower())
        if address is None:
            raise DispatchNotAuthorized("dispatch_unpinned_host")

        def create_connection(target, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None, **extra):
            if proxy is not None:
                real = None if timeout is socket._GLOBAL_DEFAULT_TIMEOUT else timeout
                return _connect_through(proxy, address, target[1], real)
            return socket.create_connection((address, target[1]), timeout, source_address, **extra)
        connection._create_connection = create_connection
        return connection
    return factory


class _PinnedHTTPHandler(HTTPHandler):
    def __init__(self, pins, proxy=None):
        super().__init__()
        self._pins, self._proxy = pins, proxy

    def http_open(self, req):
        return self.do_open(_pinned_connection(http.client.HTTPConnection, self._pins, self._proxy), req)


class _PinnedHTTPSHandler(HTTPSHandler):
    def __init__(self, pins, context, proxy=None):
        super().__init__(context=context)
        self._pins, self._proxy = pins, proxy

    def https_open(self, req):
        # SNI and certificate verification use the URL hostname, not the pinned IP.
        return self.do_open(_pinned_connection(http.client.HTTPSConnection, self._pins, self._proxy), req,
                            context=self._context)


class EngineTransport(ScopedReconTransport):
    """One origin per transport. Optional `credentials` (a callable returning headers
    held in private memory) apply to this origin only (redirects are never
    followed). Optional `proxy` = (host, port, Proxy-Authorization | None)."""

    def __init__(self, origin_url, *, tls_ca_file=None, credentials=None, proxy=None):
        super().__init__(origin_url, allowed_origins=[origin_url],
                         auth_origins=[origin_url] if credentials else [],
                         verify_ssl=True, tls_ca_file=tls_ca_file)
        self._credentials = credentials
        self._proxy = proxy

    def _connection_handlers(self):
        pins = _PINS.get()
        if not pins:
            raise DispatchNotAuthorized("dispatch_unpinned_host")
        return [_PinnedHTTPHandler(pins, self._proxy),
                _PinnedHTTPSHandler(pins, self.ssl_context, self._proxy)]

    def open(self, request, timeout=10, *, cookie_jar=None, _measurement=None):
        request = Request(request) if isinstance(request, str) else request
        if request.data is not None or cookie_jar is not None:
            raise DispatchNotAuthorized("dispatch_body_denied")
        # Assertion before the budget reservation: an unauthorized call spends nothing.
        host, address, _port = require_dispatch_authorization(request.full_url, request.get_method())
        from src.coordinator.runtime import current_runtime
        agent = getattr(current_runtime().execution_authorization, "user_agent", None) or DEFAULT_UA_V2
        request = Request(request.full_url, method=request.get_method(),
                          headers={"User-Agent": agent, "Accept": "*/*"})
        if self._credentials is not None:
            self.check_url(request.full_url)
            self.headers = dict(self._credentials())
        token = _PINS.set({host: address})
        try:
            return super().open(request, timeout, _measurement=_measurement)
        finally:
            _PINS.reset(token)
