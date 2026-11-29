"""P0: one target URL as the input of a v2 session (docs/pipeline_v2_p0_stop_policy.md §3).

Scope: validate the target URL, derive its origin and base directory, resolve
relative candidate paths strictly inside that origin, and build the matching
ExecutionAuthorization:
- loopback IP literal host -> lab authorization for exactly that port;
- any other host without --production and without a scope file -> direct
  (docs/pipeline_v2_p9_production.md §6): resolved once and pinned, locked to that
  host and port; permission is the operator's responsibility outside the tool;
- any other host with --production -> production (P9): needs a scope file; the host must be allowed by the scope and its
  port listed BEFORE any DNS lookup; DNS is resolved exactly once here and every
  address must be global (anti-rebinding: the session then connects only to the
  pinned address).

Deliberately NOT done: discovery of candidates (F-1..F-4), credentials,
IP-literal targets in production mode (scope patterns are hostnames).
"""
from dataclasses import dataclass
import ipaddress
import posixpath
from urllib.parse import quote, urlsplit, urlunsplit

from src.coordinator.validation import InputValidationError
from . import authorization as _auth
from .authorization import ExecutionAuthorization, ProductionGateClosed
from .scope_file import ScopeFile, normalize_hostname

_DEFAULT_PORTS = {"http": 80, "https": 443}
_MAX_PATHS = 100_000
_SAFE_PATH_CHARS = "/-._~!$&'()*+,;=:@%"


@dataclass(frozen=True)
class Target:
    url: str          # normalized target URL (also the sentinel candidate)
    origin: str       # scheme://host[:port]
    host: str         # normalized host (IP literal or IDNA hostname)
    port: int
    base_path: str    # directory, always ends with "/"
    loopback: bool

    def candidate_url(self, path):
        """Join one relative candidate path under base_path; never leaves the origin."""
        if not isinstance(path, str):
            raise InputValidationError("Candidate path must be a string")
        raw = path.strip()
        if (not raw or "://" in raw or raw.startswith("//") or "\\" in raw or "#" in raw
                or any(ord(c) < 33 or ord(c) == 127 for c in raw)):
            raise InputValidationError("Candidate path is not a plain relative path")
        path_part, _, query = raw.partition("?")
        segments = [s for s in path_part.lstrip("/").split("/")]
        if any(s in ("..", ".") for s in segments):
            raise InputValidationError("Candidate path must not contain dot segments")
        joined = self.base_path + "/".join(segments)
        if not posixpath.normpath(joined).startswith(self.base_path.rstrip("/") or "/"):
            raise InputValidationError("Candidate path escapes the target base path")
        return self.origin + quote(joined, safe=_SAFE_PATH_CHARS) + (("?" + quote(query, safe="=&%+,;:@/")) if query else "")


def parse_target_url(url):
    if not isinstance(url, str) or not url.strip():
        raise InputValidationError("Target must be an absolute http(s) URL")
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        raise InputValidationError("Target URL is malformed") from None
    if parts.scheme not in _DEFAULT_PORTS or not parts.hostname:
        raise InputValidationError("Target must be an absolute http(s) URL")
    if parts.username is not None or parts.password is not None:
        raise InputValidationError("Target URL must not contain credentials")
    if parts.fragment:
        raise InputValidationError("Target URL must not contain a fragment")
    raw_host = parts.hostname
    try:
        address = ipaddress.ip_address(raw_host)
    except ValueError:
        address = None
    if address is not None:
        host = str(address)
        loopback = host in ("127.0.0.1", "::1") and raw_host == host
    else:
        host = normalize_hostname(raw_host)
        loopback = False
    port = port if port is not None else _DEFAULT_PORTS[parts.scheme]
    display = f"[{host}]" if ":" in host else host
    default = port == _DEFAULT_PORTS[parts.scheme]
    origin = f"{parts.scheme}://{display}" + ("" if default else f":{port}")
    path = parts.path or "/"
    base_path = path if path.endswith("/") else posixpath.dirname(path).rstrip("/") + "/"
    normalized = urlunsplit((parts.scheme, display + ("" if default else f":{port}"), path, parts.query, ""))
    return Target(url=normalized, origin=origin, host=host, port=port, base_path=base_path, loopback=loopback)


def resolve_host(host, port):
    """One DNS resolution (A and AAAA). Separate so tests can substitute it."""
    import socket
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(info[4][0] for info in infos))


def authorize_target(target, *, production=False, scope=None, rate_ceiling=50, resolver=None):
    """Build the authorization for this one target. Production never resolves DNS
    for a host the scope does not allow; no mode resolves while the gate is closed.
    A scope file is never silently ignored: it requires --production."""
    if target.loopback:
        if production:
            raise InputValidationError("--production is not valid for a loopback lab target")
        return ExecutionAuthorization.for_loopback_lab([target.port], rate_ceiling=rate_ceiling)
    if not production:
        if scope is not None:
            raise InputValidationError("--scope requires --production")
        if not _auth.PRODUCTION_GATE_ENABLED:
            raise ProductionGateClosed("production_gate_closed")
        try:
            ipaddress.ip_address(target.host)
            is_literal = True
        except ValueError:
            is_literal = False
        addresses = [target.host] if is_literal else _resolve(target, resolver)
        return ExecutionAuthorization.for_direct_target(target.host, target.port, addresses,
                                                        rate_ceiling=rate_ceiling)
    if not isinstance(scope, ScopeFile):
        raise InputValidationError("A non-loopback target requires a validated scope file")
    try:
        ipaddress.ip_address(target.host)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:   # InputValidationError is a ValueError: raise outside the try
        raise InputValidationError("A production target must be a hostname listed in the scope file, not an IP")
    allowed, reason = scope.host_decision(target.host)
    if not allowed:
        raise InputValidationError(f"Target host is outside the scope file ({reason})")
    if target.port not in scope.ports:
        raise InputValidationError(f"Target port {target.port} is not listed in the scope file ports")
    if not _auth.PRODUCTION_GATE_ENABLED:
        raise ProductionGateClosed("production_gate_closed")
    # Session-level conditions are checked before any DNS query leaves the machine.
    if scope.time_window is None:
        raise ProductionGateClosed("production_requires_time_window")
    from datetime import datetime, timezone
    if not scope.within_time_window(datetime.now(timezone.utc)):
        raise ProductionGateClosed("production_outside_time_window")
    addresses = _resolve(target, resolver)
    return _auth.issue_production_authorization(scope, {target.host: addresses}, operator_cli_flag=True)


def _resolve(target, resolver):
    try:
        return (resolver or resolve_host)(target.host, target.port)
    except OSError:
        raise InputValidationError("DNS resolution of the target host failed") from None


def read_paths(text):
    """One relative path per line; blank lines and '#' comments are skipped; duplicates dropped."""
    paths = []
    seen = set()
    for line in text.splitlines():
        item = line.strip()
        if not item or item.startswith("#"):
            continue
        if item not in seen:
            seen.add(item)
            paths.append(item)
        if len(paths) > _MAX_PATHS:
            raise InputValidationError(f"Path list exceeds {_MAX_PATHS} entries")
    return paths
