"""P0 / T-12.5: ExecutionAuthorization, the capability that guardrail G0 issues
and that the v2 transport asserts before every target request.

Scope: two kinds of immutable authorization:
- `lab`: loopback IP literals (127.0.0.1, ::1) on explicitly listed ports only;
- `production`: approved scope-file hosts pinned to resolved, globally routable
  IPs on the scope file's ports (default 80/443);
- `direct` (docs/pipeline_v2_p9_production.md §6): no scope file. As in the
  legacy single-target pipeline, permission to test is the operator's
  responsibility outside the tool; the session is still locked to the one target
  host and port, one pinned address, safe methods and the rate ceiling. It has no
  attestation, no time window and no public-address rule.

`require_dispatch_authorization` is the one-line defense-in-depth assertion: a
v2 dispatch without an authorization carried by the current runtime fails
closed, even when it did not go through the Action Executor.

P9 (docs/pipeline_v2_p9_production.md): production issuance is open for
pipeline v2, and only through `issue_production_authorization`, which requires
ALL of: the operator CLI flag `--production`; a validated scope file with
authorization_ref, operator_attestation and a `time_window` that contains now;
every resolved address of every host allowed (global, not in deny_cidrs). One
address per host is pinned for the session (IPv4 preferred). Nothing here reads
JSON config, SharedState or LLM output; no MCP tool can reach it. The
multi-origin gate (B1, `multi_origin_execution_not_enabled_b1`) is a different
subsystem and stays closed.
"""
from contextlib import contextmanager
import ipaddress
import secrets
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .scope_file import SAFE_METHODS, ScopeFile, normalize_hostname

# Opened for pipeline v2 by docs/pipeline_v2_p9_production.md on the operator's
# explicit request; issuance still needs every condition above. Setting it to False
# closes production again (G0 refuses with production_gate_closed).
PRODUCTION_GATE_ENABLED = True
_DEFAULT_PORTS = {"http": 80, "https": 443}
_LAB_HOSTS = ("127.0.0.1", "::1")


class ProductionGateClosed(PermissionError):
    stop_reason = "production_gate_closed"


class DispatchNotAuthorized(PermissionError):
    """Public, fixed code in args[0]; never echoes the candidate URL."""


def _deny(code):
    raise DispatchNotAuthorized(code)


class ExecutionAuthorization:
    __slots__ = ("kind", "session_id", "scope_hash", "_hosts", "_ports", "_methods",
                 "_scope", "rate_ceiling", "user_agent", "_frozen")

    def __init__(self, *, kind, hosts, ports, methods, rate_ceiling, scope=None):
        self.kind = kind
        self.session_id = secrets.token_hex(16)
        self.scope_hash = scope.scope_hash if scope is not None else None
        self._hosts = dict(hosts)          # normalized host -> pinned IP string
        self._ports = frozenset(ports)
        self._methods = frozenset(methods)
        self._scope = scope
        self.rate_ceiling = float(rate_ceiling)
        self.user_agent = getattr(scope, "user_agent", None)
        self._frozen = True

    def __setattr__(self, name, value):
        if getattr(self, "_frozen", False):
            raise AttributeError("ExecutionAuthorization is immutable")
        object.__setattr__(self, name, value)

    def __repr__(self):
        return f"<ExecutionAuthorization {self.kind} {self.session_id[:8]}>"

    @classmethod
    def for_direct_target(cls, host, port, addresses, *, rate_ceiling=50):
        """Operator-chosen target without a scope file (CLI argument only; never
        built from config or LLM output). `addresses` were resolved once."""
        if not PRODUCTION_GATE_ENABLED:
            raise ProductionGateClosed("production_gate_closed")
        if type(port) is not int or not 0 < port < 65536:
            raise ValueError("Direct authorization requires one TCP port")
        if not addresses:
            raise DispatchNotAuthorized("scope_unresolved_host")
        return cls(kind="direct", hosts={host: _pin(addresses)}, ports=[port], methods=SAFE_METHODS,
                   rate_ceiling=rate_ceiling)

    @classmethod
    def for_loopback_lab(cls, ports, *, methods=SAFE_METHODS, rate_ceiling=50):
        """Private Python-only lab context; never built from config."""
        ports = list(ports)
        if not ports or any(type(port) is not int or not 0 < port < 65536 for port in ports):
            raise ValueError("Lab authorization requires explicit TCP ports")
        if not set(methods) <= SAFE_METHODS:
            raise ValueError("Lab authorization accepts only GET, HEAD, OPTIONS")
        return cls(kind="lab", hosts={host: host for host in _LAB_HOSTS}, ports=ports,
                   methods=methods, rate_ceiling=rate_ceiling)

    def check(self, url, method):
        """Return (host, pinned_ip, port) or raise DispatchNotAuthorized."""
        try:
            parts = urlsplit(url)
            port = parts.port
        except (TypeError, ValueError):
            _deny("dispatch_invalid_url")
        if parts.scheme not in _DEFAULT_PORTS or parts.username is not None or parts.password is not None:
            _deny("dispatch_invalid_url")
        if method not in self._methods:
            _deny("dispatch_method_denied")
        port = port if port is not None else _DEFAULT_PORTS[parts.scheme]
        raw_host = parts.hostname or ""
        if self.kind == "lab":
            try:
                host = str(ipaddress.ip_address(raw_host))
            except ValueError:
                _deny("dispatch_lab_requires_loopback_ip")
            if host not in self._hosts or raw_host != host:
                _deny("dispatch_lab_requires_loopback_ip")
            if port not in self._ports:
                _deny("dispatch_lab_port_denied")
            return host, host, port
        try:
            if self.kind == "direct" and _is_ip(raw_host):
                host = str(ipaddress.ip_address(raw_host))
            else:
                host = normalize_hostname(raw_host)
        except ValueError:
            _deny("dispatch_host_denied")
        if host not in self._hosts:
            _deny("dispatch_host_denied")
        if port not in self._ports:
            _deny("dispatch_port_denied")
        if self._scope is not None and not self._scope.within_time_window(datetime.now(timezone.utc)):
            _deny("dispatch_outside_time_window")
        return host, self._hosts[host], port

    def journal_record(self):
        return {"kind": self.kind, "session_id": self.session_id, "scope_hash": self.scope_hash,
                "hosts": sorted(self._hosts), "methods": sorted(self._methods),
                "rate_ceiling": self.rate_ceiling, "ports": sorted(self._ports)}

    def pins(self):
        """Public view of the pinned addresses (for the operator summary / gate record)."""
        return dict(self._hosts)

    @property
    def scope(self):
        return self._scope


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _pin(addresses):
    # IPv4 first: many operator networks have no IPv6 route.
    parsed = [ipaddress.ip_address(a) for a in addresses]
    return str(next((a for a in parsed if a.version == 4), parsed[0]))


def issue_production_authorization(scope, resolved_hosts, *, operator_cli_flag):
    """G0 production issuance. `resolved_hosts` maps each operator-approved host to
    the addresses resolved once at session start; every address must be allowed
    (one denied address denies the host: round-robin to an internal IP fails closed).
    The first allowed address is pinned for the whole session (anti-rebinding)."""
    if not PRODUCTION_GATE_ENABLED:
        raise ProductionGateClosed("production_gate_closed")
    if operator_cli_flag is not True:
        raise ProductionGateClosed("production_requires_operator_cli_flag")
    if not isinstance(scope, ScopeFile):
        raise ValueError("A validated ScopeFile is required")
    if not isinstance(resolved_hosts, dict) or not resolved_hosts:
        raise ProductionGateClosed("production_requires_approved_host")
    window = scope.time_window
    if window is None:
        raise ProductionGateClosed("production_requires_time_window")
    if not scope.within_time_window(datetime.now(timezone.utc)):
        raise ProductionGateClosed("production_outside_time_window")
    pins = {}
    for raw_host, addresses in resolved_hosts.items():
        host = normalize_hostname(raw_host)
        allowed, reason = scope.host_decision(host)
        if not allowed:
            raise DispatchNotAuthorized(reason)
        if not isinstance(addresses, (list, tuple)) or not addresses:
            raise DispatchNotAuthorized("scope_unresolved_host")
        for address in addresses:
            allowed, reason = scope.ip_decision(address)
            if not allowed:
                raise DispatchNotAuthorized(reason)
        pins[host] = _pin(addresses)   # every address was checked above
    return ExecutionAuthorization(kind="production", hosts=pins, ports=scope.ports,
                                  methods=scope.methods, rate_ceiling=scope.rate_ceiling, scope=scope)


def require_dispatch_authorization(url, method):
    """Transport assertion (Architecture.md T-12.5): no runtime authorization, no request."""
    from src.coordinator.runtime import current_runtime
    budget = current_runtime()
    authorization = getattr(budget, "execution_authorization", None) if budget is not None else None
    if not isinstance(authorization, ExecutionAuthorization):
        _deny("dispatch_not_authorized")
    return authorization.check(url, method)


@contextmanager
def engine_session(config, authorization):
    """The single runtime of a v2 run, carrying its authorization (one per run)."""
    from src.coordinator.runtime import runtime_session
    if not isinstance(authorization, ExecutionAuthorization):
        raise ValueError("engine_session requires an ExecutionAuthorization")
    if float(config.get("http_rate_limit", 2)) > authorization.rate_ceiling:
        raise ValueError("http_rate_limit exceeds the authorized rate ceiling")
    with runtime_session(config) as budget:
        budget.execution_authorization = authorization
        budget.response_policy = v2_response_policy
        yield budget


def v2_response_policy(status, headers):
    """Global stops only (docs/pipeline_v2_p0_stop_policy.md). 401/403/429 and
    Retry-After are handled per candidate / per host by the RequestEngine."""
    return "http_407" if status == 407 else None
