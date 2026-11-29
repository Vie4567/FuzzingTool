"""P0 / F-0: operator scope file (Architecture.md §3, T-0.1, T-0.2, T-0.3, T-0.5).

Scope: strict parsing of a JSON/YAML scope file, wildcard host matching where
`deny` beats `allow`, IP checks against the always-on non-global deny list plus
operator `deny_cidrs`, and a canonical `scope_hash`.

Deliberately NOT done here: DNS resolution (the caller resolves once and pins,
see `authorization.py`), host approval (T-1.4, an operator action) and opening
the production gate.
"""
import hashlib
import ipaddress
import json
import re
from datetime import datetime
from pathlib import Path

from src.coordinator.validation import InputValidationError

SCOPE_VERSION = 1
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_KEYS = {"version", "authorization_ref", "operator_attestation", "allow", "deny",
         "deny_cidrs", "methods", "rate_ceiling", "time_window", "budget", "ports", "user_agent"}
_DEFAULT_PORTS = (80, 443)
_UA = re.compile(r"[ -~]{3,200}")   # printable ASCII, no CR/LF (header injection)
_REQUIRED = {"version", "authorization_ref", "operator_attestation", "allow"}
_ATTESTATION_KEYS = {"operator", "statement", "date"}
_BUDGET_KEYS = {"max_requests", "max_duration_seconds"}
_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")
_MAX_PATTERNS = 256
_RATE_CEILING_MAX = 50  # Architecture.md §11 T-8.1 rps_max


def _fail(message):
    raise InputValidationError(message)


def normalize_hostname(value):
    """Lowercase IDNA A-label form without trailing dot; rejects IP literals."""
    if not isinstance(value, str) or not value.strip():
        _fail("Hostname must be a non-empty string")
    host = value.strip().rstrip(".")
    try:
        ipaddress.ip_address(host.strip("[]"))
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        _fail("Scope patterns must be hostnames, not IP literals")
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        _fail("Invalid internationalized hostname")
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or not all(_LABEL.fullmatch(label) for label in labels):
        _fail("Invalid hostname")
    return host


def _pattern(value):
    if not isinstance(value, str):
        _fail("Scope patterns must be strings")
    text = value.strip()
    if text.startswith("*."):
        return ("wildcard", normalize_hostname(text[2:]))
    if "*" in text:
        _fail("Only a leading '*.' wildcard is supported")
    return ("exact", normalize_hostname(text))


def _matches(pattern, host):
    kind, base = pattern
    # `*.example.com` matches any depth below the apex, never the apex itself.
    return host == base if kind == "exact" else host.endswith("." + base)


def _patterns(raw, name, *, required):
    if raw is None and not required:
        return ()
    if not isinstance(raw, list) or (required and not raw) or len(raw) > _MAX_PATTERNS:
        _fail(f"{name} must be a list of 1..{_MAX_PATTERNS} host patterns")
    parsed = tuple(_pattern(item) for item in raw)
    if len(set(parsed)) != len(parsed):
        _fail(f"{name} contains duplicate patterns")
    return parsed


def _date(value, name):
    if not isinstance(value, str):
        _fail(f"{name} must be an ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        _fail(f"{name} must be an ISO-8601 string")
    return parsed


def is_denied_ip(ip, extra_networks=()):
    """True for any non-global address (RFC1918, loopback, link-local, metadata,
    CGNAT, multicast, reserved) or an operator-denied network."""
    address = ipaddress.ip_address(ip)
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    if not address.is_global or address.is_multicast:
        return True
    return any(address in network for network in extra_networks if network.version == address.version)


class ScopeFile:
    """Immutable, validated operator scope. Construct with `load_scope_file` or `from_mapping`."""

    def __init__(self, data):
        if not isinstance(data, dict):
            _fail("Scope file must be a mapping")
        unknown = set(data) - _KEYS
        missing = _REQUIRED - set(data)
        if unknown or missing:
            _fail(f"Scope file keys invalid (unknown={sorted(unknown)}, missing={sorted(missing)})")
        if data["version"] != SCOPE_VERSION:
            _fail("Unsupported scope file version")
        ref = data["authorization_ref"]
        if not isinstance(ref, str) or not 3 <= len(ref.strip()) <= 512:
            _fail("authorization_ref must reference the engagement or program (3..512 chars)")
        attestation = data["operator_attestation"]
        if (not isinstance(attestation, dict) or set(attestation) != _ATTESTATION_KEYS
                or not all(isinstance(attestation[key], str) and attestation[key].strip() for key in _ATTESTATION_KEYS)):
            _fail("operator_attestation requires non-empty operator, statement and date")
        _date(attestation["date"], "operator_attestation.date")
        self._allow = _patterns(data["allow"], "allow", required=True)
        self._deny = _patterns(data.get("deny"), "deny", required=False)
        cidrs = data.get("deny_cidrs", [])
        if not isinstance(cidrs, list) or len(cidrs) > _MAX_PATTERNS:
            _fail("deny_cidrs must be a list of networks")
        try:
            self._deny_networks = tuple(ipaddress.ip_network(item, strict=False) for item in cidrs)
        except (TypeError, ValueError):
            _fail("deny_cidrs contains an invalid network")
        methods = data.get("methods", sorted(SAFE_METHODS))
        if (not isinstance(methods, list) or not methods or len(set(methods)) != len(methods)
                or not set(methods) <= SAFE_METHODS):
            _fail("methods must be a non-empty subset of GET, HEAD, OPTIONS")
        self._methods = frozenset(methods)
        ceiling = data.get("rate_ceiling", _RATE_CEILING_MAX)
        if type(ceiling) not in (int, float) or not 0 < ceiling <= _RATE_CEILING_MAX:
            _fail(f"rate_ceiling must be in (0, {_RATE_CEILING_MAX}] requests/second")
        self._rate_ceiling = float(ceiling)
        window = data.get("time_window")
        self._window = None
        if window is not None:
            if not isinstance(window, dict) or set(window) != {"start", "end"}:
                _fail("time_window requires exactly start and end")
            start, end = _date(window["start"], "time_window.start"), _date(window["end"], "time_window.end")
            if start.tzinfo is None or end.tzinfo is None or end <= start:
                _fail("time_window needs timezone-aware start < end")
            self._window = (start, end)
        budget = data.get("budget")
        self._budget = None
        if budget is not None:
            if (not isinstance(budget, dict) or not set(budget) <= _BUDGET_KEYS or not budget
                    or any(type(value) is not int or value <= 0 for value in budget.values())):
                _fail("budget accepts positive integer max_requests / max_duration_seconds")
            self._budget = dict(budget)
        ports = data.get("ports", list(_DEFAULT_PORTS))
        if (not isinstance(ports, list) or not ports or len(ports) > 16 or len(set(ports)) != len(ports)
                or any(type(port) is not int or not 0 < port < 65536 for port in ports)):
            _fail("ports must be a list of 1..16 distinct TCP ports")
        self._ports = frozenset(ports)
        agent = data.get("user_agent")
        if agent is not None and (not isinstance(agent, str) or not _UA.fullmatch(agent)):
            _fail("user_agent must be 3..200 printable ASCII characters")
        self.user_agent = agent
        self._canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        self.scope_hash = hashlib.sha256(self._canonical.encode("ascii")).hexdigest()
        self.authorization_ref = ref.strip()

    @classmethod
    def from_mapping(cls, data):
        return cls(json.loads(json.dumps(data)))  # detach from caller-owned objects

    def __repr__(self):
        return f"<ScopeFile {self.scope_hash[:12]}>"

    @property
    def methods(self):
        return self._methods

    @property
    def ports(self):
        return self._ports

    @property
    def time_window(self):
        return self._window

    @property
    def rate_ceiling(self):
        return self._rate_ceiling

    @property
    def budget(self):
        return dict(self._budget) if self._budget else None

    def host_decision(self, host):
        """Return (allowed, reason). `deny` always beats `allow` (T-0.2)."""
        try:
            host = normalize_hostname(host)
        except InputValidationError:
            return False, "scope_invalid_host"
        if any(_matches(pattern, host) for pattern in self._deny):
            return False, "scope_denied_host"
        if not any(_matches(pattern, host) for pattern in self._allow):
            return False, "scope_not_allowed_host"
        return True, "scope_allowed"

    def ip_decision(self, ip):
        try:
            denied = is_denied_ip(ip, self._deny_networks)
        except ValueError:
            return False, "scope_invalid_ip"
        return (False, "scope_denied_ip") if denied else (True, "scope_allowed")

    def within_time_window(self, now):
        if self._window is None:
            return True
        if now.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        return self._window[0] <= now < self._window[1]

    def journal_record(self):
        """Public fields for the journal; the attestation is recorded, never secrets."""
        return {"scope_hash": self.scope_hash, "authorization_ref": self.authorization_ref,
                "operator_attestation": json.loads(self._canonical)["operator_attestation"]}


def load_scope_file(path):
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in (".yaml", ".yml"):
        import yaml
        data = yaml.safe_load(text)
    elif path.suffix.lower() == ".json":
        data = json.loads(text)
    else:
        _fail("Scope file must be .json, .yaml or .yml")
    return ScopeFile(data)
