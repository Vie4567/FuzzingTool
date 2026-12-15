"""P0 / F-8: the v2 Request Engine (Architecture.md §11, §13;
docs/pipeline_v2_p0_stop_policy.md).

Per request: authorization assertion -> host state -> host cooldown -> circuit
breaker -> per-host AIMD slot (cooperative sleep) -> EngineTransport
(RuntimeBudget reservation, rate ceiling, deadline, pinned IP) -> outcome
classification -> AIMD / breaker / timeout / cooldown / sentinel SPRT / canary.

Stop policy (v2 only): 401/403 on a candidate is an `access_denied`
observation, never a stop. 429, and 503 with Retry-After, put only that host
into cooldown (Retry-After or 60 s, max 600 s); a third consecutive cooldown
signal, an SPRT block verdict on the sentinel, or an over-long Retry-After stop
that host (`stopped_blocked`). Only 407, the budget and the deadline stop the
whole run (RuntimeBudget with `v2_response_policy`).

Thread safety (concurrency, Little's law in §11): host state, breaker, AIMD and
counters are guarded by one engine lock; each host has a slot lock held while a
thread waits for its cooldown and AIMD slot, so slots stay strictly spaced while
up to `concurrency(host)` requests are in flight. Callers must run worker threads
in a copied context (contextvars.copy_context) so the runtime is inherited.

Application 500s (e.g. an app that answers unknown paths with a fast, identical
"500 Unexpected path" page): when the breaker opened on 5xx and the sentinel then
proves the host healthy, the body fingerprints (request path removed) of the 500s
that repeated before the opening are remembered as the application's answer. A
later 500 with such a fingerprint that is also fast is classified `app_error`: a
measured response that does not count against the breaker or AIMD. Slow 500s,
other 5xx codes, new error pages and transport errors still count as failures,
and the sentinel SPRT keeps running.

Proxy switching (T-10.3 step 2) is not done here: every host stop goes through
`_stop_host`, which first calls the injected `reroute(host, reason)` hook
(src/sentinel/network.py ProxyRouter.switch); the host stops only when that
hook is absent or declines. Deliberately NOT done: credentials (F-9), retries
(at-most-once: a rate-limited request is never resent).
"""
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
import html
import random
import re
import statistics
import threading
import time
from urllib.parse import unquote, urlsplit

from src.coordinator.runtime import check_deadline, current_runtime
from .aimd import AIMDController, AIMDParams
from .authorization import require_dispatch_authorization
from .breaker import BreakerParams, CircuitBreaker, UNREACHABLE
from .canary import NetworkMonitor, OFFLINE
from .pinned_transport import EngineTransport
from .sprt import BLOCKED, BlockDetector, SPRTParams
from .timeouts import AdaptiveTimeout, TimeoutParams

SCANNING, BLOCKED_HOST, UNREACHABLE_HOST = "scanning", "stopped_blocked", "unreachable"
_SLEEP_SLICE = 0.25
_UNMEASURED = ("not_sent", "stopped", "network_outage")
APP_ERROR_REPEATS = 3      # same 500 fingerprint seen >= 3 times before a dismissed opening [CS]
APP_ERROR_MAX = 8          # at most 8 remembered application error pages per host [CS]
APP_ERROR_FAST = 1.0       # a 500 slower than max(1 s, 3 x sentinel latency) always counts [CS]


def error_fingerprint(result, path):
    """Fingerprint of a 500 body with the request path removed, or None (other status, no body)."""
    if result.get("status_code") != 500:
        return None
    body = result.get("body") or ""
    if not body:
        return None
    for variant in sorted({path, unquote(path), html.escape(path), html.escape(unquote(path))},
                          key=len, reverse=True):
        if variant and variant != "/":
            body = body.replace(variant, "{path}")
    return hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()[:16]


@dataclass(frozen=True)
class EngineParams:
    aimd: AIMDParams = field(default_factory=AIMDParams)
    breaker: BreakerParams = field(default_factory=BreakerParams)
    timeout: TimeoutParams = field(default_factory=TimeoutParams)
    sprt: SPRTParams = field(default_factory=SPRTParams)
    sentinel_every: int = 50          # M, Architecture.md §13 [TN]
    cooldown_default: float = 60.0    # §13 T-10.3 step 1 [CS]
    cooldown_max: float = 600.0       # longer Retry-After = long block [CS]
    max_cooldowns: int = 2            # "after 2 cooldowns still blocked" [CS]

    def __post_init__(self):
        if type(self.sentinel_every) is not int or self.sentinel_every < 1:
            raise ValueError("sentinel_every must be a positive integer")
        if not (0 <= self.cooldown_default <= self.cooldown_max) or type(self.max_cooldowns) is not int \
                or self.max_cooldowns < 0:
            raise ValueError("Invalid cooldown parameters")


class HostUnavailable(RuntimeError):
    """Fixed public code in args[0]: host_breaker_open / stopped_blocked /
    unreachable / host_cooldown_exceeds_deadline."""


class _Host:
    def __init__(self, params, ceiling, rng):
        self.aimd = AIMDController(params.aimd, ceiling=ceiling)
        self.breaker = CircuitBreaker(params.breaker, rng=rng)
        self.timeout = AdaptiveTimeout(params.timeout)
        self.sprt = BlockDetector(params.sprt)
        self.state = SCANNING
        self.stop_reason = None
        self.since_sentinel = 0
        self.sentinel = None  # (url, expected_status)
        self.sentinel_latency = None  # seconds, measured when the sentinel was first fetched
        self.breaker_opened_by_5xx = False
        self.recent_5xx = deque(maxlen=params.breaker.window)   # fingerprints of recent failing 500s
        self.app_errors = set()   # 500 fingerprints proven to be the application's answer
        self.recent = deque(maxlen=params.breaker.window)   # (outcome, status, latency, 500 fingerprint)
        self.sentinel_last = None   # {"status", "latency"} of the latest sentinel fetch
        self.requests = 0
        self.cooldown_until = None
        self.cooldown_streak = 0
        self.cooldowns = 0
        self.timeout_cap = None   # trần timeout do planner chọn (<= giới hạn người điều hành)
        self.slot_lock = threading.Lock()


def classify(result):
    """Map a fetch_result to an engine outcome without inferring existence."""
    status = result.get("status_code")
    error = (result.get("error") or {}).get("error_type")
    if not result.get("attempted"):
        return "not_sent"
    if error == "pipeline_stopped" and status is None:
        return "stopped"
    if status is None:
        return "connection_error"
    if status == 429:
        return "rate_limited"
    if status == 503:
        return "overloaded"
    if status in (401, 403):
        return "access_denied"
    if 500 <= status <= 599 and status != 501:
        return "server_error"
    return "response"


def parse_retry_after(headers, now=None):
    """Seconds from a Retry-After header (delta-seconds or HTTP-date), else None."""
    value = None
    for key, item in (headers or {}).items():
        if str(key).lower() == "retry-after":
            value = str(item).strip()
            break
    if not value:
        return None
    if re.fullmatch(r"\d{1,10}", value):
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if when is None or when.tzinfo is None:
        return None
    now = now or datetime.now(timezone.utc)
    return max(0.0, (when - now).total_seconds())


class RequestEngine:
    # perf_counter, not monotonic: on Windows monotonic ticks at 15.6 ms, which would
    # let a 0.1 s per-host slot shrink by up to one tick.
    def __init__(self, params=None, *, canary=None, clock=time.perf_counter, sleep=time.sleep,
                 rng=None, on_event=None, transport_factory=EngineTransport, reroute=None):
        self.params = params or EngineParams()
        self._canary = canary if canary is not None else NetworkMonitor(())
        if not isinstance(self._canary, NetworkMonitor):
            raise ValueError("canary must be a NetworkMonitor")
        self._clock, self._sleep = clock, sleep
        self._rng = rng or random.Random()
        self._on_event = on_event or (lambda name, payload: None)
        self._transport_factory = transport_factory
        self._reroute = reroute   # F-10: reroute(host, reason) -> True when a new route took over
        self._hosts = {}
        self._transports = {}
        self._connection_errors = 0
        self._lock = threading.RLock()

    # -- helpers -------------------------------------------------------------------------
    def _emit(self, name, **payload):
        self._on_event(name, payload)

    def _wait(self, seconds):
        # Loop on the clock, not on a countdown: a sleep may return early (coarse
        # Windows timers), and a per-host slot must never be used early.
        target = self._clock() + max(0.0, seconds)
        while True:
            check_deadline()
            remaining = target - self._clock()
            if remaining <= 0:
                return
            self._sleep(min(_SLEEP_SLICE, remaining))

    @staticmethod
    def _origin(url, host, port):
        scheme = urlsplit(url).scheme
        display = f"[{host}]" if ":" in host else host
        return f"{scheme}://{display}:{port}"

    def _host(self, host):
        with self._lock:
            return self._host_locked(host)

    def _host_locked(self, host):
        state = self._hosts.get(host)
        if state is None:
            authorization = current_runtime().execution_authorization
            runtime_rate = current_runtime().rate
            ceiling = min(self.params.aimd.max_rps, authorization.rate_ceiling, float(runtime_rate))
            state = self._hosts[host] = _Host(self.params, ceiling, self._rng)
        return state

    def block(self, host, reason):
        """External block verdict (e.g. a WAF detector): reroute or stop this host."""
        with self._lock:
            self._stop_host(host, self._host_locked(host), reason)

    def _stop_host(self, host, state, reason):
        if self._reroute is not None and self._reroute(host, reason):
            state.cooldown_until, state.cooldown_streak = None, 0
            state.sprt = BlockDetector(self.params.sprt)
            self._emit("rerouted", host=host, reason=reason)
            return
        state.state, state.stop_reason = BLOCKED_HOST, reason
        self._emit("host_blocked", host=host, reason=reason)

    def _cooldown_remaining(self, state):
        if state.cooldown_until is None:
            return 0.0
        return max(0.0, state.cooldown_until - self._clock())

    def _await_cooldown(self, host, state):
        remaining = self._cooldown_remaining(state)
        if remaining <= 0:
            return
        budget = current_runtime()
        if remaining >= budget.deadline - time.monotonic():
            # Waiting would only burn the rest of the run; the host gives up now.
            raise HostUnavailable("host_cooldown_exceeds_deadline")
        self._wait(remaining)

    def _dispatch(self, url, method, host, port, state):
        """Every engine request (candidate or sentinel) waits out the host cooldown
        and takes a per-host AIMD slot, reserved after transport setup so setup
        cost never shortens the next gap."""
        origin = self._origin(url, host, port)
        with self._lock:
            transport = self._transports.get(origin)
            if transport is None:
                transport = self._transports[origin] = self._transport_factory(origin)
        with state.slot_lock:   # one waiter at a time: slots never overlap
            self._await_cooldown(host, state)
            self._wait(state.aimd.next_wait(self._clock()))
            with self._lock:
                state.aimd.commit(self._clock())
                timeout = state.timeout.value
                if state.timeout_cap is not None:
                    timeout = min(timeout, state.timeout_cap)
        return transport.fetch_result(url, timeout=timeout, method=method)

    # -- public API ----------------------------------------------------------------------
    def register_sentinel(self, url, expected_status=200, *, latency=None):
        """Known-stable path re-requested every M requests (§13). Must be authorized."""
        host, _address, _port = require_dispatch_authorization(url, "GET")
        if type(expected_status) is not int or not 100 <= expected_status <= 599:
            raise ValueError("expected_status must be an HTTP status code")
        state = self._host(host)
        state.sentinel, state.sentinel_latency = (url, expected_status), latency

    def tune(self, host, *, rate=None, timeout=None):
        """Tinh chỉnh trần rps và timeout của một host, luôn trong giới hạn lúc khởi tạo
        (min của AIMD max_rps, rate_ceiling được cấp phép và rate của runtime). Trả về giá trị
        thật sự áp dụng. Timeout ở đây chỉ hạ được; `cap_http_timeout` vẫn là trần cuối."""
        with self._lock:
            state = self._host_locked(host)
            applied = {}
            if rate is not None:
                applied["rate"] = state.aimd.retune(rate)
            if timeout is not None:
                state.timeout_cap = max(1.0, float(timeout))
                applied["timeout"] = state.timeout_cap
            self._emit("tuned", host=host, **applied)
            return applied

    def pause(self, host, seconds):
        """Tạm ngưng gửi tới host trong `seconds` giây, dùng chung cơ chế cooldown (mọi fetch
        chờ hết, và chờ vượt deadline thì host bỏ cuộc). Không rút ngắn cooldown đang có."""
        with self._lock:
            state = self._host_locked(host)
            until = self._clock() + max(0.0, float(seconds))
            if state.cooldown_until is None or until > state.cooldown_until:
                state.cooldown_until = until
            remaining = round(self._cooldown_remaining(state), 3)
            self._emit("paused", host=host, seconds=remaining)
            return remaining

    def rate_limit(self, host):
        """Trần rps cứng của host (không planner nào vượt được)."""
        with self._lock:
            return self._host_locked(host).aimd.limit

    def host_state(self, host):
        state = self._hosts.get(host)
        return None if state is None else state.state

    def wait_for_breaker(self, host):
        """Cooperatively wait until an open breaker admits its half-open probe.
        Raises HostUnavailable if that would outlast the run."""
        state = self._hosts.get(host)
        if state is None or state.breaker.state != "open":
            return
        remaining = max(0.0, state.breaker.reopen_at - self._clock())
        if remaining >= current_runtime().deadline - time.monotonic():
            raise HostUnavailable("host_breaker_exceeds_deadline")
        self._wait(remaining)

    def fetch(self, url, method="GET"):
        host, _address, port = require_dispatch_authorization(url, method)
        state = self._host(host)
        with self._lock:
            if state.state != SCANNING:
                raise HostUnavailable(state.state)
            if not state.breaker.allow(self._clock()):
                if state.breaker.state == UNREACHABLE:
                    state.state = UNREACHABLE_HOST
                    raise HostUnavailable(UNREACHABLE_HOST)
                raise HostUnavailable("host_breaker_open")
        try:
            result = self._dispatch(url, method, host, port, state)
        except BaseException:
            with self._lock:
                state.breaker.cancel_probe()
            raise
        with self._lock:
            outcome = self._observe(host, state, result, urlsplit(url).path or "/")
            result["engine"] = {"outcome": outcome, "host_state": state.state, "rps": state.aimd.rps,
                                "timeout_seconds": state.timeout.value, "breaker": state.breaker.state,
                                "cooldown_seconds": round(self._cooldown_remaining(state), 3)}
            sentinel_due = False
            if outcome not in _UNMEASURED and state.state == SCANNING:
                state.since_sentinel += 1
                # A sentinel is never sent into a cooldown; it is deferred to the next fetch.
                if (state.sentinel and state.since_sentinel >= self.params.sentinel_every
                        and self._cooldown_remaining(state) <= 0):
                    state.since_sentinel = 0
                    sentinel_due = True
            opened_by_5xx, state.breaker_opened_by_5xx = state.breaker_opened_by_5xx, False
        if opened_by_5xx and state.sentinel:
            # 5xx on guessed paths is the application's answer, not proof of a broken host:
            # only a failing sentinel keeps the breaker open.
            if self._probe_sentinel(host, port, state).get("status_code") == state.sentinel[1]:
                with self._lock:
                    state.breaker.dismiss()
                    learned = self._learn_app_errors(state)
                self._emit("breaker_dismissed", host=host, reason="sentinel_healthy")
                if learned:
                    self._emit("app_error_learned", host=host, fingerprints=learned)
        if sentinel_due:
            self._check_sentinel(host, port, state)
        return result

    def concurrency(self, host):
        """In-flight requests for this host by Little's law: ceil(rps * RTT_p50), in [1, 32]."""
        with self._lock:
            state = self._hosts.get(host)
            if state is None or not state.timeout._recent:
                return 1
            return state.aimd.concurrency(statistics.median(state.timeout._recent))

    def _learn_app_errors(self, state):
        """After a 5xx opening was dismissed by a healthy sentinel: remember the 500 pages that
        repeated before it. Returns the newly learned fingerprints."""
        counts = Counter(state.recent_5xx)
        state.recent_5xx.clear()
        learned = []
        for fingerprint, seen in counts.most_common():
            if seen < APP_ERROR_REPEATS or len(state.app_errors) >= APP_ERROR_MAX:
                break
            if fingerprint not in state.app_errors:
                state.app_errors.add(fingerprint)
                learned.append(fingerprint)
        return learned

    def _is_app_error(self, state, result, path):
        """A fast 500 whose fingerprint is a known application answer (see the module docstring)."""
        if not state.app_errors or path is None:
            return False, None
        fingerprint = error_fingerprint(result, path)
        latency = result.get("response_time")
        limit = max(APP_ERROR_FAST, 3 * (state.sentinel_latency or 0.0))
        known = fingerprint in state.app_errors and latency is not None and latency <= limit
        return known, fingerprint

    def _observe(self, host, state, result, path=None):
        outcome = classify(result)
        if outcome in ("not_sent", "stopped"):
            state.breaker.cancel_probe()  # nothing was measured
            return outcome
        fingerprint = None
        if outcome == "server_error":
            known, fingerprint = self._is_app_error(state, result, path)
            if known:
                outcome = "app_error"
            elif path is not None:
                fingerprint = fingerprint or error_fingerprint(result, path)
                if fingerprint:
                    state.recent_5xx.append(fingerprint)
        state.requests += 1
        now = self._clock()
        if outcome == "connection_error":
            self._connection_errors += 1
            if self._connection_errors >= self._canary.params.trigger_errors and self._canary.available:
                self._connection_errors = 0
                if self._canary.check() == OFFLINE:
                    # Tool-side outage: not the target's fault; never counted, never resent.
                    self._emit("network_lost")
                    self._canary.wait_until_online(on_event=lambda name, payload: self._emit(name))
                    state.breaker.cancel_probe()
                    result["engine_network_outage"] = True
                    return "network_outage"
        else:
            self._connection_errors = 0
        # Host failures for the breaker. 429 is a rate signal and 401/403 are
        # discovery observations: neither counts against the host's health.
        failed = outcome in ("connection_error", "server_error", "overloaded")
        previous = state.breaker.state
        if state.breaker.record(failed, now) == "closed_after_probe":
            state.aimd.halve_after_recovery()
            self._emit("breaker_closed", host=host)
        if state.breaker.state != previous and state.breaker.state in ("open", UNREACHABLE):
            self._emit("breaker_" + state.breaker.state, host=host, open_streak=state.breaker.open_streak)
            state.breaker_opened_by_5xx = state.breaker.state == "open" and outcome == "server_error"
            if state.breaker.state == UNREACHABLE:
                state.state = UNREACHABLE_HOST
        latency = result.get("response_time") if result.get("status_code") is not None else None
        state.recent.append((outcome, result.get("status_code"), latency, fingerprint))
        state.aimd.record(overloaded=outcome in ("rate_limited", "overloaded"), error=failed, latency=latency)
        if latency is not None:
            state.timeout.observe(latency)
        self._apply_cooldown(host, state, outcome, result, now)
        return outcome

    def _apply_cooldown(self, host, state, outcome, result, now):
        retry_after = parse_retry_after(result.get("headers"))
        if outcome == "rate_limited" or (outcome == "overloaded" and retry_after is not None):
            state.cooldown_streak += 1
            delay = self.params.cooldown_default if retry_after is None else retry_after
            if delay > self.params.cooldown_max:
                self._stop_host(host, state, "retry_after_exceeds_max")
            elif state.cooldown_streak > self.params.max_cooldowns:
                # T-10.3 step 2: _stop_host tries the reroute hook (proxy switch) first.
                self._stop_host(host, state, "cooldown_exhausted")
            else:
                state.cooldown_until = now + delay
                state.cooldowns += 1
                self._emit("cooldown", host=host, seconds=delay, streak=state.cooldown_streak)
        elif outcome != "connection_error":
            state.cooldown_streak = 0

    def _probe_sentinel(self, host, port, state):
        """One extra sentinel request (budget, rate and stop rules apply) outside the SPRT."""
        result = self._dispatch(state.sentinel[0], "GET", host, port, state)
        with self._lock:
            self._observe(host, state, result)
            self._note_sentinel(state, result)
        return result

    @staticmethod
    def _note_sentinel(state, result):
        if result.get("attempted"):
            state.sentinel_last = {"status": result.get("status_code"), "latency": result.get("response_time")}

    def sentinel_healthy(self, host, port):
        """True only when the sentinel answers its expected status at a normal speed: at most
        max(1 s, 3 x its first latency). Fails closed without a latency reference."""
        state = self._host(host)
        if state.state != SCANNING or state.sentinel is None or state.sentinel_latency is None:
            return False
        result = self._probe_sentinel(host, port, state)
        return (result.get("status_code") == state.sentinel[1]
                and result.get("response_time") is not None
                and result["response_time"] <= max(1.0, 3 * state.sentinel_latency))

    def _check_sentinel(self, host, port, state):
        url, expected = state.sentinel
        result = self._dispatch(url, "GET", host, port, state)
        with self._lock:
            outcome = self._observe(host, state, result)
            self._note_sentinel(state, result)
            if outcome in _UNMEASURED or state.state != SCANNING:
                return
            failed = result.get("status_code") != expected
            verdict = state.sprt.observe(failed)
            self._emit("sentinel", host=host, failed=failed, llr=round(state.sprt.llr, 3))
            if verdict == BLOCKED:
                self._stop_host(host, state, "sentinel_sprt_blocked")

    def evidence(self, host):
        """Public measurements for an operator/planner deciding how to react to 5xx: the last
        `breaker.window` measured outcomes, 5xx vs other latency, distinct 500 pages and the sentinel.
        `diagnosis` (deterministic): no_5xx | app_errors (fast 500s, few distinct pages, healthy
        sentinel: slowing down will not help) | host_strain (slow 5xx or failing sentinel: back off)
        | unclear. Holds no body, header or URL."""
        with self._lock:
            state = self._hosts.get(host)
            if state is None:
                return None
            rows = list(state.recent)
            sentinel_latency = state.sentinel_latency
            sentinel = None
            healthy = None
            limit = max(APP_ERROR_FAST, 3 * (sentinel_latency or 0.0))
            if state.sentinel is not None:
                last = state.sentinel_last
                if last is not None:
                    healthy = (last["status"] == state.sentinel[1] and last["latency"] is not None
                               and last["latency"] <= limit)
                sentinel = {"expected_status": state.sentinel[1], "baseline_latency": sentinel_latency,
                            "last": last, "healthy": healthy}
            known_pages = len(state.app_errors)

        def p50(values):
            values = [v for v in values if v is not None]
            return round(statistics.median(values), 3) if values else None

        five = [r for r in rows if r[1] is not None and 500 <= r[1] <= 599]
        other = [r for r in rows if r[1] is not None and not 500 <= r[1] <= 599]
        pages = {r[3] for r in five if r[3]}
        lat5 = p50(r[2] for r in five)
        if not five:
            diagnosis = "no_5xx"
        elif healthy is False or (lat5 is not None and lat5 > limit):
            diagnosis = "host_strain"
        elif healthy and all(r[1] == 500 for r in five) and len(pages) <= 3:
            diagnosis = "app_errors"
        else:
            diagnosis = "unclear"
        return {"window": len(rows), "outcomes": dict(Counter(r[0] for r in rows)),
                "status_5xx": dict(Counter(str(r[1]) for r in five)),
                "p50_latency_5xx": lat5, "p50_latency_other": p50(r[2] for r in other),
                "slow_threshold": round(limit, 3), "distinct_500_pages": len(pages),
                "known_app_error_pages": known_pages, "sentinel": sentinel, "diagnosis": diagnosis}

    def snapshot(self):
        with self._lock:
            return self._snapshot()

    def _snapshot(self):
        return {host: {"state": s.state, "stop_reason": s.stop_reason, "rps": s.aimd.rps,
                       "rate_ceiling": s.aimd.ceiling, "rate_limit": s.aimd.limit, "timeout_cap": s.timeout_cap,
                       "timeout_seconds": s.timeout.value, "breaker": s.breaker.state,
                       "open_streak": s.breaker.open_streak, "requests": s.requests,
                       "cooldowns": s.cooldowns, "sprt_llr": round(s.sprt.llr, 3)}
                for host, s in sorted(self._hosts.items())}
