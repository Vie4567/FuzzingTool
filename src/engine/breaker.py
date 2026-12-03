"""P0 / T-8.4: per-host circuit breaker (Architecture.md §11, Appendix A.2).

Opens on `consecutive` failures in a row or on >= `window_failures` failures
within the last `window` outcomes (5 in a row, or 15/50 = 30%). Half-open after
an exponential backoff 30s * 2^k with +/-20% jitter, capped at 300s; one probe
success closes it. After `max_opens` opens without a clean recovery the host
becomes UNREACHABLE (terminal, operator is notified).

Deliberately NOT done: deciding what counts as a failure (the engine passes
transport errors and 5xx except 501) or counting errors during a network outage.
"""
from collections import deque
from dataclasses import dataclass
import random

CLOSED, OPEN, HALF_OPEN, UNREACHABLE = "closed", "open", "half_open", "unreachable"


@dataclass(frozen=True)
class BreakerParams:
    consecutive: int = 5
    window: int = 50
    window_failures: int = 15
    base_backoff: float = 30.0
    max_backoff: float = 300.0
    jitter: float = 0.20
    max_opens: int = 5
    recovery_successes: int = 50   # clean outcomes after closing that reset the open streak

    def __post_init__(self):
        if not (1 <= self.consecutive <= self.window and 1 <= self.window_failures <= self.window
                and 0 < self.base_backoff <= self.max_backoff and 0 <= self.jitter < 1
                and self.max_opens >= 1 and self.recovery_successes >= 1):
            raise ValueError("Invalid breaker parameters")


class CircuitBreaker:
    def __init__(self, params=None, *, rng=None):
        self.params = params or BreakerParams()
        self._rng = rng or random.Random()
        self.state = CLOSED
        self.open_streak = 0
        self.opens = 0
        self.reopen_at = None
        self._window = deque(maxlen=self.params.window)
        self._consecutive = 0
        self._clean_since_close = 0
        self._probe_in_flight = False

    def _open(self, now):
        self.open_streak += 1
        self.opens += 1
        if self.open_streak >= self.params.max_opens:
            self.state = UNREACHABLE
            self.reopen_at = None
            return
        backoff = min(self.params.max_backoff, self.params.base_backoff * 2 ** (self.open_streak - 1))
        backoff *= 1 + self._rng.uniform(-self.params.jitter, self.params.jitter)
        self.state, self.reopen_at = OPEN, now + backoff
        self._window.clear()
        self._consecutive = 0

    def allow(self, now):
        """True if one request may be sent now (half-open admits a single probe)."""
        if self.state == OPEN and now >= self.reopen_at:
            self.state = HALF_OPEN
            self._probe_in_flight = False
        if self.state == CLOSED:
            return True
        if self.state == HALF_OPEN and not self._probe_in_flight:
            self._probe_in_flight = True
            return True
        return False

    def cancel_probe(self):
        """A half-open probe produced no measurement (not sent, stopped, tool outage)."""
        if self.state == HALF_OPEN:
            self._probe_in_flight = False

    def dismiss(self):
        """Undo the opening just made: the caller proved the host itself is healthy."""
        if self.state == OPEN:
            self.state, self.reopen_at = CLOSED, None
            self.open_streak -= 1
            self.opens -= 1
            self._window.clear()
            self._consecutive = 0

    def record(self, failed, now):
        """Returns 'closed_after_probe' when a half-open probe succeeded, else None."""
        if self.state == UNREACHABLE:
            return None
        if self.state == HALF_OPEN:
            self._probe_in_flight = False
            if failed:
                self._open(now)
                return None
            self.state = CLOSED
            self._clean_since_close = 0
            return "closed_after_probe"
        if self.state == OPEN:
            return None  # late result of a request sent before opening
        self._window.append(bool(failed))
        self._consecutive = self._consecutive + 1 if failed else 0
        if failed:
            self._clean_since_close = 0
        else:
            self._clean_since_close += 1
            if self._clean_since_close >= self.params.recovery_successes:
                self.open_streak = 0
        if (self._consecutive >= self.params.consecutive
                or sum(self._window) >= self.params.window_failures):
            self._open(now)
        return None
