"""P0 / T-8.3: tool-side network-loss detector (Architecture.md §11).

The network is declared lost only when every canary fails in `rounds`
consecutive rounds spaced `interval` seconds apart (3 x 3 x 5s). The false-alarm
bound rests on independence *between providers* (prod u_i ~ 1e-9), not between
rounds; rounds only filter short tool-side glitches.

Probes are operator-supplied callables returning True when healthy. No canary
endpoint is hard-coded, and canaries are never targets. Without canaries the
monitor reports `unavailable` and the circuit breaker alone handles failures.

Deliberately NOT done: counting canary traffic in the target budget (it is not
target traffic) or resending requests that failed during an outage.
"""
from dataclasses import dataclass
import time

ONLINE, OFFLINE, UNAVAILABLE = "online", "offline", "unavailable"


@dataclass(frozen=True)
class CanaryParams:
    rounds: int = 3
    interval: float = 5.0
    trigger_errors: int = 3
    backoff_start: float = 5.0
    backoff_max: float = 60.0
    min_canaries: int = 3

    def __post_init__(self):
        if not (self.rounds >= 1 and self.interval >= 0 and self.trigger_errors >= 1
                and 0 < self.backoff_start <= self.backoff_max and self.min_canaries >= 1):
            raise ValueError("Invalid canary parameters")


class NetworkMonitor:
    def __init__(self, probes=(), params=None, *, sleep=time.sleep, check_deadline=None):
        self.params = params or CanaryParams()
        self._probes = tuple(probes)
        if any(not callable(probe) for probe in self._probes):
            raise ValueError("Canary probes must be callables")
        self._sleep = sleep
        self._check_deadline = check_deadline or (lambda: None)
        self.outages = 0

    @property
    def available(self):
        return len(self._probes) >= self.params.min_canaries

    def _any_healthy(self):
        for probe in self._probes:
            try:
                if probe() is True:
                    return True
            except Exception:
                continue
        return False

    def check(self):
        if not self.available:
            return UNAVAILABLE
        for round_index in range(self.params.rounds):
            self._check_deadline()
            if self._any_healthy():
                return ONLINE
            if round_index + 1 < self.params.rounds:
                self._sleep(self.params.interval)
        return OFFLINE

    def wait_until_online(self, on_event=None):
        """Global pause with backoff 5 -> 10 -> ... -> 60s; the deadline still applies."""
        self.outages += 1
        delay = self.params.backoff_start
        while True:
            self._check_deadline()
            self._sleep(delay)
            if self._any_healthy():
                if on_event:
                    on_event("network_restored", {})
                return
            delay = min(self.params.backoff_max, delay * 2)
