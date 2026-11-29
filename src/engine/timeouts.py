"""P0 / T-8.2: adaptive request timeout from a Wilks bound (Architecture.md §11, A.7).

The maximum of n = 59 independent latencies exceeds the true p95 with
probability 1 - 0.95^59 = 0.9515. The timeout is max(floor, factor * that max),
recomputed every `recompute_every` samples over the most recent 59.

urllib applies one timeout to connect and to each socket read, so the design's
separate connect/read timeouts collapse into this single value; it is still
capped by `cap_http_timeout` (operator limit and remaining pipeline time).

Deliberately NOT done: sending requests or measuring connect time separately.
"""
from collections import deque
from dataclasses import dataclass
import math

WILKS_N = math.ceil(math.log(0.05) / math.log(0.95))  # 59


@dataclass(frozen=True)
class TimeoutParams:
    initial: float = 30.0
    floor: float = 10.0
    factor: float = 3.0
    samples: int = WILKS_N
    recompute_every: int = 500

    def __post_init__(self):
        if not (0 < self.floor <= self.initial and self.factor >= 1 and self.samples >= 1
                and self.recompute_every >= 1):
            raise ValueError("Invalid timeout parameters")


class AdaptiveTimeout:
    def __init__(self, params=None):
        self.params = params or TimeoutParams()
        self._recent = deque(maxlen=self.params.samples)
        self._count = 0
        self.value = self.params.initial

    def observe(self, latency):
        if latency is None or latency < 0:
            return
        self._recent.append(float(latency))
        self._count += 1
        if self._count == self.params.samples or (
                self._count > self.params.samples
                and (self._count - self.params.samples) % self.params.recompute_every == 0):
            self.value = max(self.params.floor, self.params.factor * max(self._recent))

    @property
    def calibrated(self):
        return self._count >= self.params.samples
