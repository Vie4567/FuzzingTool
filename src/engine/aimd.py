"""P0 / T-8.1: per-host AIMD rate controller (Architecture.md §11).

Additive increase (+step per clean window), multiplicative decrease (x factor)
on overload (429/503), on a window error rate above `error_threshold`, or when
the window p50 latency exceeds `latency_factor` x the first-window baseline.
At most one decrease per window. Concurrency follows Little's law.

Deliberately NOT done: sleeping or dispatching. The engine asks `next_wait`
and still goes through RuntimeBudget, whose rate limit stays the hard ceiling.
"""
from dataclasses import dataclass
import math
import statistics

RETUNE_FLOOR = 0.1   # khớp sàn `rate` của run.tune (src/sentinel/tools.py TUNE_RANGES)


@dataclass(frozen=True)
class AIMDParams:
    start_rps: float = 10.0
    step: float = 2.0
    window: int = 100
    factor: float = 0.5
    max_rps: float = 50.0
    min_rps: float = 1.0
    error_threshold: float = 0.15      # half of the breaker's 30% (§11)
    latency_factor: float = 2.0
    max_concurrency: int = 32

    def __post_init__(self):
        if not (0 < self.min_rps <= self.start_rps <= self.max_rps and self.step > 0
                and 0 < self.factor < 1 and self.window >= 1 and 0 < self.error_threshold < 1
                and self.latency_factor > 1 and self.max_concurrency >= 1):
            raise ValueError("Invalid AIMD parameters")


class AIMDController:
    def __init__(self, params=None, *, ceiling=None):
        self.params = params or AIMDParams()
        top = self.params.max_rps if ceiling is None else min(self.params.max_rps, float(ceiling))
        if top < self.params.min_rps:
            raise ValueError("Rate ceiling is below min_rps")
        self.limit = self.ceiling = top   # limit: trần cứng lúc khởi tạo; ceiling: trần đang dùng
        self.rps = min(self.params.start_rps, top)
        self.baseline_latency = None
        self._reset_window()
        self.next_start = None
        self.increases = self.decreases = 0
        self._decreases_at_retune = 0

    def _reset_window(self):
        self._count = self._errors = 0
        self._latencies = []
        self._decreased_in_window = False

    def _floor(self):
        """Sàn khi lùi: min_rps, trừ khi retune đã hạ trần thấp hơn (không bao giờ đẩy rps lên)."""
        return min(self.params.min_rps, self.ceiling)

    def _decrease(self):
        if not self._decreased_in_window:
            self.rps = max(self._floor(), self.rps * self.params.factor)
            self._decreased_in_window = True
            self.decreases += 1

    def next_wait(self, now):
        """Seconds until this host's next slot (does not reserve it)."""
        return 0.0 if self.next_start is None else max(0.0, self.next_start - now)

    def commit(self, dispatched_at):
        """Anchor the next slot on the actual dispatch time, never on the planned
        slot, so a late wake-up cannot shorten the following gap."""
        self.next_start = dispatched_at + 1.0 / self.rps

    def record(self, *, overloaded=False, error=False, latency=None):
        if overloaded:
            self._decrease()
        self._count += 1
        self._errors += bool(error or overloaded)
        if latency is not None:
            self._latencies.append(float(latency))
        if self._count < self.params.window:
            return
        p50 = statistics.median(self._latencies) if self._latencies else None
        if self.baseline_latency is None and p50 is not None:
            self.baseline_latency = p50
        slow = (p50 is not None and self.baseline_latency
                and p50 > self.params.latency_factor * self.baseline_latency)
        if self._errors / self._count > self.params.error_threshold or slow:
            self._decrease()
        elif not self._decreased_in_window:
            self.rps = min(self.ceiling, self.rps + self.params.step)
            self.increases += 1
        self._reset_window()

    def retune(self, rps):
        """Đặt trần đang dùng trong [RETUNE_FLOOR, limit]; không bao giờ vượt `limit` lúc khởi tạo.
        Được phép xuống dưới min_rps: đi chậm hơn luôn an toàn hơn cho target.

        Hạ trần thì hạ rps ngay. Nâng trần chỉ kéo rps lên ngay khi chưa có lần giảm nào kể từ
        lần retune trước; có backoff (target từng báo quá tải) thì để AIMD tự leo lại."""
        self.ceiling = max(RETUNE_FLOOR, min(self.limit, float(rps)))
        if self.decreases == self._decreases_at_retune:
            self.rps = self.ceiling
        else:
            self.rps = min(self.rps, self.ceiling)
        self._decreases_at_retune = self.decreases
        return self.ceiling

    def halve_after_recovery(self):
        """Breaker half-open success resumes at rps/2 (§11 T-8.4)."""
        self.rps = max(self._floor(), self.rps / 2)

    def concurrency(self, rtt_p50):
        """Little's law L = lambda * W, bounded to [1, max_concurrency]."""
        if rtt_p50 is None or rtt_p50 <= 0:
            return 1
        return max(1, min(self.params.max_concurrency, math.ceil(self.rps * rtt_p50)))
