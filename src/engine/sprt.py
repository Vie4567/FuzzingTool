"""P0 / T-10.2: Wald SPRT block detector on sentinel requests (Architecture.md §13, A.6).

H0: sentinel failure rate p0 = 0.01 (noise); H1: p1 = 0.5 (blocked).
alpha = 1e-3, beta = 1e-2 give A = ln((1-beta)/alpha) = 6.898 and
B = ln(beta/(1-alpha)) = -4.604. A failure adds ln(p1/p0) = +3.912, a success
ln((1-p1)/(1-p0)) = -0.683, so two consecutive sentinel failures decide H1.
Reaching B resets the statistic (no evidence of blocking).

Deliberately NOT done: judging candidate responses. A 403 on a fuzz candidate
is a discovery signal; only sentinel outcomes are fed here.
"""
from dataclasses import dataclass
import math

CONTINUE, BLOCKED, CLEAR = "continue", "blocked", "clear"


@dataclass(frozen=True)
class SPRTParams:
    p0: float = 0.01
    p1: float = 0.5
    alpha: float = 1e-3
    beta: float = 1e-2

    def __post_init__(self):
        if not (0 < self.p0 < self.p1 < 1 and 0 < self.alpha < 0.5 and 0 < self.beta < 0.5):
            raise ValueError("Invalid SPRT parameters")


class BlockDetector:
    def __init__(self, params=None):
        p = self.params = params or SPRTParams()
        self.upper = math.log((1 - p.beta) / p.alpha)
        self.lower = math.log(p.beta / (1 - p.alpha))
        self.fail_step = math.log(p.p1 / p.p0)
        self.ok_step = math.log((1 - p.p1) / (1 - p.p0))
        self.llr = 0.0
        self.blocked = False

    def observe(self, failed):
        if self.blocked:
            return BLOCKED
        self.llr += self.fail_step if failed else self.ok_step
        if self.llr >= self.upper:
            self.blocked = True
            return BLOCKED
        if self.llr <= self.lower:
            self.llr = 0.0
            return CLEAR
        return CONTINUE

    def reset(self):
        """After a cooldown or route change the policy restarts the test."""
        self.llr, self.blocked = 0.0, False
