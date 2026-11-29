"""T-12.3 (Architecture.md §15): Critic, comparing a round's expectation with its outcome.

Re-plan is required when at least one condition holds:
  C1 yield: y_real < 0.5 * y_expected, judged only when the expectation is worth
     testing (expected hits >= 3, the same Poisson floor as D1); y_expected is the
     sum over the batch of the Beta posterior mean of each candidate's group,
     taken BEFORE the round (so it is a forecast, not a fit);
  C2 false positives: > 30% of the responses that passed S1 (not a fallback)
     were not confirmed (inconclusive / unstable), judged when >= 10 passed S1;
     cause "baseline wrong" (SPA, per-directory routing);
  C3 blocked: the SPRT / cooldown host stop (handled by the engine: the run stops);
  C4 loop: D4 (handled by the loop).
A re-plan names a cause and concrete changes. Only the changes below exist,
each bounded, so neither a deterministic nor an LLM re-plan can do anything else:
  recalibrate: [directories]                 -> those directories get own controls
  rho_explore: value in [0.05, 0.5]
  style_min_share: value in {0.05, 0.15, 0.3}
`validate_replan` rejects a re-plan without a cause or without a change
(`replan_rejected_no_change`) and any change outside these bounds.

Deliberately NOT done: tuning the 0.5 / 30% thresholds (§17 grid {0.3,0.5,0.7}).
"""
from .verifier import parent_dir as _parent

YIELD_RATIO = 0.5       # [TN] grid {0.3, 0.5, 0.7}
FP_SHARE = 0.30          # [TN]
MIN_EXPECTED_HITS = 3.0  # [GT] same floor as D1 (Poisson)
MIN_S1 = 10              # [CS]
RHO_BOUNDS = (0.05, 0.5)
STYLE_GRID = (0.05, 0.15, 0.3)
UNCONFIRMED = ("inconclusive", "unstable")


def expected_yield(batch, group_stats, prior=(1.0, 9.0)):
    """Mean forecast over the batch: Beta posterior mean of each candidate's group."""
    if not batch:
        return 0.0
    alpha, beta = prior
    total = 0.0
    for candidate in batch:
        hits, trials = group_stats.get(candidate.group, (0, 0))
        total += (alpha + hits) / (alpha + beta + trials)
    return total / len(batch)


def review(*, sent, hits, y_expected, verdicts, rho, style_min_share):
    """Deterministic Critic. `verdicts`: the round's verdict dicts. Returns a re-plan or None."""
    conditions, changes, causes = [], {}, []
    y_real = hits / sent if sent else 0.0
    if sent and y_expected * sent >= MIN_EXPECTED_HITS and y_real < YIELD_RATIO * y_expected:
        conditions.append({"id": "C1_low_yield", "y_real": round(y_real, 4), "y_expected": round(y_expected, 4)})
        causes.append("candidate distribution does not match the target (convention or groups)")
        changes["rho_explore"] = min(RHO_BOUNDS[1], round(rho + 0.2, 2))
        lower = [s for s in STYLE_GRID if s < style_min_share]
        if lower:
            changes["style_min_share"] = lower[-1]
    passed_s1 = [v for v in verdicts if v.get("signals", {}).get("S1")]
    unconfirmed = [v for v in passed_s1 if v.get("verdict") in UNCONFIRMED]
    if len(passed_s1) >= MIN_S1 and len(unconfirmed) > FP_SHARE * len(passed_s1):
        directories = sorted({v["baseline"]["directory"] for v in unconfirmed} |
                             {_parent(v["path"]) for v in unconfirmed})
        conditions.append({"id": "C2_false_positive_share", "passed_s1": len(passed_s1),
                           "unconfirmed": len(unconfirmed)})
        causes.append("baseline does not describe these directories (SPA or per-directory routing)")
        changes["recalibrate"] = directories[:20]
    if not conditions:
        return None
    return {"conditions": conditions, "cause": "; ".join(causes), "changes": changes, "source": "critic"}


def validate_replan(replan, known_directories):
    """Code-side check of any re-plan (deterministic or LLM). Returns (ok, code, clean)."""
    if not isinstance(replan, dict) or not isinstance(replan.get("cause"), str) or not replan["cause"].strip():
        return False, "replan_rejected_no_cause", None
    changes = replan.get("changes")
    if not isinstance(changes, dict) or not changes:
        return False, "replan_rejected_no_change", None
    clean = {}
    for key, value in changes.items():
        if key == "rho_explore":
            if not isinstance(value, (int, float)) or not RHO_BOUNDS[0] <= value <= RHO_BOUNDS[1]:
                return False, "replan_rejected_bounds", None
            clean[key] = float(value)
        elif key == "style_min_share":
            if value not in STYLE_GRID:
                return False, "replan_rejected_bounds", None
            clean[key] = float(value)
        elif key == "recalibrate":
            if not isinstance(value, list) or not value or any(d not in known_directories for d in value):
                return False, "replan_rejected_unknown_directory", None
            clean[key] = sorted(set(value))[:20]
        else:
            return False, "replan_rejected_unknown_change", None
    return True, None, {"cause": replan["cause"][:300], "changes": clean,
                        "source": replan.get("source", "llm")}
