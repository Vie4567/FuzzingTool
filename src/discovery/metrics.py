"""F-13 (Architecture.md §16): wordlist / session metrics.

Computed from the session's own records: hit rate H = TP/|W|, efficiency
eta = TP per 1000 requests, AUC_norm of the cumulative-TP curve, uniqueness,
normalization errors, evidence-based / context-aware / freshness shares, and a
coverage estimate by capture-recapture between the context sources and the
generic prior (Chapman; Chao2 with m = 2 as the heterogeneity-robust bound).
With `ground_truth` (lab runs, §17) precision and recall are exact.

Deliberately NOT done: manual-sample precision on real targets (§16.3) and Q,
which needs a precision estimate; Q is reported only with ground truth.
"""

CONTEXT_ORIGINS = {"grounding", "combiner", "llm_axis", "feedback"}
GENERIC_ORIGINS = {"seclists", "tech_list", "sensitive"}


def chapman(n1, n2, m):
    if n1 == 0 or n2 == 0:
        return None
    return (n1 + 1) * (n2 + 1) / (m + 1) - 1


def chao2(observed, q1, q2, sources=2):
    if q2 == 0:
        return None
    return observed + (sources - 1) / sources * q1 * q1 / (2 * q2)


def auc_norm(curve, total_requests):
    """curve: list of (request_index, cumulative_tp). Area under TP(r) / (R * TP_final)."""
    if not curve or total_requests <= 0 or curve[-1][1] == 0:
        return 0.0
    area, last_r, last_tp = 0.0, 0, 0
    for r, tp in curve:
        area += last_tp * (r - last_r)
        last_r, last_tp = r, tp
    area += last_tp * (total_requests - last_r)
    return area / (total_requests * curve[-1][1])


def compute(sent, findings, *, total_requests, curve, grounded_words, context_words, ground_truth=None,
            extra_discovered=()):
    """sent: list of Candidate actually requested; findings: path -> verdict dict."""
    paths = [c.path for c in sent]
    tp = {p for p, f in findings.items() if f["verdict"] in ("verified", "auth_required")}
    words_of = {c.path: set(c.words) for c in sent}
    result = {
        "candidates_sent": len(sent), "true_positive_claims": len(tp), "requests": total_requests,
        "hit_rate": round(len(tp) / len(sent), 4) if sent else 0.0,
        "tp_per_1000_requests": round(1000 * len(tp) / total_requests, 2) if total_requests else 0.0,
        "auc_norm": round(auc_norm(curve, total_requests), 4),
        "uniqueness": round(len(set(paths)) / len(paths), 4) if paths else 1.0,
        "normalization_errors": sum(1 for p in paths if "//" in p or " " in p or not p.startswith("/")),
        "evidence_based": round(sum(1 for c in sent if c.origin == "grounding" or words_of[c.path] & grounded_words)
                                / len(sent), 4) if sent else 0.0,
        "context_awareness": round(sum(1 for p in tp if words_of.get(p, set()) & context_words) / len(tp), 4)
        if tp else 0.0,
        "freshness": round(sum(1 for c in sent if c.origin in CONTEXT_ORIGINS) / len(sent), 4) if sent else 0.0,
    }
    # Capture-recapture over generators: a TP is "captured" by the context branch
    # and/or the generic prior when that generator produced the path (§16.2).
    sources_of = {c.path: set(c.sources or {c.origin}) for c in sent}
    by_context = {p for p in tp if sources_of.get(p, set()) & CONTEXT_ORIGINS}
    by_generic = {p for p in tp if sources_of.get(p, set()) & GENERIC_ORIGINS}
    both = by_context & by_generic
    union = by_context | by_generic
    result["coverage"] = {
        "sources": {"context": len(by_context), "generic": len(by_generic), "overlap": len(both)},
        "chapman_N": chapman(len(by_context), len(by_generic), len(both)),
        "chao2_N": chao2(len(union), len(union) - len(both), len(both)),
        "note": "estimates the number of discoverable endpoints; unreliable when overlap is small (< 3)",
    }
    if ground_truth is not None:
        truth = set(ground_truth)
        claimed = tp | set(extra_discovered)   # verified + auth_required + crawled pages that beat their controls
        true_hits = claimed & truth
        result["false_positives"] = sorted(claimed - truth)[:50]
        result["precision"] = round(len(true_hits) / len(claimed), 4) if claimed else None
        result["recall"] = round(len(true_hits) / len(truth), 4) if truth else None
        if result["precision"] is not None and result["recall"]:
            p, c, beta2 = result["precision"], result["recall"], 0.25
            f05 = (1 + beta2) * p * c / (beta2 * p + c) if (beta2 * p + c) else 0.0
            result["Q"] = round(0.6 * f05 + 0.4 * result["auc_norm"], 4)
    return result
