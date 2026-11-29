"""P0: run the v2 Request Engine against ONE target URL and a relative path list
(docs/pipeline_v2_p0_stop_policy.md §3).

Scope: the target URL is requested first (and becomes the SPRT sentinel when it
answers 2xx/3xx), then each candidate path under the target's base directory,
sequentially, through one engine_session. A host stop ends the probe; an open
breaker is waited out when the deadline allows. The summary holds public
measurements only: path, status, outcome, length, timing. No headers, bodies or
credentials.

Deliberately NOT done: soft-404 verification (F-6), so every hit is
`observed_response` / `not_verified`; candidate generation (F-4); journaling (P1).
"""
from collections import Counter

from src.coordinator.runtime import PipelineStopped
from .authorization import engine_session
from .request_engine import EngineParams, HostUnavailable, RequestEngine

_RESULT_CAP = 10_000


def _public(target, result, label):
    engine = result.get("engine", {})
    return {"path": label, "status_code": result.get("status_code"), "outcome": engine.get("outcome"),
            "content_length": result.get("content_length"),
            "response_time": round(result["response_time"], 4) if result.get("response_time") is not None else None,
            "evidence": "observed_response"}


def run_target_probe(target, authorization, paths, config, *, engine_params=None, engine=None):
    engine = engine or RequestEngine(engine_params or EngineParams())
    summary = {"target": target.url, "mode": authorization.kind, "scope_hash": authorization.scope_hash,
               "planned_requests": 1 + len(paths), "verification_status": "not_verified",
               "results": [], "results_truncated": False, "status_counts": {}, "outcome_counts": {},
               "host_stop_reason": None, "stop_reason": None, "not_attempted": 0}
    statuses, outcomes = Counter(), Counter()
    queue = [(target.url, "<target>")] + [(target.candidate_url(path), path) for path in paths]
    with engine_session(config, authorization) as budget:
        index = 0
        try:
            while index < len(queue):
                url, label = queue[index]
                try:
                    result = engine.fetch(url)
                except HostUnavailable as exc:
                    if exc.args[0] == "host_breaker_open":
                        engine.wait_for_breaker(target.host)  # the candidate was not sent; retry it
                        continue
                    summary["host_stop_reason"] = exc.args[0]
                    break
                index += 1
                if result["engine"]["outcome"] == "not_sent":
                    if budget.stop_reason:
                        index -= 1  # refused by the runtime: never attempted
                        break
                    continue
                statuses[str(result.get("status_code"))] += 1
                outcomes[result["engine"]["outcome"]] += 1
                if len(summary["results"]) < _RESULT_CAP:
                    summary["results"].append(_public(target, result, label))
                else:
                    summary["results_truncated"] = True
                if label == "<target>" and result.get("status_code") is not None \
                        and 200 <= result["status_code"] < 400:
                    engine.register_sentinel(target.url, result["status_code"])
                if budget.stop_reason:  # e.g. http_407 after this response was recorded
                    break
                if engine.host_state(target.host) not in (None, "scanning"):
                    summary["host_stop_reason"] = engine.snapshot()[target.host]["stop_reason"] \
                        or engine.host_state(target.host)
                    break
        except PipelineStopped as exc:
            summary["stop_reason"] = exc.args[0]
        summary["stop_reason"] = summary["stop_reason"] or budget.stop_reason
        summary["not_attempted"] = len(queue) - index
        summary["http_dispatches"] = budget.requests
        summary["status_counts"] = dict(sorted(statuses.items()))
        summary["outcome_counts"] = dict(sorted(outcomes.items()))
        summary["host"] = engine.snapshot().get(target.host)
    return summary
