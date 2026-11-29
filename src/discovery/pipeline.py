"""Pipeline v2 orchestration: one target URL -> verified endpoints and parameters
(Architecture.md §2.2, F-7 §10, report §16).

    grounding (F-2) -> PathModel (F-3) -> [advisor context/axes] ->
    round 0: generic batch -> y_base ->
    rounds 1..8: generate (F-4) -> rank + Thompson (F-5) -> fetch + verify (F-6)
                 -> feedback (confirmed paths re-enter the model) -> stop rules
    -> parameter discovery (T-6.2) -> metrics (F-13) -> report + audit journal.

Stop rules (§10): D1 yield not above the generic baseline for `patience` = 2
rounds (Poisson comparison when lambda_base >= 3, else the economic threshold
y_min = (n + c_LLM) / (v_TP/c_req * n)); D2 max_rounds = 8; D3 budget, deadline
or a global stop; D4 no new candidates or > 90% of generated candidates already
tried. A host stop (cooldown exhausted, SPRT block, unreachable) ends the run.

Every target request goes through one RequestEngine inside one engine_session.
The steps, journal reservations, checkpoints, resume (P1), Critic (T-12.3) and
KG prior/writes (F-14) live in session.DiscoverySession; this module is the
deterministic driver (T-12.4) and the report renderer.
Deliberately NOT done: concurrency (one request at a time).
"""
from dataclasses import asdict, dataclass, field

from .grounding import GroundingParams
from .session import DiscoverySession, _collapse


@dataclass(frozen=True)
class DiscoveryParams:
    grounding: GroundingParams = field(default_factory=GroundingParams)
    batch_size_0: int = 50           # [TN] §9 T-6.2
    batch_size: int = 500            # [TN]
    max_rounds: int = 8              # [CS] D2
    patience: int = 2                # [GT] D1 (Poisson, Appendix A.5)
    rho_explore: float = 0.20        # [TN] §8.3
    style_min_share: float = 0.15    # [TN] §7
    seed_per_axis: int = 30          # [GT, budget] §7
    value_ratio: float = 200.0       # [CS] v_TP / c_req
    llm_cost_requests: float = 20.0  # [CS] c_LLM expressed in requests
    dup_stop: float = 0.90           # [CS] D4
    poisson_min: float = 3.0         # [GT] lambda_base below this: economic threshold
    control_reserve: float = 0.15    # [CS] budget kept for controls / repeats / sentinels
    param_max_requests: int = 200    # [CS] T-6.2
    param_endpoints: int = 10        # [CS]
    seclists_dir: str = None


def run_discovery(target, authorization, config, *, output_dir, params=None, advisor=None,
                  engine_params=None, ground_truth=None, rng_seed=0, kg=None, resume=False, tls_ca_file=None,
                  max_concurrency=None):
    """Deterministic driver over DiscoverySession (the LLM path uses src/orchestrator)."""
    params = params or DiscoveryParams()
    session = DiscoverySession(target, authorization, config, output_dir=output_dir, params=params,
                               advisor=advisor, engine_params=engine_params, ground_truth=ground_truth,
                               rng_seed=rng_seed, kg=kg, resume=resume, public_params=_public_params(params),
                               tls_ca_file=tls_ca_file, max_concurrency=max_concurrency)
    opened = session.open()
    if opened.get("status") == "already_finished":
        return session.finish()
    try:
        drive(session)
    except BaseException:
        session.abort()   # journal stays as written: the run can be resumed
        raise
    return session.finish()


def drive(session):
    if session.grounding is None:
        session.ground()
    if session.grounding is None:
        return
    if not session.host_stop_reason:
        session.build_context()
        if session.y_base is None:
            session.baseline_round()
        while not session.stopped():
            plan = session.plan_round()
            if plan.get("stop_reason"):
                break
            session.fuzz_round()
    session.check_crawled()
    session.probe_parameters()


def collapse_by_template(observations, fetched, keep):
    return _collapse(observations, fetched, keep)


def _public_params(params):
    data = asdict(params)
    data.pop("seclists_dir", None)
    return data


def render_markdown(report):
    lines = [f"# Báo cáo discovery v2", "", f"- Target: `{report['target']}` (mode `{report['mode']}`)",
             f"- Lý do dừng: `{report['stop_reason']}`; dừng host: `{report['host_stop_reason']}`",
             f"- Request đã gửi: {report['http_dispatches']} "
             f"(grounding {report['requests']['grounding']}, candidate {report['requests']['candidates']}, "
             f"control {report['requests']['controls']}, lặp xác minh {report['requests']['repeats']}, "
             f"parameter {report['requests']['parameters']}, sentinel/khác {report['requests']['sentinel_and_other']})",
             f"- LLM: {'bật' if report['llm'] else 'tắt (chế độ xác định)'}; KG prior: "
             f"{'bật' if report.get('kg') else 'tắt'}; epoch: {report.get('epoch', 1)}",
             f"- Request bị gián đoạn khi resume (không gửi lại): {len(report.get('interrupted', []))}; "
             f"re-plan của Critic: {len(report.get('replans', []))}", ""]
    lines += ["## Endpoint đã xác minh (S1–S4)", "", "| Path | Status | Content-Type | Tín hiệu | Nguồn | Vòng |",
              "|---|---|---|---|---|---|"]
    for f in sorted(report["endpoints"]["verified"], key=lambda f: f["path"]):
        signals = ",".join(k for k, v in f["signals"].items() if v)
        lines.append(f"| `{f['path']}` | {f['status_code']} | {f['content_type']} | {signals} | {f['origin']} | {f['round']} |")
    lines += ["", "## Endpoint tồn tại nhưng cần quyền (401/403)", ""]
    lines += [f"- `{f['path']}` ({f['status_code']})" for f in sorted(report["endpoints"]["auth_required"],
                                                                      key=lambda f: f["path"])] or ["- (không có)"]
    lines += ["", "## Trang thu được khi crawl (observed_response, chưa xác minh)", ""]
    lines += [f"- `{c['path']}` ({c['status_code']})" for c in report["endpoints"]["crawled"]] or ["- (không có)"]
    lines += ["", "## Parameter đã xác minh", ""]
    lines += [f"- `{p['endpoint']}?{p['name']}=` ({', '.join(k for k, v in p['signals'].items() if v)})"
              for p in report["parameters"]] or ["- (không có)"]
    lines += ["", "## Các vòng", "", "| Vòng | Gửi | Trúng | Yield | Kỳ vọng | Quy tắc |", "|---|---|---|---|---|---|"]
    for r in report["rounds"]:
        lines.append(f"| {r['round']} | {r['sent']} | {r['hits']} | {r['yield']} | {r.get('expected_yield', '')} "
                     f"| {r.get('stop_rule', r.get('kind'))} |")
    if report.get("replans"):
        lines += ["", "## Re-plan (Critic, T-12.3)", ""]
        lines += [f"- vòng {r['round']}: {r['cause']} → `{r['changes']}` ({r['source']})" for r in report["replans"]]
    m = report["metrics"]
    lines += ["", "## Chỉ số (F-13)", "", f"- Hit rate: {m['hit_rate']}; TP/1000 request: {m['tp_per_1000_requests']}; "
              f"AUC_norm: {m['auc_norm']}", f"- Evidence-based: {m['evidence_based']}; freshness: {m['freshness']}; "
              f"uniqueness: {m['uniqueness']}; lỗi chuẩn hóa: {m['normalization_errors']}",
              f"- Coverage (capture–recapture): {m['coverage']}"]
    if "precision" in m:
        lines.append(f"- Ground truth: precision {m['precision']}, recall {m['recall']}, Q {m.get('Q')}")
    lines += ["", f"Journal: `{report['journal']['path']}` ({report['journal']['records']} bản ghi, "
              f"head `{report['journal']['head'][:16]}…`)", ""]
    return "\n".join(lines)
