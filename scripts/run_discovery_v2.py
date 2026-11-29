"""Pipeline v2 discovery: one target URL in, verified endpoints + parameters out.

  python scripts/run_discovery_v2.py --target http://127.0.0.1:8080/
  python scripts/run_discovery_v2.py --target http://127.0.0.1:8080/ --llm          # opt-in LLM advisor
  python scripts/run_discovery_v2.py --target http://127.0.0.1:8080/ --orchestrator llm   # LLM plans via MCP
  python scripts/run_discovery_v2.py --target http://127.0.0.1:8080/ --resume <output-dir>  # after a crash
  python scripts/run_discovery_v2.py --target https://app.example.com/ --check
  python scripts/run_discovery_v2.py --target https://app.example.com/ --production --scope scope.json --check
  python scripts/run_discovery_v2.py --target https://app.example.com/ --production --scope scope.json

Loopback IP literal targets run in lab mode. Any other host runs in direct mode
by default (only run it against targets you are permitted to test; the session is
locked to that host and port, and DNS is resolved once and pinned).
With --production (docs/pipeline_v2_p9_production.md) it additionally needs a scope
file with authorization_ref, operator_attestation and a time_window containing
now; the host must be allowed and its port listed before DNS is resolved; every
resolved address must be public; one address is pinned for the whole session.
--max-requests / --duration / --rate may not exceed the scope file's budget and
rate_ceiling. --check validates (including the DNS pin) and sends no HTTP.
--llm sends public observations (title, paths, technologies) to the configured
OpenAI-compatible provider; never headers, bodies or credentials.
--orchestrator llm lets the model choose the steps through the MCP tool server
and the Action Executor guardrails (G0-G5); it falls back to the deterministic
driver when the model fails. --resume continues a killed run from its journal:
same target and limits, nothing that was reserved is ever re-sent.
--kg keeps cross-run fragment statistics (no host or path) as a ranking prior.
Outputs: <output-dir>/report.json, report.md, journal.jsonl (hash-chained),
checkpoints/.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

EXIT_INPUT, EXIT_GATE = 2, 3


def parser():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("--target", required=True, help="Target URL; its path is the base directory")
    cli.add_argument("--production", action="store_true", help="Enforce a scope file on a non-loopback target (optional)")
    cli.add_argument("--scope", help="Scope file (.json/.yaml), required with --production")
    cli.add_argument("--max-requests", type=int, default=2000, help="Global HTTP budget")
    cli.add_argument("--rate", type=float, default=10, help="Global requests/second ceiling (<= 50)")
    cli.add_argument("--timeout", type=float, default=10, help="Per-request timeout cap (s)")
    cli.add_argument("--duration", type=float, default=1800, help="Pipeline deadline (s)")
    cli.add_argument("--max-rounds", type=int, default=8)
    cli.add_argument("--output-dir", help="New directory for report/journal (default under output_samples/)")
    cli.add_argument("--seclists-dir", help="Local SecLists checkout used as the generic prior")
    cli.add_argument("--ground-truth", help="Lab only: file with one true path per line (precision/recall)")
    cli.add_argument("--llm", action="store_true", help="Enable the LLM advisor (opt-in)")
    cli.add_argument("--orchestrator", choices=("deterministic", "llm"), default="deterministic",
                     help="Who chooses the steps: the fixed driver or the LLM through MCP + guardrails")
    cli.add_argument("--resume", metavar="DIR", help="Resume the session in DIR (same target and limits)")
    cli.add_argument("--kg", nargs="?", const=str(ROOT / "knowledge_store" / "kg_v2.json"), metavar="PATH",
                     help="Use and update the knowledge graph (file backend: default knowledge_store/kg_v2.json)")
    cli.add_argument("--kg-backend", choices=("file", "neo4j"), default="file",
                     help="neo4j: NEO4J_URI / NEO4J_USER / NEO4J_PASSWORD from the environment or .env")
    cli.add_argument("--check", action="store_true", help="Validate locally only; send no request")
    cli.add_argument("--ca-file", help="Extra trusted CA bundle (private CA of a staging target); TLS stays verified")
    cli.add_argument("--max-concurrency", type=int, help="Cap on parallel candidate requests (default: Little's law, <= 32)")
    return cli


def build_llm(timeout):
    if os.getenv("PYTHON_DOTENV_DISABLED") != "1":
        from dotenv import load_dotenv
        load_dotenv(ROOT / ".env")
    from langchain_openai import ChatOpenAI
    model = os.getenv("LLM_MODEL", "DeepSeek-V4.1-Flash")
    api_key = os.getenv("DEEPSEEK_API_KEY") or os.getenv("OPENAI_API_KEY")
    base_url = os.getenv("DEEPSEEK_BASE_URL") or os.getenv("OPENAI_API_BASE")
    if not api_key:
        raise ValueError("--llm needs DEEPSEEK_API_KEY or OPENAI_API_KEY in the environment/.env")
    if not base_url and (os.getenv("DEEPSEEK_API_KEY") or "deepseek" in model.lower()):
        base_url = "https://api.deepseek.com"
    kwargs = {"model": model, "temperature": 0.1, "max_retries": 0, "timeout": timeout, "max_tokens": 2048,
              "api_key": api_key}
    if base_url:
        kwargs["base_url"] = base_url
    return ChatOpenAI(**kwargs)


def main(argv=None):
    args = parser().parse_args(argv)
    from src.coordinator.validation import InputValidationError
    from src.engine.authorization import ProductionGateClosed
    from src.engine.scope_file import load_scope_file
    from src.engine.target import authorize_target, parse_target_url, read_paths
    from src.discovery.pipeline import DiscoveryParams, run_discovery

    try:
        if not 1 <= args.max_requests <= 1_000_000 or not 0 < args.rate <= 50 \
                or not 0 < args.timeout <= 120 or not 0 < args.duration <= 86_400 or not 1 <= args.max_rounds <= 8:
            raise InputValidationError("Limits out of range (max-requests, rate<=50, timeout<=120, duration, "
                                       "max-rounds<=8)")
        target = parse_target_url(args.target)
        scope = load_scope_file(args.scope) if args.scope else None
        truth = read_paths(Path(args.ground_truth).read_text(encoding="utf-8")) if args.ground_truth else None
        if truth is not None and not target.loopback:
            raise InputValidationError("--ground-truth is for loopback lab runs only")
        if args.resume:
            if args.output_dir:
                raise InputValidationError("--resume and --output-dir are exclusive")
            output_dir = Path(args.resume)
            if not (output_dir / "journal.jsonl").is_file():
                raise InputValidationError("--resume needs a session directory with journal.jsonl")
        else:
            output_dir = Path(args.output_dir) if args.output_dir else ROOT / "output_samples" / "discovery_v2" / (
                datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "_" + uuid4().hex[:8])
            if output_dir.exists():
                raise InputValidationError("--output-dir already exists; refusing to overwrite")
        if args.max_concurrency is not None and not 1 <= args.max_concurrency <= 32:
            raise InputValidationError("--max-concurrency must be in 1..32")
        if args.ca_file and not Path(args.ca_file).is_file():
            raise InputValidationError("--ca-file does not exist")
        if args.production and scope is not None:
            budget = scope.budget or {}
            if args.max_requests > budget.get("max_requests", args.max_requests):
                raise InputValidationError(f"--max-requests exceeds the scope budget ({budget['max_requests']})")
            if args.duration > budget.get("max_duration_seconds", args.duration):
                raise InputValidationError("--duration exceeds the scope budget "
                                           f"({budget['max_duration_seconds']} s)")
            if args.rate > scope.rate_ceiling:
                raise InputValidationError(f"--rate exceeds the scope rate_ceiling ({scope.rate_ceiling})")
        authorization = authorize_target(target, production=args.production, scope=scope)
    except ProductionGateClosed as exc:
        print(f"Refused: {exc.args[0]} (no request was made)", file=sys.stderr)
        return EXIT_GATE
    except (InputValidationError, ValueError, OSError) as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return EXIT_INPUT

    config = {"http_max_requests": args.max_requests, "http_rate_limit": args.rate,
              "http_timeout_seconds": args.timeout, "pipeline_timeout_seconds": args.duration}
    gate = None
    if authorization.kind == "production":
        window = authorization.scope.time_window
        gate = {"authorization_ref": authorization.scope.authorization_ref, "host": target.host,
                "pinned_ip": authorization.pins()[target.host], "ports": sorted(authorization.journal_record()["ports"]),
                "time_window": [window[0].isoformat(), window[1].isoformat()],
                "rate_ceiling": authorization.rate_ceiling, "scope_hash": authorization.scope_hash}
        print("Production authorization issued: " + json.dumps(gate), file=sys.stderr)
    elif authorization.kind == "direct":
        print("Direct mode (no scope file): permission to test this target is your responsibility. "
              + json.dumps({"host": target.host, "pinned_ip": authorization.pins()[target.host], "port": target.port}),
              file=sys.stderr)
    if args.check:
        print(json.dumps({"check": "ok", "target": target.url, "mode": authorization.kind, "limits": config,
                          "gate": gate, "llm": args.llm, "output_dir": str(output_dir), "requests_sent": 0},
                         indent=2))
        return 0
    advisor = llm = None
    if args.llm or args.orchestrator == "llm":
        try:
            llm = build_llm(min(60.0, args.timeout * 6))
        except (ValueError, ImportError) as exc:
            print(f"Input error: {exc}", file=sys.stderr)
            return EXIT_INPUT
    if args.llm:
        from src.discovery.advisor import LLMAdvisor
        advisor = LLMAdvisor(llm)
    kg = None
    if args.kg or args.kg_backend == "neo4j":
        from src.discovery.kg import open_knowledge_graph
        if args.kg_backend == "neo4j" and os.getenv("PYTHON_DOTENV_DISABLED") != "1":
            from dotenv import load_dotenv
            load_dotenv(ROOT / ".env")
        try:
            kg = open_knowledge_graph(args.kg_backend, path=args.kg or str(ROOT / "knowledge_store" / "kg_v2.json"))
        except ValueError as exc:
            print(f"Input error: {exc}", file=sys.stderr)
            return EXIT_INPUT
    from src.discovery.journal import JournalCorrupt
    from src.discovery.session import SessionRefused
    params = DiscoveryParams(max_rounds=args.max_rounds, seclists_dir=args.seclists_dir)
    truth = [p if p.startswith("/") else "/" + p for p in truth] if truth else None
    try:
        if args.orchestrator == "llm":
            from src.discovery.pipeline import _public_params
            from src.discovery.session import DiscoverySession
            from src.orchestrator.planner import LLMOrchestrator
            session = DiscoverySession(target, authorization, config, output_dir=output_dir, params=params,
                                       advisor=advisor, ground_truth=truth, kg=kg, resume=bool(args.resume),
                                       public_params=_public_params(params), tls_ca_file=args.ca_file,
                                       max_concurrency=args.max_concurrency)
            opened = session.open()
            if opened.get("status") != "already_finished":
                try:
                    LLMOrchestrator(session, llm).run()
                except BaseException:
                    session.abort()
                    raise
            report = session.finish()
        else:
            report = run_discovery(target, authorization, config, output_dir=output_dir, params=params,
                                   advisor=advisor, ground_truth=truth, kg=kg, resume=bool(args.resume),
                                   tls_ca_file=args.ca_file, max_concurrency=args.max_concurrency)
    except (SessionRefused, JournalCorrupt) as exc:
        print(f"Refused: {exc.args[0]}", file=sys.stderr)
        return EXIT_GATE
    finally_close = getattr(kg, "close", None)
    if finally_close:
        finally_close()
    if report.get("status") == "already_finished" or "endpoints" not in report:
        print(json.dumps({"status": "already_finished", "output_dir": str(output_dir), "requests_sent": 0}))
        return 0
    summary = {"output_dir": str(output_dir), "stop_reason": report["stop_reason"], "epoch": report.get("epoch"),
               "hint": report.get("hint"), "concurrency_max": report.get("concurrency_max"),
               "host_stop_reason": report["host_stop_reason"], "http_dispatches": report["http_dispatches"],
               "verified_endpoints": [f["path"] for f in report["endpoints"]["verified"]],
               "auth_required": [f["path"] for f in report["endpoints"]["auth_required"]],
               "parameters": [f"{p['endpoint']}?{p['name']}" for p in report["parameters"]],
               "metrics": {k: report["metrics"][k] for k in ("hit_rate", "tp_per_1000_requests", "auc_norm")
                           if k in report["metrics"]}}
    for key in ("precision", "recall", "Q"):
        if key in report["metrics"]:
            summary["metrics"][key] = report["metrics"][key]
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
