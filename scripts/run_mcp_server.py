"""MCP tool server (stdio) over one pipeline-v2 discovery session (Architecture.md T-12.1).

  python scripts/run_mcp_server.py --target http://127.0.0.1:8080/ [--max-requests 2000] [--rate 10]

An MCP client (an LLM host) gets the discovery tools: scope.status, crawl.run,
context.infer, fuzz.baseline, wordlist.plan, fuzz.endpoints, critic.replan,
verify.crawled, fuzz.params, eval.wordlist, journal.status. Every call is a plan
checked by the Action Executor guardrails G0-G5 before anything is sent.
The target, the authorization and the limits are fixed here, by the operator,
and cannot be changed by any tool. A scope file is optional: --production with
--scope enforces it (docs/pipeline_v2_p9_production.md); the same issuance rules
as run_discovery_v2.py apply.
When the client disconnects the session is finished:
report.json, report.md and journal.jsonl are written to --output-dir.
"""
import argparse
from datetime import datetime, timezone
from pathlib import Path
import sys
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("--target", required=True)
    cli.add_argument("--max-requests", type=int, default=2000)
    cli.add_argument("--rate", type=float, default=10)
    cli.add_argument("--timeout", type=float, default=10)
    cli.add_argument("--duration", type=float, default=1800)
    cli.add_argument("--output-dir")
    cli.add_argument("--production", action="store_true")
    cli.add_argument("--scope")
    cli.add_argument("--ca-file")
    cli.add_argument("--max-concurrency", type=int)
    args = cli.parse_args(argv)
    from src.coordinator.validation import InputValidationError
    from src.engine.authorization import ProductionGateClosed
    from src.engine.scope_file import load_scope_file
    from src.engine.target import authorize_target, parse_target_url
    from src.discovery.pipeline import DiscoveryParams, _public_params
    from src.discovery.session import DiscoverySession
    from src.orchestrator.executor import ActionExecutor
    from src.orchestrator.mcp_server import build_server
    try:
        if not 1 <= args.max_requests <= 1_000_000 or not 0 < args.rate <= 50 or not 0 < args.timeout <= 120 \
                or not 0 < args.duration <= 86_400:
            raise InputValidationError("Limits out of range")
        target = parse_target_url(args.target)
        scope = load_scope_file(args.scope) if args.scope else None
        if scope is not None:
            budget = scope.budget or {}
            if (args.max_requests > budget.get("max_requests", args.max_requests) or args.rate > scope.rate_ceiling
                    or args.duration > budget.get("max_duration_seconds", args.duration)):
                raise InputValidationError("Limits exceed the scope file budget or rate_ceiling")
        if args.max_concurrency is not None and not 1 <= args.max_concurrency <= 32:
            raise InputValidationError("--max-concurrency must be in 1..32")
        authorization = authorize_target(target, production=args.production, scope=scope)
    except ProductionGateClosed as exc:
        print(f"Refused: {exc.args[0]}", file=sys.stderr)
        return 3
    except (InputValidationError, ValueError, OSError) as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 2
    output_dir = Path(args.output_dir) if args.output_dir else ROOT / "output_samples" / "discovery_v2" / (
        "mcp_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "_" + uuid4().hex[:8])
    config = {"http_max_requests": args.max_requests, "http_rate_limit": args.rate,
              "http_timeout_seconds": args.timeout, "pipeline_timeout_seconds": args.duration}
    params = DiscoveryParams()
    session = DiscoverySession(target, authorization, config, output_dir=output_dir, params=params,
                               public_params=_public_params(params), tls_ca_file=args.ca_file,
                               max_concurrency=args.max_concurrency)
    session.open()
    try:
        build_server(ActionExecutor(session)).run("stdio")
    except BaseException:
        session.abort()
        raise
    session.finish()
    print(f"report: {output_dir / 'report.json'}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
