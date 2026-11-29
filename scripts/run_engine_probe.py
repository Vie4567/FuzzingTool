"""Pipeline v2 P0 probe: one target URL in, the v2 Request Engine out.

  python scripts/run_engine_probe.py --target http://127.0.0.1:8080/app/ --paths paths.txt
  python scripts/run_engine_probe.py --target https://www.example.com/ --production --scope scope.json --check

A loopback IP literal target runs in lab mode (only that port is authorized).
Any other host runs in direct mode; --production with --scope enforces a scope file.
--check sends no HTTP (a hostname target is still resolved once).
Results are observed responses only (not_verified): no soft-404 verification yet.
"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

EXIT_INPUT, EXIT_GATE = 2, 3


def parser():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("--target", required=True, help="Target URL; its path is the base directory")
    cli.add_argument("--paths", help="File with one relative candidate path per line")
    cli.add_argument("--production", action="store_true", help="Enforce a scope file on a non-loopback target (optional)")
    cli.add_argument("--scope", help="Scope file (.json/.yaml), required with --production")
    cli.add_argument("--max-requests", type=int, default=500, help="Global HTTP budget")
    cli.add_argument("--rate", type=float, default=10, help="Global requests/second ceiling (<= 50)")
    cli.add_argument("--timeout", type=float, default=10, help="Per-request timeout cap in seconds")
    cli.add_argument("--duration", type=float, default=600, help="Pipeline deadline in seconds")
    cli.add_argument("--sentinel-every", type=int, default=50, help="Sentinel period M")
    cli.add_argument("--output", help="Write the JSON summary to this new file (never overwrites)")
    cli.add_argument("--check", action="store_true", help="Validate locally only; send no request")
    return cli


def main(argv=None):
    args = parser().parse_args(argv)
    from src.coordinator.validation import InputValidationError
    from src.engine.authorization import ProductionGateClosed
    from src.engine.request_engine import EngineParams
    from src.engine.scope_file import load_scope_file
    from src.engine.target import authorize_target, parse_target_url, read_paths
    from src.engine.probe import run_target_probe

    try:
        if not 1 <= args.max_requests <= 1_000_000 or not 0 < args.rate <= 50 \
                or not 0 < args.timeout <= 120 or not 0 < args.duration <= 86_400:
            raise InputValidationError("Limits out of range (max-requests, rate<=50, timeout<=120, duration)")
        target = parse_target_url(args.target)
        paths = read_paths(Path(args.paths).read_text(encoding="utf-8")) if args.paths else []
        for path in paths:
            target.candidate_url(path)
        scope = load_scope_file(args.scope) if args.scope else None
        if args.output and Path(args.output).exists():
            raise InputValidationError("--output already exists; refusing to overwrite")
        params = EngineParams(sentinel_every=args.sentinel_every)
        authorization = authorize_target(target, production=args.production, scope=scope)
    except ProductionGateClosed as exc:
        print(f"Refused: {exc.args[0]} (no request was made)",
              file=sys.stderr)
        return EXIT_GATE
    except (InputValidationError, ValueError, OSError) as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return EXIT_INPUT

    config = {"http_max_requests": args.max_requests, "http_rate_limit": args.rate,
              "http_timeout_seconds": args.timeout, "pipeline_timeout_seconds": args.duration}
    if args.check:
        print(json.dumps({"check": "ok", "target": target.url, "mode": authorization.kind,
                          "planned_requests": 1 + len(paths), "limits": config,
                          "requests_sent": 0}, indent=2))
        return 0
    summary = run_target_probe(target, authorization, paths, config, engine_params=params)
    text = json.dumps(summary, indent=2, ensure_ascii=False)
    if args.output:
        with open(args.output, "x", encoding="utf-8") as handle:
            handle.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
