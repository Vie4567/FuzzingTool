"""Sentinel (plan v0.2): recon -> duyệt host -> scan -> log, đánh giá, graph.

  recon     --domain example.com [--probe] [--ct-logs] [--subfinder]
  approve   --session DIR --host api.example.com
  scan      --session DIR [--llm]              (chạy lại = resume)
  scan      --target http://127.0.0.1:8080/ --lab 127.0.0.1:8080
  logs      --session DIR --level warning
  evaluate  --session DIR [--session DIR2]     chỉ số wordlist, so act/shadow
  calibrate --grid grid.json --labs labs.json  hiệu chỉnh tham số trên lab
  graph     sync|prior|cooccur|lessons|similar|history
  seclists  --dest DIR                         tải SecLists (cần mạng)
  mcp       --session DIR                      MCP server qua stdio

Chỉ chạy trên target bạn được phép kiểm thử. `--target` coi host bạn gõ là đã
duyệt. Host phân giải ra địa chỉ không public cần --lab host:port.
"""
import argparse
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

LOG_LEVELS = ("debug", "info", "warning", "error", "off")


def _limits(cli):
    cli.add_argument("--max-requests", type=int, default=2000, help="Ngân sách HTTP mỗi host")
    cli.add_argument("--rate", type=float, default=10, help="Trần request/giây (<= 50)")
    cli.add_argument("--timeout", type=float, default=10)
    cli.add_argument("--duration", type=float, default=1800, help="Deadline mỗi host (giây)")
    cli.add_argument("--lab", action="append", default=[], metavar="HOST:PORT")


def parser():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = cli.add_subparsers(dest="command", required=True)

    recon = sub.add_parser("recon", help="Liệt kê subdomain")
    recon.add_argument("--domain", required=True)
    recon.add_argument("--wordlist")
    recon.add_argument("--ct-logs", action="store_true", help="Hỏi crt.sh (gửi tên miền cho bên thứ ba)")
    recon.add_argument("--subfinder", action="store_true")
    recon.add_argument("--amass", action="store_true", help="Chạy amass enum -passive (nếu có trên PATH)")
    recon.add_argument("--probe", action="store_true", help="Gửi MỘT GET / tới mỗi host public tìm được")
    recon.add_argument("--seclists-dir")

    approve = sub.add_parser("approve", help="Duyệt / bỏ chọn host")
    approve.add_argument("--session", required=True)
    approve.add_argument("--host", action="append", default=[])
    approve.add_argument("--reject", action="append", default=[])
    approve.add_argument("--all-unflagged", action="store_true")

    scan = sub.add_parser("scan", help="Scan host đã duyệt")
    scan.add_argument("--session")
    scan.add_argument("--target", help="Tạo phiên mới cho đúng một URL")
    _limits(scan)
    scan.add_argument("--llm", action="store_true", help="Bật LLM planner/agent (đọc .env)")
    scan.add_argument("--llm-calls", type=int, default=60)
    scan.add_argument("--rollout", choices=("act", "shadow"), default="act")
    scan.add_argument("--agents", type=int, default=0, help="Số agent nhánh song song (0 = tự tính, tối đa 6)")
    scan.add_argument("--inflight", type=int, default=0,
                      help="Số fetch gối nhau trong một lượt nhánh (0 = tự tính theo RTT, tối đa 16)")
    scan.add_argument("--max-turns", type=int, default=0, help="Trần lượt fuzz (0 = tự tính theo budget)")
    scan.add_argument("--batch", type=int, default=100)
    scan.add_argument("--seclists-dir")
    scan.add_argument("--param-endpoints", type=int, default=10, help="Số endpoint dò tham số (0 = tất cả)")
    scan.add_argument("--param-requests", type=int, default=200, help="Ngân sách dò tham số")
    scan.add_argument("--feedback-crawl-share", type=float, default=0.05,
                      help="Trần crawl lại từ path vừa tìm được = phần của --max-requests (0 = tắt, tối đa 0.5)")
    scan.add_argument("--har", help="File HAR của phiên duyệt thủ công")
    scan.add_argument("--browser", action="store_true", help="Chạy JS bằng Chromium (mọi request qua engine)")
    scan.add_argument("--wayback", action="store_true", help="Hỏi web.archive.org (gửi tên host cho bên thứ ba)")
    scan.add_argument("--passive", action="store_true",
                      help="Nguồn URL thụ động: Wayback + URLScan + OTX + CommonCrawl (gửi tên host cho bên thứ ba)")
    scan.add_argument("--value-fuzz", action="store_true",
                      help="Fuzz GIÁ TRỊ vào id-slot của path (IDOR/kiểu tham số; chỉ GET, xâm nhập hơn)")
    scan.add_argument("--auth", help="File credential profile (không chứa secret)")
    scan.add_argument("--login-url", help="Endpoint đăng nhập; tự dựng profile login (kiểu Burp macro)")
    scan.add_argument("--login-field", action="append", default=[], metavar="NAME=ENVVAR",
                      help="Map field body -> biến môi trường chứa giá trị (lặp lại; vd username=CAB_USER)")
    scan.add_argument("--login-token-path", default="access_token",
                      help="Đường chấm tới token trong JSON trả về (vd data.accessToken)")
    scan.add_argument("--login-refresh-token-path", help="Đường chấm tới refresh token (tùy chọn)")
    scan.add_argument("--login-format", choices=("json", "form"), default="json")
    scan.add_argument("--proxy-file", help="Mỗi dòng http://[user:pass@]host:port; chỉ dùng khi bị chặn")
    scan.add_argument("--max-proxy-switches", type=int, default=3)
    scan.add_argument("--canary", action="append", default=[], help="URL phát hiện mất mạng (cần >= 3)")
    scan.add_argument("--graph", default=None, help="File JSON hoặc 'neo4j' (mặc định knowledge_store/)")
    scan.add_argument("--no-graph", action="store_true")
    scan.add_argument("--ca-file")
    scan.add_argument("--ground-truth", help="Chỉ cho lab: mỗi dòng một path thật")
    scan.add_argument("--check", action="store_true", help="Kiểm guard, không gửi HTTP")

    for command in (recon, scan):
        command.add_argument("--log-level", default="info", choices=LOG_LEVELS)
        command.add_argument("--output-base")

    logs = sub.add_parser("logs", help="Lọc debug.jsonl")
    logs.add_argument("--session", required=True)
    logs.add_argument("--level", default="debug", choices=LOG_LEVELS[:-1])
    logs.add_argument("--component")
    logs.add_argument("--event")
    logs.add_argument("--host")
    logs.add_argument("--grep")
    logs.add_argument("--tail", type=int)
    logs.add_argument("--full", action="store_true", help="Không cắt dữ liệu (traceback, prompt)")

    evaluate = sub.add_parser("evaluate", help="Chỉ số wordlist; nhiều --session để so sánh")
    evaluate.add_argument("--session", action="append", required=True)

    calibrate = sub.add_parser("calibrate", help="Grid search trên lab có ground truth")
    calibrate.add_argument("--grid", required=True, help='JSON, ví dụ {"style_min_share": [0.15, 0.05]}')
    calibrate.add_argument("--labs", required=True, help='JSON [{"url": ..., "truth": "file"}]')
    calibrate.add_argument("--repeats", type=int, default=3)
    calibrate.add_argument("--output", required=True)
    _limits(calibrate)

    graph = sub.add_parser("graph", help="Đồng bộ và truy vấn knowledge graph")
    graph.add_argument("action", choices=("sync", "prior", "cooccur", "lessons", "similar", "history"))
    graph.add_argument("--graph", default=None)
    graph.add_argument("--session")
    graph.add_argument("--tech", action="append", default=[])
    graph.add_argument("--domain")
    graph.add_argument("--fragment")
    graph.add_argument("--branch")
    graph.add_argument("--kind", default="success", choices=("success", "failure"))

    seclists = sub.add_parser("seclists", help="Tải/cập nhật SecLists (sparse checkout)")
    seclists.add_argument("--dest", default=str(ROOT / "knowledge_store" / "SecLists"))

    mcp = sub.add_parser("mcp", help="MCP server (stdio)")
    mcp.add_argument("--session", required=True)
    mcp.add_argument("--domain", help="Domain được phép recon qua MCP")
    mcp.add_argument("--graph", default=None)
    _limits(mcp)
    return cli


def main(argv=None):
    if (argv or sys.argv[1:])[:1] != ["mcp"]:   # stdio của MCP do thư viện quản lý
        for stream in (sys.stdout, sys.stderr):
            stream.reconfigure(encoding="utf-8", errors="replace")   # trước --help (tiếng Việt)
    args = parser().parse_args(argv)
    from src.coordinator.validation import InputValidationError
    try:
        return COMMANDS[args.command](args)
    except (InputValidationError, ValueError, OSError) as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 2


def _dotenv():
    if os.getenv("PYTHON_DOTENV_DISABLED") != "1":
        from dotenv import load_dotenv
        load_dotenv(ROOT / ".env")


def _graph(spec):
    from src.sentinel.graph import open_graph
    from src.sentinel.session import DEFAULT_GRAPH
    if spec == "neo4j":
        _dotenv()
    return open_graph(spec or str(DEFAULT_GRAPH))


def _config(args):
    if not (1 <= args.max_requests <= 1_000_000 and 0 < args.rate <= 50 and 0 < args.timeout <= 120
            and 0 < args.duration <= 86_400):
        raise ValueError("Limits out of range")
    return {"http_max_requests": args.max_requests, "http_rate_limit": args.rate,
            "http_timeout_seconds": args.timeout, "pipeline_timeout_seconds": args.duration}


def _print(value):
    print(json.dumps(value, indent=2, ensure_ascii=False, default=str))


def cmd_recon(args):
    from src.sentinel import recon, session
    from src.sentinel.debuglog import DebugLog
    directory = session.new_session_dir(args.output_base)
    log = DebugLog(directory / "debug.jsonl", console=args.log_level)
    hosts = recon.enumerate_hosts(args.domain, log=log, wordlist=args.wordlist, ct_logs=args.ct_logs,
                                  subfinder=args.subfinder, amass=args.amass, seclists_dir=args.seclists_dir)
    if args.probe:
        hosts = recon.probe_hosts(hosts, args.domain.lower().rstrip("."), log=log)
    session.write_json(directory / "hosts.json", hosts)
    _print({"session": str(directory), "hosts": len(hosts),
            "next": f"approve --session \"{directory}\" --host <name>"})
    return 0


def cmd_approve(args):
    from src.sentinel import session
    rows = session.approve(args.session, hosts=args.host, reject=args.reject, all_unflagged=args.all_unflagged)
    for row in rows:
        print(f"[{'x' if row['approved'] else ' '}] {row['host']:40} {str(row.get('status') or '-'):4} "
              f"{str(row.get('priority', '-')):5} {row.get('excluded') or ','.join(row.get('flags', [])) or '-':26} "
              f"{','.join(row.get('addresses', []))}")
    return 0


def cmd_scan(args):
    from src.coordinator.validation import InputValidationError
    from src.engine.authorization import DispatchNotAuthorized
    from src.engine.target import parse_target_url, read_paths
    from src.sentinel import session
    from src.sentinel.debuglog import DebugLog
    from src.sentinel.hostrun import Params
    from src.sentinel.network import load_proxies
    if bool(args.session) == bool(args.target):
        raise InputValidationError("Give exactly one of --session or --target")
    config = _config(args)
    if not (1 <= args.batch <= 500 and 0 <= args.max_turns <= 10_000 and args.llm_calls >= 0
            and 0 <= args.max_proxy_switches <= 10 and 0 <= args.inflight <= 16):
        raise InputValidationError("Limits out of range")
    for name in ("har", "auth", "proxy_file", "ca_file"):
        if getattr(args, name) and not Path(getattr(args, name)).is_file():
            raise InputValidationError(f"--{name.replace('_', '-')} does not exist")
    auth_profiles = None
    if args.login_url:
        if args.auth:
            raise InputValidationError("Give either --auth or --login-url, not both")
        from urllib.parse import urlsplit
        parts = urlsplit(args.login_url)
        if parts.scheme != "https" and parts.hostname not in ("127.0.0.1", "::1"):
            raise InputValidationError("--login-url must be https (or loopback for a lab)")
        fields = {}
        for item in args.login_field:
            fname, sep, var = item.partition("=")
            if not sep or not fname.strip() or not var.strip():
                raise InputValidationError(f"--login-field must be NAME=ENVVAR, got: {item}")
            fields[fname.strip()] = var.strip()
        if not fields:
            raise InputValidationError("--login-url needs at least one --login-field NAME=ENVVAR")
        from src.sentinel.auth import login_profile_config
        auth_profiles = login_profile_config(args.login_url, fields, token_path=args.login_token_path,
                                             fmt=args.login_format,
                                             refresh_token_path=args.login_refresh_token_path)
    from src.discovery.lexicon import DEFAULT_SECLISTS
    tier_dir = args.seclists_dir or (str(DEFAULT_SECLISTS) if DEFAULT_SECLISTS.is_dir() else None)
    params = Params(rollout=args.rollout, agents=args.agents, inflight=args.inflight, max_turns=args.max_turns,
                    tier_dir=tier_dir,
                    batch=args.batch, seclists_dir=args.seclists_dir, har=args.har, browser=args.browser,
                    wayback=args.wayback, passive=args.passive, value_fuzz=args.value_fuzz,
                    param_endpoints=args.param_endpoints, param_max_requests=args.param_requests,
                    feedback_crawl_share=args.feedback_crawl_share)
    if args.check:
        targets = [args.target] if args.target else \
            [r["url"] for r in session.load(args.session, "hosts.json") if r.get("approved") is True]
        out = []
        for url in targets:
            target = parse_target_url(url)
            try:
                grant = session.authorize(target, lab=args.lab, rate_ceiling=args.rate)
                out.append({"target": target.url, "mode": grant.kind, "pinned": grant.pins()[target.host]})
            except (DispatchNotAuthorized, InputValidationError) as exc:
                out.append({"target": target.url, "refused": str(exc)})
        _print({"check": out, "limits": config, "requests_sent": 0})
        return 0 if out and all("refused" not in row for row in out) else 3
    truth = read_paths(Path(args.ground_truth).read_text(encoding="utf-8")) if args.ground_truth else None
    proxies = load_proxies(args.proxy_file) if args.proxy_file else []
    llm = None
    if args.llm:
        from src.sentinel.brain import build_llm
        llm = build_llm(min(90.0, args.timeout * 6))
    graph = None if args.no_graph else _graph(args.graph)
    if args.target:
        target = parse_target_url(args.target)
        directory = session.new_session_dir(args.output_base)
        session.write_json(directory / "hosts.json",
                           [{"url": target.url, "host": target.host, "addresses": [], "sources": ["operator"],
                             "flags": [], "approved": True}])
    else:
        directory = Path(args.session)
    log = DebugLog(directory / "debug.jsonl", console=args.log_level)
    print(f"Session: {directory}", file=sys.stderr)
    try:
        results = session.scan(directory, config=config, log=log, llm=llm, params=params, lab=args.lab,
                               tls_ca_file=args.ca_file, ground_truth=truth, max_llm_calls=args.llm_calls,
                               proxies=proxies, max_proxy_switches=args.max_proxy_switches,
                               auth_file=args.auth, auth_profiles=auth_profiles,
                               canaries=args.canary, graph=graph)
    except KeyboardInterrupt:
        print(f"Interrupted. Resume: scan --session \"{directory}\" (cùng giới hạn)", file=sys.stderr)
        return 130
    finally:
        if graph is not None:
            graph.close()
    _print({"session": str(directory), "log": str(directory / "debug.jsonl"), "hosts": results})
    return 0 if all(r["status"] == "done" for r in results) else 3


def cmd_logs(args):
    from src.sentinel.debuglog import format_row, read_log
    path = Path(args.session) / "debug.jsonl"
    if not path.is_file():
        raise ValueError("debug.jsonl not found in the session directory")
    rows = list(read_log(path, level=args.level, component=args.component, host=args.host,
                         event=args.event, grep=args.grep))
    for row in rows[-args.tail:] if args.tail else rows:
        print(format_row(row, width=0 if args.full else 300))
        if args.full and row.get("data", {}).get("traceback"):
            print(row["data"]["traceback"])
    return 0


def cmd_evaluate(args):
    from src.sentinel.evaluate import compare
    rows = compare(args.session)
    if not rows:
        raise ValueError("No finished host report in these sessions")
    _print(rows)
    return 0


def cmd_calibrate(args):
    from src.engine.target import read_paths
    from src.sentinel import evaluate, session
    from src.sentinel.debuglog import DebugLog
    from src.sentinel.hostrun import Params
    config = _config(args)
    grid = json.loads(Path(args.grid).read_text(encoding="utf-8"))
    labs = json.loads(Path(args.labs).read_text(encoding="utf-8"))
    Params(**{k: v[0] for k, v in grid.items()})   # tên tham số sai thì dừng trước khi chạy
    if not labs or not 1 <= args.repeats <= 20:
        raise ValueError("Need at least one lab and 1..20 repeats")
    truths = {lab["url"]: read_paths(Path(lab["truth"]).read_text(encoding="utf-8")) for lab in labs}

    def runner(values, lab, directory):
        session.write_json(directory / "hosts.json", [{"url": lab["url"], "approved": True,
                                                       "host": session.parse_target_url(lab["url"]).host}])
        result = session.scan(directory, config=config, log=DebugLog(console="off"), lab=args.lab,
                              params=Params(**values), ground_truth=truths[lab["url"]])[0]
        if result["status"] != "done":
            raise ValueError(f"lab {lab['url']} failed: {result.get('reason')}")
        return result["metrics"].get("Q") or 0.0

    outcome = evaluate.calibrate(grid, labs, runner, repeats=args.repeats)
    session.write_json(args.output, outcome)
    _print({"selected": outcome["selected"], "leave_one_out": outcome["leave_one_out"], "output": args.output})
    return 0


def cmd_graph(args):
    from src.sentinel.graph import sync_run
    graph = _graph(args.graph)
    try:
        if args.action == "sync":
            if not args.session:
                raise ValueError("graph sync needs --session")
            _print({str(p.parent): sync_run(graph, p.parent)
                    for p in Path(args.session).glob("hosts/*/report.json")})
        elif args.action == "prior":
            _print(graph.prior(args.tech, args.domain))
        elif args.action == "cooccur":
            if not args.fragment:
                raise ValueError("graph cooccur needs --fragment")
            _print(graph.cooccur(args.fragment))
        elif args.action == "lessons":
            _print(graph.lessons(args.tech, args.domain, args.kind))
        elif args.action == "similar":
            _print(graph.similar_targets(args.tech, args.domain))
        else:
            if not args.branch:
                raise ValueError("graph history needs --branch")
            _print(graph.decision_history(args.branch))
    finally:
        graph.close()
    return 0


def cmd_seclists(args):
    from src.sentinel.debuglog import DebugLog
    from src.sentinel.seclists import fetch
    commit = fetch(args.dest, log=DebugLog(console="info"))
    _print({"path": args.dest, "commit": commit, "use": f"--seclists-dir \"{args.dest}\""})
    return 0


def cmd_mcp(args):
    from src.sentinel.debuglog import DebugLog
    from src.sentinel.mcp_server import build
    directory = Path(args.session)
    directory.mkdir(parents=True, exist_ok=True)
    # stdout thuộc về giao thức MCP: log console đi stderr (mặc định của DebugLog).
    server = build(directory, config=_config(args), log=DebugLog(directory / "debug.jsonl", console="warning"),
                   lab=args.lab, graph=_graph(args.graph), recon_domain=args.domain)
    server.run("stdio")
    return 0


COMMANDS = {"recon": cmd_recon, "approve": cmd_approve, "scan": cmd_scan, "logs": cmd_logs,
            "evaluate": cmd_evaluate, "calibrate": cmd_calibrate, "graph": cmd_graph,
            "seclists": cmd_seclists, "mcp": cmd_mcp}

if __name__ == "__main__":
    sys.exit(main())
