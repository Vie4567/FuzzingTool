"""Phiên nhiều host: hosts.json (người điều hành duyệt) -> HostRun từng host.

Guard trước mỗi host (plan v0.2 §0, mở rộng theo docs/sentinel.md):
- chỉ host đã duyệt;
- host phân giải ra địa chỉ không public bị từ chối, trừ khi người điều hành
  liệt kê đúng `host:port` bằng cờ --lab (cho lab loopback/mạng riêng);
- DNS phân giải một lần ở đây, IP được ghim; không theo redirect; chỉ
  GET/HEAD/OPTIONS (ExecutionAuthorization + EngineTransport).
Ngân sách và deadline tính riêng cho từng host.
"""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from uuid import uuid4

from src.coordinator.validation import InputValidationError
from src.engine.authorization import DispatchNotAuthorized
from src.engine.target import authorize_target, parse_target_url, resolve_host
from .auth import load_profiles, profiles_from_config
from .brain import Brain
from .hostrun import HostRun, Params, SessionRefused
from .network import ProxyRouter, canary_probes
from .recon import non_public
from .tools import ToolServers

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT = ROOT / "output_samples" / "sentinel"
DEFAULT_GRAPH = ROOT / "knowledge_store" / "sentinel_graph.json"


def new_session_dir(base=None):
    path = Path(base or DEFAULT_OUTPUT) / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                                           + "_" + uuid4().hex[:8])
    path.mkdir(parents=True, exist_ok=False)
    return path


def write_json(path, value):
    temporary = Path(str(path) + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temporary, path)


def load(directory, name):
    try:
        return json.loads((Path(directory) / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise InputValidationError(f"{name} is missing or unreadable in the session directory") from None


def approve(directory, *, hosts=(), reject=(), all_unflagged=False):
    rows = load(directory, "hosts.json")
    known = {r["host"] for r in rows}
    unknown = (set(hosts) | set(reject)) - known
    if unknown:
        raise InputValidationError(f"Hosts not in hosts.json: {', '.join(sorted(unknown))}")
    for row in rows:
        if row["host"] in hosts or (all_unflagged and not row.get("flags") and not row.get("excluded")):
            row["approved"] = True
        if row["host"] in reject:
            row["approved"] = False
    write_json(Path(directory) / "hosts.json", rows)
    return rows


def authorize(target, *, lab=(), rate_ceiling=50, resolver=resolve_host):
    """Trả về ExecutionAuthorization hoặc từ chối trước khi gửi bất cứ gì."""
    if target.loopback:
        addresses = [target.host]
    else:
        try:
            addresses = resolver(target.host, target.port)
        except OSError:
            raise InputValidationError("DNS resolution of the target host failed") from None
    if non_public(addresses) and f"{target.host}:{target.port}" not in lab:
        raise DispatchNotAuthorized("non_public_address_needs_lab_flag")
    return authorize_target(target, rate_ceiling=rate_ceiling, resolver=lambda h, p: addresses)


def host_directory(directory, target):
    return Path(directory) / "hosts" / f"{target.host}_{target.port}".replace(":", "-")


def scan(directory, *, config, log, llm=None, params=None, lab=(), tls_ca_file=None, ground_truth=None,
         max_llm_calls=60, engine_params=None, resolver=resolve_host, proxies=(), max_proxy_switches=3,
         auth_file=None, auth_profiles=None, canaries=(), graph=None, env=None, rng_seed=0):
    directory = Path(directory)
    approved = [r for r in load(directory, "hosts.json") if r.get("approved") is True]
    if not approved:
        raise InputValidationError("No approved host: edit hosts.json or run the `approve` command first")
    if canaries and len(canaries) < 3:
        raise InputValidationError("Network-loss detection needs at least 3 --canary URLs")
    brain = Brain(llm, log, max_calls=max_llm_calls)
    tools = ToolServers(log)
    probes = canary_probes(canaries)
    results = []
    proposals = {}   # host khác origin do crawl phát hiện -> {sources, seen_on}
    for row in approved:
        try:
            target = parse_target_url(row["url"])
            if target.host != row["host"]:
                raise InputValidationError("url and host differ in hosts.json")
            grant = authorize(target, lab=lab, rate_ceiling=config["http_rate_limit"], resolver=resolver)
            if auth_file:
                profiles = load_profiles(auth_file, target.host, env=env)
            elif auth_profiles:
                profiles = profiles_from_config(auth_profiles, target.host, env=env)
            else:
                profiles = []
            router = ProxyRouter(proxies, log=log.bind(host=f"{target.host}:{target.port}"),
                                 max_switches=max_proxy_switches) if proxies else None
            log.info("guard", "host_allowed", target=target.host, port=target.port,
                     pinned=grant.pins()[target.host], mode=grant.kind)
            run = HostRun(target, grant, config, output_dir=host_directory(directory, target), log=log,
                          brain=brain, tools=tools, params=params or Params(), tls_ca_file=tls_ca_file,
                          ground_truth=ground_truth, engine_params=engine_params, router=router,
                          profiles=profiles, canaries=probes, graph=graph, rng_seed=rng_seed)
            report = run.run()
            for item in report.get("host_proposals", []):
                entry = proposals.setdefault(item["host"], {"sources": set(), "seen_on": set()})
                entry["sources"].update(item["sources"])
                entry["seen_on"].add(row["host"])
            results.append({"host": row["host"], "status": "done", "stop_reason": report["stop_reason"],
                            "requests": report["requests"], "verified": [f["path"] for f in report["verified"]],
                            "auth_required": [f["path"] for f in report["auth_required"]],
                            "parameters": [f"{p['endpoint']}?{p['name']}" for p in report["parameters"]],
                            "metrics": {k: report["metrics"].get(k) for k in
                                        ("hit_rate", "tp_per_1000_requests", "auc_norm", "precision", "recall", "Q")
                                        if k in report["metrics"]},
                            "report": str(run.output / "report.md")})
        except (InputValidationError, DispatchNotAuthorized, SessionRefused, ValueError) as exc:
            log.error("guard", "host_refused", target=row.get("host"), reason=str(exc))
            results.append({"host": row.get("host"), "status": "refused", "reason": str(exc)})
        except Exception as exc:   # một host lỗi không làm mất các host còn lại
            log.exception("session", "host_failed", target=row.get("host"))
            results.append({"host": row.get("host"), "status": "error",
                            "reason": f"{type(exc).__name__}: {exc}"})
    merge_proposals(directory, proposals, log)
    write_json(directory / "summary.json", results)
    return results


def merge_proposals(directory, proposals, log):
    """Thêm host khác origin (do crawl phát hiện) vào hosts.json với approved=false.

    Không ghi đè host đã có; người điều hành tự duyệt rồi mới `scan`. KHÔNG gửi request nào."""
    if not proposals:
        return
    rows = load(directory, "hosts.json")
    known = {r["host"] for r in rows}
    added = 0
    for host in sorted(proposals):
        hostname = host.split(":", 1)[0]
        if hostname in known or host in known:
            continue
        entry = proposals[host]
        rows.append({"host": hostname, "url": f"https://{host}/", "approved": False, "proposed": True,
                     "source": "crawl", "discovered_via": sorted(entry["sources"]),
                     "seen_on": sorted(entry["seen_on"])})
        known.add(hostname)
        added += 1
    if added:
        write_json(Path(directory) / "hosts.json", rows)
        log.info("session", "host_proposals", added=added,
                 hosts=sorted(h.split(":", 1)[0] for h in proposals)[:20])
