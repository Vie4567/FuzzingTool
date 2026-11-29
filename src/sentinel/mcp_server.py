"""MCP server (stdio) cho client ngoài: recon, scan host đã duyệt, đọc kết quả, KG.

Giới hạn do người khởi động server đặt (thư mục phiên, ngân sách, --lab). Không
có tool duyệt host: duyệt chỉ làm bằng lệnh `approve` của người điều hành.
Client không nhận được transport, credential hay Cypher tự do.
"""
from pathlib import Path

from mcp.server.mcpserver import MCPServer

from . import evaluate, session
from .debuglog import read_log
from .recon import enumerate_hosts

INSTRUCTIONS = ("Read-only web endpoint discovery. scan.start only runs hosts the operator approved; "
                "approval is not available through this server.")


def build(directory, *, config, log, lab=(), graph=None, llm=None, recon_domain=None):
    directory = Path(directory)
    server = MCPServer(name="sentinel", instructions=INSTRUCTIONS)

    def tool(name, description):
        return server.tool(name=name, description=description)

    @tool("recon.enumerate_subdomains", "DNS enumeration of the domain fixed by the operator.")
    def recon_enumerate() -> dict:
        if not recon_domain:
            return {"status": "denied", "reason": "no_domain_configured"}
        if (directory / "hosts.json").exists():
            return {"status": "denied", "reason": "hosts_already_listed"}
        hosts = enumerate_hosts(recon_domain, log=log)
        session.write_json(directory / "hosts.json", hosts)
        return {"status": "ok", "hosts": len(hosts)}

    @tool("recon.request_approval", "List hosts and whether the operator approved them.")
    def hosts_list() -> dict:
        return {"hosts": session.load(directory, "hosts.json"),
                "how_to_approve": f"python scripts/run_sentinel.py approve --session \"{directory}\" --host NAME"}

    @tool("scan.start", "Scan (or resume) every approved host; returns the per-host summary.")
    def scan_start() -> dict:
        # Chạy trong luồng riêng: HostRun gọi asyncio.run cho tool nội bộ.
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=1) as pool:
            return {"hosts": pool.submit(session.scan, directory, config=config, log=log, lab=lab,
                                         graph=graph, llm=llm).result()}

    @tool("report.get", "Summary of the last scan.")
    def report_get() -> dict:
        return {"hosts": session.load(directory, "summary.json")}

    @tool("journal.logs", "Filtered debug log rows (newest last).")
    def logs_query(level: str = "info", component: str | None = None, limit: int = 100) -> dict:
        path = directory / "debug.jsonl"
        if level not in ("debug", "info", "warning", "error") or not path.is_file():
            return {"rows": []}
        return {"rows": list(read_log(path, level=level, component=component))[-max(1, min(limit, 500)):]}

    @tool("wordlist.evaluate", "F-13 metrics of this session.")
    def wordlist_evaluate() -> dict:
        return {"rows": evaluate.compare([directory])}

    if graph is not None:
        @tool("kg.prior", "(hits, trials) per fragment for technologies / business domain.")
        def kg_prior(tech: list[str], domain: str | None = None, fragments: list[str] | None = None) -> dict:
            prior = graph.prior(tech, domain)
            keys = fragments if fragments is not None else sorted(prior, key=lambda w: -prior[w][0])[:50]
            return {"prior": {k: list(prior[k]) for k in keys if k in prior}}

        @tool("kg.cooccur", "Fragments that co-occur with this one, by PMI.")
        def kg_cooccur(fragment: str, k: int = 10) -> dict:
            return {"rows": graph.cooccur(fragment, max(1, min(k, 50)))}

        @tool("kg.lessons", "Success or failure lessons.")
        def kg_lessons(tech: list[str], domain: str | None = None, kind: str = "success", limit: int = 5) -> dict:
            return {"rows": graph.lessons(tech, domain, kind, max(1, min(limit, 20)))}

        @tool("kg.similar_targets", "Endpoint templates seen on similar hosts.")
        def kg_similar(tech: list[str], domain: str | None = None) -> dict:
            return {"rows": graph.similar_targets(tech, domain)}

        @tool("kg.decision_history", "Decisions and outcomes of a branch prefix.")
        def kg_history(branch: str) -> dict:
            return {"rows": graph.decision_history(branch)}
    return server
