"""Lượt dò tham số sớm không được bỏ đói vòng fuzz.

Live elise.vn 2026-12-08 (B=800): sau grounding + auth + baseline, planner chia ~148 request cho 8
nhánh; ngay sau đó lượt S5 sớm lấy min(param_max_requests, remaining) và crawl_check hiệu chuẩn
soft-404 cho MỌI trang crawl (108 request) -> 258 request, vòng fuzz spent 0. Lab ở đây tái hiện
storefront có nhiều trang ở nhiều thư mục khác nhau trên 127.0.0.1. Không LLM, không Internet.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import tempfile
import threading
from urllib.parse import urlsplit
import unittest

from src.sentinel import session
from src.sentinel.debuglog import DebugLog
from src.sentinel.hostrun import Params

SECTIONS = [f"/sec{i:02d}/item" for i in range(60)]   # 60 thư mục khác nhau -> 60 lần hiệu chuẩn cũ


class Store(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="text/html"):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        if path == "/":
            links = "".join(f"<a href='{p}?color=red'>{p}</a>" for p in SECTIONS)
            return self._send(200, f"<html><title>store</title>{links}</html>")
        if path in SECTIONS:
            return self._send(200, f"<html><h1>{path}</h1>{'y' * (300 + SECTIONS.index(path))}"
                                   f"<p>{parts.query}</p></html>")
        return self._send(404, "<html>not found</html>")


class EarlyParameterBudgetTests(unittest.TestCase):
    def setUp(self):
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Store)
        self.srv.daemon_threads = True
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)

    def test_early_parameter_pass_leaves_the_branch_budget_to_the_fuzz_loop(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        origin = f"http://127.0.0.1:{self.srv.server_port}"
        session.write_json(d / "hosts.json", [{"url": origin + "/", "host": "127.0.0.1", "approved": True}])
        budget = 400
        config = {"http_max_requests": budget, "http_rate_limit": 50, "http_timeout_seconds": 3,
                  "pipeline_timeout_seconds": 120}
        result = session.scan(d, config=config, log=DebugLog(console="off"),
                              params=Params(agents=1, max_turns=6), lab=[f"127.0.0.1:{self.srv.server_port}"])[0]
        self.assertEqual(result["status"], "done", result)
        host = next(d.glob("hosts/*"))
        report = json.loads((host / "report.json").read_text(encoding="utf-8"))
        records = [json.loads(line) for line in (host / "journal.jsonl").read_text(encoding="utf-8").splitlines()]

        spent = sum(b["spent"] for b in report["branches"])
        self.assertGreater(spent, 0, f"vòng fuzz phải được gửi request: {report['branches']}")

        # thứ tự: plan -> (S5 sớm) -> loop. Phần S5 sớm + crawl_check trước candidate đầu tiên của
        # vòng fuzz không được vượt phần ngân sách chưa giao cho nhánh.
        kinds = [r["payload"]["kind"] for r in records if r["kind"] == "reserved"]
        plan_at = next(i for i, r in enumerate(records) if r["kind"] == "checkpoint"
                       and r["payload"]["name"] == "plan")
        before_plan = sum(1 for r in records[:plan_at] if r["kind"] == "reserved")
        allotted = sum(b["budget"] or 0 for b in report["branches"])
        after = [r["payload"]["kind"] for r in records[plan_at:] if r["kind"] == "reserved"]
        first_fuzz = next((i for i, k in enumerate(after) if k == "candidate"), len(after))
        early = sum(1 for k in after[:first_fuzz] if k in ("crawl_check", "parameter"))
        self.assertLessEqual(early, budget - before_plan - allotted,
                             f"S5 sớm lấn vào ngân sách nhánh: early={early} allotted={allotted}")
        # crawl_check lười: không hiệu chuẩn cả 60 thư mục
        self.assertLess(kinds.count("crawl_check"), 60, kinds.count("crawl_check"))
        self.assertIsNotNone(report["parameter_coverage"])


if __name__ == "__main__":
    unittest.main()
