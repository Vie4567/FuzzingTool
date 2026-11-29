"""Pipeline-v2 discovery end to end on a real loopback lab with ground truth
(tests/discovery_lab.py): RequestEngine -> EngineTransport -> ThreadingHTTPServer.
No HTTP mocks, no public Internet, no LLM provider (the advisor case uses a fake
advisor object). Request counts come from the lab's own access log.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import discovery_lab as lab
from src.discovery.journal import verify_journal
from src.discovery.pipeline import DiscoveryParams, run_discovery
from src.engine.aimd import AIMDParams
from src.engine.request_engine import EngineParams
from src.engine.target import authorize_target, parse_target_url

HIDDEN = {"/api/v1/users/export", "/api/v1/orders/export", "/api/v1/orders/history", "/api/v2/users"}
FAST = EngineParams(aimd=AIMDParams(start_rps=50))


class FakeAdvisor:
    """Stands in for the LLM advisor: one extra resource axis, no network."""
    calls = failures = 0

    def infer_context(self, grounding, model):
        self.calls += 1
        return {"domain": "ecommerce", "confidence": 0.8, "evidence": ["/api/v1/users"], "source": "llm"}

    def suggest_axes(self, grounding, model, confirmed=()):
        self.calls += 1
        return {"resources": ["invoices"]}


class DiscoveryLabTests(unittest.TestCase):
    ROOT = Path(__file__).resolve().parents[1]

    def setUp(self):
        self.server = lab.start_lab()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.target = parse_target_url(self.server.origin + "/")
        self.config = {"http_max_requests": 3000, "http_rate_limit": 50, "http_timeout_seconds": 5,
                       "pipeline_timeout_seconds": 300}

    def rows(self):
        with self.server.lock:
            return list(self.server.rows)

    def run_lab(self, name, **kwargs):
        params = kwargs.pop("params", DiscoveryParams(batch_size=300))
        return run_discovery(self.target, authorize_target(self.target), kwargs.pop("config", self.config),
                             output_dir=self.tmp / name, params=params, engine_params=FAST,
                             ground_truth=sorted(lab.GROUND_TRUTH), **kwargs)

    def test_deterministic_run_finds_hidden_endpoints_without_false_positives(self):
        report = self.run_lab("det")
        verified = {f["path"] for f in report["endpoints"]["verified"]}
        auth = {f["path"] for f in report["endpoints"]["auth_required"]}
        crawled = {c["path"] for c in report["endpoints"]["crawled"]}
        self.assertTrue(HIDDEN <= verified, HIDDEN - verified)
        self.assertTrue({"/api/v1/users", "/api/v1/orders", "/api/v1/products", "/health"} <= verified)
        self.assertEqual(auth, {"/admin", "/internal"})
        self.assertEqual(report["metrics"]["precision"], 1.0, report["metrics"].get("false_positives"))
        self.assertNotIn("/api/v1/invoices", verified)          # needs the advisor axis
        self.assertIn(("/api/v1/users", "page"), {(p["endpoint"], p["name"]) for p in report["parameters"]})
        # soft-404 pages reached by the spec/aux probes are never reported as content
        self.assertFalse({"/openapi.json", "/swagger.json", "/search"} & crawled)
        # Good-Turing template collapse: 5 of the 30 product pages
        instances = {r["path"] for r in self.rows() if r["path"][10:].isdigit() and r["path"].startswith("/products/")}
        self.assertEqual(len(instances), 5)
        # accounting from the lab's own log
        self.assertEqual(report["http_dispatches"], len(self.rows()))
        self.assertEqual(report["requests"]["total"], sum(v for k, v in report["requests"].items() if k != "total"))
        self.assertFalse(any(r["auth"] for r in self.rows()))
        self.assertIsNotNone(report["stop_reason"])
        # artifacts: journal chain, report files, no bodies/headers persisted
        out = self.tmp / "det"
        ok, records, reason = verify_journal(out / "journal.jsonl")
        self.assertTrue(ok, reason)
        self.assertEqual(records, report["journal"]["records"])
        text = (out / "report.json").read_text(encoding="utf-8")
        self.assertNotIn("We could not find", text)
        self.assertNotIn("ann@lab.test", text)
        self.assertIn("Endpoint đã xác minh", (out / "report.md").read_text(encoding="utf-8"))

    def test_advisor_axis_reaches_llm_only_endpoint(self):
        advisor = FakeAdvisor()
        report = self.run_lab("llm", advisor=advisor)
        verified = {f["path"]: f for f in report["endpoints"]["verified"]}
        self.assertIn("/api/v1/invoices", verified)
        self.assertEqual(verified["/api/v1/invoices"]["origin"], "llm_axis")
        self.assertEqual(report["context"]["domain"], "ecommerce")
        self.assertEqual(report["metrics"]["precision"], 1.0)
        self.assertGreater(report["metrics"]["recall"], 0)

    def test_budget_bounds_the_whole_run(self):
        report = self.run_lab("budget", config=dict(self.config, http_max_requests=120))
        self.assertLessEqual(len(self.rows()), 120)
        self.assertEqual(report["http_dispatches"], len(self.rows()))
        self.assertTrue(report["stop_reason"].startswith("D3"), report["stop_reason"])

    def test_cli_check_run_and_refusal(self):
        env = dict(os.environ, PYTHON_DOTENV_DISABLED="1", PYTHONIOENCODING="utf-8",
                   LANGSMITH_TRACING="false", LANGCHAIN_TRACING_V2="false")
        script = str(self.ROOT / "scripts" / "run_discovery_v2.py")
        run = lambda *a: subprocess.run([sys.executable, "-B", script, *a], cwd=self.ROOT, env=env,
                                        capture_output=True, text=True, timeout=300)
        check = run("--target", self.target.url, "--check", "--output-dir", str(self.tmp / "cli_check"))
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertEqual(json.loads(check.stdout)["requests_sent"], 0)
        self.assertEqual(self.rows(), [])
        done = run("--target", self.target.url, "--max-requests", "400", "--rate", "50",
                   "--output-dir", str(self.tmp / "cli_run"))
        self.assertEqual(done.returncode, 0, done.stderr)
        summary = json.loads(done.stdout)
        self.assertEqual(summary["http_dispatches"], len(self.rows()))
        self.assertTrue((self.tmp / "cli_run" / "report.md").is_file())
        refused = run("--target", "https://www.example.com/", "--production", "--check")   # no scope: refused, no DNS
        self.assertEqual(refused.returncode, 2)
        self.assertEqual(len(self.rows()), summary["http_dispatches"])


if __name__ == "__main__":
    unittest.main()
