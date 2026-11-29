"""Pipeline v2 P1/P2/F-14 on the real loopback lab (tests/discovery_lab.py):
resume after an injected crash and after a real process kill (at-most-once proven
from the lab's access log), resume refusals, the Action Executor + MCP server driven
by a scripted fake LLM (no provider), the deterministic fallback, and the KG prior.
No HTTP mocks, no public Internet, no LLM provider."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import discovery_lab as lab
from src.discovery.journal import JournalCorrupt, read_journal
from src.discovery.kg import LocalKnowledgeGraph
from src.discovery.pipeline import DiscoveryParams, _public_params, run_discovery
from src.discovery.session import DiscoverySession, SessionRefused
from src.engine.aimd import AIMDParams
from src.engine.request_engine import EngineParams, RequestEngine
from src.engine.target import authorize_target, parse_target_url
from src.orchestrator.planner import LLMOrchestrator
from src.orchestrator.tools import TOOLS

HIDDEN = {"/api/v1/users/export", "/api/v1/orders/export", "/api/v1/orders/history", "/api/v2/users"}
FAST = EngineParams(aimd=AIMDParams(start_rps=50))
PARAMS = DiscoveryParams(batch_size=300)
ROOT = Path(__file__).resolve().parents[1]


class _Crash(BaseException):
    """Simulated process death right after a request left (before its measurement)."""


def _reserved(records, epoch, kinds=("grounding", "candidate")):
    return {r["payload"]["path"] for r in records if r["kind"] == "reserved"
            and r["payload"]["id"].startswith(f"{epoch}:") and r["payload"]["kind"] in kinds}


class _Lab(unittest.TestCase):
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

    def run_lab(self, out, **kwargs):
        kwargs.setdefault("params", PARAMS)
        kwargs.setdefault("engine_params", FAST)
        return run_discovery(self.target, authorize_target(self.target), kwargs.pop("config", self.config),
                             output_dir=out, ground_truth=sorted(lab.GROUND_TRUTH), **kwargs)

    def assert_at_most_once(self, out, crash_index):
        """No grounding/candidate path reserved before the crash is ever requested again."""
        records = read_journal(out / "journal.jsonl")
        self.assertEqual([r for r in records if r["kind"] == "checkpoint_refused"], [])
        self.assertTrue(any(r["kind"] == "checkpoint" for r in records))
        before = _reserved(records, 1)
        self.assertTrue(before)
        self.assertFalse(before & _reserved(records, 2))
        # From the lab's own log: after the crash, a path reserved before it is only reached by
        # parameter probes of epoch 2 (path + new query, a different request); "/" is the sentinel.
        old = before - {"/"}
        after_rows = [r["path"] for r in self.rows()[crash_index:] if r["path"] in old]
        probes = [r["payload"]["path"] for r in records if r["kind"] == "reserved"
                  and r["payload"]["id"].startswith("2:") and r["payload"]["kind"] == "parameter"
                  and r["payload"]["path"] in old]
        self.assertEqual(sorted(after_rows), sorted(probes))
        self.assertTrue(all(r["payload"]["query_names"] for r in records if r["kind"] == "reserved"
                            and r["payload"]["kind"] == "parameter"))
        return records


class ResumeTests(_Lab):
    def crash_at(self, out, n):
        import threading
        original = RequestEngine.fetch
        calls = {"n": 0}
        lock = threading.Lock()   # candidate chunks may fetch from worker threads

        def fetch(engine, url, method="GET"):
            with lock:
                calls["n"] += 1
                fire = calls["n"] == n
            result = original(engine, url, method)
            if fire:
                raise _Crash()
            return result

        with patch.object(RequestEngine, "fetch", fetch):
            with self.assertRaises(_Crash):
                self.run_lab(out)
        return len(self.rows())

    def test_injected_crash_then_resume_never_resends(self):
        out = self.tmp / "s"
        crash_index = self.crash_at(out, 150)
        self.assertFalse((out / "report.json").exists())
        # refusals first (nothing may be sent by a refused resume)
        refusals = {"params_changed_on_resume": dict(params=DiscoveryParams(batch_size=200)),
                    "budget_changed_on_resume": dict(config=dict(self.config, http_max_requests=2999))}
        for code, kwargs in refusals.items():
            with self.subTest(code), self.assertRaises(SessionRefused) as caught:
                self.run_lab(out, resume=True, **kwargs)
            self.assertEqual(caught.exception.args[0], code)
        other = lab.start_lab()
        self.addCleanup(other.server_close)
        self.addCleanup(other.shutdown)
        moved = parse_target_url(other.origin + "/")
        with self.assertRaises(SessionRefused) as caught:
            run_discovery(moved, authorize_target(moved), self.config, output_dir=out, params=PARAMS,
                          engine_params=FAST, resume=True)
        self.assertEqual(caught.exception.args[0], "scope_changed_on_resume")
        self.assertEqual(len(self.rows()), crash_index)
        self.assertEqual(other.rows, [])
        # the real resume
        report = self.run_lab(out, resume=True)
        records = self.assert_at_most_once(out, crash_index)
        self.assertEqual(report["epoch"], 2)
        self.assertEqual(len(report["interrupted"]), 1)
        rows = len(self.rows())
        self.assertLessEqual(rows, self.config["http_max_requests"])
        # conservative accounting: the interrupted request (+1 possible sentinel) counts as sent
        self.assertGreaterEqual(report["http_dispatches"], rows)
        self.assertLessEqual(report["http_dispatches"], rows + 2)
        self.assertEqual(report["metrics"]["precision"], 1.0, report["metrics"].get("false_positives"))
        self.assertTrue(HIDDEN <= {f["path"] for f in report["endpoints"]["verified"]})
        self.assertEqual(sum(1 for r in records if r["kind"] == "session_resume"), 1)
        # a finished session is summarized without any request
        again = self.run_lab(out, resume=True)
        self.assertEqual(again["status"], "already_finished")
        self.assertEqual(len(self.rows()), rows)

    def test_tampered_or_locked_journal_fails_closed(self):
        out = self.tmp / "t"
        crash_index = self.crash_at(out, 60)
        lines = (out / "journal.jsonl").read_text(encoding="utf-8").splitlines()
        session = DiscoverySession(self.target, authorize_target(self.target), self.config, output_dir=out,
                                   params=PARAMS, resume=True, public_params=_public_params(PARAMS))
        from src.discovery.journal import SessionLock
        with SessionLock(out), patch("src.discovery.session.RESUME_LOCK_WAIT", 0.3):
            with self.assertRaises(JournalCorrupt) as caught:
                session.open()
            self.assertEqual(caught.exception.args[0], "session_locked")
        (out / "journal.jsonl").write_text("\n".join(lines[:5] + [lines[6], lines[5]] + lines[7:]) + "\n",
                                           encoding="utf-8")
        with self.assertRaises(JournalCorrupt):
            self.run_lab(out, resume=True)
        self.assertEqual(len(self.rows()), crash_index)

    def test_real_process_kill_then_resume(self):
        out = self.tmp / "k"
        env = dict(os.environ, PYTHONIOENCODING="utf-8")
        proc = subprocess.Popen([sys.executable, "-B", str(ROOT / "tests" / "discovery_v2_worker.py"),
                                 self.server.origin, str(out), "3000"], cwd=ROOT, env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.addCleanup(proc.stderr.close)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        deadline = time.monotonic() + 60
        journal = out / "journal.jsonl"
        while time.monotonic() < deadline:
            if journal.is_file() and journal.read_text(encoding="utf-8").count('"kind":"verdict"') >= 40:
                break
            self.assertIsNone(proc.poll(), "worker ended before the kill point")
            time.sleep(0.05)
        else:
            self.fail("kill point not reached")
        proc.kill()
        proc.wait(timeout=30)
        crash_index = len(self.rows())
        self.assertFalse((out / "report.json").exists())
        report = self.run_lab(out, resume=True)
        self.assert_at_most_once(out, crash_index)
        self.assertEqual(report["epoch"], 2)
        self.assertEqual(report["metrics"]["precision"], 1.0, report["metrics"].get("false_positives"))
        self.assertLessEqual(len(self.rows()), self.config["http_max_requests"])
        self.assertGreaterEqual(report["http_dispatches"], len(self.rows()))
        self.assertLessEqual(report["http_dispatches"], len(self.rows()) + 2)


class ScriptedLLM:
    """Plays an LLM: emits plans, some deliberately invalid, and checks that a denied
    plan sent nothing (lab row count unchanged at the next call)."""

    def __init__(self, server):
        self.server, self.violations, self.step = server, [], 0
        self.denied_rows = None
        self.script = None

    def invoke(self, messages):
        prompt = messages[-1][1]
        rows = len(self.server.rows)
        if self.denied_rows is not None and rows != self.denied_rows:
            self.violations.append((self.step, self.denied_rows, rows))
        self.denied_rows = None
        budget = re.search(r"^BUDGET_LEFT: (\d+)$", prompt, re.M).group(1)
        stop = re.search(r"^STOP: (.*)$", prompt, re.M).group(1)
        self.step += 1
        why = f"remaining budget is {budget} requests"
        plans = {
            1: ({"action": "crawl.run", "why": "crawl first, it is cheap", "expected": {"requests": 30}}, True),
            2: ({"action": "crawl.run", "why": why, "expected": {"requests": 30}, "args": {"budget": 9}}, True),
            3: ({"action": "crawl.run", "why": why, "expected": {"requests": 30}}, False),
            4: ({"action": "context.infer", "why": "fragments after the crawl", "expected": {}}, False),
            5: ({"action": "fuzz.baseline", "why": why, "expected": {"requests": 10 ** 6}}, True),
            6: ({"action": "fuzz.baseline", "why": why, "expected": {"requests": 120}}, False),
            7: ({"action": "fuzz.endpoints", "why": why, "expected": {"requests": 80}}, True),
        }
        if self.step in plans:
            plan, denied = plans[self.step]
        elif stop == "None" and self.step < 30:
            plan, denied = (({"action": "wordlist.plan", "why": "next batch", "expected": {}}, False)
                            if self.step % 2 == 0 else
                            ({"action": "fuzz.endpoints", "why": why, "expected": {"requests": int(budget) - 10}},
                             False))
        elif not getattr(self, "_params_done", False):
            self._params_done = True
            plan, denied = {"action": "fuzz.params", "why": why, "expected": {"requests": 200}}, False
        else:
            plan, denied = {"action": "finish", "why": "stop rule reached"}, False
        if denied:
            self.denied_rows = rows
        return type("R", (), {"content": json.dumps(plan)})()


class OrchestratorTests(_Lab):
    def session(self, name, **kwargs):
        session = DiscoverySession(self.target, authorize_target(self.target), self.config,
                                   output_dir=self.tmp / name, params=PARAMS, engine_params=FAST,
                                   ground_truth=sorted(lab.GROUND_TRUTH), public_params=_public_params(PARAMS),
                                   **kwargs)
        session.open()
        return session

    def test_llm_plans_through_mcp_and_guardrails(self):
        llm = ScriptedLLM(self.server)
        session = self.session("llm")
        orchestrator = LLMOrchestrator(session, llm)
        import asyncio
        names = {t.name for t in asyncio.run(orchestrator.server.list_tools())}
        self.assertEqual(names, set(TOOLS))
        summary = orchestrator.run()
        report = session.finish()
        self.assertEqual(llm.violations, [])
        self.assertIsNone(summary["fallback"], summary)
        records = read_journal(self.tmp / "llm" / "journal.jsonl")
        denied = [(r["payload"]["guardrail"], r["payload"]["stop_reason"]) for r in records
                  if r["kind"] == "action_denied"]
        self.assertEqual(denied, [("G1", "plan_rejected_schema"), ("G1", "plan_rejected_schema"),
                                  ("G3", "budget_exceeded")])
        refused = [r["payload"]["code"] for r in records if r["kind"] == "action_refused"]
        self.assertEqual(refused, ["plan_required"])
        actions = [r["payload"] for r in records if r["kind"] == "action"]
        self.assertTrue(all(a["why"] and "expected" in a for a in actions))
        self.assertTrue(HIDDEN <= {f["path"] for f in report["endpoints"]["verified"]})
        self.assertEqual(report["metrics"]["precision"], 1.0, report["metrics"].get("false_positives"))
        self.assertEqual(report["http_dispatches"], len(self.rows()))
        self.assertTrue(report["parameters"])

    def test_unusable_llm_falls_back_to_deterministic_driver(self):
        class Garbage:
            def invoke(self, messages):
                return type("R", (), {"content": "I would rather chat"})()

        session = self.session("fallback")
        summary = LLMOrchestrator(session, Garbage()).run()
        report = session.finish()
        self.assertEqual(summary["fallback"], "llm_invalid_answers")
        self.assertEqual(summary["actions"], 1)   # only the code-issued initial scope.status
        self.assertTrue(HIDDEN <= {f["path"] for f in report["endpoints"]["verified"]})
        self.assertEqual(report["http_dispatches"], len(self.rows()))

    def test_kg_prior_from_an_earlier_run(self):
        kg_path = self.tmp / "kg.json"
        first = self.run_lab(self.tmp / "kg1", kg=LocalKnowledgeGraph(kg_path))
        second = self.run_lab(self.tmp / "kg2", kg=LocalKnowledgeGraph(kg_path))
        self.assertEqual(len(LocalKnowledgeGraph(kg_path).runs), 2)
        context = [r for r in read_journal(self.tmp / "kg2" / "journal.jsonl") if r["kind"] == "context"][0]
        self.assertGreater(context["payload"]["kg_prior_words"], 0)
        text = kg_path.read_text(encoding="utf-8")
        self.assertNotIn("127.0.0.1", text)
        self.assertNotIn("/api/", text)
        for report in (first, second):
            self.assertEqual(report["metrics"]["precision"], 1.0)
            self.assertTrue(HIDDEN <= {f["path"] for f in report["endpoints"]["verified"]})


class MCPStdioTests(_Lab):
    """Real JSON-RPC over stdio: scripts/run_mcp_server.py as a subprocess, mcp ClientSession here."""

    def test_stdio_server_guardrails_and_report(self):
        import asyncio
        from mcp import ClientSession
        from mcp.client.stdio import StdioServerParameters, stdio_client
        out = self.tmp / "mcp"
        env = dict(os.environ, PYTHON_DOTENV_DISABLED="1", PYTHONIOENCODING="utf-8", LANGSMITH_TRACING="false",
                   LANGCHAIN_TRACING_V2="false")
        server = StdioServerParameters(command=sys.executable, cwd=str(ROOT), env=env, args=[
            "-B", str(ROOT / "scripts" / "run_mcp_server.py"), "--target", self.target.url,
            "--max-requests", "300", "--rate", "50", "--output-dir", str(out)])
        seen = {}

        async def client():
            with open(os.devnull, "w") as errlog:
                async with stdio_client(server, errlog=errlog) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        seen["tools"] = {t.name for t in (await session.list_tools()).tools}
                        call = lambda name, args: session.call_tool(name, args)
                        status = json.loads((await call("scope.status", {"why": "initial status",
                                                                          "expected": {"requests": 0}})).content[0].text)
                        seen["budget"] = status["result"]["budget_left"]
                        denied = await call("crawl.run", {"why": "no measured number", "expected": {"requests": 30}})
                        seen["denied"] = json.loads(denied.content[0].text)
                        seen["rows_after_denial"] = len(self.rows())
                        crawl = await call("crawl.run", {"why": f"budget left {seen['budget']}",
                                                         "expected": {"requests": 90}})
                        seen["crawl"] = json.loads(crawl.content[0].text)["status"]

        asyncio.run(client())
        self.assertEqual(seen["tools"], set(TOOLS))
        self.assertEqual(seen["budget"], 300)
        self.assertEqual((seen["denied"]["guardrail"], seen["denied"]["stop_reason"]), ("G1", "plan_rejected_schema"))
        self.assertEqual(seen["rows_after_denial"], 0)
        self.assertEqual(seen["crawl"], "executed")
        deadline = time.monotonic() + 30
        while not (out / "report.json").exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        report = json.loads((out / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["http_dispatches"], len(self.rows()))
        self.assertGreater(len(self.rows()), 0)
        self.assertFalse(any(r["auth"] for r in self.rows()))


if __name__ == "__main__":
    unittest.main()
