"""Sentinel: unit + loopback (lab tự dựng trên 127.0.0.1), LLM giả, không mạng ngoài."""
from collections import Counter
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from discovery_lab import start_lab
from src.coordinator.validation import InputValidationError
from src.engine.authorization import DispatchNotAuthorized
from src.engine.target import parse_target_url
from src.sentinel import critic, session
from src.sentinel.debuglog import DebugLog, read_log
from src.sentinel.hostrun import HostRun, Params
from src.sentinel.recon import enumerate_hosts
from src.sentinel.tools import ToolServers

CONFIG = {"http_max_requests": 700, "http_rate_limit": 50, "http_timeout_seconds": 3,
          "pipeline_timeout_seconds": 120}


def quiet(path=None):
    return DebugLog(path, console="off")


class FakeLLM:
    """Trả lời theo tool được chào trong prompt."""

    def __init__(self, broken=False):
        self.broken, self.prompts = broken, []

    def invoke(self, messages, *args, **kwargs):
        prompt = messages[-1][1]
        self.prompts.append(prompt)
        if self.broken:
            return SimpleNamespace(content="not json")
        offered = json.loads(prompt.split("\n", 1)[0][len("TOOLS: "):])
        if "plan.write" in offered:
            action, args = "plan.write", {"branches": [{"prefix": "/api/v1", "budget": 300},
                                                       {"prefix": "/evil", "budget": 9}]}
        elif "plan.revise" in offered:
            action, args = "plan.revise", {"decision": "close"}
        else:
            action, args = "fuzz.endpoints", {"batch": 40, "words": {"resources": ["invoices", "../x", "a b"]}}
        return SimpleNamespace(content=json.dumps(
            {"action": action, "args": args, "why": "budget 300", "expected": {"new_tp": 1, "requests": 40}}))


class UnitTests(unittest.TestCase):
    def test_tools_enforce_role_schema_and_words(self):
        tools = ToolServers(quiet())
        base = {"why": "n=1", "expected": {"requests": 1}}
        good = tools.call("branch agent", dict(base, action="fuzz.endpoints", args={
            "batch": 5, "words": {"resources": ["ok", "../etc", "a b"]}}))
        self.assertEqual(good["args"], {"batch": 5, "words": {"resources": ["ok"]}})
        for role, plan in (("branch agent", dict(base, action="plan.write", args={})),
                           ("planner", dict(base, action="fuzz.endpoints", args={"batch": 5})),
                           ("branch agent", {"action": "fuzz.endpoints", "args": {"batch": 5}}),
                           ("branch agent", dict(base, action="fuzz.endpoints", args={"batch": 5000})),
                           ("planner", dict(base, action="plan.revise",
                                            args={"decision": "replan", "hypotheses": ["only one"]}))):
            with self.subTest(role=role, plan=plan):
                self.assertIsNone(tools.call(role, plan))

    def test_critic_signals_and_tiers(self):
        turn = {"sent": 100, "hits": 0, "rewarded": 0, "unstable": 0, "expected_new_tp": None}
        self.assertEqual(critic.signals([turn], [], 0.0), [])
        self.assertEqual(critic.signals([turn, turn], [], 0.0)[0]["signal"], "zero_hits")
        self.assertEqual(critic.signals([turn, turn], [], 0.05)[0]["signal"], "low_yield")
        claim = dict(turn, expected_new_tp=4, sent=10)
        self.assertIn("below_claim", [s["signal"] for s in critic.signals([claim, claim], [], 0.0)])
        bad = [{"signal": "zero_hits"}]
        self.assertEqual(critic.tier(bad, 0, False), ("yellow", 1))
        self.assertEqual(critic.tier(bad, 1, False)[0], "orange")
        self.assertEqual(critic.tier(bad, 1, True)[0], "red")
        same = [{"status_code": 200, "content_length": 500, "verdict": "inconclusive"}] * 50
        self.assertEqual(critic.signals([], same, 0.0)[0]["signal"], "uniform_response")

    def test_guard_refuses_non_public_without_lab_flag(self):
        for url, addresses in (("http://127.0.0.1:81/", None), ("https://intranet.example/", ["10.0.0.5"]),
                               ("https://meta.example/", ["169.254.169.254"]),
                               ("https://mixed.example/", ["93.184.216.34", "127.0.0.1"])):
            with self.subTest(url=url), self.assertRaises(DispatchNotAuthorized):
                session.authorize(parse_target_url(url), resolver=lambda h, p: addresses)
        public = session.authorize(parse_target_url("https://ok.example/"),
                                   resolver=lambda h, p: ["93.184.216.34"])
        self.assertEqual(public.pins(), {"ok.example": "93.184.216.34"})
        allowed = session.authorize(parse_target_url("http://127.0.0.1:81/"), lab=["127.0.0.1:81"])
        self.assertEqual(allowed.kind, "lab")

    def test_recon_wildcard_and_approval(self):
        def resolver(host):
            if host in ("example.com", "api.example.com"):
                return ["93.184.216.34"]
            if host == "dev.example.com":
                return ["10.0.0.2"]
            return ["203.0.113.9"] if host.endswith(".example.com") else []

        with tempfile.TemporaryDirectory() as tmp:
            words = Path(tmp, "w.txt")
            words.write_text("api\ndev\nghost\n", encoding="utf-8")
            # amass bật nhưng không có binary -> bỏ qua êm (FileNotFoundError nuốt trong recon),
            # không gọi subprocess thật dù máy chạy test có cài amass
            with patch("src.sentinel.recon.amass_names", side_effect=FileNotFoundError("no amass")):
                hosts = enumerate_hosts("example.com", log=quiet(), wordlist=words, resolver=resolver, amass=True)
            self.assertEqual([h["host"] for h in hosts], ["api.example.com", "dev.example.com", "example.com"])
            self.assertFalse(any(h["approved"] for h in hosts))
            session.write_json(Path(tmp, "hosts.json"), hosts)
            with self.assertRaises(InputValidationError):
                session.scan(tmp, config=CONFIG, log=quiet())
            with self.assertRaises(InputValidationError):
                session.approve(tmp, hosts=["other.com"])
            rows = session.approve(tmp, all_unflagged=True)
            self.assertEqual({r["host"] for r in rows if r["approved"]}, {"api.example.com", "example.com"})

    def test_debuglog_filters_and_redacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            stream = io.StringIO()
            log = DebugLog(Path(tmp, "d.jsonl"), console="warning", stream=stream)
            log.bind(host="h:1").debug("http", "fetch", path="/a")
            log.warning("llm", "failed", authorization="Bearer abcdefghijklmnop")
            try:
                raise RuntimeError("boom")
            except RuntimeError:
                log.exception("session", "aborted")
            text = Path(tmp, "d.jsonl").read_text(encoding="utf-8")
            self.assertNotIn("abcdefghijklmnop", text)
            self.assertNotIn("http.fetch", stream.getvalue())
            self.assertEqual([r["event"] for r in read_log(Path(tmp, "d.jsonl"), host="h:1")], ["fetch"])
            errors = list(read_log(Path(tmp, "d.jsonl"), level="error"))
            self.assertIn("RuntimeError: boom", errors[0]["data"]["traceback"])


class LoopbackTests(unittest.TestCase):
    def setUp(self):
        self.server = start_lab()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name)
        env = patch.dict("os.environ", {"LLM_RESPONSE_LOG_PATH": str(self.tmp / "llm.jsonl")})
        env.start()
        self.addCleanup(env.stop)
        session.write_json(self.tmp / "hosts.json", [{"url": self.server.origin + "/", "host": "127.0.0.1",
                                                      "approved": True}])

    def scan(self, **kwargs):
        kwargs.setdefault("config", CONFIG)
        return session.scan(self.tmp, log=quiet(self.tmp / "debug.jsonl"),
                            lab=[f"127.0.0.1:{self.server.server_port}"], **kwargs)[0]

    def journal(self):
        path = next(self.tmp.glob("hosts/*/journal.jsonl"))
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def test_deterministic_run_stays_in_budget_and_logs(self):
        result = self.scan()
        self.assertEqual(result["status"], "done", result)
        self.assertIn("/api/v1/users/export", result["verified"])
        self.assertLessEqual(len(self.server.rows), CONFIG["http_max_requests"])
        self.assertEqual(result["requests"], len(self.server.rows))
        self.assertFalse([p for p in result["verified"] if p.startswith("/zz")])
        kinds = Counter(r["component"] for r in read_log(self.tmp / "debug.jsonl"))
        for component in ("guard", "session", "http", "grounding", "decision", "branch", "finding"):
            self.assertTrue(kinds[component], component)
        before = len(self.server.rows)
        again = self.scan()
        self.assertEqual((again["status"], len(self.server.rows)), ("done", before))

    def test_llm_act_and_shadow_record_both_choices(self):
        for rollout in ("act", "shadow"):
            with self.subTest(rollout=rollout):
                for old in self.tmp.glob("hosts/*"):
                    old.rename(self.tmp / f"old_{rollout}")
                llm = FakeLLM()
                result = self.scan(llm=llm, params=Params(rollout=rollout, max_turns=6))
                self.assertEqual(result["status"], "done", result)
                decisions = [r["payload"] for r in self.journal() if r["kind"] == "decision"]
                self.assertTrue(any(d["llm_choice"] for d in decisions))
                self.assertEqual({d["source"] for d in decisions if d["llm_choice"]},
                                 {"llm" if rollout == "act" else "code"})
                self.assertFalse(any("/evil" in row["path"] for row in self.server.rows))

    def test_broken_llm_falls_back(self):
        llm = FakeLLM(broken=True)
        result = self.scan(llm=llm, params=Params(max_turns=5))
        self.assertEqual(result["status"], "done", result)
        self.assertEqual(len(llm.prompts), 3)          # breaker mở sau 3 lỗi
        self.assertTrue(result["verified"])

    def test_resume_never_resends_reserved_requests(self):
        original = HostRun._turn

        def crash(run, branch, number):
            original(run, branch, number)
            if number == 2:
                raise KeyboardInterrupt

        with patch.object(HostRun, "_turn", crash), self.assertRaises(KeyboardInterrupt):
            self.scan()
        first = len(self.server.rows)
        done = {r["path"] for r in self.server.rows if "__sentinel" not in r["path"]}
        result = self.scan()
        self.assertEqual(result["status"], "done", result)
        self.assertLessEqual(len(self.server.rows), CONFIG["http_max_requests"])
        candidates = [r["payload"]["path"] for r in self.journal()
                      if r["kind"] == "reserved" and r["payload"]["kind"] == "candidate"]
        self.assertEqual([p for p, n in Counter(candidates).items() if n > 1], [])
        self.assertGreater(len(self.server.rows), first)
        self.assertTrue(done)

    def test_check_and_refusal_send_nothing(self):
        refused = session.scan(self.tmp, config=CONFIG, log=quiet())[0]
        self.assertEqual(refused["status"], "refused")
        self.assertEqual(self.server.rows, [])


if __name__ == "__main__":
    unittest.main()
