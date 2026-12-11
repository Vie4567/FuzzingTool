"""Sentinel: LLM planner tinh chỉnh chỉ số chạy (run.tune) và xử lý sự cố ngay khi target chặn
(incident.respond: WAF, 429 cooldown, breaker, đổi route) nhưng không vượt trần người điều hành.

Unit cho AIMD/tool schema, loopback 127.0.0.1 cho act/shadow/offline/resume. LLM giả, không mạng ngoài.
"""
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from discovery_lab import LabHandler, start_lab
from src.engine.aimd import AIMDController, AIMDParams
from src.sentinel import session
from src.sentinel.debuglog import DebugLog
from src.sentinel.hostrun import HostRun, Params
from src.sentinel.tools import ToolServers

CONFIG = {"http_max_requests": 300, "http_rate_limit": 50, "http_timeout_seconds": 3,
          "pipeline_timeout_seconds": 120}


def quiet(path=None):
    return DebugLog(path, console="off")


class Throttled(LabHandler):
    """Lab trả 429 + Retry-After: 1 ở các request thứ `throttle_at` (giả target đòi giảm tốc)."""

    def _get(self):
        server = self.server
        with server.lock:
            server.count += 1
            hit = server.count in server.throttle_at
        if not hit:
            return super()._get()
        with server.lock:
            server.rows.append({"path": self.path.split("?", 1)[0], "status": 429})
        self.send_response(429)
        self.send_header("Retry-After", "1")
        self.send_header("Content-Length", "0")
        self.end_headers()


class TuneLLM:
    """Trả lời run.tune / incident.respond bằng giá trị cho trước; các tool khác trả lời trung tính."""

    def __init__(self, tune, incident=None):
        self.tune, self.incident, self.offers, self.states = tune, incident or {}, [], []

    def invoke(self, messages, *args, **kwargs):
        offered = json.loads(messages[-1][1].split("\n", 1)[0][len("TOOLS: "):])
        self.offers.append(sorted(offered))
        if "incident.respond" in offered:
            self.states.append(json.loads(messages[-1][1].split("\n")[2]))
            action, args = "incident.respond", self.incident
        elif "run.tune" in offered:
            action, args = "run.tune", self.tune
        elif "plan.write" in offered:
            action, args = "plan.write", {"branches": []}
        elif "budget.allocate" in offered:
            action, args = "budget.allocate", {}
        elif "plan.revise" in offered:
            action, args = "plan.revise", {"decision": "keep"}
        elif "wordlist.rank" in offered:
            action, args = "wordlist.rank", {"scores": {}}
        else:
            action, args = "fuzz.endpoints", {"batch": 30}
        return SimpleNamespace(content=json.dumps(
            {"action": action, "args": args, "why": "rtt p50 0.01s", "expected": {"requests": 1}}))


class UnitTests(unittest.TestCase):
    def test_aimd_retune_never_exceeds_initial_limit(self):
        aimd = AIMDController(AIMDParams(start_rps=10, max_rps=50), ceiling=10)
        self.assertEqual(aimd.retune(40), 10.0)            # trên trần ban đầu -> kẹp
        self.assertEqual(aimd.rps, 10.0)
        # Live cab.vn: LLM xin 0.5 khi breaker mở nhưng bị đẩy lên min_rps 1.0. Đi chậm luôn an
        # toàn hơn: retune được xuống dưới min_rps (sàn RETUNE_FLOOR 0.1) và backoff không kéo lên lại.
        slow = AIMDController(AIMDParams(start_rps=10, max_rps=50), ceiling=2)
        self.assertEqual(slow.retune(0.5), 0.5)
        self.assertEqual(slow.rps, 0.5)
        slow.record(overloaded=True)
        slow.halve_after_recovery()
        self.assertLessEqual(slow.rps, 0.5)
        self.assertEqual(slow.retune(0.01), 0.1)           # dưới sàn của run.tune -> kẹp
        self.assertEqual(slow.rps, 0.1)
        self.assertEqual(aimd.retune(0.2), 0.2)
        self.assertEqual(aimd.rps, 0.2)
        self.assertEqual(aimd.retune(4), 4.0)              # chưa có backoff -> nâng ngay
        self.assertEqual(aimd.rps, 4.0)
        aimd.record(overloaded=True)                       # target báo quá tải
        self.assertEqual(aimd.rps, 2.0)
        aimd.retune(10)                                    # có backoff -> chỉ mở trần, AIMD tự leo
        self.assertEqual((aimd.ceiling, aimd.rps), (10.0, 2.0))
        for _ in range(aimd.params.window):
            aimd.record(latency=0.01)
        self.assertLessEqual(aimd.rps, aimd.ceiling)

    def test_tune_tool_validates_ranges(self):
        tools = ToolServers(quiet())
        base = {"why": "n=1", "expected": {}, "action": "run.tune"}
        good = tools.call("planner", dict(base, args={"rate": 7, "inflight": 3, "agents": 2, "timeout": 2.5}))
        self.assertEqual(good["args"], {"rate": 7.0, "inflight": 3, "agents": 2, "timeout": 2.5})
        self.assertEqual(tools.call("planner", dict(base, args={}))["args"], {})
        for args in ({"rate": 0}, {"rate": 999}, {"rate": True}, {"rate": "5"}, {"inflight": 17},
                     {"inflight": 2.5}, {"agents": 0}, {"agents": 7}, {"timeout": 0}, {"timeout": 1e9}):
            with self.subTest(args=args):
                self.assertIsNone(tools.call("planner", dict(base, args=args)))
        self.assertIsNone(tools.call("branch agent", dict(base, args={"rate": 5})))

    def test_incident_tool_validates_pause_and_close(self):
        tools = ToolServers(quiet())
        base = {"why": "429 x1", "expected": {}, "action": "incident.respond"}
        good = tools.call("planner", dict(base, args={"rate": 2, "pause": 30, "close": ["/static", "../x", 5]}))
        self.assertEqual(good["args"], {"rate": 2.0, "pause": 30.0, "close": ["/static"]})
        self.assertEqual(tools.call("planner", dict(base, args={}))["args"], {"pause": 0.0, "close": []})
        for args in ({"pause": -1}, {"pause": 301}, {"pause": "10"}, {"rate": 0}):
            with self.subTest(args=args):
                self.assertIsNone(tools.call("planner", dict(base, args=args)))

    def test_gate_reacts_inside_verify_but_never_while_holding_state(self):
        # Live api.beta.cab.vn: breaker mở khi verifier đang gửi sentinel (giữ `_verify`), sự cố
        # bị bỏ qua đến hết phiên. Giữ `_verify` vẫn phải phản ứng; giữ `_state` thì không (deadlock).
        import threading
        calls = []
        run = SimpleNamespace(_incidents=[{"event": "breaker_open"}], _react_lock=threading.Lock(),
                              _state=threading.RLock(), _verify=threading.RLock())
        run._react = lambda: calls.append("react")
        with run._verify:
            HostRun._gate(run)
        self.assertEqual(calls, ["react"])
        with run._state:
            HostRun._gate(run)
        self.assertEqual(calls, ["react"])
        run._incidents = []
        HostRun._gate(run)
        self.assertEqual(calls, ["react"])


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

    def report(self):
        return json.loads(next(self.tmp.glob("hosts/*/report.json")).read_text(encoding="utf-8"))

    def test_llm_tuning_is_clamped_to_operator_limits(self):
        config = dict(CONFIG, http_rate_limit=20)
        llm = TuneLLM({"rate": 40, "inflight": 16, "agents": 6, "timeout": 100})
        result = self.scan(llm=llm, config=config, params=Params(agents=2, inflight=4, max_turns=6))
        self.assertEqual(result["status"], "done", result)
        self.assertTrue(any("run.tune" in offer for offer in llm.offers))
        tunings = [r["payload"] for r in self.journal() if r["kind"] == "tuning"]
        self.assertTrue(tunings)
        self.assertEqual(tunings[0]["requested"], {"rate": 40.0, "inflight": 16, "agents": 6, "timeout": 100.0})
        self.assertEqual(tunings[0]["applied"], {"rate": 20.0, "inflight": 4, "agents": 2, "timeout": 3.0})
        self.assertEqual(tunings[0]["limits"], {"rate": 20.0, "inflight": 4, "agents": 2, "timeout": 3.0})
        report = self.report()
        self.assertEqual(report["tuning"], {"rate": 20.0, "inflight": 4, "agents": 2, "timeout": 3.0})
        for host in report["engine"].values():
            self.assertLessEqual(host["rps"], 20.0)
            self.assertLessEqual(host["rate_ceiling"], 20.0)
        self.assertLessEqual(len(self.server.rows), CONFIG["http_max_requests"])

    def test_llm_can_lower_rate_and_timeout(self):
        llm = TuneLLM({"rate": 8, "inflight": 1, "agents": 1, "timeout": 1.5})
        config = dict(CONFIG, http_max_requests=150)
        result = self.scan(llm=llm, config=config, params=Params(max_turns=3))
        self.assertEqual(result["status"], "done", result)
        report = self.report()
        self.assertEqual(report["tuning"], {"rate": 8.0, "inflight": 1, "agents": 1, "timeout": 1.5})
        main = report["engine"]["127.0.0.1"]
        self.assertLessEqual(main["rps"], 8.0)
        self.assertEqual((main["rate_ceiling"], main["timeout_cap"]), (8.0, 1.5))

    def test_shadow_records_but_does_not_apply_tuning(self):
        llm = TuneLLM({"rate": 3, "agents": 1})
        result = self.scan(llm=llm, params=Params(rollout="shadow", max_turns=4))
        self.assertEqual(result["status"], "done", result)
        records = self.journal()
        self.assertFalse([r for r in records if r["kind"] == "tuning"])
        tunes = [r["payload"] for r in records if r["kind"] == "decision" and r["payload"]["type"] == "tune"]
        self.assertTrue(tunes)
        self.assertTrue(all(t["source"] == "code" and t["llm_choice"] for t in tunes))
        self.assertEqual(self.report()["tuning"], {})

    def test_offline_run_never_tunes(self):
        result = self.scan(params=Params(max_turns=4))
        self.assertEqual(result["status"], "done", result)
        records = self.journal()
        self.assertFalse([r for r in records if r["kind"] == "tuning"])
        self.assertFalse([r for r in records if r["kind"] == "decision" and r["payload"]["type"] == "tune"])

    def throttle(self, *at):
        self.server.RequestHandlerClass = Throttled
        self.server.count, self.server.throttle_at = 0, set(at)

    def test_llm_handles_429_cooldown_immediately(self):
        self.throttle(120)
        llm = TuneLLM({}, incident={"rate": 4, "pause": 1, "close": ["/static"]})
        result = self.scan(llm=llm, params=Params(max_turns=6))
        self.assertEqual(result["status"], "done", result)
        records = self.journal()
        incidents = [r["payload"] for r in records
                     if r["kind"] == "decision" and r["payload"]["type"] == "incident"]
        self.assertTrue(incidents)
        self.assertEqual(incidents[0]["source"], "llm")
        self.assertIn("cooldown", incidents[0]["events"])
        self.assertIn("cooldown", [e["event"] for e in llm.states[0]["events"]])
        self.assertEqual(llm.states[0]["operator_limits"]["rate"], 50.0)
        # planner nhận bằng chứng đo được (không chỉ tên sự cố): 429 không phải 5xx
        evidence = llm.states[0]["evidence"]["anonymous"]
        self.assertEqual(evidence["diagnosis"], "no_5xx")
        self.assertGreater(evidence["window"], 0)
        self.assertIn("rate_limited", evidence["outcomes"])
        # LLM quyết ngay trong batch: giữa 429 và quyết định chỉ có các fetch đã nằm trong cửa sổ
        # inflight (tối đa 16), không phải cả batch còn lại.
        index = next(i for i, r in enumerate(records) if r["kind"] == "decision"
                     and r["payload"]["type"] == "incident")
        cooldown = next(i for i, r in enumerate(records) if r["kind"] == "engine.cooldown")
        self.assertLess(cooldown, index)
        between = [r for r in records[cooldown:index] if r["kind"] == "measured" and r["payload"]["attempted"]]
        self.assertLessEqual(len(between), 16)
        pauses = [r["payload"] for r in records if r["kind"] == "pause"]
        self.assertEqual(pauses[0]["applied"], 1.0)
        tuned = [r["payload"] for r in records if r["kind"] == "tuning"]
        self.assertEqual(tuned[0]["applied"]["rate"], 4.0)
        report = self.report()
        self.assertGreaterEqual(report["incidents_handled"], 1)
        self.assertLessEqual(report["engine"]["127.0.0.1"]["rps"], 4.0)
        closed = {b["prefix"]: b["closed"] for b in report["branches"]}
        if "/static" in closed:
            self.assertEqual(closed["/static"], "planner_incident")
        self.assertLessEqual(len(self.server.rows), CONFIG["http_max_requests"])

    def test_incidents_need_llm_and_respect_cap(self):
        for label, kwargs in (("offline", {}),
                              ("capped", {"llm": TuneLLM({}, incident={"pause": 1})})):
            with self.subTest(label=label):
                for old in self.tmp.glob("hosts/*"):
                    old.rename(self.tmp / f"old_{label}")
                self.throttle(60, 200)
                result = self.scan(params=Params(max_turns=4, max_incidents=0), **kwargs)
                self.assertEqual(result["status"], "done", result)
                records = self.journal()
                self.assertTrue([r for r in records if r["kind"] == "engine.cooldown"])
                self.assertFalse([r for r in records if r["kind"] == "decision"
                                  and r["payload"]["type"] == "incident"])
                self.assertFalse([r for r in records if r["kind"] == "pause"])

    def test_resume_restores_applied_tuning(self):
        original = HostRun._turn

        def crash(run, branch, number):
            original(run, branch, number)
            if number == 2:
                raise KeyboardInterrupt

        llm = TuneLLM({"rate": 30, "agents": 1, "inflight": 2})
        config = dict(CONFIG, http_max_requests=700)   # đủ cho pha tham số chạy trước vòng fuzz
        with patch.object(HostRun, "_turn", crash), self.assertRaises(KeyboardInterrupt):
            self.scan(llm=llm, config=config, params=Params(max_turns=6))
        result = self.scan(config=config, params=Params(max_turns=6))   # resume không có LLM
        self.assertEqual(result["status"], "done", result)
        report = self.report()
        self.assertEqual(report["tuning"], {"rate": 30.0, "agents": 1, "inflight": 2})
        self.assertLessEqual(report["engine"]["127.0.0.1"]["rate_ceiling"], 30.0)


if __name__ == "__main__":
    unittest.main()
