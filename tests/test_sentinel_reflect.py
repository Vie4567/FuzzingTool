"""Vòng phản tỉnh tất định: cắt state an toàn, distill, cổng kiểm chứng, steer budget theo prefix.

Offline: lab loopback 127.0.0.1 port 0, không LLM, graph là FileGraph trong thư mục tạm.
"""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from discovery_lab import start_lab
from src.discovery import reflect
from src.discovery.journal import AuditJournal
from src.sentinel import session
from src.sentinel.brain import fit_state
from src.sentinel.debuglog import DebugLog, read_log
from src.sentinel.graph import FileGraph, extract
from src.sentinel.hostrun import Params

CONFIG = {"http_max_requests": 600, "http_rate_limit": 50, "http_timeout_seconds": 3,
          "pipeline_timeout_seconds": 120}


def turn(sent, hits):
    return {"sent": sent, "hits": hits, "rewarded": hits, "unstable": 0, "expected_new_tp": None}


def report(stop="max_turns", branches=(), host="h.test", port=443, tech=("nginx",), lessons=()):
    return {"host": host, "port": port, "target": f"https://{host}/", "stop_reason": stop, "requests": 100,
            "tech": list(tech), "context": {"domain": "shop"}, "parameters": [], "metrics": {},
            "branches": [{"prefix": p, "budget": 50, "spent": s, "closed": None, "history": [turn(s, h)],
                          "words": {}} for p, s, h in branches], "lessons": list(lessons)}


def verdict(path, words, hit):
    return {"kind": "verdict", "payload": {
        "candidate": [path, "seclists", "g", words],
        "verdict": {"verdict": "verified" if hit else "not_found", "status_code": 200 if hit else 404}}}


def write_run(base, name, rep, records=()):
    host_dir = Path(base) / name / "hosts" / "h"
    host_dir.mkdir(parents=True)
    (host_dir / "report.json").write_text(json.dumps(rep), encoding="utf-8")
    journal = AuditJournal(host_dir / "journal.jsonl")   # chuỗi hash thật, như run thật
    for record in records:
        journal.append(record["kind"], record["payload"])
    journal.close()
    return host_dir


class FitStateTests(unittest.TestCase):
    def test_small_state_is_unchanged_json(self):
        state = {"a": [1, 2], "knowledge": {"lessons_success": []}}
        self.assertEqual(json.loads(fit_state(state, 1000)), state)

    def test_knowledge_is_shed_before_task_state_and_result_is_valid_json(self):
        state = {"branches": [{"prefix": f"/p{i}"} for i in range(20)],
                 "knowledge": {"lessons_success": [{"text": "x" * 200}] * 40, "similar": ["y" * 50] * 40}}
        task = len(json.dumps({"branches": state["branches"], "knowledge": {}, "_truncated": ["knowledge"]}))
        out = json.loads(fit_state(state, task + 400))   # luôn parse được
        self.assertEqual(out["branches"], state["branches"])   # trạng thái task còn nguyên
        self.assertIn("knowledge", out["_truncated"])
        self.assertLess(len(json.dumps(out.get("knowledge", {}))), len(json.dumps(state["knowledge"])))

    def test_long_task_lists_are_halved_not_cut_mid_string(self):
        state = {"observed_paths": [f"/very/long/path/number/{i}" for i in range(2000)]}
        text = fit_state(state, 3000)
        self.assertLessEqual(len(text), 3000)
        out = json.loads(text)
        self.assertEqual(out["observed_paths"][0], "/very/long/path/number/0")
        self.assertIn("lists", out["_truncated"])

    def test_unshrinkable_state_fails_closed(self):
        self.assertEqual(json.loads(fit_state({"blob": "z" * 5000}, 100)), {"_truncated": ["state"]})


class DistillTests(unittest.TestCase):
    def test_numeric_lessons_without_llm(self):
        rep = report(branches=[("/api", 40, 5), ("/images", 60, 0), ("/tiny", 10, 0), ("/", 300, 0)])
        records = [verdict(f"/api/users/{i}", ["api", "users", "v", "1"], i < 4) for i in range(8)]
        lessons = reflect.distill(rep, records)
        got = {(x["kind"], x["query"], x["prefix"] or x["fragment"]) for x in lessons}
        self.assertIn(("failure", "prefix_zero_hits", "/images"), got)
        self.assertIn(("success", "prefix_productive", "/api"), got)
        self.assertIn(("success", "fragment_hit_rate", "users"), got)
        self.assertNotIn("/tiny", {x["prefix"] for x in lessons})   # < MIN_TRIALS
        self.assertFalse({"v", "1"} & {x["fragment"] for x in lessons})   # không phải từ có nghĩa
        self.assertNotIn("/", {x["prefix"] for x in lessons})       # gốc không phải bằng chứng
        self.assertEqual(lessons, reflect.distill(rep, records))     # tất định

    def test_blocked_or_rate_limited_runs_teach_nothing(self):
        for stop in ("blocked", "stopped_http_429", "retry_after", "unreachable", "stopped_pipeline_deadline"):
            with self.subTest(stop=stop):
                self.assertEqual(reflect.distill(report(stop=stop, branches=[("/images", 99, 0)]), []), [])
        for stop in (None, "max_turns", "stopped_http_request_budget", "all_branches_closed"):
            with self.subTest(stop=stop):
                self.assertTrue(reflect.healthy(stop))

    def test_prefix_is_templated_no_concrete_ids(self):
        lessons = reflect.distill(report(branches=[("/u/12345", 50, 0)]), [])
        self.assertEqual(lessons[0]["prefix"], "/u/{int}")
        self.assertNotIn("12345", json.dumps(lessons))

    def test_merge_dedups_llm_and_numeric(self):
        numeric = [{"kind": "failure", "query": "prefix_zero_hits", "prefix": "/a", "fragment": None, "text": "n"}]
        llm = [dict(numeric[0], text="llm name"), {"kind": "success", "query": "fragment_hit_rate",
                                                   "prefix": None, "fragment": "x", "text": "y"}]
        merged = reflect.merge(llm, [dict(numeric[0], support={"trials": 40, "hits": 0})])
        self.assertEqual([x["text"] for x in merged], ["llm name", "y"])   # LLM đặt tên
        self.assertEqual(merged[0]["support"], {"trials": 40, "hits": 0})  # số liệu từ distill


class SteerMathTests(unittest.TestCase):
    def test_weights_need_two_agreeing_healthy_runs(self):
        dead = {"/img": [("r1", 60, 0, True), ("r2", 60, 0, True)]}
        self.assertEqual(reflect.prefix_weights(dead, ["/img", "/"]), {"/img": 0.5, "/": 1.0})
        one = {"/img": [("r1", 60, 0, True)]}
        self.assertEqual(reflect.prefix_weights(one, ["/img"])["/img"], 1.0)
        poisoned = {"/img": [("r1", 60, 0, True), ("r2", 60, 0, False)]}
        self.assertEqual(reflect.prefix_weights(poisoned, ["/img"])["/img"], 1.0)
        small = {"/img": [("r1", 60, 0, True), ("r2", 5, 0, True)]}
        self.assertEqual(reflect.prefix_weights(small, ["/img"])["/img"], 1.0)
        good = {"/api": [("r1", 60, 4, True), ("r2", 60, 9, True)]}
        self.assertEqual(reflect.prefix_weights(good, ["/api"])["/api"], 1.5)

    def test_newer_contradicting_run_lifts_the_penalty(self):
        revived = {"/img": [("r1", 60, 0, True), ("r2", 60, 0, True), ("r3", 60, 2, True)]}
        self.assertEqual(reflect.prefix_weights(revived, ["/img"])["/img"], 1.0)

    def test_split_never_starves_and_never_exceeds_total(self):
        shares = reflect.split_budget(100, {"/a": 0.5, "/b": 1.0, "/c": 1.5})
        self.assertLessEqual(sum(shares.values()), 100)
        self.assertGreater(shares["/a"], 0)
        self.assertLess(shares["/a"], shares["/b"])
        self.assertLess(shares["/b"], shares["/c"])
        self.assertEqual(sum(reflect.split_budget(3, {"/a": 0.5, "/b": 1, "/c": 9}).values()), 3)
        self.assertEqual(reflect.split_budget(0, {"/a": 1.0}), {"/a": 0})


class GraphGateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name)
        self.graph = FileGraph(self.tmp / "g.json")

    def sync(self, name, rep, records=()):
        host_dir = write_run(self.tmp, name, rep, records)
        self.graph.write(*extract(host_dir, name))

    def test_prefix_lesson_needs_retain_runs_on_same_host(self):
        lesson = {"kind": "failure", "query": "prefix_zero_hits", "prefix": "/images", "text": "x"}
        self.sync("r1", report(branches=[("/images", 60, 0)]))
        self.assertEqual(self.graph.proves(lesson, "h.test", 443), 0)          # mới 1 run
        self.sync("r2", report(stop="blocked", branches=[("/images", 60, 0)]))
        self.assertEqual(self.graph.proves(lesson, "h.test", 443), 0)          # run bị chặn không tính
        self.sync("r3", report(branches=[("/images", 60, 0)], host="other.test"))
        self.assertEqual(self.graph.proves(lesson, "h.test", 443), 0)          # host khác không tính
        self.sync("r4", report(branches=[("/images", 60, 0)]))
        self.assertEqual(self.graph.proves(lesson, "h.test", 443), 2)
        self.assertEqual(self.graph.proves(lesson), 0)                          # không host -> không chứng minh

    def test_fragment_needs_enough_pooled_trials(self):
        lesson = {"kind": "success", "query": "fragment_hit_rate", "fragment": "users", "text": "x"}
        self.sync("r1", report(), [verdict("/users", ["users"], True)])
        self.assertEqual(self.graph.proves(lesson), 0)
        self.sync("r2", report(), [verdict(f"/users/{i}", ["users"], i == 0) for i in range(6)])
        self.assertEqual(self.graph.proves(lesson), 2)

    def test_lessons_rank_by_support_and_prefix_lessons_stay_on_their_host(self):
        weak = {"kind": "success", "query": "fragment_hit_rate", "fragment": "weak", "text": "weak"}
        strong = {"kind": "success", "query": "fragment_hit_rate", "fragment": "strong", "text": "strong"}
        local = {"kind": "success", "query": "prefix_productive", "prefix": "/api", "text": "local"}
        self.sync("r1", report(lessons=[strong, local]))
        self.sync("r2", report(lessons=[strong, weak]))
        self.sync("r3", report(lessons=[strong]))
        rows = self.graph.lessons(("nginx",), None, "success", host="h.test:443")
        self.assertEqual([r["text"] for r in rows], ["strong", "weak", "local"][:len(rows)])
        self.assertEqual(rows[0]["support"], 3)
        self.assertIn("local", [r["text"] for r in rows])
        other = self.graph.lessons(("nginx",), None, "success", host="other.test:443")
        self.assertNotIn("local", [r["text"] for r in other])
        self.assertEqual(sum(1 for n in self.graph.nodes.values() if n[0] == "Lesson"), 3)   # gộp, không nhân bản


class SteerLoopbackTests(unittest.TestCase):
    """Lab thật: graph đã chứa 2 run lành mạnh nói /products chết -> _plan dịch budget, không loại nhánh."""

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

    def scan(self, name, graph, **params):
        directory = self.tmp / name
        directory.mkdir()
        session.write_json(directory / "hosts.json", [{"url": self.server.origin + "/", "host": "127.0.0.1",
                                                       "approved": True}])
        result = session.scan(directory, config=CONFIG, log=DebugLog(directory / "debug.jsonl", console="off"),
                              lab=[f"127.0.0.1:{self.server.server_port}"], graph=graph,
                              params=Params(max_turns=6, **params))[0]
        self.assertEqual(result["status"], "done", list(read_log(directory / "debug.jsonl", level="error")))
        host_dir = next(directory.glob("hosts/*"))
        records = [json.loads(x) for x in (host_dir / "journal.jsonl").read_text(encoding="utf-8").splitlines()]
        return json.loads((host_dir / "report.json").read_text(encoding="utf-8")), records

    def seed(self, graph, prefix):
        port = self.server.server_port
        for name in ("old1", "old2"):
            host_dir = write_run(self.tmp, name, report(branches=[(prefix, 80, 0)], host="127.0.0.1", port=port))
            graph.write(*extract(host_dir, name))

    def test_offline_run_proposes_lessons_without_graph(self):
        rep, _records = self.scan("nograph", None)
        self.assertEqual(rep["lessons"], [])
        self.assertTrue(rep["lessons_proposed"] or all(
            sum(t["sent"] for t in b["history"]) < reflect.MIN_TRIALS for b in rep["branches"]))
        for lesson in rep["lessons_proposed"]:
            self.assertIn(lesson["query"], ("prefix_zero_hits", "prefix_productive", "fragment_hit_rate"))

    def test_proven_dead_prefix_gets_smaller_initial_share_but_is_still_planned(self):
        cold, _ = self.scan("cold", FileGraph(self.tmp / "cold.json"))
        prefixes = [b["prefix"] for b in cold["branches"] if b["prefix"] != "/"]
        self.assertTrue(prefixes, cold["branches"])
        target = prefixes[0]
        graph = FileGraph(self.tmp / "warm.json")
        self.seed(graph, target)
        warm, records = self.scan("warm", graph)
        steer = [r["payload"] for r in records if r["kind"] == "steer"]
        self.assertEqual(steer, [{"weights": {target: reflect.FAILURE_WEIGHT}}])
        plan = next(r["payload"] for r in records if r["kind"] == "decision" and r["payload"]["type"] == "plan_write")
        budgets = {b["prefix"]: b["budget"] for b in plan["used"]["args"]["branches"]}
        self.assertGreater(budgets[target], 0)                                   # dịch, không loại
        self.assertLess(budgets[target], max(v for p, v in budgets.items() if p != target))
        self.assertIn(target, [b["prefix"] for b in warm["branches"]])
        off, records = self.scan("off", graph, prefix_steer=False)
        self.assertFalse([r for r in records if r["kind"] == "steer"])


if __name__ == "__main__":
    unittest.main()
