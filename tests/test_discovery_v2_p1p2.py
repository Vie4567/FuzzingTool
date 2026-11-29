"""Pipeline v2 P1/P2/T-12.3/F-14 unit tests: journal reopen + checkpoints, Critic,
Action Executor guardrails G0-G5, tool schema, KG store. No sockets (blocked)."""
import json
from pathlib import Path
import socket
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from src.discovery import critic
from src.discovery.candidates import Candidate
from src.discovery.journal import (AuditJournal, JournalCorrupt, SessionLock, load_checkpoint, read_journal,
                                   verify_journal)
from src.discovery.kg import CYPHER, LocalKnowledgeGraph, Neo4jKnowledgeGraph, run_record, wilson_lower
from src.discovery.ranking import KG_ESS_MAX, Ranker
from src.engine.authorization import ExecutionAuthorization
from src.engine.target import parse_target_url
from src.orchestrator import executor as ex
from src.orchestrator.tools import TOOLS, validate_args


def _no_network(*args, **kwargs):
    raise AssertionError("unit tests must not open sockets")


class _Offline(unittest.TestCase):
    def setUp(self):
        for target in ("socket.create_connection", "socket.socket.connect"):
            p = patch(target, side_effect=_no_network)
            p.start()
            self.addCleanup(p.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)


class JournalTests(_Offline):
    def test_reopen_continues_the_chain_and_tamper_fails_closed(self):
        path = self.tmp / "journal.jsonl"
        journal = AuditJournal(path)
        journal.append("a", {"n": 1})
        journal.checkpoint("cp", {"pairs": [["token", 1, 2]], "x": 3})
        journal.close()
        again, records = AuditJournal.reopen(path)
        self.assertEqual([r["kind"] for r in records], ["a", "checkpoint"])
        again.append("b", {})
        again.close()
        records = read_journal(path)
        self.assertEqual([r["seq"] for r in records], [1, 2, 3])
        self.assertEqual(load_checkpoint(self.tmp, records[1]), {"pairs": [["token", 1, 2]], "x": 3})
        # checkpoint file edited -> digest mismatch
        cp_file = self.tmp / records[1]["payload"]["file"]
        cp_file.write_bytes(cp_file.read_bytes().replace(b"3", b"4"))
        with self.assertRaises(JournalCorrupt) as caught:
            load_checkpoint(self.tmp, records[1])
        self.assertEqual(caught.exception.args[0], "checkpoint_digest_mismatch")
        # journal record edited -> hash mismatch; torn line -> malformed
        lines = path.read_text(encoding="utf-8").splitlines()
        path.write_text("\n".join([lines[0].replace('"n":1', '"n":2')] + lines[1:]) + "\n", encoding="utf-8")
        self.assertEqual(verify_journal(path)[2], "hash_mismatch")
        path.write_text("\n".join(lines) + "\n" + lines[-1][:20], encoding="utf-8")
        with self.assertRaises(JournalCorrupt):
            AuditJournal.reopen(path)

    def test_checkpoint_refuses_state_that_redaction_would_change(self):
        journal = AuditJournal(self.tmp / "journal.jsonl")
        self.addCleanup(journal.close)
        with self.assertRaises(ValueError):
            journal.checkpoint("bad", {"word_stats": {"token": [1, 2]}})   # a key redaction would mask
        self.assertEqual(list((self.tmp / "checkpoints").glob("*")), [])
        self.assertEqual(journal.seq, 0)

    def test_session_lock_is_exclusive(self):
        with SessionLock(self.tmp):
            with self.assertRaises(JournalCorrupt) as caught:
                SessionLock(self.tmp).__enter__()
            self.assertEqual(caught.exception.args[0], "session_locked")
        with SessionLock(self.tmp):   # released on exit
            pass


def _verdict(path, verdict, s1=True, directory="/app/"):
    return {"path": path, "verdict": verdict, "signals": {"S1": s1}, "baseline": {"directory": directory}}


class CriticTests(unittest.TestCase):
    def test_expected_yield_uses_group_posterior(self):
        batch = [Candidate("/a", "combiner", "g1"), Candidate("/b", "combiner", "g2")]
        self.assertAlmostEqual(critic.expected_yield(batch, {"g1": [9, 10]}), ((1 + 9) / 20 + 0.1) / 2)

    def test_low_yield_replans_with_bounded_changes(self):
        replan = critic.review(sent=100, hits=1, y_expected=0.1, verdicts=[], rho=0.2, style_min_share=0.15)
        self.assertEqual(replan["conditions"][0]["id"], "C1_low_yield")
        self.assertEqual(replan["changes"], {"rho_explore": 0.4, "style_min_share": 0.05})
        # not judged when the expectation is too small to test (expected hits < 3)
        self.assertIsNone(critic.review(sent=20, hits=0, y_expected=0.1, verdicts=[], rho=0.2,
                                        style_min_share=0.15))
        self.assertIsNone(critic.review(sent=100, hits=6, y_expected=0.1, verdicts=[], rho=0.2,
                                        style_min_share=0.15))

    def test_false_positive_share_recalibrates_directories(self):
        verdicts = [_verdict(f"/app/x{i}", "inconclusive") for i in range(4)] + \
                   [_verdict(f"/app/y{i}", "verified") for i in range(6)]
        replan = critic.review(sent=10, hits=6, y_expected=0.0, verdicts=verdicts, rho=0.2, style_min_share=0.15)
        self.assertEqual(replan["changes"], {"recalibrate": ["/app/"]})
        verdicts[4]["verdict"] = "verified"   # 3/10 = 30% is not > 30%
        verdicts[0]["verdict"] = "verified"
        self.assertIsNone(critic.review(sent=10, hits=7, y_expected=0.0, verdicts=verdicts, rho=0.2,
                                        style_min_share=0.15))

    def test_validate_replan(self):
        known = {"/app/"}
        cases = [({"changes": {"rho_explore": 0.3}}, "replan_rejected_no_cause"),
                 ({"cause": "x", "changes": {}}, "replan_rejected_no_change"),
                 ({"cause": "x", "changes": {"rho_explore": 0.9}}, "replan_rejected_bounds"),
                 ({"cause": "x", "changes": {"style_min_share": 0.2}}, "replan_rejected_bounds"),
                 ({"cause": "x", "changes": {"recalibrate": ["/etc/"]}}, "replan_rejected_unknown_directory"),
                 ({"cause": "x", "changes": {"batch_size": 5000}}, "replan_rejected_unknown_change")]
        for replan, code in cases:
            with self.subTest(code=code):
                self.assertEqual(critic.validate_replan(replan, known)[:2], (False, code))
        ok, code, clean = critic.validate_replan({"cause": "SPA", "changes": {"recalibrate": ["/app/"],
                                                                               "rho_explore": 0.3}}, known)
        self.assertTrue(ok)
        self.assertEqual(clean["changes"], {"recalibrate": ["/app/"], "rho_explore": 0.3})


def _view(**overrides):
    target = parse_target_url("http://127.0.0.1:8080/")
    view = {"authorization": ExecutionAuthorization.for_loopback_lab([8080]), "target": target,
            "numbers_seen": {50.0, 0.06, 6.0}, "budget_left": 500, "host": {"state": "scanning", "breaker": "closed"},
            "history": [], "actions": 0, "max_actions": 80, "stop_reason": None}
    view.update(overrides)
    return view


def _plan(action="fuzz.endpoints", **overrides):
    plan = {"action": action, "args": {}, "why": "round 0 yield was 0.06 on 50 candidates",
            "expected": {"requests": 60}}
    plan.update(overrides)
    return plan


def _chain(plan, view):
    for name, guard in ex.GUARDRAILS:
        code = guard(plan, view)
        if code:
            return name, code
    return None


class GuardrailTests(unittest.TestCase):
    def test_valid_plan_passes_every_guardrail(self):
        self.assertIsNone(_chain(_plan(), _view()))
        self.assertIsNone(_chain(_plan("eval.wordlist", why="metrics after the round", expected={}), _view()))

    def test_g0_production_gate_first(self):
        target = parse_target_url("https://www.example.com/")
        self.assertEqual(_chain(_plan(why="no"), _view(target=target)), ("G0", "production_gate_closed"))
        self.assertEqual(_chain(_plan(), _view(authorization=None)), ("G0", "production_gate_closed"))
        # a non-HTTP tool is not gated
        self.assertIsNone(ex.g0_production_gate(_plan("journal.status", why="status check", expected={}),
                                                _view(target=target)))

    def test_g1_schema(self):
        cases = {"no why": _plan(why=""), "short why": _plan(why="go"),
                 "no expected": _plan(expected=None), "no requests": _plan(expected={"new_tp": 3}),
                 "bool requests": _plan(expected={"requests": True}),
                 "uncited number": _plan(why="I think this round will be productive"),
                 "invented number": _plan(why="yield was 0.42 last time"),
                 "unknown action": _plan("scope.approve_host"), "unknown arg": _plan(args={"budget": 10 ** 6}),
                 "bool rps": _plan(args={"rps": True}), "extra key": dict(_plan(), override=True)}
        for name, plan in cases.items():
            with self.subTest(name):
                self.assertEqual(_chain(plan, _view()), ("G1", "plan_rejected_schema"))
        self.assertIsNone(_chain(_plan(why="baseline yield 6% over 50 requests"), _view()))

    def test_g2_to_g5(self):
        self.assertEqual(_chain(_plan(args={"rps": 5}), _view()), None)
        spec = TOOLS["fuzz.endpoints"]
        self.assertIsNone(validate_args(spec, {"rps": 5}))
        self.assertEqual(_chain(_plan(expected={"requests": 501}), _view()), ("G3", "budget_exceeded"))
        self.assertEqual(_chain(_plan(), _view(actions=80)), ("G3", "budget_exceeded"))
        self.assertEqual(_chain(_plan(), _view(host={"state": "stopped_blocked"})), ("G4", "host_unavailable"))
        self.assertEqual(_chain(_plan(), _view(host={"state": "scanning", "breaker": "open"})),
                         ("G4", "host_unavailable"))
        key = ("fuzz.endpoints", "{}")
        self.assertEqual(_chain(_plan(), _view(history=[key, key])), ("G5", "agent_loop_detected"))
        self.assertIsNone(_chain(_plan(), _view(history=[key])))
        self.assertEqual(_chain(_plan(), _view(stop_reason="D4_duplicates")), ("G5", "agent_loop_detected"))
        self.assertIsNone(_chain(_plan("fuzz.params"), _view(stop_reason="D4_duplicates")))

    def test_g2_scope_denied_for_unapproved_host(self):
        auth = ExecutionAuthorization.for_loopback_lab([9999])   # target port 8080 not approved
        self.assertEqual(_chain(_plan(), _view(authorization=auth)), ("G2", "scope_denied"))

    def test_no_tool_can_change_scope_budget_or_rate(self):
        arguments = {arg for spec in TOOLS.values() for arg in spec.args}
        self.assertEqual(arguments, {"rps", "use_advisor", "size", "cause", "changes"})
        self.assertEqual({n for n in TOOLS if n.startswith("scope.")}, {"scope.status"})
        self.assertFalse(TOOLS["scope.status"].http)

    def test_cited_numbers(self):
        self.assertEqual(ex.cited_numbers("yield 6% on 50, rps 2.5"), {6.0, 50.0, 2.5})


class KnowledgeGraphTests(_Offline):
    def _run(self, host, hits_paths, techs=("spring",), domain="ecommerce"):
        sent = [Candidate(p, "combiner", "g", tuple(w for w in p.strip("/").split("/"))) for p in
                hits_paths + ["/api/missing"]]
        findings = {p: {"verdict": "verified"} for p in hits_paths}
        findings["/api/missing"] = {"verdict": "not_found"}
        return run_record(host=host, techs=techs, domain=domain, sent=sent, findings=findings, metrics={},
                          config_hash="c", scope_hash=None)

    def test_stores_statistics_only_and_feeds_the_prior(self):
        kg = LocalKnowledgeGraph(self.tmp / "kg.json")
        kg.write_run(self._run("shop.customer-a.test", ["/api/orders", "/actuator/health"]))
        text = (self.tmp / "kg.json").read_text(encoding="utf-8")
        self.assertNotIn("customer-a", text)
        self.assertNotIn("/api/orders", text)
        prior = kg.prior_for(["spring"])
        self.assertEqual(prior["actuator"], (1, 1))
        self.assertEqual(prior["missing"], (0, 1))
        self.assertEqual(kg.prior_for(["django"]), {})
        self.assertIn("orders", kg.prior_for([], "ecommerce"))
        ranker = Ranker({"actuator"}, kg_prior={"actuator": (300, 300)})
        self.assertAlmostEqual(ranker.k("actuator"), (KG_ESS_MAX + 1) / (KG_ESS_MAX + 10))   # ESS capped

    def test_pmi_needs_five_cooccurrences(self):
        kg = LocalKnowledgeGraph(self.tmp / "kg.json")
        for i in range(4):
            kg.write_run(self._run(f"h{i}.test", ["/orders/export", f"/x{i}"]))
        self.assertEqual(kg.suggestions(["orders"]), [])
        kg.write_run(self._run("h9.test", ["/orders/export", "/y"]))
        self.assertEqual(kg.suggestions(["orders"]), ["export"])

    def test_lessons_are_measured_not_trusted_and_purge(self):
        kg = LocalKnowledgeGraph(self.tmp / "kg.json")
        claim = {"query": "fragment_hit_rate", "fragment": "actuator", "tech": "spring"}
        kg.write_run(self._run("a.test", ["/actuator/health"]))
        self.assertEqual(kg.add_lesson("actuator is common", claim)["reason"], "lesson_support_too_low")
        self.assertEqual(kg.add_lesson("x", {"query": "MATCH (n) DETACH DELETE n"})["reason"], "lesson_query_invalid")
        kg.write_run(self._run("b.test", ["/actuator/health"]))
        kg.write_run(self._run("c.test", ["/other"]))
        kg.write_run(self._run("c.test", ["/actuator"]))
        lesson = kg.add_lesson("actuator on spring", claim)
        self.assertTrue(lesson["accepted"])
        self.assertEqual((lesson["hits"], lesson["support"]), (3, 3))
        self.assertAlmostEqual(lesson["confidence"], round(wilson_lower(3, 3), 4))
        removed = kg.purge_target(run_record(host="c.test", techs=(), domain=None, sent=[], findings={}, metrics={},
                                             config_hash="", scope_hash=None)["target_id"])
        self.assertEqual(removed, 2)
        self.assertEqual(len(LocalKnowledgeGraph(self.tmp / "kg.json").runs), 2)

    def test_neo4j_backend_sends_only_fixed_templates(self):
        sent = []
        canned = {CYPHER["prior"]: [{"word": "actuator", "hits": 1, "trials": 1}],
                  CYPHER["purge"]: [{"n": 1}], CYPHER["total_endpoints"]: [{"total": 1}]}

        class Session:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def run(self, query, **params):
                sent.append((query, params))
                return canned.get(query, [])

        record = self._run("shop.customer-a.test", ["/actuator/health"])
        kg = Neo4jKnowledgeGraph(SimpleNamespace(session=lambda database=None: Session()), namespace="unit")
        kg.ensure_schema()
        kg.write_run(record)
        self.assertEqual(kg.prior_for(["spring"])["actuator"], (1, 1))
        self.assertEqual(kg.suggestions(["orders"]), [])
        self.assertEqual(kg.purge_target(record["target_id"]), 1)
        self.assertTrue({q for q, _ in sent} <= set(CYPHER.values()))
        self.assertTrue(all(params["ns"] == "unit" for _, params in sent))
        # parameters carry word statistics and the hashed target id only: no host, no path
        text = json.dumps([params for _, params in sent], default=str)
        self.assertNotIn("customer-a", text)
        self.assertNotIn("/actuator/health", json.dumps([p for q, p in sent if q != CYPHER["write_run"]]))
        write = next(p for q, p in sent if q == CYPHER["write_run"])
        self.assertNotIn("/actuator", json.dumps({k: v for k, v in write.items() if k != "payload"}))

    def test_open_knowledge_graph_requires_neo4j_settings(self):
        from src.discovery.kg import open_knowledge_graph
        with self.assertRaises(ValueError) as caught:
            open_knowledge_graph("neo4j", env={"NEO4J_URI": "bolt://127.0.0.1:7687"})
        self.assertIn("NEO4J_USER", str(caught.exception))
        self.assertIsInstance(open_knowledge_graph("file", path=self.tmp / "kg.json"), LocalKnowledgeGraph)
        with self.assertRaises(ValueError):
            open_knowledge_graph("sqlite")

if __name__ == "__main__":
    unittest.main()
