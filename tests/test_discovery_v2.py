"""Pipeline-v2 discovery unit tests (F-3, F-4, F-5, F-6, T-6.2, F-11 journal,
F-13 metrics, advisor validation). No sockets: a FakeEngine answers from a
routing function; no LLM provider (the advisor gets a fake model).
"""
import json
import random
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.discovery import advisor as advisor_mod
from src.discovery.advisor import LLMAdvisor
from src.discovery.candidates import Candidate, generate, normalize_path, path_hash
from src.discovery.fragments import analyze_paths, render, segment_role, split_words, style_of, template
from src.discovery.grounding import GroundingResult
from src.discovery.journal import AuditJournal, verify_journal
from src.discovery.metrics import auc_norm, chao2, chapman, compute
from src.discovery.params import ParameterProber, mutations
from src.discovery.ranking import Ranker
from src.discovery.verifier import (Baseline, Signature, Verifier, hamming, normalize_body, prediction_factor,
                                    simhash64)


class FakeEngine:
    """fetch(url) -> fetch_result-like dict from route(path, query) -> (status, content_type, body)."""

    def __init__(self, route):
        self.route, self.sent = route, []

    def fetch(self, url, method="GET"):
        from urllib.parse import urlsplit
        parts = urlsplit(url)
        self.sent.append(parts.path + ("?" + parts.query if parts.query else ""))
        status, ctype, body = self.route(parts.path, parts.query)
        return {"attempted": True, "status_code": status, "headers": {"Content-Type": ctype}, "body": body,
                "content_length": len(body.encode()), "engine": {"outcome": "response"}}


SHELL = "<html><head><title>Shop</title></head><body>{}</body><footer>(c) shop</footer></html>"


def lab_route(path, query):
    if path in ("/api/v1/users", "/api/v1/users/export"):
        return 200, "application/json", json.dumps({"users": [1, 2], "path": path, "q": query})
    if path == "/admin":
        return 403, "text/html", SHELL.format("forbidden")
    if path.startswith("/api/"):
        return 404, "application/json", json.dumps({"error": "not found", "path": path})
    if path == "/flaky":
        return (200, "application/json", json.dumps({"n": random.random()}) * random.randint(1, 50))
    return 200, "text/html", SHELL.format(f"We could not find {path} here")


class FragmentTests(unittest.TestCase):
    def test_split_style_render(self):
        self.assertEqual(split_words("getUserById"), ["get", "user", "by", "id"])
        self.assertEqual(split_words("order_items"), ["order", "items"])
        self.assertEqual(split_words("HTMLParser"), ["html", "parser"])
        self.assertEqual(split_words("v2"), ["v2"])
        cases = {"order_items": "snake", "order-items": "kebab", "orderItems": "camel", "OrderItems": "pascal",
                 "orders": None, "ORDERS": None}
        for identifier, style in cases.items():
            with self.subTest(identifier=identifier):
                self.assertEqual(style_of(identifier), style)
        self.assertEqual([render(["order", "items"], s) for s in ("snake", "kebab", "camel", "pascal")],
                         ["order_items", "order-items", "orderItems", "OrderItems"])

    def test_template_and_roles(self):
        self.assertEqual(template("/product/123/"), "/product/{int}")
        self.assertEqual(template("/u/3f2504e0-4f89-11d3-9a0c-0305e82c3301"), "/u/{uuid}")
        self.assertEqual(segment_role("api", 0, True), "prefix")
        self.assertEqual(segment_role("v1", 1, True), "version")
        self.assertEqual(segment_role("users", 2, False), "resource")
        self.assertEqual(segment_role("export", 3, False), "action")
        self.assertEqual(segment_role("42", 3, False), "id_slot")

    def test_model_axes_and_convention_clusters(self):
        paths = ["/api/v1/users", "/api/v1/users/export", "/api/v1/orders/42", "/about"]
        paths += [f"/admin/user_item_{i}" for i in range(35)] + ["/admin/orderItems"]
        model = analyze_paths(paths)
        self.assertEqual(model.prefix_chains["/api/v1"], 3)
        self.assertIn("users", model.resources)
        self.assertEqual(model.actions["export"], 1)
        self.assertEqual(model.resource_actions["users"]["export"], 1)
        admin = model.conventions["/admin"]
        self.assertGreater(admin["shares"]["snake"], 0.9)
        self.assertFalse(admin["low_confidence"])
        self.assertTrue(model.conventions["/"]["low_confidence"])  # small clusters merged into root
        self.assertIs(model.style_for("/api/v1"), model.conventions["*"])  # thin cluster -> global shares


class CandidateTests(unittest.TestCase):
    def test_normalize_path(self):
        self.assertEqual(normalize_path("api//v1/users/"), "/api/v1/users")
        for bad in ("/a/../b", "/a b", "/a<b", "/" + "x" * 300, None):
            with self.subTest(bad=bad):
                self.assertIsNone(normalize_path(bad))

    def test_combinations_feedback_and_tried(self):
        model = analyze_paths(["/api/v1/users", "/api/v1/orders", "/api/v1/users/export"])
        observed = ["/api/v1/users", "/api/v1/orders"]
        cands, dup = generate(model, observed_paths=observed, tried=set(), include_generic=False)
        paths = {c.path: c for c in cands}
        self.assertIn("/api/v1/orders/export", paths)   # resource x observed action
        self.assertIn("/api/v2/users", paths)           # neighbour version
        self.assertEqual(paths["/api/v1/users"].origin, "grounding")
        self.assertEqual(dup, 0.0)
        tried = {path_hash(p) for p in paths}
        again, dup2 = generate(model, observed_paths=observed, tried=tried, include_generic=False)
        self.assertEqual(again, [])
        self.assertEqual(dup2, 1.0)

    def test_sources_union_for_capture_recapture(self):
        model = analyze_paths(["/admin"])
        cands, _ = generate(model, observed_paths=[], tried=set(), include_generic=True)
        admin = next(c for c in cands if c.path == "/admin")
        self.assertIn("seclists", admin.sources)
        self.assertIn("combiner", admin.sources)

    def test_style_mutation_follows_cluster(self):
        model = analyze_paths([f"/x/order_item_{i}" for i in range(30)])
        cands, _ = generate(model, observed_paths=[], tried=set(), include_generic=False,
                            advisor_axes={"resources": ["user profile"]})
        paths = {c.path for c in cands}
        self.assertIn("/user_profile", paths)
        self.assertNotIn("/userProfile", paths)


class RankingTests(unittest.TestCase):
    def test_grounded_beats_generic_and_thompson_explores(self):
        ranker = Ranker({"api", "v1", "users"})
        grounded = Candidate("/api/v1/users", "grounding", "users", ("api", "v1", "users"))
        generic = Candidate("/zzz", "seclists", "_generic", ("zzz",))
        self.assertGreater(ranker.score(grounded), ranker.score(generic))
        many = [Candidate(f"/g{i}", "combiner", f"group{i % 4}", (f"g{i}",)) for i in range(40)]
        batch = ranker.select(many, 10, rho=0.2, rng=random.Random(1))
        self.assertEqual(len(batch), 10)
        self.assertEqual(len({c.path for c in batch}), 10)

    def test_confirmed_tech_fingerprint_lifts_framework_paths_over_generic(self):
        ranker = Ranker(set())   # không gì grounded: generic chỉ hơn nhờ tần suất token
        generic = Candidate("/admin", "seclists", "_generic", ("admin",))
        tech = Candidate("/customer/account/login", "tech_list", "_tech",
                         ("customer", "account", "login"))
        self.assertGreater(ranker.score(tech), ranker.score(generic),
                           "path khung (fingerprint đã xác nhận) phải vượt generic tần-suất-cao")
        # boost CHỈ do origin=tech_list: cùng path nhưng origin seclists thì không được nâng
        as_generic = Candidate("/customer/account/login", "seclists", "_generic",
                               ("customer", "account", "login"))
        self.assertGreater(ranker.score(tech), ranker.score(as_generic),
                           "chỉ origin=tech_list mới được evidence 0.5")

    def test_beta_prior_update(self):
        ranker = Ranker(set())
        c = Candidate("/export", "combiner", "export", ("export",))
        self.assertAlmostEqual(ranker.k("export"), 0.1)
        for _ in range(10):
            ranker.update(c, True)
        self.assertAlmostEqual(ranker.k("export"), 11 / 20)


class VerifierTests(unittest.TestCase):
    def test_simhash_normalization_and_prediction_factor(self):
        self.assertEqual(hamming(simhash64("a b c d e"), simhash64("a b c d e")), 0)
        self.assertGreater(hamming(simhash64("completely different words here"), simhash64("a b c d e")), 3)
        body = normalize_body("not found: /foo/bar.php at 2026-11-26T10:00:00Z", "http://h/foo/bar.php")
        self.assertNotIn("bar.php", body)
        self.assertNotIn("2026", body)
        self.assertAlmostEqual(prediction_factor(8), 2.508, places=3)

    def test_soft404_echo_404_api_auth_and_real(self):
        engine = FakeEngine(lab_route)
        verifier = Verifier(engine, "http://lab")
        verdicts = {}
        for path in ("/backup", "/api/v1/nothing", "/api/v1/users/export", "/admin", "/api/v1/users"):
            result = engine.fetch("http://lab" + path)
            verdicts[path] = verifier.verify("http://lab" + path, result)["verdict"]
        self.assertEqual(verdicts["/backup"], "not_found")            # soft-404 200 echoing the path
        self.assertEqual(verdicts["/api/v1/nothing"], "not_found")    # 404 never a TP, even vs a 200 root
        self.assertEqual(verdicts["/api/v1/users/export"], "verified")
        self.assertEqual(verdicts["/api/v1/users"], "verified")
        self.assertEqual(verdicts["/admin"], "auth_required")

    def test_unstable_response_is_not_verified(self):
        random.seed(3)
        engine = FakeEngine(lab_route)
        verifier = Verifier(engine, "http://lab")
        verdict = verifier.verify("http://lab/flaky", engine.fetch("http://lab/flaky"))
        self.assertIn(verdict["verdict"], ("unstable", "verified"))
        self.assertIs(verdict["signals"]["S4"] is False, verdict["verdict"] == "unstable")

    def test_sequential_calibration_inherits_identical_subtree(self):
        engine = FakeEngine(lab_route)
        verifier = Verifier(engine, "http://lab")
        verifier.baseline_for("/x")                       # root: 8 controls
        self.assertEqual(verifier.control_requests, 8)
        sub = verifier.baseline_for("/docs/x", own=True)  # same fallback: 2 probes, then inherit
        self.assertEqual(verifier.control_requests, 10)
        self.assertEqual(sub.inherited_from[0], "/")
        api = verifier.baseline_for("/api/v1/x", own=True)  # different routing: full 8
        self.assertEqual(verifier.control_requests, 18)
        self.assertIsNone(api.inherited_from)

    def test_stable_feature_choice(self):
        same = [Signature(200, 100, simhash64("oops page not found {path}"), "text/html", "") for _ in range(8)]
        base = Baseline(("/", "", "GET"), same)
        real = Signature(200, 101, simhash64("about acme we sell things since forever"), "text/html", "")
        self.assertFalse(base.is_fallback(real))     # stable simhash decides, not the length floor
        self.assertTrue(base.is_fallback(same[0]))


class ParameterTests(unittest.TestCase):
    def test_probe_finds_real_parameter_and_skips_unsafe(self):
        def route(path, query):
            if path == "/api/items":
                page = "2" if "page=" in query else "1"
                return 200, "application/json", json.dumps({"page": page, "items": [page] * (5 if page == "2" else 1)})
            return 404, "text/plain", "no"
        engine = FakeEngine(route)
        prober = ParameterProber(engine, "http://lab", max_requests=100)
        found = prober.probe(["/api/items", "/logout"], {}, ["page", "token", "zzz"])
        self.assertEqual([(f["endpoint"], f["name"]) for f in found], [("/api/items", "page")])
        self.assertFalse(any("token=" in s or s.startswith("/logout") for s in engine.sent))
        self.assertLessEqual(prober.requests, 100)
        self.assertEqual(mutations("user_id"), ["user_id", "user-id", "userId", "UserId"])
        self.assertEqual(mutations("page"), ["page"])


class JournalAndMetricsTests(unittest.TestCase):
    def test_journal_chain_and_tamper_detection(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "j.jsonl"
        journal = AuditJournal(path)
        for i in range(3):
            journal.append("event", {"i": i, "authorization": "Bearer secret-should-redact"})
        journal.close()
        self.assertEqual(verify_journal(path), (True, 3, None))
        self.assertNotIn("secret-should-redact", path.read_text())
        lines = path.read_text().splitlines()
        path.write_text("\n".join([lines[0], lines[2], lines[1]]) + "\n")
        self.assertEqual(verify_journal(path)[2], "chain_broken")
        path.write_text("\n".join([lines[0], lines[1].replace('"i":1', '"i":9'), lines[2]]) + "\n")
        self.assertEqual(verify_journal(path)[2], "hash_mismatch")
        with self.assertRaises(FileExistsError):
            AuditJournal(path)

    def test_metric_formulas(self):
        self.assertEqual(chapman(10, 10, 5), 11 * 11 / 6 - 1)
        self.assertIsNone(chapman(0, 3, 0))
        self.assertEqual(chao2(15, 10, 5), 15 + 0.5 * 100 / 10)
        self.assertAlmostEqual(auc_norm([(0, 1)], 10), 1.0)
        self.assertAlmostEqual(auc_norm([(5, 1)], 10), 0.5)

    def test_compute_with_ground_truth(self):
        sent = [Candidate("/a", "grounding", "a", ("a",), sources={"grounding"}),
                Candidate("/b", "seclists", "_g", ("b",), sources={"seclists", "combiner"}),
                Candidate("/c", "combiner", "c", ("c",), sources={"combiner"})]
        findings = {"/a": {"verdict": "verified"}, "/b": {"verdict": "auth_required"}, "/c": {"verdict": "not_found"}}
        m = compute(sent, findings, total_requests=10, curve=[(1, 1), (2, 2)], grounded_words={"a"},
                    context_words={"a"}, ground_truth=["/a", "/z"], extra_discovered=["/home"])
        self.assertEqual(m["true_positive_claims"], 2)
        self.assertEqual(m["coverage"]["sources"], {"context": 2, "generic": 1, "overlap": 1})
        self.assertEqual(m["precision"], round(1 / 3, 4))
        self.assertEqual(m["recall"], 0.5)
        self.assertEqual(m["false_positives"], ["/b", "/home"])


class FakeLLM:
    def __init__(self, replies):
        self.replies = list(replies)

    def invoke(self, messages):
        from types import SimpleNamespace
        return SimpleNamespace(content=self.replies.pop(0))


class AdvisorTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(advisor_mod, "invoke_logged",
                               side_effect=lambda llm, messages, **kw: llm.invoke(messages))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.grounding = GroundingResult()
        self.grounding.title = "Acme Shop"
        self.grounding.observe("/api/v1/users", "javascript", "http://lab/app.js")
        self.model = analyze_paths(["/api/v1/users"])

    def test_axes_are_validated_and_capped(self):
        reply = json.dumps({"resources": ["invoices", "../etc", "a" * 80, "order items", "x/y"] + [f"r{i}" for i in range(40)],
                            "actions": "not-a-list", "unknown_axis": ["zzz"]})
        axes = LLMAdvisor(FakeLLM(["```json\n" + reply + "\n```"])).suggest_axes(self.grounding, self.model)
        self.assertIn("invoices", axes["resources"])
        self.assertTrue(all(len(i) <= 40 and ".." not in i and " " not in i for i in axes["resources"]))
        self.assertLessEqual(len(axes["resources"]), 30)
        self.assertNotIn("actions", axes)
        self.assertNotIn("unknown_axis", axes)

    def test_context_evidence_must_match_observations(self):
        advisor = LLMAdvisor(FakeLLM([json.dumps({"domain": "ecommerce", "confidence": 0.9,
                                                  "evidence": ["/api/v1/invented"]}),
                                      json.dumps({"domain": "ecommerce", "confidence": 0.9,
                                                  "evidence": ["/api/v1/users", "title: Acme Shop"]})]))
        weak = advisor.infer_context(self.grounding, self.model)
        self.assertEqual((weak["confidence"], weak["evidence"]), (0.3, []))
        strong = advisor.infer_context(self.grounding, self.model)
        self.assertEqual(strong["confidence"], 0.9)
        self.assertEqual(strong["evidence"], ["/api/v1/users", "title: Acme Shop"])

    def test_failures_fall_back_and_call_cap(self):
        advisor = LLMAdvisor(FakeLLM(["not json", "{}"]), max_calls=1)
        self.assertEqual(advisor.suggest_axes(self.grounding, self.model), {})
        self.assertEqual(advisor.suggest_axes(self.grounding, self.model), {})  # cap reached: no call
        self.assertEqual((advisor.calls, advisor.failures), (1, 1))


if __name__ == "__main__":
    unittest.main()
