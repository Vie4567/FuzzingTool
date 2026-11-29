"""F-14 against a real local Neo4j server (docker container `fuzz-neo4j`, bound to 127.0.0.1).

Opt-in: runs only when NEO4J_URI / NEO4J_USER / NEO4J_PASSWORD are in the environment
(the offline suite never reads .env, so it is skipped there). Each test uses a random
namespace and drops it afterwards, so the operator's real graph is never touched.
Checks: schema constraints, equivalence with the file backend on the same runs (prior,
PMI suggestions, lessons, purge), that no host or path is stored anywhere in the graph,
and a full discovery run on the loopback lab feeding the prior of a second run.
"""
import json
import os
from pathlib import Path
import tempfile
import unittest
import uuid

from src.discovery.candidates import Candidate
from src.discovery.kg import LocalKnowledgeGraph, Neo4jKnowledgeGraph, run_record

SETTINGS = {k: os.environ.get(k) for k in ("NEO4J_URI", "NEO4J_USER", "NEO4J_PASSWORD")}


def _record(host, hits, techs=("spring",), domain="ecommerce"):
    sent = [Candidate(p, "combiner", "g", tuple(p.strip("/").split("/"))) for p in hits + ["/api/missing"]]
    findings = {p: {"verdict": "verified"} for p in hits}
    findings["/api/missing"] = {"verdict": "not_found"}
    return run_record(host=host, techs=techs, domain=domain, sent=sent, findings=findings,
                      metrics={"hit_rate": 0.5}, config_hash="c", scope_hash=None)


@unittest.skipUnless(all(SETTINGS.values()), "NEO4J_URI/USER/PASSWORD not set (opt-in integration test)")
class Neo4jIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.graph = Neo4jKnowledgeGraph.connect(SETTINGS["NEO4J_URI"], SETTINGS["NEO4J_USER"],
                                                 SETTINGS["NEO4J_PASSWORD"], namespace="test_" + uuid.uuid4().hex[:12])
        self.addCleanup(self.graph.close)
        self.addCleanup(self.graph.drop_namespace)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.local = LocalKnowledgeGraph(Path(tmp.name) / "kg.json")
        self.tmp = Path(tmp.name)

    def both(self, record):
        self.graph.write_run(record)
        self.local.write_run(record)

    def query(self, cypher, **params):
        with self.graph.driver.session() as session:
            return [dict(r) for r in session.run(cypher, ns=self.graph.ns, **params)]

    def test_schema_constraints_exist(self):
        names = {r["name"] for r in self.query("SHOW CONSTRAINTS YIELD name RETURN name")}
        self.assertTrue({"kg_run_id", "kg_target_key", "kg_tech_key", "kg_domain_key", "kg_fragment_key"} <= names)

    def test_graph_matches_file_backend(self):
        for i in range(5):
            self.both(_record(f"h{i}.customer.test", ["/orders/export", f"/x{i}", "/actuator/health"]))
        self.both(_record("django.customer.test", ["/admin/login"], techs=("django",), domain="cms"))
        for techs, domain in ((["spring"], None), (["django"], None), ([], "cms"), ([], "ecommerce"), ([], None)):
            with self.subTest(techs=techs, domain=domain):
                self.assertEqual(self.graph.prior_for(techs, domain), self.local.prior_for(techs, domain))
        tid = _record("h1.customer.test", [])["target_id"]
        self.assertEqual(self.graph.prior_for([], None, tid), self.local.prior_for([], None, tid))
        self.assertEqual(self.graph.suggestions(["orders"]), self.local.suggestions(["orders"]))
        self.assertEqual(self.graph.suggestions(["orders"]), ["export"])
        claim = {"query": "fragment_hit_rate", "fragment": "actuator", "tech": "spring"}
        self.assertEqual(self.graph.add_lesson("actuator on spring", claim),
                         self.local.add_lesson("actuator on spring", claim))
        self.assertEqual(self.graph.add_lesson("x", {"query": "MATCH (n) DETACH DELETE n"})["reason"],
                         "lesson_query_invalid")
        self.assertEqual(self.graph.purge_target(tid), self.local.purge_target(tid))
        self.assertEqual(self.graph.prior_for(["spring"]), self.local.prior_for(["spring"]))
        self.assertEqual(len(self.graph.runs), 5)
        # the relationships of §18 are real graph structure, not one JSON blob
        shape = self.query("""MATCH (r:Run {ns: $ns}) RETURN count { (r)-[:SCANNED]->(:Target) } AS scanned,
                                     count { (r)-[:FRAGMENT_STATS]->(:Fragment) } AS stats LIMIT 1""")[0]
        self.assertEqual(shape["scanned"], 1)
        self.assertGreater(shape["stats"], 0)
        self.assertGreater(self.query("MATCH (:Fragment {ns: $ns})-[c:CO_OCCURS]->() RETURN count(c) AS n")[0]["n"], 0)

    def test_no_host_or_path_is_stored(self):
        self.graph.write_run(_record("shop.customer-a.test", ["/api/orders", "/actuator/health"]))
        values = self.query("""MATCH (n {ns: $ns}) WITH n, [k IN keys(n) WHERE k <> 'payload' | n[k]] AS vals
                               UNWIND vals AS v RETURN v""")
        text = json.dumps([row["v"] for row in values], default=str)
        self.assertNotIn("customer-a", text)
        self.assertNotIn("/api/orders", text)
        payload = self.query("MATCH (r:Run {ns: $ns}) RETURN r.payload AS p")[0]["p"]
        self.assertNotIn("customer-a", payload)
        self.assertNotIn("/api/orders", payload)

    def test_discovery_runs_feed_the_neo4j_prior(self):
        import discovery_lab as lab
        from src.discovery.journal import read_journal
        from src.discovery.pipeline import DiscoveryParams, run_discovery
        from src.engine.aimd import AIMDParams
        from src.engine.request_engine import EngineParams
        from src.engine.target import authorize_target, parse_target_url
        server = lab.start_lab()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        target = parse_target_url(server.origin + "/")
        config = {"http_max_requests": 3000, "http_rate_limit": 50, "http_timeout_seconds": 5,
                  "pipeline_timeout_seconds": 300}
        reports = []
        for name in ("n1", "n2"):
            reports.append(run_discovery(target, authorize_target(target), config, output_dir=self.tmp / name,
                                         params=DiscoveryParams(batch_size=300),
                                         engine_params=EngineParams(aimd=AIMDParams(start_rps=50)),
                                         ground_truth=sorted(lab.GROUND_TRUTH), kg=self.graph))
        self.assertEqual(len(self.graph.runs), 2)
        context = [r for r in read_journal(self.tmp / "n2" / "journal.jsonl") if r["kind"] == "context"][0]
        self.assertGreater(context["payload"]["kg_prior_words"], 0)
        for report in reports:
            self.assertEqual(report["metrics"]["precision"], 1.0)
            self.assertIn("kg_run_id", report)


if __name__ == "__main__":
    unittest.main()
