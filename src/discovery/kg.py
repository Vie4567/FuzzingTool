"""F-14 (Architecture.md §18): knowledge graph of past runs, as priors for ranking.

What is stored (privacy rule of §18 / §21 #5): per run, only
  run id, UTC start, config hash, scope hash, target_id = sha256("kg:" + host)[:16],
  technologies, business domain, metrics, and
  fragment statistics [word, hits, trials] + co-occurrence counts of words inside
  confirmed endpoints.
Never host names, full paths, bodies, parameter values, headers or secrets, so
another customer's target only ever contributes word statistics.

Derived knowledge:
- prior_for(techs, domain, tid): pooled (hits, trials) per word over runs that
  share a technology, the domain, or the target (a re-scan) (fed into Ranker
  K(f), shrunk to ESS <= 20 there);
- suggestions(words): PMI(a, b) = log(c(a,b) * T / (c(a) c(b))) over confirmed
  endpoints, only pairs with c(a,b) >= 5 (Church & Hanks 1990);
- lessons: a claim is a fixed query template, e.g.
  {"query": "fragment_hit_rate", "fragment": "actuator", "tech": "spring"};
  the store evaluates it itself; support < 3 targets is rejected and the
  confidence is the Wilson lower bound of the measured rate, never the claim's.
- purge_target(target_id) removes every run of that target (§18).

Backends: LocalKnowledgeGraph (one JSON file, atomic replace; default) and
Neo4jKnowledgeGraph (same interface) which stores the §18 graph as nodes and
relationships - (:Run)-[:SCANNED]->(:Target {target_id}), (:Target)-[:USES_TECH]->
(:Tech), (:Target)-[:IN_CONTEXT]->(:BusinessDomain), (:Run)-[:FRAGMENT_STATS
{hits, trials}]->(:Fragment), (:Run)-[:ENDPOINT_WORD {n}]->(:Fragment), (:Fragment)-[:CO_OCCURS {run_id, count}]->
(:Fragment), (:Run)-[:LEARNED]->(:Lesson) - and derives prior / PMI / lesson support
with the fixed CYPHER templates (never text from the LLM or the target). There is
no Host or Endpoint node: hosts and paths are not stored (§18 privacy rule).
Deliberately NOT done: LLM-written lessons, graph images (P8).
"""
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import uuid

from .fragments import split_words

PMI_MIN_COUNT = 5        # [GT] Church & Hanks 1990
LESSON_MIN_SUPPORT = 3   # [CS] §18
SCHEMA = 1


def target_id(host):
    return hashlib.sha256(("kg:" + host.lower()).encode()).hexdigest()[:16]


def wilson_lower(successes, n, z=1.96):
    if n == 0:
        return 0.0
    p = successes / n
    centre = p + z * z / (2 * n)
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0.0, (centre - margin) / (1 + z * z / n))


def run_record(*, host, techs, domain, sent, findings, metrics, config_hash, scope_hash):
    """Build the stored form of one run from the session's own records (words only)."""
    hits = {p for p, f in findings.items() if f.get("verdict") in ("verified", "auth_required")}
    stats = {}
    for candidate in sent:
        for word in set(candidate.words):
            row = stats.setdefault(word, [0, 0])
            row[0] += int(candidate.path in hits)
            row[1] += 1
    pairs = Counter()
    for path in hits:
        words = sorted(set(split_words(path.replace("/", " "))))
        for i, a in enumerate(words):
            for b in words[i + 1:]:
                pairs[(a, b)] += 1
    return {"id": uuid.uuid4().hex, "started": datetime.now(timezone.utc).isoformat(), "target_id": target_id(host),
            "config_hash": config_hash, "scope_hash": scope_hash, "techs": sorted(set(techs)),
            "domain": domain or None, "endpoints": len(hits),
            "fragments": sorted([w, h, t] for w, (h, t) in stats.items()),
            "cooccurrence": sorted([a, b, n] for (a, b), n in pairs.items()),
            "word_endpoints": sorted([w, n] for w, n in Counter(
                w for p in hits for w in set(split_words(p.replace("/", " ")))).items()),
            "metrics": {k: metrics.get(k) for k in ("hit_rate", "tp_per_1000_requests", "auc_norm", "precision",
                                                    "recall", "Q") if k in metrics}}


class _Aggregates:
    """Shared derivations over a list of stored runs (both backends)."""

    @staticmethod
    def prior(runs, techs, domain, tid=None):
        techs = set(techs or ())
        pooled = {}
        for run in runs:
            if not (techs & set(run["techs"]) or (domain and run.get("domain") == domain)
                    or (tid and run["target_id"] == tid)):
                continue
            for word, hits, trials in run["fragments"]:
                row = pooled.setdefault(word, [0, 0])
                row[0] += hits
                row[1] += trials
        return {w: (h, t) for w, (h, t) in pooled.items()}

    @staticmethod
    def suggestions(runs, words, top=10):
        pair, single, total = Counter(), Counter(), 0
        for run in runs:
            total += run["endpoints"]
            for a, b, n in run["cooccurrence"]:
                pair[(a, b)] += n
            for w, n in run["word_endpoints"]:
                single[w] += n
        words = set(words)
        scored = []
        for (a, b), n in pair.items():
            if n < PMI_MIN_COUNT or not ({a, b} & words):
                continue
            other = b if a in words else a
            if other in words:
                continue
            pmi = math.log(n * total / (single[a] * single[b])) if single[a] and single[b] and total else 0.0
            if pmi > 0:
                scored.append((round(pmi, 4), other))
        return [w for _, w in sorted(scored, key=lambda x: (-x[0], x[1]))[:top]]

    @staticmethod
    def evaluate(runs, claim):
        if not isinstance(claim, dict) or claim.get("query") != "fragment_hit_rate":
            return None
        fragment, tech = claim.get("fragment"), claim.get("tech")
        if not isinstance(fragment, str) or not isinstance(tech, str):
            return None
        targets, hit_targets = set(), set()
        for run in runs:
            if tech not in run["techs"]:
                continue
            for word, hits, _trials in run["fragments"]:
                if word == fragment:
                    targets.add(run["target_id"])
                    if hits:
                        hit_targets.add(run["target_id"])
        return len(hit_targets), len(targets)


class LocalKnowledgeGraph:
    def __init__(self, path):
        self.path = Path(path)
        self._data = {"schema": SCHEMA, "runs": [], "lessons": []}
        if self.path.exists():
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if data.get("schema") != SCHEMA:
                raise ValueError("kg_schema_mismatch")
            self._data = data

    def _save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + f".{uuid.uuid4().hex[:8]}.tmp")
        with open(tmp, "x", encoding="utf-8") as handle:
            json.dump(self._data, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self.path)

    @property
    def runs(self):
        return list(self._data["runs"])

    def write_run(self, record):
        self._data["runs"].append(record)
        self._save()
        return record["id"]

    def prior_for(self, techs, domain=None, tid=None):
        """Runs sharing a technology, the domain, or the same target (a re-scan)."""
        return _Aggregates.prior(self._data["runs"], techs, domain, tid)

    def suggestions(self, words, top=10):
        return _Aggregates.suggestions(self._data["runs"], words, top)

    def add_lesson(self, text, claim):
        measured = _Aggregates.evaluate(self._data["runs"], claim)
        if measured is None:
            return {"accepted": False, "reason": "lesson_query_invalid"}
        hits, support = measured
        if support < LESSON_MIN_SUPPORT:
            return {"accepted": False, "reason": "lesson_support_too_low", "support": support}
        lesson = {"text": str(text)[:300], "claim": claim, "support": support, "hits": hits,
                  "confidence": round(wilson_lower(hits, support), 4)}
        self._data["lessons"].append(lesson)
        self._save()
        return {"accepted": True, **lesson}

    def purge_target(self, tid):
        before = len(self._data["runs"])
        self._data["runs"] = [r for r in self._data["runs"] if r["target_id"] != tid]
        self._save()
        return before - len(self._data["runs"])


CYPHER = {
    # Schema: uniqueness on namespaced keys (community edition supports single-property uniqueness).
    "constraint_run": "CREATE CONSTRAINT kg_run_id IF NOT EXISTS FOR (r:Run) REQUIRE r.id IS UNIQUE",
    "constraint_target": "CREATE CONSTRAINT kg_target_key IF NOT EXISTS FOR (t:Target) REQUIRE t.key IS UNIQUE",
    "constraint_tech": "CREATE CONSTRAINT kg_tech_key IF NOT EXISTS FOR (t:Tech) REQUIRE t.key IS UNIQUE",
    "constraint_domain": ("CREATE CONSTRAINT kg_domain_key IF NOT EXISTS FOR (d:BusinessDomain) "
                          "REQUIRE d.key IS UNIQUE"),
    "constraint_fragment": "CREATE CONSTRAINT kg_fragment_key IF NOT EXISTS FOR (f:Fragment) REQUIRE f.key IS UNIQUE",
    "index_run_ns": "CREATE INDEX kg_run_ns IF NOT EXISTS FOR (r:Run) ON (r.ns)",
    # One run, one transaction (§18 schema without Host / Endpoint: no host or path is stored).
    "write_run": """
        MERGE (t:Target {key: $ns + ':' + $target_id}) SET t.ns = $ns, t.target_id = $target_id
        CREATE (r:Run {id: $id, ns: $ns, started: $started, config_hash: $config_hash, scope_hash: $scope_hash,
                       endpoints: $endpoints, metrics: $metrics, payload: $payload})
        CREATE (r)-[:SCANNED]->(t)
        WITH r, t
        CALL (r, t) {
          UNWIND $techs AS name
          MERGE (x:Tech {key: $ns + ':' + name}) SET x.ns = $ns, x.name = name
          MERGE (t)-[:USES_TECH]->(x)
          CREATE (r)-[:USED_TECH]->(x)
        }
        CALL (r, t) {
          WITH r, t WHERE $domain IS NOT NULL
          MERGE (d:BusinessDomain {key: $ns + ':' + $domain}) SET d.ns = $ns, d.name = $domain
          MERGE (t)-[:IN_CONTEXT]->(d)
          CREATE (r)-[:IN_DOMAIN]->(d)
        }
        CALL (r) {
          UNWIND $fragments AS row
          MERGE (f:Fragment {key: $ns + ':' + row.word}) SET f.ns = $ns, f.norm = row.word
          CREATE (r)-[:FRAGMENT_STATS {hits: row.hits, trials: row.trials}]->(f)
        }
        CALL (r) {
          UNWIND $endpoint_words AS row
          MERGE (f:Fragment {key: $ns + ':' + row.word}) SET f.ns = $ns, f.norm = row.word
          CREATE (r)-[:ENDPOINT_WORD {n: row.n}]->(f)
        }
        CALL (r) {
          UNWIND $pairs AS row
          MERGE (a:Fragment {key: $ns + ':' + row.a}) SET a.ns = $ns, a.norm = row.a
          MERGE (b:Fragment {key: $ns + ':' + row.b}) SET b.ns = $ns, b.norm = row.b
          CREATE (a)-[:CO_OCCURS {run_id: r.id, count: row.n}]->(b)
        }
        RETURN r.id AS id""",
    "runs": "MATCH (r:Run {ns: $ns}) RETURN r.payload AS payload ORDER BY r.started, r.id",
    # Prior K(f): runs sharing a technology, the domain, or the target (§8.2).
    "prior": """
        MATCH (r:Run {ns: $ns})-[:SCANNED]->(t:Target)
        WHERE t.target_id = $target_id
           OR EXISTS { (r)-[:USED_TECH]->(x:Tech) WHERE x.name IN $techs }
           OR EXISTS { (r)-[:IN_DOMAIN]->(d:BusinessDomain) WHERE d.name = $domain }
        MATCH (r)-[s:FRAGMENT_STATS]->(f:Fragment)
        RETURN f.norm AS word, sum(s.hits) AS hits, sum(s.trials) AS trials""",
    # PMI inputs: pair counts >= min_count touching the given words, their single counts, T.
    "pmi_pairs": """
        MATCH (a:Fragment {ns: $ns})-[c:CO_OCCURS]->(b:Fragment {ns: $ns})
        WHERE a.norm IN $words OR b.norm IN $words
        WITH a.norm AS a, b.norm AS b, sum(c.count) AS n WHERE n >= $min_count
        RETURN a, b, n""",
    "pmi_singles": """
        MATCH (:Run {ns: $ns})-[e:ENDPOINT_WORD]->(f:Fragment) WHERE f.norm IN $words
        RETURN f.norm AS word, sum(e.n) AS n""",
    "total_endpoints": "MATCH (r:Run {ns: $ns}) RETURN coalesce(sum(r.endpoints), 0) AS total",
    # Lesson template fragment_hit_rate: targets (with that tech) showing the fragment / hitting it.
    "lesson_fragment_hit_rate": """
        MATCH (r:Run {ns: $ns})-[:USED_TECH]->(:Tech {name: $tech})
        MATCH (r)-[:SCANNED]->(t:Target), (r)-[s:FRAGMENT_STATS]->(:Fragment {norm: $fragment})
        RETURN count(DISTINCT t) AS support, count(DISTINCT CASE WHEN s.hits > 0 THEN t END) AS hits""",
    "write_lesson": """
        CREATE (l:Lesson {ns: $ns, text: $text, claim: $claim, support: $support, hits: $hits,
                          confidence: $confidence, created: $created})
        WITH l
        MATCH (r:Run {ns: $ns})
        CREATE (r)-[:LEARNED]->(l)""",
    "purge": """
        MATCH (t:Target {key: $ns + ':' + $target_id})<-[:SCANNED]-(r:Run)
        WITH t, collect(r) AS runs, [x IN collect(r) | x.id] AS ids
        OPTIONAL MATCH ()-[c:CO_OCCURS]->() WHERE c.run_id IN ids
        DELETE c
        WITH DISTINCT t, runs
        FOREACH (r IN runs | DETACH DELETE r)
        DETACH DELETE t
        RETURN size(runs) AS n""",
    "drop_namespace": "MATCH (n {ns: $ns}) DETACH DELETE n",
}


class Neo4jKnowledgeGraph:
    """F-14 on a Neo4j server: the §18 graph minus Host/Endpoint (privacy), with all
    derivations (prior, PMI counts, lesson support) done by the fixed CYPHER templates.

    `namespace` separates independent graphs in one database (community edition has a
    single user database); tests use a random namespace and drop it afterwards.
    Credentials come only from the caller (CLI: NEO4J_URI / NEO4J_USER / NEO4J_PASSWORD
    in the environment or .env) and are never logged or persisted.
    """

    def __init__(self, driver, *, database=None, namespace="default"):
        if not isinstance(namespace, str) or not namespace or len(namespace) > 64:
            raise ValueError("namespace must be a short non-empty string")
        self.driver, self.database, self.ns = driver, database, namespace

    @classmethod
    def connect(cls, uri, user, password, *, namespace="default", database=None):
        from neo4j import GraphDatabase
        # Schema-hint notifications ("relationship type does not exist") are expected on an empty graph.
        driver = GraphDatabase.driver(uri, auth=(user, password), notifications_min_severity="OFF")
        driver.verify_connectivity()
        graph = cls(driver, database=database, namespace=namespace)
        graph.ensure_schema()
        return graph

    def close(self):
        self.driver.close()

    def _run(self, name, **params):
        with self.driver.session(database=self.database) as session:
            return [dict(row) for row in session.run(CYPHER[name], ns=self.ns, **params)]

    def ensure_schema(self):
        for name in ("constraint_run", "constraint_target", "constraint_tech", "constraint_domain",
                     "constraint_fragment", "index_run_ns"):
            self._run(name)

    @property
    def runs(self):
        return [json.loads(row["payload"]) for row in self._run("runs")]

    def write_run(self, record):
        self._run("write_run", id=record["id"], started=record["started"], config_hash=record["config_hash"],
                  scope_hash=record["scope_hash"], target_id=record["target_id"], endpoints=record["endpoints"],
                  metrics=json.dumps(record["metrics"], sort_keys=True), payload=json.dumps(record, sort_keys=True),
                  techs=list(record["techs"]), domain=record["domain"],
                  fragments=[{"word": w, "hits": h, "trials": t} for w, h, t in record["fragments"]],
                  endpoint_words=[{"word": w, "n": n} for w, n in record["word_endpoints"]],
                  pairs=[{"a": a, "b": b, "n": n} for a, b, n in record["cooccurrence"]])
        return record["id"]

    def prior_for(self, techs, domain=None, tid=None):
        rows = self._run("prior", techs=sorted(set(techs or ())), domain=domain, target_id=tid)
        return {row["word"]: (row["hits"], row["trials"]) for row in rows}

    def suggestions(self, words, top=10):
        words = sorted(set(words))
        pairs = self._run("pmi_pairs", words=words, min_count=PMI_MIN_COUNT)
        involved = sorted({w for row in pairs for w in (row["a"], row["b"])})
        single = {row["word"]: row["n"] for row in self._run("pmi_singles", words=involved)} if involved else {}
        total = self._run("total_endpoints")[0]["total"]
        scored = []
        for row in pairs:
            a, b, n = row["a"], row["b"], row["n"]
            other = b if a in words else a
            if other in words or not single.get(a) or not single.get(b) or not total:
                continue
            pmi = math.log(n * total / (single[a] * single[b]))
            if pmi > 0:
                scored.append((round(pmi, 4), other))
        return [w for _, w in sorted(scored, key=lambda x: (-x[0], x[1]))[:top]]

    def add_lesson(self, text, claim):
        if not isinstance(claim, dict) or claim.get("query") != "fragment_hit_rate" \
                or not isinstance(claim.get("fragment"), str) or not isinstance(claim.get("tech"), str):
            return {"accepted": False, "reason": "lesson_query_invalid"}
        row = self._run("lesson_fragment_hit_rate", fragment=claim["fragment"], tech=claim["tech"])[0]
        support, hits = row["support"], row["hits"]
        if support < LESSON_MIN_SUPPORT:
            return {"accepted": False, "reason": "lesson_support_too_low", "support": support}
        lesson = {"text": str(text)[:300], "claim": claim, "support": support, "hits": hits,
                  "confidence": round(wilson_lower(hits, support), 4)}
        self._run("write_lesson", text=lesson["text"], claim=json.dumps(claim, sort_keys=True), support=support,
                  hits=hits, confidence=lesson["confidence"], created=datetime.now(timezone.utc).isoformat())
        return {"accepted": True, **lesson}

    def purge_target(self, tid):
        rows = self._run("purge", target_id=tid)
        return rows[0]["n"] if rows else 0

    def drop_namespace(self):
        """Remove every node of this namespace (used by tests; never by the pipeline)."""
        self._run("drop_namespace")


def open_knowledge_graph(backend, *, path=None, env=None):
    """CLI factory: 'file' (JSON at `path`) or 'neo4j' (NEO4J_URI/USER/PASSWORD from `env`)."""
    if backend == "file":
        return LocalKnowledgeGraph(path)
    if backend == "neo4j":
        env = env if env is not None else os.environ
        missing = [k for k in ("NEO4J_URI", "NEO4J_USER", "NEO4J_PASSWORD") if not env.get(k)]
        if missing:
            raise ValueError(f"--kg-backend neo4j needs {', '.join(missing)} in the environment or .env")
        try:
            return Neo4jKnowledgeGraph.connect(env["NEO4J_URI"], env["NEO4J_USER"], env["NEO4J_PASSWORD"],
                                               namespace=env.get("NEO4J_KG_NAMESPACE") or "default")
        except Exception as exc:   # never echo the URI/credentials
            raise ValueError(f"Neo4j connection failed ({type(exc).__name__})") from None
    raise ValueError("kg backend must be 'file' or 'neo4j'")
