"""F-14: knowledge graph theo lược đồ plan v0.2 §15, gồm cả dấu vết quyết định.

Journal là nguồn chuẩn: `sync_run` đọc journal + report của một host rồi MERGE
node/cạnh (idempotent, chạy lại để ghi bù). Ghi lỗi không dừng phiên.
Đọc chỉ qua truy vấn định sẵn: prior, cooccur, lessons, similar_targets,
decision_history, prefix_history. LLM không sinh Cypher; lesson chỉ được lưu khi
truy vấn chứng minh (mẫu cố định + tham số) đạt ngưỡng giữ lại của `reflect`
(prefix: >= RETAIN_RUNS run lành mạnh của đúng host; fragment: đủ trial gộp).
Lesson prefix gắn host:port, không chia sẻ sang host khác cùng công nghệ.
Hai backend cùng giao diện: file JSON (mặc định) và Neo4j.
Theo plan, graph LƯU host và path của target: đặt file/DB ở nơi bạn kiểm soát.
"""
from collections import Counter, defaultdict
import hashlib
import json
import math
import os
from pathlib import Path
import uuid

from src.discovery.fragments import segment_role, split_words, template
from src.discovery.journal import read_journal
from src.discovery import reflect

LABELS = ("Run", "Target", "Host", "Tech", "BusinessDomain", "Endpoint", "Parameter", "Fragment",
          "Wordlist", "Lesson", "Plan", "Branch", "Decision")
EDGES = ("SCANNED", "HAS_HOST", "USES_TECH", "IN_CONTEXT", "EXPOSES", "HAS_PARAM", "COMPOSED_OF", "CO_OCCURS",
         "STATS", "EVALUATED_IN", "LEARNED", "HAS_PLAN", "REVISED_TO", "HAS_BRANCH", "HAS_DECISION", "NEXT",
         "ABOUT", "TRIGGERED_BY", "PRODUCED", "DERIVED_FROM")
LESSON_QUERIES = ("prefix_zero_hits", "prefix_productive", "fragment_hit_rate")
PREFIX_QUERIES = ("prefix_zero_hits", "prefix_productive")


def apex(host):
    parts = host.split(".")
    return host if len(parts) < 3 or parts[-1].isdigit() else ".".join(parts[-2:])


def extract(host_dir, run_id):
    """(nodes, edges) từ journal + report. node = (label, key, props); edge = (type, a, b, key, props)."""
    host_dir = Path(host_dir)
    records = read_journal(host_dir / "journal.jsonl")
    report = json.loads((host_dir / "report.json").read_text(encoding="utf-8"))
    nodes, edges = {}, {}

    def node(label, key, **props):
        nodes.setdefault(key, [label, key, {}])[2].update({k: v for k, v in props.items() if v is not None})
        return key

    def edge(kind, a, b, tag="", **props):
        edges[(kind, a, b, tag)] = [kind, a, b, tag, props]

    host = report["host"]
    run = node("Run", f"run:{run_id}", target=report["target"], stop_reason=report["stop_reason"],
               requests=report["requests"], rollout=report.get("rollout"))
    target = node("Target", f"target:{apex(host)}", apex=apex(host))
    hostkey = node("Host", f"host:{host}", fqdn=host)
    edge("SCANNED", run, target)
    edge("HAS_HOST", target, hostkey)
    techs = [node("Tech", f"tech:{t}", name=t) for t in report.get("tech", [])]
    for tech in techs:
        edge("USES_TECH", hostkey, tech)
    domain = (report.get("context") or {}).get("domain")
    domain_key = node("BusinessDomain", f"domain:{domain.lower()}", name=domain.lower()) if domain else None
    if domain_key:
        edge("IN_CONTEXT", hostkey, domain_key)

    stats, produced = defaultdict(lambda: [0, 0]), defaultdict(list)
    for record in records:
        if record["kind"] != "verdict":
            continue
        path, _origin, _group, words = record["payload"]["candidate"]
        verdict = record["payload"]["verdict"]
        hit = verdict["verdict"] in ("verified", "auth_required")
        for word in set(words):
            stats[word][0] += hit
            stats[word][1] += 1
        if not hit:
            continue
        shape = template(path)
        endpoint = node("Endpoint", f"ep:{host}:{shape}", template=shape, host=host)
        edge("EXPOSES", hostkey, endpoint, status=verdict["status_code"],
             auth_required=verdict["verdict"] == "auth_required", last_seen=record["ts"])
        decision = record["payload"].get("decision")
        if decision:
            produced[decision].append(endpoint)
        segments = [s for s in shape.split("/") if s]
        fragments = []
        for position, segment in enumerate(segments):
            role = segment_role(segment, position, position == 0)
            for word in split_words(segment):
                fragment = node("Fragment", f"frag:{word}", norm=word)
                fragments.append(fragment)
                edge("COMPOSED_OF", endpoint, fragment, f"{position}", role=role, position=position)
        for i, a in enumerate(sorted(set(fragments))):
            for b in sorted(set(fragments))[i + 1:]:
                edge("CO_OCCURS", a, b, f"{run}:{shape}", count=1)
    for word, (hits, trials) in stats.items():
        fragment = node("Fragment", f"frag:{word}", norm=word)
        for owner in techs + ([domain_key] if domain_key else []):
            edge("STATS", fragment, owner, run, hits=hits, trials=trials)
    for item in report.get("parameters", []):
        endpoint = node("Endpoint", f"ep:{host}:{template(item['endpoint'])}",
                        template=template(item["endpoint"]), host=host)
        parameter = node("Parameter", f"param:{endpoint}:{item['name']}", name=item["name"])
        edge("HAS_PARAM", endpoint, parameter, location="query")
    metrics = report.get("metrics", {})
    wordlist = node("Wordlist", f"wl:{run_id}", **{k: v for k, v in metrics.items()
                                                   if isinstance(v, (int, float))})
    edge("EVALUATED_IN", wordlist, run)

    for branch in report.get("branches", []):
        sent = sum(t["sent"] for t in branch["history"])
        hits = sum(t["hits"] for t in branch["history"])
        key = node("Branch", f"branch:{run_id}:{branch['prefix']}", host=host, port=report.get("port"),
                   prefix=branch["prefix"], run=run_id,
                   status="closed" if branch["closed"] else "open", requests=branch["spent"], tp=hits,
                   fp=sum(t["unstable"] for t in branch["history"]), closed_reason=branch["closed"])
        edge("HAS_BRANCH", run, key)
        # lesson prefix không sinh ở đây nữa: reflect.distill đề xuất, proves() kiểm rồi mới vào report

    previous, plans = None, []
    results = {r["payload"]["n"]: r["payload"] for r in records if r["kind"] == "decision_result"}
    for record in records:
        if record["kind"] != "decision":
            continue
        data = record["payload"]
        used, outcome = data["used"], results.get(data["n"], {})
        decision = node("Decision", f"dec:{run_id}:{data['n']}", type=data["type"], actor=data["actor"],
                        source=data["source"], why=used["why"], expected_new_tp=used["expected"].get("new_tp"),
                        actual_new_tp=outcome.get("hits"), critic_tier=data.get("tier"),
                        deviates_from_playbook=data.get("deviates", False), iteration=data.get("turn"),
                        journal_ref=record["seq"], ts=record["ts"])
        edge("HAS_DECISION", run, decision)
        if previous:
            edge("NEXT", previous, decision)
        previous = decision
        if data.get("branch"):
            branch_key = f"branch:{run_id}:{data['branch']}"
            if branch_key in nodes:
                edge("ABOUT", decision, branch_key)
        if data.get("triggered_by"):
            edge("TRIGGERED_BY", decision, f"dec:{run_id}:{data['triggered_by']}", tier=data.get("tier"))
        if used["action"] in ("plan.write", "plan.revise", "budget.allocate"):
            plan = node("Plan", f"plan:{run_id}:{len(plans)}", version=len(plans),
                        stages=json.dumps(used["args"], sort_keys=True)[:2000], created_at=record["ts"])
            if plans:
                edge("REVISED_TO", plans[-1], plan, decision_id=data["n"])
            else:
                edge("HAS_PLAN", run, plan)
            plans.append(plan)
            edge("ABOUT", decision, plan)
        for endpoint in produced.get(data["n"], []):
            edge("PRODUCED", decision, endpoint)
    for lesson in report.get("lessons", []):
        scoped = lesson["query"] in PREFIX_QUERIES   # prefix: đặc thù host, không chia sẻ theo tech
        key = node("Lesson", _lesson_key(lesson, report.get("tech", []), f"{host}:{report.get('port')}"
                                         if scoped else None),
                   kind=lesson["kind"], text=lesson["text"], query=lesson["query"], fragment=lesson.get("fragment"),
                   prefix=lesson.get("prefix"), techs=report.get("tech", []), domain=domain,
                   host=host if scoped else None, port=report.get("port") if scoped else None)
        edge("LEARNED", run, key, **(lesson.get("support") or {}))
    return list(nodes.values()), list(edges.values())


def _lesson_key(lesson, techs, host=None):
    """Danh tính ổn định (không theo chữ/số đếm): cùng kết luận ở run sau gộp vào một node,
    mỗi run thêm một cạnh LEARNED = một lần ủng hộ."""
    scope = f"host:{host}" if host else f"techs:{sorted(techs)}"
    identity = f"{lesson['kind']}|{lesson['query']}|{lesson.get('prefix')}|{lesson.get('fragment')}|{scope}"
    if lesson["query"] not in LESSON_QUERIES:
        identity += "|" + lesson.get("text", "")
    return "lesson:" + hashlib.sha256(identity.encode()).hexdigest()[:20]


def _pmi_rank(pairs, singles, total, fragment, k):
    scored = [(math.log(n * total / (singles[fragment] * singles[other])), other)
              for other, n in pairs.items() if singles.get(other) and singles.get(fragment) and total]
    return [{"fragment": o.split(":", 1)[1], "pmi": round(s, 4)}
            for s, o in sorted(scored, key=lambda x: (-x[0], x[1]))[:k]]


class FileGraph:
    def __init__(self, path):
        self.path = Path(path)
        self.nodes, self.edges = {}, {}
        if self.path.exists():
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.nodes = {n[1]: n for n in data["nodes"]}
            self.edges = {tuple(e[:4]): e for e in data["edges"]}

    def close(self):
        pass

    def write(self, nodes, edges):
        for label, key, props in nodes:
            self.nodes.setdefault(key, [label, key, {}])[2].update(props)
        for item in edges:
            self.edges[tuple(item[:4])] = item
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(self.path.name + f".{uuid.uuid4().hex[:8]}.tmp")
        temporary.write_text(json.dumps({"nodes": list(self.nodes.values()), "edges": list(self.edges.values())}),
                             encoding="utf-8")
        os.replace(temporary, self.path)

    def _of(self, kind):
        return [e for e in self.edges.values() if e[0] == kind]

    def prior(self, techs=(), domain=None):
        owners = {f"tech:{t}" for t in techs} | ({f"domain:{domain.lower()}"} if domain else set())
        rows = {(e[1], e[3]): e[4] for e in self._of("STATS") if e[2] in owners}   # một lần mỗi (từ, run)
        pooled = {}
        for (fragment, _run), props in rows.items():
            row = pooled.setdefault(fragment.split(":", 1)[1], [0, 0])
            row[0] += props["hits"]
            row[1] += props["trials"]
        return {w: tuple(v) for w, v in pooled.items()}

    def cooccur(self, fragment, k=10):
        key = f"frag:{fragment}"
        seen = defaultdict(set)
        for edge in self._of("COMPOSED_OF"):
            seen[edge[2]].add(edge[1])
        pairs = Counter()
        for edge in self._of("CO_OCCURS"):
            if key in (edge[1], edge[2]):
                pairs[edge[2] if edge[1] == key else edge[1]] += edge[4]["count"]
        total = len({e for values in seen.values() for e in values})
        return _pmi_rank(pairs, {f: len(v) for f, v in seen.items()}, total, key, k)

    def lessons(self, techs=(), domain=None, kind="success", limit=5, host=None):
        """Top-`limit` lesson theo mức ủng hộ (số run LEARNED), rồi run gần nhất.

        Lesson prefix chỉ trả về cho đúng host (`host` = "fqdn:port"); lesson khác theo tech/domain."""
        support = defaultdict(set)
        for edge in self._of("LEARNED"):
            support[edge[2]].add(edge[1])
        rows = []
        for label, key, p in self.nodes.values():
            if label != "Lesson" or p.get("kind") != kind:
                continue
            if p.get("query") in PREFIX_QUERIES and p.get("host") is not None:
                if host != f"{p['host']}:{p.get('port')}":
                    continue
            elif not (set(p.get("techs") or []) & set(techs) or (domain and p.get("domain") == domain)):
                continue
            rows.append((len(support[key]), max(support[key], default=""), key, p))
        rows.sort(key=lambda r: r[2])
        rows.sort(key=lambda r: (r[0], r[1]), reverse=True)   # ủng hộ nhiều nhất, rồi run gần nhất
        return [{"text": p["text"], "query": p.get("query"), "support": n} for n, _r, _k, p in rows[:limit]]

    def prefix_history(self, host, port):
        """{prefix template: [(run_id, requests, tp, run_lành_mạnh)]} của đúng host:port."""
        out = defaultdict(list)
        for label, _key, p in self.nodes.values():
            if label != "Branch" or p.get("host") != host or p.get("port") != port or not p.get("run"):
                continue
            run = self.nodes.get(f"run:{p['run']}")
            ok = run is not None and reflect.healthy(run[2].get("stop_reason"))
            out[reflect._prefix(p.get("prefix"))].append((p["run"], p.get("requests") or 0, p.get("tp") or 0, ok))
        return dict(out)

    def similar_targets(self, techs=(), domain=None, limit=30):
        owners = {f"tech:{t}" for t in techs} | ({f"domain:{domain.lower()}"} if domain else set())
        hosts = {e[1] for e in self.edges.values() if e[0] in ("USES_TECH", "IN_CONTEXT") and e[2] in owners}
        counts = Counter()
        for edge in self._of("EXPOSES"):
            if edge[1] in hosts:
                counts[self.nodes[edge[2]][2]["template"]] += 1
        return [{"template": t, "hosts": n} for t, n in counts.most_common(limit)]

    def decision_history(self, branch_prefix, limit=20):
        rows = [self.nodes[e[1]][2] for e in self._of("ABOUT")
                if e[2].startswith("branch:") and e[2].endswith(":" + branch_prefix) and e[1] in self.nodes]
        return sorted(rows, key=lambda p: p.get("ts", ""))[-limit:]

    def proves(self, lesson, host=None, port=None):
        """Số dòng bằng chứng; 0 nếu chưa đạt ngưỡng giữ lại.

        prefix_*: số run LÀNH MẠNH của đúng host:port có nhánh >= MIN_TRIALS request và kết
        quả khớp (0 hit / >= SUCCESS_HITS), phải >= RETAIN_RUNS. fragment_hit_rate: số run
        có hit, với tổng trial gộp >= FRAGMENT_MIN_TRIALS."""
        query = lesson.get("query")
        if query in PREFIX_QUERIES:
            if host is None:
                return 0
            rows = self.prefix_history(host, port).get(reflect._prefix(lesson.get("prefix")), [])
            good = {r[0] for r in rows if r[3] and r[1] >= reflect.MIN_TRIALS
                    and (r[2] == 0 if query == "prefix_zero_hits" else r[2] >= reflect.SUCCESS_HITS)}
            return len(good) if len(good) >= reflect.RETAIN_RUNS else 0
        if query == "fragment_hit_rate":
            key = f"frag:{lesson.get('fragment')}"
            runs = {(e[3], e[4]["hits"], e[4]["trials"]) for e in self._of("STATS") if e[1] == key}
            trials = sum(t for _r, _h, t in runs)
            hit_runs = {r for r, h, _t in runs if h > 0}
            return len(hit_runs) if trials >= reflect.FRAGMENT_MIN_TRIALS else 0
        return 0


class Neo4jGraph:
    """Cypher cố định; nhãn và loại cạnh chỉ lấy từ danh sách cho phép."""

    def __init__(self, driver, database=None):
        self.driver, self.database = driver, database

    @classmethod
    def connect(cls, uri, user, password):
        from neo4j import GraphDatabase
        driver = GraphDatabase.driver(uri, auth=(user, password), notifications_min_severity="OFF")
        driver.verify_connectivity()
        graph = cls(driver)
        for label in LABELS:
            graph._run(f"CREATE CONSTRAINT sn_{label.lower()} IF NOT EXISTS "
                       f"FOR (n:Sn{label}) REQUIRE n.key IS UNIQUE")
        return graph

    def close(self):
        self.driver.close()

    def _run(self, query, **params):
        with self.driver.session(database=self.database) as session:
            return [dict(row) for row in session.run(query, params)]

    def write(self, nodes, edges):
        labels = {key: label for label, key, _ in nodes}
        by_label = defaultdict(list)
        for label, key, props in nodes:
            if label not in LABELS:
                raise ValueError("unknown_label")
            by_label[label].append({"key": key, "props": props})
        for label, rows in by_label.items():
            self._run(f"UNWIND $rows AS row MERGE (n:Sn{label} {{key: row.key}}) SET n += row.props", rows=rows)
        grouped = defaultdict(list)
        for kind, a, b, tag, props in edges:
            if kind not in EDGES:
                raise ValueError("unknown_edge")
            if a in labels and b in labels:
                grouped[(kind, labels[a], labels[b])].append({"a": a, "b": b, "tag": tag, "props": props})
        for (kind, left, right), rows in grouped.items():
            self._run(f"UNWIND $rows AS row MATCH (a:Sn{left} {{key: row.a}}), (b:Sn{right} {{key: row.b}}) "
                      f"MERGE (a)-[r:{kind} {{tag: row.tag}}]->(b) SET r += row.props", rows=rows)

    @staticmethod
    def _owners(techs, domain):
        return [f"tech:{t}" for t in techs] + ([f"domain:{domain.lower()}"] if domain else [])

    def prior(self, techs=(), domain=None):
        rows = self._run("MATCH (f:SnFragment)-[s:STATS]->(o) WHERE o.key IN $owners "
                         "WITH f.norm AS word, s.tag AS run, max(s.hits) AS h, max(s.trials) AS t "
                         "RETURN word, sum(h) AS hits, sum(t) AS trials", owners=self._owners(techs, domain))
        return {r["word"]: (r["hits"], r["trials"]) for r in rows}

    def cooccur(self, fragment, k=10):
        rows = self._run(
            "MATCH (e:SnEndpoint)-[:COMPOSED_OF]->(:SnFragment) WITH count(DISTINCT e) AS total "
            "MATCH (a:SnFragment {key: $key})-[c:CO_OCCURS]-(b:SnFragment) "
            "WITH total, a, b, sum(c.count) AS n "
            "MATCH (x:SnEndpoint)-[:COMPOSED_OF]->(a) WITH total, a, b, n, count(DISTINCT x) AS na "
            "MATCH (y:SnEndpoint)-[:COMPOSED_OF]->(b) WITH total, b, n, na, count(DISTINCT y) AS nb "
            "RETURN b.norm AS fragment, log(toFloat(n) * total / (na * nb)) AS pmi "
            "ORDER BY pmi DESC, fragment LIMIT $k", key=f"frag:{fragment}", k=k)
        return [{"fragment": r["fragment"], "pmi": round(r["pmi"], 4)} for r in rows]

    def lessons(self, techs=(), domain=None, kind="success", limit=5, host=None):
        return self._run("MATCH (r:SnRun)-[:LEARNED]->(l:SnLesson {kind: $kind}) "
                         "WHERE CASE WHEN l.query IN $prefix_queries AND l.host IS NOT NULL "
                         "THEN l.host + ':' + toString(l.port) = $host "
                         "ELSE any(t IN l.techs WHERE t IN $techs) OR l.domain = $domain END "
                         "WITH l, count(DISTINCT r) AS support, max(r.key) AS latest "
                         "RETURN l.text AS text, l.query AS query, support "
                         "ORDER BY support DESC, latest DESC, l.key LIMIT $limit",
                         kind=kind, techs=list(techs), domain=domain, limit=limit, host=host,
                         prefix_queries=list(PREFIX_QUERIES))

    def prefix_history(self, host, port):
        rows = self._run("MATCH (b:SnBranch {host: $host, port: $port}) WHERE b.run IS NOT NULL "
                         "OPTIONAL MATCH (r:SnRun {key: 'run:' + b.run}) "
                         "RETURN b.prefix AS prefix, b.run AS run, b.requests AS requests, b.tp AS tp, "
                         "r IS NOT NULL AS known, r.stop_reason AS stop_reason", host=host, port=port)
        out = defaultdict(list)
        for r in rows:
            out[reflect._prefix(r["prefix"])].append((r["run"], r["requests"] or 0, r["tp"] or 0,
                                                     r["known"] and reflect.healthy(r["stop_reason"])))
        return dict(out)

    def similar_targets(self, techs=(), domain=None, limit=30):
        return self._run("MATCH (h:SnHost)-[:USES_TECH|IN_CONTEXT]->(o) WHERE o.key IN $owners "
                         "MATCH (h)-[:EXPOSES]->(e:SnEndpoint) RETURN e.template AS template, "
                         "count(DISTINCT h) AS hosts ORDER BY hosts DESC, template LIMIT $limit",
                         owners=self._owners(techs, domain), limit=limit)

    def decision_history(self, branch_prefix, limit=20):
        rows = self._run("MATCH (d:SnDecision)-[:ABOUT]->(b:SnBranch {prefix: $prefix}) "
                         "RETURN properties(d) AS d ORDER BY d.ts DESC LIMIT $limit",
                         prefix=branch_prefix, limit=limit)
        return [r["d"] for r in reversed(rows)]

    def proves(self, lesson, host=None, port=None):
        query = lesson.get("query")
        if query in PREFIX_QUERIES:
            if host is None:
                return 0
            rows = self.prefix_history(host, port).get(reflect._prefix(lesson.get("prefix")), [])
            good = {r[0] for r in rows if r[3] and r[1] >= reflect.MIN_TRIALS
                    and (r[2] == 0 if query == "prefix_zero_hits" else r[2] >= reflect.SUCCESS_HITS)}
            return len(good) if len(good) >= reflect.RETAIN_RUNS else 0
        if query == "fragment_hit_rate":
            row = self._run("MATCH (:SnFragment {key: $key})-[s:STATS]->() "
                            "WITH s.tag AS run, max(s.hits) AS h, max(s.trials) AS t "
                            "RETURN sum(t) AS trials, count(CASE WHEN h > 0 THEN 1 END) AS hit_runs",
                            key=f"frag:{lesson.get('fragment')}")[0]
            return row["hit_runs"] if (row["trials"] or 0) >= reflect.FRAGMENT_MIN_TRIALS else 0
        return 0


def open_graph(spec, *, env=None):
    """spec = đường dẫn file JSON, hoặc "neo4j" (NEO4J_URI/USER/PASSWORD)."""
    if spec != "neo4j":
        return FileGraph(spec)
    env = os.environ if env is None else env
    missing = [k for k in ("NEO4J_URI", "NEO4J_USER", "NEO4J_PASSWORD") if not env.get(k)]
    if missing:
        raise ValueError(f"--graph neo4j needs {', '.join(missing)}")
    try:
        return Neo4jGraph.connect(env["NEO4J_URI"], env["NEO4J_USER"], env["NEO4J_PASSWORD"])
    except Exception as exc:
        raise ValueError(f"Neo4j connection failed ({type(exc).__name__})") from None


def sync_run(graph, host_dir):
    host_dir = Path(host_dir)
    run_id = f"{host_dir.parent.parent.name}/{host_dir.name}"
    nodes, edges = extract(host_dir, run_id)
    graph.write(nodes, edges)
    return len(nodes), len(edges)
