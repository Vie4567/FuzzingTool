"""Pipeline v2 session: the discovery capabilities as separate, journaled steps.

The same object is driven by the deterministic loop (pipeline.run_discovery)
and by the Action Executor / MCP tool server (src/orchestrator), so both paths
share one RequestEngine inside one engine_session and the same guards.

Steps (each returns a public summary dict):
    ground -> build_context -> baseline_round -> {plan_round -> fuzz_round
    [-> apply_replan]}* -> check_crawled -> probe_parameters -> finish

P1 / F-11 (Architecture.md §14):
- Every engine request is journaled `reserved{id, kind, path, query_names}`
  BEFORE dispatch and `measured{id, status, requests_total}` (or `released`
  when the engine refused before sending) after it. Every candidate verdict is
  journaled `verdict{candidate, verdict}`.
- Checkpoints (after grounding, after each round, after the loop) hold the whole
  public state; their digest is anchored in the chain.
- resume=True: the chain and every checkpoint digest are verified (fail closed),
  target / authorization kind / scope_hash / params must match
  (`scope_changed_on_resume`, `params_changed_on_resume`); state comes from the
  last checkpoint plus the verdicts after it. A reservation without a measurement
  becomes `interrupted` and is NEVER re-sent (at-most-once per request); its
  request is counted as sent. The HTTP budget is the original total minus what
  the journal proves (or conservatively assumes) was already spent.
- A session that reached `session_end` returns `already_finished` without HTTP.

T-12.3 Critic: after every round `critic.review` runs; a re-plan (code or LLM)
passes `critic.validate_replan` before it changes anything.

Concurrency (§11): a candidate batch is fetched in chunks of
engine.concurrency(host) = ceil(rps * RTT_p50) (<= 32) parallel requests, each
worker in its own copied context; verification (controls, S4 repeat) then runs
in order on the main thread, so results and journal order stay deterministic per
chunk. Pacing is unchanged: every request still takes its AIMD host slot and the
global runtime slot. Grounding, controls and parameters stay sequential.

Deliberately NOT done: POST parameters, re-planning the grounding phase.
"""
import contextvars
import hashlib
import json
from pathlib import Path
import random
import threading
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from urllib.parse import parse_qsl, quote, urlsplit

from src.coordinator.runtime import PipelineStopped
from src.engine.authorization import DispatchNotAuthorized, engine_session
from src.engine.request_engine import EngineParams, HostUnavailable, RequestEngine
from . import critic as critic_mod
from .candidates import Candidate, generate, normalize_path, path_hash
from .fragments import analyze_paths, split_words, template
from .grounding import Grounding, GroundingResult
from .journal import AuditJournal, JournalCorrupt, SessionLock, load_checkpoint
from .lexicon import generic_paths, lexicon
from .metrics import compute
from .params import ParameterProber
from .ranking import Ranker
from .verifier import Verifier, parent_dir

HIT_VERDICTS = ("verified", "auth_required")
AUX_SOURCES = {"robots", "sitemap"}
RESUME_LOCK_WAIT = 10.0   # [CS] Windows may release a killed writer's lock late


class SessionRefused(RuntimeError):
    """Fixed public codes (resume / misuse)."""


class _Stop(Exception):
    pass


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def params_hash(public_params):
    return hashlib.sha256(_canonical(public_params).encode()).hexdigest()


def _cand_public(c):
    return [c.path, c.origin, c.group, list(c.words), sorted(c.sources), round(c.score, 6)]


def _cand_from(row):
    path, origin, group, words, sources, score = row
    return Candidate(path=path, origin=origin, group=group, words=tuple(words), sources=set(sources), score=score)


class _JournaledEngine:
    """Engine proxy: journal reservation before every fetch, measurement after."""

    def __init__(self, session):
        self._s = session

    def __getattr__(self, name):
        return getattr(self._s.engine, name)

    def fetch(self, url, method="GET"):
        s = self._s
        with s._seq_lock:
            s.request_seq += 1
            rid = f"{s.epoch}:{s.request_seq}"
        parts = urlsplit(url)
        s.journal.append("reserved", {"id": rid, "kind": s.phase, "path": parts.path or "/",
                                      "query_names": sorted({k for k, _ in parse_qsl(parts.query)})})
        try:
            result = s.engine.fetch(url, method)
        except (HostUnavailable, PipelineStopped, DispatchNotAuthorized) as exc:
            # Raised before the transport was used: nothing left the process.
            s.journal.append("released", {"id": rid, "reason": str(exc.args[0]) if exc.args else type(exc).__name__})
            raise
        s.journal.append("measured", {"id": rid, "attempted": bool(result.get("attempted")),
                                      "status": result.get("status_code"),
                                      "outcome": (result.get("engine") or {}).get("outcome"),
                                      "requests_total": s.requests_offset + s.budget.requests})
        return result


def _in_session(method):
    def wrapper(self, *args, **kwargs):
        with self._lock:
            if self._ctx is None:
                raise SessionRefused("session_not_open")
            return self._ctx.run(method, self, *args, **kwargs)
    wrapper.__name__, wrapper.__doc__ = method.__name__, method.__doc__
    return wrapper


class DiscoverySession:
    def __init__(self, target, authorization, config, *, output_dir, params, advisor=None, engine_params=None,
                 ground_truth=None, rng_seed=0, kg=None, resume=False, public_params=None, tls_ca_file=None,
                 max_concurrency=None):
        self.target, self.authorization, self.config = target, authorization, dict(config)
        self.output = Path(output_dir)
        self.params, self.advisor, self.kg = params, advisor, kg
        self.engine_params = engine_params or EngineParams()
        self.ground_truth, self.rng_seed, self.resume = ground_truth, rng_seed, resume
        self.public_params = public_params or {}
        self._lock = threading.RLock()
        self._seq_lock = threading.Lock()
        self.tls_ca_file = tls_ca_file
        self.max_concurrency = max_concurrency   # None: Little's law bound only (<= 32)
        self.concurrency_used = 1
        self._ctx = None
        self._stack = None
        # state ---------------------------------------------------------------------------
        self.phase = "setup"
        self.epoch = 1
        self.request_seq = 0
        self.requests_offset = 0
        self.grounding = None
        self.model = None
        self.ranker = None
        self.observed, self.crawled_ok = [], []
        self.aux_words, self.grounded_words = set(), set()
        self.context, self.advisor_axes = {}, {}
        self.sent, self.findings, self.curve = [], {}, []
        self.tried, self.tried_paths = set(), []
        self.rounds, self.confirmed = [], []
        self.round_no, self.y_base, self.below_streak = -1, None, 0
        self.stop_reason = self.host_stop_reason = None
        self.rho, self.style_min_share = params.rho_explore, params.style_min_share
        self.replans, self.interrupted = [], []
        self.crawled_real, self.crawled_fallback, self.crawl_checked = [], [], False
        self.parameters, self.parameter_requests, self.parameters_done = [], 0, False
        self.parameter_stop_reason = None
        self.counters = {"candidates": 0}
        self.pending = None   # planned batch: {"round", "batch", "expected", "final", "dup", "available"}
        self.report = None
        self.already_finished = False
        self.llm_calls = {"calls": 0, "failures": 0}

    # ---------------------------------------------------------------- lifecycle ----------
    def open(self):
        with self._lock:
            if self._ctx is not None:
                raise SessionRefused("session_already_open")
            self._ctx = contextvars.copy_context()
            try:
                return self._ctx.run(self._open)
            except BaseException:
                self._ctx.run(self._teardown)
                self._ctx = None
                raise

    def _open(self):
        if self.resume:
            if not (self.output / "journal.jsonl").is_file():
                raise SessionRefused("resume_session_missing")
        else:
            self.output.mkdir(parents=True, exist_ok=False)
        self._lock_file = SessionLock(self.output, wait=RESUME_LOCK_WAIT if self.resume else 0.0).__enter__()
        # Log redaction masks IP literals and the word "authorization": resume compares
        # digests of the raw values, never the (redacted) journaled text.
        grant = {k: v for k, v in self.authorization.journal_record().items() if k != "session_id"}
        session_record = {"target": self.target.url, "target_digest": hashlib.sha256(self.target.url.encode()).hexdigest(),
                          "grant": {"kind": grant["kind"], "scope_hash": grant["scope_hash"],
                                    "methods": grant["methods"], "rate_ceiling": grant["rate_ceiling"]},
                          "grant_digest": hashlib.sha256(_canonical(grant).encode()).hexdigest(),
                          "limits": {k: self.config.get(k) for k in ("http_max_requests", "http_rate_limit",
                                     "http_timeout_seconds", "pipeline_timeout_seconds")},
                          "params": self.public_params, "params_hash": params_hash(self.public_params),
                          "llm": self.advisor is not None, "kg": self.kg is not None}
        scope = getattr(self.authorization, "scope", None)
        if scope is not None:
            # gate_opened (T-12.5 item 3): the engagement reference and attestation are journaled.
            session_record["scope"] = scope.journal_record()
        config = dict(self.config)
        if self.resume:
            self.journal, records = AuditJournal.reopen(self.output / "journal.jsonl")
            self._restore(records, session_record)
            if self.already_finished:
                return {"status": "already_finished"}
            config["http_max_requests"] = self.config["http_max_requests"] - self.requests_offset
            self.journal.append("session_resume", {"epoch": self.epoch, "requests_already_spent": self.requests_offset,
                                                   "interrupted": len(self.interrupted),
                                                   "budget_left": config["http_max_requests"]})
        else:
            self.journal = AuditJournal(self.output / "journal.jsonl")
            self.journal.append("session_start", session_record)
        exhausted = config["http_max_requests"] <= 0
        self._stack = engine_session(dict(config, http_max_requests=max(1, config["http_max_requests"])),
                                     self.authorization)
        self.budget = self._stack.__enter__()
        if exhausted:
            # Budget already spent by earlier epochs: the session can only summarize.
            self.budget.stop_reason = "http_request_budget"
        from src.engine.pinned_transport import EngineTransport
        self.engine = RequestEngine(self.engine_params, on_event=lambda n, p: self.journal.append("engine." + n, p),
                                    rng=random.Random(self.rng_seed + self.epoch),
                                    transport_factory=partial(EngineTransport, tls_ca_file=self.tls_ca_file))
        self.http = _JournaledEngine(self)
        verifier = Verifier(self.http, self.target.origin, on_event=lambda n, p: self.journal.append("verifier." + n, p))
        if getattr(self, "_verifier_state", None):
            verifier.import_state(self._verifier_state)
        self.verifier = verifier
        self._rng = random.Random(self.rng_seed * 7919 + self.epoch)
        if self.grounding is not None:
            self._register_sentinel()
        return {"status": "resumed" if self.resume else "opened", "epoch": self.epoch,
                "budget_left": self.remaining()}

    def _teardown(self):
        if self._stack is not None:
            self._stack.__exit__(None, None, None)
            self._stack = None
        if getattr(self, "journal", None) is not None:
            self.journal.close()
        if getattr(self, "_lock_file", None) is not None:
            self._lock_file.__exit__(None, None, None)
            self._lock_file = None

    def journal_event(self, kind, payload):
        """Orchestrator records (actions, denials); public payloads only."""
        with self._lock:
            if self._ctx is None:
                raise SessionRefused("session_not_open")
            self.journal.append(kind, payload)

    def remaining(self):
        return max(0, self.budget.max_requests - self.budget.requests) if not self.budget.stop_reason else 0

    def stopped(self):
        return self.stop_reason or self.host_stop_reason or self.budget.stop_reason

    def _set_phase(self, phase):
        self.phase = phase

    # ---------------------------------------------------------------- resume -------------
    def _restore(self, records, session_record):
        if not records or records[0]["kind"] != "session_start":
            raise JournalCorrupt("chain_broken")
        start = records[0]["payload"]
        if start.get("target_digest") != session_record["target_digest"] \
                or start.get("grant_digest") != session_record["grant_digest"]:
            raise SessionRefused("scope_changed_on_resume")
        if start.get("params_hash") != session_record["params_hash"]:
            raise SessionRefused("params_changed_on_resume")
        if start["limits"].get("http_max_requests") != self.config.get("http_max_requests"):
            raise SessionRefused("budget_changed_on_resume")
        if any(r["kind"] == "session_end" for r in records):
            self.already_finished = True
            try:
                self.report = json.loads((self.output / "report.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                self.report = None
            return
        # epoch 1 is the original process; each resume is the next one (request ids are "<epoch>:<n>")
        self.epoch = 2 + sum(1 for r in records if r["kind"] == "session_resume")
        last_cp = max((i for i, r in enumerate(records) if r["kind"] == "checkpoint"), default=None)
        if last_cp is not None:
            self._load_state(load_checkpoint(self.output, records[last_cp]))
        tail = records[last_cp + 1:] if last_cp is not None else records
        pending, spent = {}, self.requests_offset
        for record in records:   # accounting over the whole chain
            payload = record["payload"]
            if record["kind"] == "reserved":
                pending[payload["id"]] = payload
            elif record["kind"] in ("measured", "released"):
                pending.pop(payload["id"], None)
                if record["kind"] == "measured":
                    spent = max(spent, payload["requests_total"])
        for record in tail:      # state after the last checkpoint
            payload = record["payload"]
            if record["kind"] == "verdict":
                candidate = _cand_from(payload["candidate"])
                self._record_verdict(candidate, payload["verdict"], journal=False)
            elif record["kind"] == "parameter":
                self.parameters.append(payload)
            elif record["kind"] == "reserved" and payload["kind"] == "parameter":
                self.parameters_done = True   # the parameter phase is never re-run (at-most-once)
                self.parameter_stop_reason = "interrupted_before_resume"
            elif record["kind"] == "reserved" and payload["kind"] in ("grounding", "candidate"):
                self._mark_tried(payload["path"])
        for rid, payload in pending.items():
            if payload["kind"] in ("grounding", "candidate"):
                self._mark_tried(payload["path"])
            self.interrupted.append({"id": rid, "kind": payload["kind"], "path": payload["path"]})
            if payload["kind"] == "candidate" and payload["path"] not in self.findings:
                self.findings[payload["path"]] = {"path": payload["path"], "verdict": "interrupted",
                                                  "status_code": None, "signals": {}, "origin": None}
        # Unresolved reservations count as sent; +1 for a sentinel that may have followed the last one.
        self.requests_offset = spent + len(pending) + (1 if pending else 0)
        self._skip_grounding = {p["path"] for r in records if r["kind"] == "reserved"
                                for p in [r["payload"]] if p["kind"] == "grounding"}

    def _mark_tried(self, path):
        h = path_hash(path)
        if h not in self.tried:
            self.tried.add(h)
            self.tried_paths.append(path)

    # ---------------------------------------------------------------- checkpoint ---------
    def _state(self):
        return {
            "phase": self.phase, "requests_total": self.requests_offset + self.budget.requests,
            "grounding": self.grounding.export_state() if self.grounding else None,
            "observed": self.observed, "crawled_ok": self.crawled_ok,
            "aux_words": sorted(self.aux_words), "grounded_words": sorted(self.grounded_words),
            "context": sorted([k, v] for k, v in self.context.items()),
            "advisor_axes": sorted([k, v] for k, v in self.advisor_axes.items()),
            "sent": [_cand_public(c) for c in self.sent],
            "findings": [f for _, f in sorted(self.findings.items())],
            "curve": self.curve, "tried_paths": self.tried_paths, "rounds": self.rounds,
            "confirmed": self.confirmed, "round_no": self.round_no, "y_base": self.y_base,
            "below_streak": self.below_streak, "stop_reason": self.stop_reason,
            "host_stop_reason": self.host_stop_reason, "rho": self.rho, "style_min_share": self.style_min_share,
            "replans": self.replans, "counters": self.counters,
            "ranker": self.ranker.export_state() if self.ranker else None,
            "verifier": self.verifier.export_state(),
            "crawl": [self.crawl_checked, self.crawled_real, self.crawled_fallback],
            "parameters": [self.parameters_done, self.parameters, self.parameter_requests, self.parameter_stop_reason],
        }

    def _load_state(self, state):
        self.phase = state["phase"]
        self.requests_offset = state["requests_total"]
        self.grounding = GroundingResult.import_state(state["grounding"]) if state["grounding"] else None
        self.observed, self.crawled_ok = state["observed"], state["crawled_ok"]
        self.aux_words, self.grounded_words = set(state["aux_words"]), set(state["grounded_words"])
        self.context = {k: v for k, v in state["context"]}
        self.advisor_axes = {k: v for k, v in state["advisor_axes"]}
        self.sent = [_cand_from(row) for row in state["sent"]]
        self.findings = {f["path"]: f for f in state["findings"]}
        self.curve = [tuple(x) for x in state["curve"]]
        for path in state["tried_paths"]:
            self._mark_tried(path)
        self.rounds, self.confirmed = state["rounds"], state["confirmed"]
        self.round_no, self.y_base, self.below_streak = state["round_no"], state["y_base"], state["below_streak"]
        self.stop_reason, self.host_stop_reason = state["stop_reason"], state["host_stop_reason"]
        self.rho, self.style_min_share = state["rho"], state["style_min_share"]
        self.replans, self.counters = state["replans"], state["counters"]
        if self.grounding is not None:
            self.model = analyze_paths(self.observed + self.confirmed)
            self.ranker = self._new_ranker()
            if state["ranker"]:
                self.ranker.import_state(state["ranker"])
        self._verifier_state = state["verifier"]
        self.crawl_checked, self.crawled_real, self.crawled_fallback = state["crawl"]
        self.parameters_done, self.parameters, self.parameter_requests, self.parameter_stop_reason = state["parameters"]

    def _checkpoint(self, name):
        try:
            self.journal.checkpoint(name, self._state())
        except ValueError as exc:
            # Redaction would alter the state (e.g. a secret-looking title): keep running,
            # the previous checkpoint stays the resume point.
            self.journal.append("checkpoint_refused", {"name": name, "reason": exc.args[0]})

    # ---------------------------------------------------------------- helpers ------------
    def _new_ranker(self):
        prior = None
        if self.kg is not None and self.grounding is not None:
            from .kg import target_id
            prior = self.kg.prior_for([t for t, _ in self.grounding.tech.most_common(8)], self.context.get("domain"),
                                      target_id(self.target.host))
        return Ranker(self.grounded_words, self.aux_words, kg_prior=prior)

    def _register_sentinel(self):
        first = self.grounding.fetched.get(urlsplit(self.target.url).path or "/")
        if first and 200 <= first["status_code"] < 400:
            self.engine.register_sentinel(self.target.url, first["status_code"])

    def _record_verdict(self, candidate, verdict, *, journal=True):
        self._mark_tried(candidate.path)
        self.sent.append(candidate)
        self.counters["candidates"] = len(self.sent)
        self.findings[candidate.path] = verdict
        hit = verdict["verdict"] in HIT_VERDICTS
        if self.ranker is not None:
            self.ranker.update(candidate, hit)
        if hit:
            self.curve.append((verdict.get("requests_at", 0), len(self.curve) + 1))
        if journal:
            self.journal.append("verdict", {"candidate": _cand_public(candidate), "verdict": verdict})
        return hit

    def _guard(self, fn):
        """Run a dispatching step; map stops to state instead of exceptions."""
        try:
            return fn()
        except HostUnavailable as exc:
            self.host_stop_reason = exc.args[0]
            self.stop_reason = self.stop_reason or "host_stopped"
        except PipelineStopped as exc:
            self.stop_reason = self.stop_reason or "D3_" + str(exc.args[0])
        except _Stop:
            self.stop_reason = self.stop_reason or "D3_budget_reserve"
        return None

    def _reserve_floor(self):
        return max(3, int(self.budget.max_requests * self.params.control_reserve * 0.2))

    def _fetch_chunk(self, urls):
        """Fetch candidate URLs in parallel; returns [(result | None, exception | None)] in order."""
        def one(url):
            if self.remaining() <= self._reserve_floor():
                return None, _Stop()
            try:
                return self.http.fetch(url), None
            except (HostUnavailable, PipelineStopped, DispatchNotAuthorized) as exc:
                return None, exc
        if len(urls) == 1:
            return [one(urls[0])]
        with ThreadPoolExecutor(max_workers=len(urls), thread_name_prefix="v2-fetch") as pool:
            futures = [pool.submit(contextvars.copy_context().run, one, url) for url in urls]
            return [f.result() for f in futures]

    def _send(self, batch, round_no):
        self.verifier.plan([c.path for c in batch])
        hits = count = 0
        verdicts = []
        index = 0
        while index < len(batch):
            if self.remaining() <= self._reserve_floor():
                raise _Stop()
            width = self.engine.concurrency(self.target.host)
            if self.max_concurrency is not None:
                width = min(width, self.max_concurrency)
            chunk = batch[index:index + max(1, width)]
            index += len(chunk)
            self.concurrency_used = max(self.concurrency_used, len(chunk))
            self._set_phase("candidate")
            urls = [self.target.origin + quote(c.path) for c in chunk]
            outcomes = self._fetch_chunk(urls)
            stop = None
            for candidate, url, (result, error) in zip(chunk, urls, outcomes):
                if error is not None:
                    stop = stop or error
                    continue
                if not result.get("attempted"):
                    if self.budget.stop_reason:
                        stop = stop or PipelineStopped(self.budget.stop_reason)
                    continue
                count += 1
                self._set_phase("verify")   # controls of the directory + the S4 repeat
                verdict = self.verifier.verify(url, result)
                verdict.update(origin=candidate.origin, sources=sorted(candidate.sources), round=round_no,
                               score=round(candidate.score, 4),
                               requests_at=self.requests_offset + self.budget.requests)
                verdicts.append(verdict)
                if self._record_verdict(candidate, verdict):
                    hits += 1
            if stop is not None:
                raise stop
            if self.budget.stop_reason:
                raise PipelineStopped(self.budget.stop_reason)
        return hits, count, verdicts

    # ---------------------------------------------------------------- steps --------------
    @_in_session
    def ground(self):
        """F-2: crawl, JS, robots, sitemap, spec (HTTP). Idempotent after success."""
        if self.grounding is not None:
            return self.grounding_summary()
        self._set_phase("grounding")
        grounding = Grounding(self.http, self.target, params=self.params.grounding,
                              on_event=lambda n, p: self.journal.append("grounding." + n, p),
                              skip_paths=getattr(self, "_skip_grounding", ()))
        try:
            result = grounding.run()
        except PipelineStopped as exc:
            self.stop_reason = "D3_" + str(exc.args[0])
            return {"stop_reason": self.stop_reason}
        self.grounding = result
        if result.stop_reason:
            self.host_stop_reason, self.stop_reason = result.stop_reason, "host_stopped"
        self._register_sentinel() if not self.host_stop_reason else None
        self.observed = _collapse(result.observations, result.fetched, self.params.grounding.k_min)
        self.crawled_ok = sorted(p for p, m in result.fetched.items() if m["valid"] and 200 <= m["status_code"] < 300)
        self.aux_words = {w for p, row in result.observations.items() if set(row["sources"]) <= AUX_SOURCES
                          for w in split_words(p)}
        self.grounded_words = {w for p, row in result.observations.items() if set(row["sources"]) - AUX_SOURCES
                               for w in split_words(p)}
        for path in result.fetched:   # already fetched during grounding: never resent
            self._mark_tried(path)
        self.model = analyze_paths(self.observed)
        root_path = urlsplit(self.target.url).path or "/"
        if root_path in result.redirects:
            # e.g. apex -> www or http -> https: the run stays on the given origin; the operator decides.
            self.root_redirect = dict(result.redirects[root_path], status=result.fetched[root_path]["status_code"])
            self.journal.append("root_redirect", self.root_redirect)
        self.journal.append("grounding", self.grounding_summary())
        self._checkpoint("grounding")
        return self.grounding_summary()

    def grounding_summary(self):
        g = self.grounding
        return {"observations": len(self.observed), "fetched": len(g.fetched), "requests": g.requests,
                "parameters": len(g.parameters), "tech": dict(g.tech.most_common(8)), "templates": len(g.templates),
                "title": g.title, "stop_reason": self.stop_reason}

    @_in_session
    def build_context(self, use_advisor=True):
        """F-3 fragments/convention (+ optional advisor context and axes). No HTTP."""
        if self.grounding is None:
            raise SessionRefused("grounding_required")
        if not self.context:
            context = {"source": "deterministic", "tech": [t for t, _ in self.grounding.tech.most_common(8)],
                       "title": self.grounding.title}
            if use_advisor and self.advisor is not None:
                inferred = self.advisor.infer_context(self.grounding, self.model)
                if inferred:
                    context.update(inferred)
                self.advisor_axes = self.advisor.suggest_axes(self.grounding, self.model) or {}
            self.context = context
            if self.ranker is None or not self.sent:
                self.ranker = self._new_ranker()
            self.journal.append("context", {"context": context,
                                            "advisor_axes": {k: len(v) for k, v in self.advisor_axes.items()},
                                            "kg_prior_words": len(self.ranker.kg_prior)})
        return {"context": self.context, "conventions": {k: v for k, v in self.model.conventions.items()},
                "advisor_axes": {k: len(v) for k, v in self.advisor_axes.items()},
                "kg_prior_words": len(self.ranker.kg_prior)}

    @_in_session
    def baseline_round(self):
        """Round 0: generic batch, measures y_base (HTTP)."""
        if self.ranker is None:
            raise SessionRefused("context_required")
        if self.y_base is not None:
            return self.rounds[0]
        generic, _ = generate(self.model, observed_paths=[], tried=self.tried, base_path=self.target.base_path,
                              techs=(), seclists_dir=self.params.seclists_dir, include_generic=True)
        order = {normalize_path(self.target.base_path + item): i
                 for i, item in enumerate(generic_paths(self.params.seclists_dir))}
        generic = sorted((c for c in generic if c.origin == "seclists"),
                         key=lambda c: order.get(c.path, 1 << 30))[: self.params.batch_size_0]
        out = self._guard(lambda: self._send(generic, 0))
        hits, sent = (out[0], out[1]) if out else (0, 0)
        self.y_base = hits / sent if sent else 0.0
        self.round_no = 0
        self.rounds.append({"round": 0, "kind": "generic_baseline", "sent": sent, "hits": hits,
                            "yield": round(self.y_base, 4)})
        self.journal.append("round", self.rounds[-1])
        self._checkpoint("round_0")
        return dict(self.rounds[-1], stop_reason=self.stopped())

    @_in_session
    def plan_round(self, size=None):
        """F-4 generate + F-5 rank/Thompson for the next round. No HTTP."""
        if self.y_base is None:
            raise SessionRefused("baseline_required")
        if self.stopped():
            return {"stop_reason": self.stopped()}
        round_no = self.round_no + 1
        if round_no > self.params.max_rounds:
            self.stop_reason = "D2_max_rounds"
            return {"stop_reason": self.stop_reason}
        unfetched = [p for p in self.observed if path_hash(p) not in self.tried]
        candidates, dup = generate(
            self.model, observed_paths=unfetched, tried=self.tried, base_path=self.target.base_path,
            advisor_axes=self.advisor_axes, techs=[t for t, _ in self.grounding.tech.most_common(5)],
            seclists_dir=self.params.seclists_dir, style_min_share=self.style_min_share,
            seed_per_axis=self.params.seed_per_axis)
        if not candidates:
            self.stop_reason = "D4_no_new_candidates"
            return {"stop_reason": self.stop_reason}
        default = self.params.batch_size_0 if round_no == 1 else self.params.batch_size
        affordable = int(self.remaining() * (1 - self.params.control_reserve))
        size = min(default if size is None else max(1, int(size)), default, affordable)
        if size <= 0:
            self.stop_reason = "D3_budget"
            return {"stop_reason": self.stop_reason}
        batch = self.ranker.select(candidates, size, rho=self.rho, rng=self._rng)
        expected = critic_mod.expected_yield(batch, self.ranker.group_stats, self.ranker.prior)
        # D4: > 90% of what the generators produce was already tried: these few new
        # candidates (already generated, no LLM cost) form the final round.
        final = round_no > 1 and dup > self.params.dup_stop
        self.pending = {"round": round_no, "batch": batch, "expected": expected, "final": final,
                        "dup": dup, "available": len(candidates)}
        return {"round": round_no, "batch_size": len(batch), "candidates_available": len(candidates),
                "duplicate_ratio": round(dup, 4), "expected_yield": round(expected, 4),
                "expected_requests": int(len(batch) * 1.3) + 4, "final_round": final,
                "top": [c.path for c in batch[:10]]}

    @_in_session
    def fuzz_round(self):
        """F-6 send + verify the planned batch, then stop rules D1/D4 and the Critic (HTTP)."""
        if self.pending is None:
            raise SessionRefused("plan_required")
        plan, self.pending = self.pending, None
        round_no, batch = plan["round"], plan["batch"]
        out = self._guard(lambda: self._send(batch, round_no))
        hits, count, verdicts = out if out else (sum(1 for c in batch if self.findings.get(c.path, {}).get(
            "verdict") in HIT_VERDICTS), sum(1 for c in batch if c.path in self.findings),
            [self.findings[c.path] for c in batch if c.path in self.findings])
        self.round_no = round_no
        y_r = hits / count if count else 0.0
        lam_base = self.y_base * count
        if lam_base >= self.params.poisson_min:
            below, rule = y_r <= self.y_base, "poisson_vs_generic"
        else:
            cost = self.params.llm_cost_requests if self.advisor is not None else 0.0
            y_min = (count + cost) / (self.params.value_ratio * count) if count else 1.0
            below, rule = y_r < y_min, "economic_threshold"
        self.below_streak = self.below_streak + 1 if below else 0
        new_paths = [c.path for c in batch if self.findings.get(c.path, {}).get("verdict") in HIT_VERDICTS]
        self.confirmed.extend(p for p in new_paths if p not in self.confirmed)
        summary = {"round": round_no, "sent": count, "hits": hits, "yield": round(y_r, 4),
                   "expected_yield": round(plan["expected"], 4), "candidates_available": plan["available"],
                   "duplicate_ratio": round(plan["dup"], 4), "stop_rule": rule, "below_baseline": below}
        self.rounds.append(summary)
        self.journal.append("round", summary)
        self.model = analyze_paths(self.observed + self.confirmed)   # feedback (F-7)
        replan = None
        if not self.stopped():
            replan = critic_mod.review(sent=count, hits=hits, y_expected=plan["expected"], verdicts=verdicts,
                                       rho=self.rho, style_min_share=self.style_min_share)
            if replan:
                self._apply_replan(replan)
        if not self.stopped():
            if plan["final"]:
                self.stop_reason = "D4_duplicates"
            elif self.below_streak >= self.params.patience:
                self.stop_reason = "D1_marginal_yield"
            elif round_no >= self.params.max_rounds:
                self.stop_reason = "D2_max_rounds"
        if self.advisor is not None and new_paths and not self.stopped():
            more = self.advisor.suggest_axes(self.grounding, self.model, self.confirmed) or {}
            for axis, items in more.items():
                self.advisor_axes[axis] = list(dict.fromkeys(self.advisor_axes.get(axis, []) + items))[:60]
        self._checkpoint(f"round_{round_no}")
        return dict(summary, new_endpoints=new_paths, replan=replan, stop_reason=self.stopped())

    def _apply_replan(self, replan):
        known = {b.key[0] for b in self.verifier.baselines.values()} | {parent_dir(p) for p in self.findings}
        ok, code, clean = critic_mod.validate_replan(replan, known)
        if not ok:
            self.journal.append("replan_rejected", {"code": code, "source": replan.get("source")})
            return {"accepted": False, "code": code}
        changes = clean["changes"]
        if "rho_explore" in changes:
            self.rho = changes["rho_explore"]
        if "style_min_share" in changes:
            self.style_min_share = changes["style_min_share"]
        if "recalibrate" in changes:
            self.verifier.recalibrate(changes["recalibrate"])
        record = {"round": self.round_no, "cause": clean["cause"], "changes": changes, "source": clean["source"],
                  "conditions": replan.get("conditions", [])}
        self.replans.append(record)
        self.journal.append("replan", record)
        return {"accepted": True, **record}

    @_in_session
    def apply_replan(self, replan):
        """T-12.3 re-plan from the orchestrator (validated in code). No HTTP."""
        return self._apply_replan(dict(replan, source=replan.get("source", "llm")))

    @_in_session
    def check_crawled(self):
        """Crawled pages vs their own directory's controls (HTTP: controls only)."""
        if self.grounding is None or self.crawl_checked:
            return {"crawled": len(self.crawled_real), "fallback_like": len(self.crawled_fallback)}
        if not self.host_stop_reason and not self.budget.stop_reason:
            self._set_phase("crawl_check")
            for path in self.crawled_ok:
                if path in self.crawled_real or path in self.crawled_fallback:
                    continue
                try:
                    fallback = self.verifier.matches_fallback(path, self.grounding.signatures[path])
                except (PipelineStopped, HostUnavailable):
                    break
                (self.crawled_fallback if fallback else self.crawled_real).append(path)
        self.crawl_checked = True
        return {"crawled": len(self.crawled_real), "fallback_like": len(self.crawled_fallback)}

    @_in_session
    def probe_parameters(self):
        """T-6.2 query parameters on verified endpoints (HTTP)."""
        if self.grounding is None or self.parameters_done:
            return {"parameters": len(self.parameters), "stop_reason": self.parameter_stop_reason}
        self.parameters_done = True
        if self.host_stop_reason or self.budget.stop_reason or self.remaining() <= 4:
            return {"parameters": 0, "stop_reason": "no_budget"}
        endpoints = [p for p, f in sorted(self.findings.items(), key=lambda kv: -kv[1].get("score", 0))
                     if f["verdict"] == "verified" and f["status_code"] == 200]
        endpoints += [p for p in self.crawled_real
                      if self.grounding.fetched[p]["status_code"] == 200 and p not in endpoints]
        names = sorted(self.grounding.parameters) + lexicon()["parameter_seeds"]
        prober = ParameterProber(self.http, self.target.origin,
                                 max_requests=min(self.params.param_max_requests, self.remaining() - 2),
                                 max_endpoints=self.params.param_endpoints)
        self._set_phase("parameter")
        try:
            found = prober.probe(endpoints, self.grounding.endpoint_parameters, names)
        except (PipelineStopped, HostUnavailable) as exc:
            found, self.parameter_stop_reason = [], exc.args[0]
        for item in found:
            self.journal.append("parameter", item)
        self.parameters.extend(found)
        self.parameter_requests += prober.requests
        return {"parameters": len(self.parameters), "requests": prober.requests,
                "stop_reason": self.parameter_stop_reason}

    @_in_session
    def status(self):
        """Budget, host state, rounds and stop (no HTTP)."""
        host = self.engine.snapshot().get(self.target.host)
        return {"budget_left": self.remaining(), "requests": self.requests_offset + self.budget.requests,
                "budget_total": self.config["http_max_requests"], "host": host, "round": self.round_no,
                "rounds": self.rounds[-3:], "verified": sum(1 for f in self.findings.values()
                                                            if f["verdict"] in HIT_VERDICTS),
                "stop_reason": self.stopped(), "epoch": self.epoch, "interrupted": len(self.interrupted),
                "replans": len(self.replans), "planned": None if self.pending is None else len(self.pending["batch"])}

    @_in_session
    def evaluate(self):
        """F-13 metrics of the session so far (no HTTP)."""
        return self._metrics()

    def _metrics(self):
        grounded = set() if self.grounding is None else {w for p in self.grounding.observations for w in split_words(p)}
        return compute(self.sent, self.findings, total_requests=self.requests_offset + self.budget.requests,
                       curve=self.curve, grounded_words=grounded, context_words=grounded,
                       ground_truth=self.ground_truth, extra_discovered=self.crawled_real)

    @_in_session
    def host_view(self):
        """Engine view of the target host for guardrail G4."""
        return self.engine.snapshot().get(self.target.host) or {"state": "scanning", "breaker": "closed"}

    # ---------------------------------------------------------------- finish -------------
    def abort(self):
        """Release lock/runtime without writing anything: the journal stays resumable."""
        with self._lock:
            if self._ctx is not None:
                self._ctx.run(self._teardown)
                self._ctx = None

    def finish(self):
        with self._lock:
            if self._ctx is None:
                raise SessionRefused("session_not_open")
            try:
                if self.already_finished:
                    return dict(self.report or {}, status="already_finished")
                return self._ctx.run(self._finish)
            finally:
                self._ctx.run(self._teardown)
                self._ctx = None

    def _finish(self):
        self.stop_reason = self.stop_reason or (("D3_" + self.budget.stop_reason) if self.budget.stop_reason
                                                else "orchestrator_finished")
        self._checkpoint("final")
        report = {"target": self.target.url, "mode": self.authorization.kind,
                  "scope_hash": self.authorization.scope_hash, "llm": self.advisor is not None,
                  "kg": self.kg is not None, "rounds": self.rounds, "stop_reason": self.stop_reason,
                  "host_stop_reason": self.host_stop_reason, "epoch": self.epoch,
                  "interrupted": self.interrupted, "replans": self.replans}
        total = self.requests_offset + self.budget.requests
        report["http_dispatches"] = total
        report["http_dispatches_this_epoch"] = self.budget.requests
        report["runtime_stop_reason"] = self.budget.stop_reason
        report["host"] = self.engine.snapshot().get(self.target.host)
        report["requests"] = {"total": total, "grounding": self.grounding.requests if self.grounding else 0,
                              "candidates": self.counters["candidates"],
                              "controls": self.verifier.control_requests,
                              "repeats": self.verifier.repeat_requests, "parameters": self.parameter_requests}
        report["requests"]["sentinel_and_other"] = total - sum(v for k, v in report["requests"].items()
                                                               if k != "total")
        report["context"] = self.context
        report["concurrency_max"] = self.concurrency_used
        if getattr(self, "root_redirect", None):
            redirect = self.root_redirect
            report["root_redirect"] = redirect
            if not redirect["same_origin"]:
                report["hint"] = (f"The target root redirects to {redirect['origin']} (HTTP {redirect['status']}). "
                                  "Redirects are never followed; if that origin is in scope, run again with it "
                                  "as --target.")
        report["grounding"] = None if self.grounding is None else {
            "observations": len(self.grounding.observations), "fetched": len(self.grounding.fetched),
            "templates": len(self.grounding.templates), "title": self.grounding.title,
            "tech": dict(self.grounding.tech.most_common(10)),
            "conventions": {} if self.model is None else self.model.conventions}
        fetched = {} if self.grounding is None else self.grounding.fetched
        report["endpoints"] = {
            "verified": [f for f in self.findings.values() if f["verdict"] == "verified"],
            "auth_required": [f for f in self.findings.values() if f["verdict"] == "auth_required"],
            "crawled": [{"path": p, **fetched[p]} for p in self.crawled_real],
            "crawled_fallback_like": self.crawled_fallback,
            "inconclusive_count": sum(1 for f in self.findings.values() if f["verdict"] == "inconclusive"),
            "unstable_count": sum(1 for f in self.findings.values() if f["verdict"] == "unstable"),
            "interrupted_count": sum(1 for f in self.findings.values() if f["verdict"] == "interrupted"),
        }
        report["parameters"] = self.parameters
        report["parameter_requests"] = self.parameter_requests
        if self.parameter_stop_reason:
            report["parameter_stop_reason"] = self.parameter_stop_reason
        report["baselines"] = [b.public() for b in self.verifier.baselines.values()]
        report["verification_status"] = ("endpoints: multi-signal (S1-S4) against per-directory controls; "
                                         "crawled pages: observed_response only")
        report["metrics"] = self._metrics()
        if self.advisor is not None:
            report["llm_calls"] = {"calls": self.advisor.calls, "failures": self.advisor.failures}
        if self.kg is not None and self.grounding is not None:
            from .kg import run_record
            record = run_record(host=self.target.host, techs=[t for t, _ in self.grounding.tech.most_common(8)],
                                domain=self.context.get("domain"), sent=self.sent, findings=self.findings,
                                metrics=report["metrics"], config_hash=params_hash(self.public_params),
                                scope_hash=self.authorization.scope_hash)
            report["kg_run_id"] = self.kg.write_run(record)
            self.journal.append("kg_write", {"run_id": report["kg_run_id"], "fragments": len(record["fragments"])})
        self.journal.append("session_end", {"stop_reason": report["stop_reason"], "http_dispatches": total,
                                            "verified": len(report["endpoints"]["verified"]),
                                            "auth_required": len(report["endpoints"]["auth_required"]),
                                            "parameters": len(self.parameters)})
        report["journal"] = {"path": "journal.jsonl", "records": self.journal.seq, "head": self.journal.head}
        from .pipeline import render_markdown
        with open(self.output / "report.json", "x", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, ensure_ascii=False, default=sorted)
        with open(self.output / "report.md", "x", encoding="utf-8") as handle:
            handle.write(render_markdown(report))
        self.report = report
        return report


def _collapse(observations, fetched, keep):
    """T-2.1 applied to candidates too: at most `keep` instances per template, preferring
    instances already fetched, so collapsed instances are never re-requested or combined."""
    by_template = {}
    for path in sorted(observations, key=lambda p: (p not in fetched, p)):
        by_template.setdefault(template(path), []).append(path)
    return sorted(path for paths in by_template.values() for path in paths[:max(1, keep)])
