"""Tool của planner và agent nhánh, phục vụ qua MCP (plan v0.2 T-12.1, T-12.3).

Mỗi vai chỉ thấy tool của mình. Mọi tool bắt buộc `why` và `expected`. Code ở đây
kiểm và làm sạch tham số; nó không gửi HTTP: kết quả là một quyết định đã kiểm,
HostRun mới là nơi thực thi (qua Request Engine).
"""
import asyncio
import json
import re
import threading

from mcp.server.mcpserver import MCPServer

FRAGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,39}")   # T-12.6
PREFIX = re.compile(r"/[A-Za-z0-9_\-./]{1,120}")
AXES = ("prefixes", "resources", "actions", "modifiers")
SKIPPABLE = ("context", "params")
MAX_WORDS = 30            # [GT] seed_per_axis
MAX_BATCH = 500           # [TN]
LESSON_QUERIES = ("prefix_zero_hits", "prefix_productive", "fragment_hit_rate")   # = graph.LESSON_QUERIES
# Miền hợp lệ của run.tune (kiểm schema). Trần thật là giới hạn người điều hành, HostRun kẹp sau.
TUNE_RANGES = {"rate": (float, 0.1, 50.0), "timeout": (float, 0.5, 120.0),
               "inflight": (int, 1, 16), "agents": (int, 1, 6)}
MAX_PAUSE = 300.0         # [CS] giây; HostRun còn kẹp theo deadline còn lại
AUTH_CHOICES = ("relogin", "drop")   # incident.respond khi auth_lost
# auth.recipe: kiểm hình dạng ở đây; Profile.set_recipe kiểm lại theo form THẬT của trang login.
FIELD = re.compile(r"[A-Za-z0-9_\-\[\].:]{1,80}")
STATIC = re.compile(r"[A-Za-z0-9 _.@:-]{0,64}")
TOKEN_PATH = re.compile(r"[A-Za-z0-9_]{1,40}(\.[A-Za-z0-9_]{1,40}){0,4}")
# P2.4 fuzz theo vị trí: loại payload hợp lệ (phải có knowledge/fuzz_values/<type>.txt) + hình dạng slot.
VALUE_TYPES = ("email", "uuid", "numeric_id", "date", "slug", "hash_token", "filename", "url", "enum")
LOCATOR = re.compile(r"[A-Za-z0-9_\-.\[\]]{1,80}")
MAX_ASSIGN = 60           # [CS] số slot tối đa LLM gán mỗi lượt

ROLE_TOOLS = {
    "planner": {
        "context.infer": ("Business context from observed data. args: {domain, sub_domains: [], api_style, "
                          "confidence: 0..1, evidence: [observed paths or the exact title], "
                          "action_fragments: [fragments that are verbs], words: {resources: [], actions: [], "
                          "modifiers: [], prefixes: []}}"),
        "plan.write": ("Order the branches and give each a request budget. args: {branches: [{prefix, budget}], "
                       "skip: ['context'|'params'] (optional)}"),
        "plan.revise": ("React to a critic signal. args: {decision: 'replan'|'keep'|'close', "
                        "hypotheses: [two or more competing explanations, required for replan], "
                        "words: {resources: [], actions: []}, recalibrate: bool, rewind: 'context' (optional)}"),
        "budget.allocate": ("Between rounds: move budget, close or open branches. args: "
                            "{budgets: {prefix: requests}, close: [prefix], open: [prefix]}"),
        "run.tune": ("Tune how the tool runs, like an operator would: args (all optional, omit = keep): "
                     "{rate: requests/second, inflight: overlapping fetches per turn 1..16, agents: parallel "
                     "branch agents 1..6, timeout: seconds per request}. Values above the operator limits in "
                     "the state are clamped; the engine still backs off on 429/errors/latency."),
        "incident.respond": ("An engine event needs a decision: WAF block, 429 cooldown, breaker open, route "
                             "switch, or a credential lost its session (event auth_lost). Decide how to continue, "
                             "like an operator would, from state.evidence (per engine: recent outcomes, 5xx vs "
                             "other p50 latency, distinct 500 pages, sentinel health, deterministic diagnosis). "
                             "Lowering rate or pausing only helps against rate limits (429, 503, cooldown), WAF "
                             "blocks or a strained host (diagnosis host_strain: slow 5xx or failing sentinel). "
                             "Fast, uniform 500s on guessed paths with a healthy sentinel (diagnosis app_errors) "
                             "are the application's answer to unknown paths, not pushback: keep the rate, and "
                             "close a branch only if it yields nothing but those errors. args (all optional): "
                             "{rate, inflight, agents, timeout (same as "
                             "run.tune), pause: seconds 0..300 to stop sending, close: [branch prefixes whose "
                             "requests trigger the block], auth: 'relogin'|'drop' (auth_lost only: log in again "
                             "within relogins_left, or stop using this credential and continue as guest)}. "
                             "Values are clamped to the operator limits; the engine keeps its own back-off."),
        "auth.recipe": ("Infer how to log in from the login page summary (field names/types only, no values). "
                        "args: {form: index of the form to submit, format: 'form'|'json', result: "
                        "'cookie' (server keeps a session cookie) | 'token' (JSON body holds a token), "
                        "token_path: dotted JSON path (result=token only), fields: {field name: 'username'|"
                        "'password'|'hidden' (copy the page's hidden value, e.g. CSRF form_key)|'static:<text>'}}. "
                        "Exactly one username and the form's password field. The code fills the secrets."),
        "slot.classify": ("Label slots the deterministic classifier left as 'unknown'. For each, give a type "
                          "and optionally a regex that recognizes that type. args: {labels: [{locator, type: "
                          "one of email|uuid|numeric_id|date|slug|hash_token|filename|url|enum, regex: optional "
                          "string the code validates (safe, must match the sample)}]}. The code re-checks every "
                          "regex and ignores unsafe or non-matching ones."),
        "fuzz.position": ("Choose which value set to try in which URL slot (path id or query parameter). Only "
                          "slots already extracted from observed data; code sends GET only, within budget/scope, "
                          "respecting unsafe-path/param rules. args: {assignments: [{endpoint, position: 'path'|"
                          "'query', locator (segment index for path, parameter name for query), type: one of "
                          "email|uuid|numeric_id|date|slug|hash_token|filename|url|enum}]}"),
        "lessons.write": ("Lessons of this run, each proven by a fixed query. args: {lessons: [{kind: "
                          "'success'|'failure', text, query: 'fragment_hit_rate'|'prefix_zero_hits'|'prefix_productive', "
                          "fragment, prefix}]}"),
    },
    "branch agent": {
        "fuzz.endpoints": ("Fuzz the next batch of your branch. args: {batch: 1..500, "
                           "words: {resources: [], actions: [], modifiers: []}}"),
        "wordlist.rank": "Score the listed candidates 1..10. args: {scores: {path: score}}",
        "verify.calibrate": "Re-measure the soft-404 baseline of your branch. args: {}",
        "branch.propose": "Propose a sub-branch to the planner queue. args: {prefix}",
        "branch.complete": "Close your branch because further requests are not worth it. args: {}",
    },
}


class Rejected(ValueError):
    """args[0] là mã từ chối công khai."""


def clean_words(words):
    if words is None:
        return {}
    if not isinstance(words, dict):
        raise Rejected("words_not_object")
    clean = {}
    for axis, items in words.items():
        if axis not in AXES or not isinstance(items, list):
            continue
        kept = [w.strip("/") for w in items if isinstance(w, str)]
        kept = [w for w in kept if FRAGMENT.fullmatch(w) and ".." not in w]
        if axis == "prefixes":
            kept = ["/" + w for w in kept]
        if kept:
            clean[axis] = list(dict.fromkeys(kept))[:MAX_WORDS]
    return clean


def _list(value, limit, size=300):
    return [v[:size] for v in value if isinstance(v, str)][:limit] if isinstance(value, list) else []


def _prefixes(value):
    return [p for p in _list(value, 20) if PREFIX.fullmatch(p) and ".." not in p]


def _text(value):
    return value[:40] if isinstance(value, str) else None


def _tune_args(args):
    out = {}
    for key, (kind, low, high) in TUNE_RANGES.items():
        if args.get(key) is None:
            continue
        value = args[key]
        if (type(value) is not int if kind is int else type(value) not in (int, float))                 or not low <= value <= high:
            raise Rejected(key + "_out_of_range")
        out[key] = kind(value)
    return out


def _validate(name, args):
    if not isinstance(args, dict):
        raise Rejected("args_not_object")
    if name == "plan.write":
        rows = args.get("branches")
        if not isinstance(rows, list):
            raise Rejected("branches_required")
        out = [{"prefix": r["prefix"], "budget": r["budget"]} for r in rows
               if isinstance(r, dict) and isinstance(r.get("prefix"), str) and type(r.get("budget")) is int
               and r["budget"] > 0]
        return {"branches": out[:50], "skip": [s for s in _list(args.get("skip"), 5) if s in SKIPPABLE]}
    if name == "plan.revise":
        decision = args.get("decision")
        if decision not in ("replan", "keep", "close"):
            raise Rejected("unknown_decision")
        hypotheses = _list(args.get("hypotheses"), 5)
        if decision == "replan" and len(set(hypotheses)) < 2:
            raise Rejected("replan_needs_two_hypotheses")
        return {"decision": decision, "hypotheses": hypotheses, "words": clean_words(args.get("words")),
                "recalibrate": args.get("recalibrate") is True,
                "rewind": "context" if args.get("rewind") == "context" else None}
    if name == "budget.allocate":
        budgets = args.get("budgets") if isinstance(args.get("budgets"), dict) else {}
        return {"budgets": {k: v for k, v in budgets.items() if type(v) is int and v >= 0},
                "close": _prefixes(args.get("close")), "open": _prefixes(args.get("open"))}
    if name == "context.infer":
        try:
            confidence = min(1.0, max(0.0, float(args.get("confidence", 0))))
        except (TypeError, ValueError):
            confidence = 0.0
        return {"domain": _text(args.get("domain")), "api_style": _text(args.get("api_style")),
                "sub_domains": [s[:40] for s in _list(args.get("sub_domains"), 5)], "confidence": confidence,
                "evidence": _list(args.get("evidence"), 20),
                "action_fragments": [f for f in _list(args.get("action_fragments"), 40) if FRAGMENT.fullmatch(f)],
                "words": clean_words(args.get("words"))}
    if name == "lessons.write":
        out = []
        for row in args.get("lessons") if isinstance(args.get("lessons"), list) else []:
            if isinstance(row, dict) and row.get("kind") in ("success", "failure") \
                    and row.get("query") in LESSON_QUERIES and isinstance(row.get("text"), str):
                out.append({"kind": row["kind"], "text": row["text"][:300], "query": row["query"],
                            "fragment": _text(row.get("fragment")),
                            "prefix": next(iter(_prefixes([row.get("prefix")])), None)})
        return {"lessons": out[:10]}
    if name == "run.tune":
        return _tune_args(args)
    if name == "incident.respond":
        out = _tune_args(args)
        pause = args.get("pause", 0) or 0
        if type(pause) not in (int, float) or not 0 <= pause <= MAX_PAUSE:
            raise Rejected("pause_out_of_range")
        auth = args.get("auth")
        if auth is not None and auth not in AUTH_CHOICES:
            raise Rejected("unknown_auth_choice")
        return dict(out, pause=float(pause), close=_prefixes(args.get("close")),
                    **({"auth": auth} if auth else {}))
    if name == "auth.recipe":
        form = args.get("form")
        if type(form) is not int or not 0 <= form < 20:
            raise Rejected("form_out_of_range")
        fields = args.get("fields")
        if not isinstance(fields, dict) or not 2 <= len(fields) <= 30:
            raise Rejected("fields_required")
        clean = {}
        for key, role in fields.items():
            if not (isinstance(key, str) and FIELD.fullmatch(key) and isinstance(role, str)):
                raise Rejected("invalid_field")
            if role not in ("username", "password", "hidden") and not (
                    role.startswith("static:") and STATIC.fullmatch(role[7:])):
                raise Rejected("invalid_field_role")
            clean[key] = role
        out = {"form": form, "format": args.get("format", "form"), "result": args.get("result", "cookie"),
               "fields": clean}
        if out["format"] not in ("form", "json") or out["result"] not in ("cookie", "token"):
            raise Rejected("invalid_recipe")
        if out["result"] == "token":
            if not (isinstance(args.get("token_path"), str) and TOKEN_PATH.fullmatch(args["token_path"])):
                raise Rejected("token_path_required")
            out["token_path"] = args["token_path"]
        return out
    if name == "fuzz.endpoints":
        batch = args.get("batch")
        if type(batch) is not int or not 1 <= batch <= MAX_BATCH:
            raise Rejected("batch_out_of_range")
        return {"batch": batch, "words": clean_words(args.get("words"))}
    if name == "wordlist.rank":
        scores = args.get("scores")
        if not isinstance(scores, dict):
            raise Rejected("scores_required")
        return {"scores": {k: v for k, v in scores.items() if type(v) in (int, float) and 1 <= v <= 10}}
    if name == "branch.propose":
        prefix = _prefixes([args.get("prefix")])
        if not prefix:
            raise Rejected("invalid_prefix")
        return {"prefix": prefix[0].rstrip("/")}
    if name == "slot.classify":
        labels = args.get("labels")
        if not isinstance(labels, list):
            raise Rejected("labels_required")
        out = []
        for item in labels[:MAX_ASSIGN]:
            if not isinstance(item, dict) or not LOCATOR.fullmatch(str(item.get("locator", ""))):
                continue
            kind = item.get("type")
            if kind not in VALUE_TYPES:
                continue
            entry = {"locator": item["locator"], "type": kind}
            regex = item.get("regex")
            if isinstance(regex, str) and regex:
                # HostRun kiểm lại regex bằng safe_user_regex (có mẫu); ở đây chỉ chặn hình dạng thô.
                if len(regex) <= 400:
                    entry["regex"] = regex
            out.append(entry)
        if not out:
            raise Rejected("no_valid_label")
        return {"labels": out}
    if name == "fuzz.position":
        assignments = args.get("assignments")
        if not isinstance(assignments, list):
            raise Rejected("assignments_required")
        out = []
        for item in assignments[:MAX_ASSIGN]:
            if not isinstance(item, dict) or item.get("position") not in ("path", "query"):
                continue
            if item.get("type") not in VALUE_TYPES or not isinstance(item.get("endpoint"), str):
                continue
            if not (item["endpoint"].startswith("/") and LOCATOR.fullmatch(str(item.get("locator", "")))):
                continue
            out.append({"endpoint": item["endpoint"][:200], "position": item["position"],
                        "locator": str(item["locator"]), "type": item["type"]})
        if not out:
            raise Rejected("no_valid_assignment")
        return {"assignments": out}
    return {}


def check(name, why, expected, args):
    if not isinstance(why, str) or not why.strip():
        raise Rejected("why_required")
    if not isinstance(expected, dict):
        raise Rejected("expected_required")
    numbers = {k: v for k, v in expected.items()
               if k in ("new_tp", "requests") and type(v) in (int, float) and v >= 0}
    return {"action": name, "why": why.strip()[:500], "expected": numbers,
            "args": _validate(name, {} if args is None else args)}


def _handler(name):
    def tool(why: str, expected: dict, args: dict | None = None) -> dict:
        try:
            return {"status": "ok", "plan": check(name, why, expected, args)}
        except Rejected as exc:
            return {"status": "denied", "reason": exc.args[0]}
    tool.__name__ = name.replace(".", "_")
    return tool


def build_server(role):
    server = MCPServer(name="sentinel-" + role.replace(" ", "-"),
                       instructions="Decision tools of one role. Every call needs why and expected.")
    for name, description in ROLE_TOOLS[role].items():
        server.tool(name=name, description=description)(_handler(name))
    return server


class ToolServers:
    def __init__(self, log):
        self.log = log
        self._servers = {role: build_server(role) for role in ROLE_TOOLS}
        self._lock = threading.Lock()

    def call(self, role, plan):
        """Đưa câu trả lời của LLM qua MCP; trả về quyết định đã kiểm hoặc None."""
        name = plan.get("action")
        if not isinstance(name, str) or name not in ROLE_TOOLS[role]:
            self.log.warning("tools", "denied", role=role, action=name, reason="tool_not_in_role")
            return None
        arguments = {k: plan[k] for k in ("why", "expected", "args") if k in plan}
        try:
            with self._lock:
                result = asyncio.run(self._servers[role].call_tool(name, arguments))
            answer = json.loads(result.content[0].text)
        except Exception:
            self.log.warning("tools", "denied", role=role, action=name, reason="schema", arguments=arguments)
            return None
        if answer.get("status") != "ok":
            self.log.warning("tools", "denied", role=role, action=name, reason=answer.get("reason"))
            return None
        return answer["plan"]
