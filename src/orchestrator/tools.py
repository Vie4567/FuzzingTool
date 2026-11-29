"""T-12.1 (Architecture.md §15): the tool registry over one DiscoverySession.

Each tool has a strict argument schema (checked in code by guardrail G1, in
addition to the MCP layer's own validation) and an `http` flag (whether it can
send requests to the target). There is deliberately NO tool that edits scope,
approves hosts, reads secrets, raises the rate/budget, or runs free-form queries:
what the model can ask for is exactly this table.

`rps` in args is only a suggestion and is never applied upward: the engine keeps
min(AIMD, authorization ceiling, runtime rate); the executor journals it.
"""
from dataclasses import dataclass, field


@dataclass(frozen=True)
class ToolSpec:
    name: str
    http: bool
    description: str
    args: dict = field(default_factory=dict)   # name -> (type, required)
    call: object = None                        # fn(session, args) -> dict


def _rps():
    return {"rps": ((int, float), False)}


TOOLS = {spec.name: spec for spec in (
    ToolSpec("scope.status", False, "Authorization kind, approved hosts, scope hash, budget and host state.",
             {}, lambda s, a: {"authorization": s.authorization.journal_record(), **s.status()}),
    ToolSpec("crawl.run", True, "Grounding: BFS crawl, JavaScript, robots/sitemap, OpenAPI/Swagger, JSON keys.",
             _rps(), lambda s, a: s.ground()),
    ToolSpec("context.infer", False, "Fragments, roles, naming conventions and (if enabled) the advisor context.",
             {"use_advisor": (bool, False)}, lambda s, a: s.build_context(a.get("use_advisor", True))),
    ToolSpec("fuzz.baseline", True, "Round 0: a generic batch of 50 that measures the baseline yield y_base.",
             _rps(), lambda s, a: s.baseline_round()),
    ToolSpec("wordlist.plan", False, "Generate, rank and select the next batch (no request is sent).",
             {"size": (int, False)}, lambda s, a: s.plan_round(a.get("size"))),
    ToolSpec("fuzz.endpoints", True, "Send and verify the planned batch (S1-S4 against controls); stop rules D1-D4.",
             _rps(), lambda s, a: s.fuzz_round()),
    ToolSpec("critic.replan", False, "Re-plan with a cause and concrete bounded changes "
             "(rho_explore, style_min_share, recalibrate directories).",
             {"cause": (str, True), "changes": (dict, True)},
             lambda s, a: s.apply_replan({"cause": a["cause"], "changes": a["changes"], "source": "llm"})),
    ToolSpec("verify.crawled", True, "Compare crawled pages with their own directory's controls.",
             _rps(), lambda s, a: s.check_crawled()),
    ToolSpec("fuzz.params", True, "Query-parameter discovery on verified endpoints.",
             _rps(), lambda s, a: s.probe_parameters()),
    ToolSpec("eval.wordlist", False, "F-13 metrics of the session so far.", {}, lambda s, a: s.evaluate()),
    ToolSpec("journal.status", False, "Budget, rounds, stop reason, interrupted requests.", {},
             lambda s, a: s.status()),
)}


def validate_args(spec, args):
    """Return an error code or None. Unknown keys and wrong types are refused."""
    if not isinstance(args, dict):
        return "plan_rejected_schema"
    for key, value in args.items():
        if key not in spec.args:
            return "plan_rejected_schema"
        kind, _required = spec.args[key]
        if isinstance(value, bool) != (kind is bool):   # bool is an int subclass: never accepted as a number
            return "plan_rejected_schema"
        if not isinstance(value, kind):
            return "plan_rejected_schema"
    if any(required and key not in args for key, (_kind, required) in spec.args.items()):
        return "plan_rejected_schema"
    return None
