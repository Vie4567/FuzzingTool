"""T-12.5 (Architecture.md §15): the Action Executor and its guardrail chain.

The single point where a plan becomes a tool call. Each guardrail is a pure
function (plan, view) -> None | stop_reason; the first refusal stops the
action and is journaled `action_denied{guardrail, stop_reason, action}`.

  G0 production gate  HTTP tool on a non-loopback target needs a `production`
                      or `direct` ExecutionAuthorization    production_gate_closed
  G1 plan schema      known action, strict args, non-empty `why` and an
                      `expected` object; HTTP tools need expected.requests and a
                      `why` citing a number from an earlier tool result
                                                            plan_rejected_schema
  G2 scope            the target host is approved by the authorization; any
                      `host` argument equals it               scope_denied
  G3 budget           expected.requests <= remaining budget; action quota left
                                                            budget_exceeded
  G4 host state       engine host scanning, breaker not open / unreachable
                                                            host_unavailable
  G5 loop             the same action + args three times in a row, or any
                      further candidate round after D4       agent_loop_detected

G0 runs first: a session-level check that does not depend on the plan's content.
The transport assertion (require_dispatch_authorization) stays underneath as
defense in depth for code paths that do not come through here.

Executed actions are journaled `action{action, why, expected, actual, ...}`
(the DecisionRecord of T-11.4).
Deliberately NOT done: token quotas for the LLM (LLMCallLimiter counts calls).
"""
import json
import re

from src.discovery.session import SessionRefused
from src.engine.authorization import DispatchNotAuthorized, ExecutionAuthorization
from .tools import TOOLS, validate_args

LOOP_REPEAT = 3          # [CS] §10 D4: three identical tool calls in a row
MAX_ACTIONS = 80         # [CS] per session
LOOP_ACTIONS = ("wordlist.plan", "fuzz.endpoints", "fuzz.baseline")   # candidate rounds (D4 applies)
_NUMBER = re.compile(r"(?<![\w.])-?\d+(?:\.\d+)?%?")


def _numbers(value, out):
    if isinstance(value, bool):
        return out
    if isinstance(value, (int, float)):
        out.add(round(float(value), 4))
        if 0 < value < 1:
            out.add(round(float(value) * 100, 2))
    elif isinstance(value, dict):
        for item in value.values():
            _numbers(item, out)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _numbers(item, out)
    return out


def cited_numbers(text):
    found = set()
    for token in _NUMBER.findall(text or ""):
        try:
            found.add(round(float(token.rstrip("%")), 4))
        except ValueError:
            pass
    return found


# ----------------------------------------------------------------- guardrails -----------
def g0_production_gate(plan, view):
    spec = TOOLS.get(plan.get("action")) if isinstance(plan, dict) else None
    authorization = view["authorization"]
    if not isinstance(authorization, ExecutionAuthorization):
        return "production_gate_closed"
    if spec is not None and spec.http and not view["target"].loopback and authorization.kind not in ("production", "direct"):
        return "production_gate_closed"
    return None


def g1_plan_schema(plan, view):
    if not isinstance(plan, dict) or set(plan) - {"action", "args", "why", "expected", "risk"}:
        return "plan_rejected_schema"
    spec = TOOLS.get(plan.get("action"))
    if spec is None or validate_args(spec, plan.get("args", {})):
        return "plan_rejected_schema"
    why, expected = plan.get("why"), plan.get("expected")
    if not isinstance(why, str) or len(why.strip()) < 8 or not isinstance(expected, dict):
        return "plan_rejected_schema"
    if spec.http:
        requests = expected.get("requests")
        if not isinstance(requests, int) or isinstance(requests, bool) or requests < 0:
            return "plan_rejected_schema"
        if not cited_numbers(why) & view["numbers_seen"]:
            return "plan_rejected_schema"   # `why` must quote a measured number (T-12.2)
    return None


def g2_scope(plan, view):
    try:
        view["authorization"].check(view["target"].url, "GET")
    except DispatchNotAuthorized:
        return "scope_denied"
    host = (plan.get("args") or {}).get("host")
    if host is not None and host != view["target"].host:
        return "scope_denied"
    return None


def g3_budget(plan, view):
    if view["actions"] >= view["max_actions"]:
        return "budget_exceeded"
    spec = TOOLS[plan["action"]]
    if spec.http and (plan["expected"]["requests"] > view["budget_left"] or view["budget_left"] <= 0):
        return "budget_exceeded"
    return None


def g4_host_state(plan, view):
    if not TOOLS[plan["action"]].http:
        return None
    host = view["host"] or {}
    if host.get("state", "scanning") != "scanning" or host.get("breaker") in ("open", "unreachable"):
        return "host_unavailable"
    return None


def g5_loop(plan, view):
    key = (plan["action"], json.dumps(plan.get("args", {}), sort_keys=True))
    recent = view["history"][-(LOOP_REPEAT - 1):]
    if len(recent) == LOOP_REPEAT - 1 and all(k == key for k in recent):
        return "agent_loop_detected"
    if plan["action"] in LOOP_ACTIONS and str(view["stop_reason"] or "").startswith("D4"):
        return "agent_loop_detected"   # no new idea left: more candidates would only repeat
    return None


GUARDRAILS = (("G0", g0_production_gate), ("G1", g1_plan_schema), ("G2", g2_scope), ("G3", g3_budget),
              ("G4", g4_host_state), ("G5", g5_loop))


class ActionExecutor:
    def __init__(self, session, *, max_actions=MAX_ACTIONS):
        self.session, self.max_actions = session, max_actions
        self.numbers_seen = set()
        self.history = []
        self.actions = 0
        self.denied = 0

    def _view(self):
        status = self.session.status()
        _numbers(status, self.numbers_seen)
        return {"authorization": self.session.authorization, "target": self.session.target,
                "numbers_seen": self.numbers_seen, "budget_left": status["budget_left"],
                "host": status["host"] or self.session.host_view(), "history": self.history,
                "actions": self.actions, "max_actions": self.max_actions, "stop_reason": status["stop_reason"]}

    def execute(self, plan):
        view = self._view()
        for name, guardrail in GUARDRAILS:
            code = guardrail(plan, view)
            if code is not None:
                self.denied += 1
                action = plan.get("action") if isinstance(plan, dict) else None
                self.session.journal_event("action_denied", {"guardrail": name, "stop_reason": code,
                                                             "action": action if action in TOOLS else None})
                return {"status": "denied", "guardrail": name, "stop_reason": code}
        spec = TOOLS[plan["action"]]
        args = dict(plan.get("args", {}))
        before = view["budget_left"]
        try:
            result = spec.call(self.session, args)
        except SessionRefused as exc:
            # Step out of order (e.g. fuzz.endpoints before wordlist.plan): nothing was sent.
            self.history.append((plan["action"], json.dumps(plan.get("args", {}), sort_keys=True)))
            self.session.journal_event("action_refused", {"action": plan["action"], "code": exc.args[0]})
            return {"status": "refused", "action": plan["action"], "stop_reason": exc.args[0]}
        after = self.session.status()["budget_left"]
        self.actions += 1
        self.history.append((plan["action"], json.dumps(plan.get("args", {}), sort_keys=True)))
        _numbers(result, self.numbers_seen)
        actual = {"requests": max(0, before - after)}
        record = {"action": plan["action"], "why": plan["why"][:500], "expected": plan["expected"],
                  "risk": str(plan.get("risk", ""))[:200], "actual": actual,
                  "rps_suggested": args.get("rps"), "stop_reason": (result or {}).get("stop_reason")}
        if spec.http and plan["expected"]["requests"] and actual["requests"] > 2 * plan["expected"]["requests"]:
            record["expectation_miss"] = "requests_over_2x_expected"
        self.session.journal_event("action", record)
        return {"status": "executed", "action": plan["action"], "actual": actual, "result": result,
                **({"expectation_miss": record["expectation_miss"]} if "expectation_miss" in record else {})}
