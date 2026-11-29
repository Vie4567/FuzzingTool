"""T-12.2 / T-12.4 (Architecture.md §15): the LLM orchestrator loop over MCP.

Each step the model sees the tool list, the latest results and the session
status, and answers with ONE JSON plan
    {"action": "<tool>", "args": {...}, "why": "...", "expected": {"requests": N, ...}, "risk": "..."}
or {"action": "finish", "why": "..."}. The plan is sent through the in-process
MCP server (call_tool), i.e. through the ActionExecutor guardrails.

Fallback to the deterministic driver (T-12.4) when the model is unavailable:
2 consecutive invalid answers (not JSON / not an object), the call quota
(LLMCallLimiter-style `max_calls`) or the step limit. Denied plans are fed back
to the model; 5 consecutive denials also trigger the fallback, so a model that
cannot follow the schema can never stall or steer the run.
The prompt holds public observations only (the same ones the tools return).
Deliberately NOT done: token accounting, multi-target plans.
"""
import asyncio
import json
import re

from src.coordinator.llm_logging import invoke_logged
from src.discovery.pipeline import drive
from .executor import ActionExecutor
from .mcp_server import build_server
from .tools import TOOLS

_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.S)
MAX_INVALID = 2          # [CS]
MAX_DENIED = 5           # [CS]
_SYSTEM = ("You orchestrate an authorized, read-only endpoint discovery tool through MCP tools. "
           "Reply with exactly one JSON object: a plan {action, args, why, expected, risk} or "
           "{\"action\": \"finish\", \"why\": ...}. `why` must quote a number taken from an earlier tool "
           "result; HTTP tools need expected.requests within the remaining budget. You cannot change scope, "
           "budget or rate, and must not propose payloads or state-changing actions.")


def _compact(value, limit=2500):
    text = json.dumps(value, ensure_ascii=False, default=str, sort_keys=True)
    return text if len(text) <= limit else text[:limit] + "…"


class LLMOrchestrator:
    def __init__(self, session, llm, *, max_steps=40, max_calls=40):
        self.session, self.llm = session, llm
        self.max_steps, self.max_calls = max_steps, max_calls
        self.executor = ActionExecutor(session)
        self.server = build_server(self.executor)
        self.calls = self.failures = 0
        self.fallback_reason = None
        self.transcript = []   # public: action, status, guardrail (no prompt text)

    async def _call(self, name, arguments):
        result = await self.server.call_tool(name, arguments)
        text = result.content[0].text if result.content else "{}"
        return json.loads(text)

    def _ask(self, observation):
        if self.calls >= self.max_calls:
            return None, "llm_call_quota"
        self.calls += 1
        tools = [{"name": n, "http": s.http, "args": sorted(s.args), "description": s.description}
                 for n, s in TOOLS.items()]
        status = self.session.status()
        prompt = (f"STOP: {status['stop_reason']}\nBUDGET_LEFT: {status['budget_left']}\n"
                  "TOOLS: " + _compact(tools, 4000) + "\nLAST RESULT: " + _compact(observation)
                  + "\nSTATUS: " + _compact(status, 1500))
        try:
            response = invoke_logged(self.llm, [("system", _SYSTEM), ("human", prompt)],
                                     component="discovery_v2_orchestrator", operation="plan",
                                     context={"call": self.calls})
            data = json.loads(_FENCE.sub("", str(getattr(response, "content", response)).strip()))
        except Exception:
            self.failures += 1
            return None, "invalid"
        return (data, None) if isinstance(data, dict) else (None, "invalid")

    async def _loop(self):
        observation = await self._call("scope.status", {"why": "initial status before planning",
                                                        "expected": {"requests": 0}})
        invalid = denied = 0
        for _step in range(self.max_steps):
            plan, problem = self._ask(observation)
            if problem == "llm_call_quota":
                return "llm_call_quota"
            if plan is None:
                invalid += 1
                if invalid >= MAX_INVALID:
                    return "llm_invalid_answers"
                continue
            invalid = 0
            if plan.get("action") == "finish":
                self.transcript.append({"action": "finish"})
                return None
            name = plan.get("action")
            if name not in TOOLS:
                observation = {"status": "denied", "guardrail": "G1", "stop_reason": "plan_rejected_schema"}
                self.executor.execute(plan)   # journals the denial through the same chain
            else:
                arguments = {k: plan[k] for k in ("why", "expected", "args", "risk") if k in plan}
                try:
                    observation = await self._call(name, arguments)
                except Exception:
                    # MCP-level validation (types) failed before the executor ran: a schema denial.
                    observation = {"status": "denied", "guardrail": "G1", "stop_reason": "plan_rejected_schema"}
                    self.session.journal_event("action_denied", {"guardrail": "G1", "action": name,
                                                                 "stop_reason": "plan_rejected_schema"})
            self.transcript.append({"action": name if name in TOOLS else None, "status": observation.get("status"),
                                    "guardrail": observation.get("guardrail")})
            if observation.get("status") in ("denied", "refused"):
                denied += 1
                if denied >= MAX_DENIED:
                    return "llm_denied_repeatedly"
            else:
                denied = 0
        return "llm_step_limit"

    def run(self):
        """Run the LLM loop, then finish deterministically whatever is left (T-12.4)."""
        self.fallback_reason = asyncio.run(self._loop())
        self.session.journal_event("orchestrator", {"calls": self.calls, "failures": self.failures,
                                                    "actions": self.executor.actions,
                                                    "denied": self.executor.denied,
                                                    "fallback": self.fallback_reason})
        if self.fallback_reason is not None:
            drive(self.session)
        else:
            # The model may finish early; the evidence-only steps still run (they never re-send).
            self.session.check_crawled()
        return {"calls": self.calls, "failures": self.failures, "actions": self.executor.actions,
                "denied": self.executor.denied, "fallback": self.fallback_reason, "transcript": self.transcript}
