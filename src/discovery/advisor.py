"""Optional LLM advisor for T-3.3 (context) and T-4.1 (axis seeds).

Scope: two JSON-only calls per round at most, through invoke_logged (sanitized
logging, telemetry). The prompt holds public observations only: title, meta
description, detected technologies, observed paths, measured conventions and
confirmed paths. Never headers, bodies, parameters' values or credentials.
Validation is done in code, not trusted to the model:
- every axis item must be a short identifier (<= 40 chars), <= 30 per axis;
- context `evidence` items must exactly match an observed path or the title;
  a conclusion with no matching evidence gets confidence <= 0.3.
Any failure returns an empty answer: the pipeline continues deterministically.

Deliberately NOT done: P_llm scoring of candidates (w1 stays 0), Critic re-plan.
"""
import json
import re

from src.coordinator.llm_logging import invoke_logged

AXES = ("resources", "actions", "modifiers", "prefixes", "param_names")
SEED_PER_AXIS = 30
_ITEM = re.compile(r"[A-Za-z0-9][A-Za-z0-9_\-.]{0,39}")
_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.S)

_SYSTEM = ("You assist an authorized, read-only web discovery tool. Reply with one JSON object only. "
           "Never propose payloads, exploits or state-changing actions; only plausible endpoint and "
           "parameter name fragments for the business context shown.")


class LLMAdvisor:
    def __init__(self, llm, *, max_calls=8):
        self.llm, self.max_calls = llm, max_calls
        self.calls = self.failures = 0

    def _ask(self, operation, prompt):
        if self.calls >= self.max_calls:
            return None
        self.calls += 1
        try:
            response = invoke_logged(self.llm, [("system", _SYSTEM), ("human", prompt)],
                                     component="discovery_v2", operation=operation,
                                     context={"call": self.calls})
            text = getattr(response, "content", response)
            data = json.loads(_FENCE.sub("", str(text).strip()))
            return data if isinstance(data, dict) else None
        except Exception:
            self.failures += 1
            return None

    @staticmethod
    def _summary(grounding, model, confirmed=()):
        paths = sorted(grounding.observations)[:60]
        return {"title": grounding.title, "description": grounding.description,
                "technologies": [t for t, _ in grounding.tech.most_common(8)], "observed_paths": paths,
                "conventions": {k: v["shares"] for k, v in model.conventions.items()},
                "confirmed_paths": list(confirmed)[:40]}

    def infer_context(self, grounding, model):
        summary = self._summary(grounding, model)
        data = self._ask("infer_context", "Infer the business context. JSON keys: domain, sub_domains, api_style, "
                         "confidence (0..1), evidence (list of observed paths or the exact title).\n"
                         + json.dumps(summary, ensure_ascii=False))
        if not data:
            return None
        allowed = set(summary["observed_paths"]) | ({f"title: {grounding.title}", grounding.title} - {""})
        evidence = [e for e in data.get("evidence", []) if isinstance(e, str) and e in allowed][:10]
        try:
            confidence = min(1.0, max(0.0, float(data.get("confidence", 0))))
        except (TypeError, ValueError):
            confidence = 0.0
        if not evidence:
            confidence = min(confidence, 0.3)
        text = lambda v: v[:40] if isinstance(v, str) else None
        return {"domain": text(data.get("domain")),
                "sub_domains": [s[:40] for s in data.get("sub_domains", []) if isinstance(s, str)][:5],
                "api_style": text(data.get("api_style")), "confidence": round(confidence, 3),
                "evidence": evidence, "source": "llm"}

    def suggest_axes(self, grounding, model, confirmed=()):
        summary = self._summary(grounding, model, confirmed)
        data = self._ask("suggest_axes", "Suggest likely additional fragments for this application, following the "
                         f"observed naming. JSON keys: {', '.join(AXES)}; each a list of at most {SEED_PER_AXIS} "
                         "short identifiers.\n" + json.dumps(summary, ensure_ascii=False))
        if not data:
            return {}
        axes = {}
        for axis in AXES:
            items = data.get(axis, [])
            if isinstance(items, list):
                clean = [i.strip().strip("/") for i in items if isinstance(i, str)]
                axes[axis] = list(dict.fromkeys(i for i in clean if _ITEM.fullmatch(i)))[:SEED_PER_AXIS]
        return axes
