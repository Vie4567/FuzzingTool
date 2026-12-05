"""
Coordinator shared infrastructure.

Only the shared primitives remain: runtime budget/stop control, input
validation, telemetry, LLM-call logging and the agent logger. The V1
LangGraph pipeline (graph/decision_engine/prompts/state/supervisor) and the
multi-origin runner (origin_local/recovery/report/export) were removed; the
V2 engine (src/sentinel, src/discovery) depends only on the modules here.
"""
from .logger import (
    log_agent_start,
    log_agent_progress,
    log_agent_success,
    log_agent_error,
    log_agent_skip,
    log_decision,
    log_pipeline_summary,
    setup_agent_logger,
)

__all__ = [
    "log_agent_start",
    "log_agent_progress",
    "log_agent_success",
    "log_agent_error",
    "log_agent_skip",
    "log_decision",
    "log_pipeline_summary",
    "setup_agent_logger",
]
