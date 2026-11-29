"""T-12.1 (Architecture.md §15): MCP tool server over one discovery session.

Runs in the same process as the Request Engine. Every MCP tool takes a plan
(why, expected, args, risk) and goes through ActionExecutor.execute, i.e. the
G0-G5 guardrails, then the session step, then the engine's own guards. The MCP
client (an LLM host or our LLMOrchestrator) only ever holds this JSON-RPC
surface: no transport, no credentials, no scope or budget controls.

Uses the installed `mcp` 2.x API (`mcp.server.mcpserver.MCPServer`).
Deliberately NOT done: the recon / subdomain tools and kg.query (no Cypher is
exposed to the model), streamable-HTTP transport (stdio only).
"""
from mcp.server.mcpserver import MCPServer

from .tools import TOOLS

INSTRUCTIONS = ("Authorized, read-only endpoint discovery on one approved target. Each call is a plan: "
                "`why` must quote a number from an earlier tool result, `expected.requests` must fit the "
                "remaining budget (see scope.status). Refused plans return status=denied with a guardrail code. "
                "Typical order: scope.status, crawl.run, context.infer, fuzz.baseline, then wordlist.plan + "
                "fuzz.endpoints until a stop_reason appears, then verify.crawled, fuzz.params, eval.wordlist.")


def _handler(executor, name):
    def handler(why: str, expected: dict, args: dict | None = None, risk: str = "") -> dict:
        return executor.execute({"action": name, "why": why, "expected": expected, "args": args or {},
                                 "risk": risk})
    handler.__name__ = name.replace(".", "_")
    handler.__doc__ = TOOLS[name].description
    return handler


def build_server(executor):
    server = MCPServer(name="fuzzingtool-discovery-v2", instructions=INSTRUCTIONS)
    for name, spec in TOOLS.items():
        server.tool(name=name, description=f"{spec.description} (sends HTTP: {'yes' if spec.http else 'no'})")(
            _handler(executor, name))
    return server
