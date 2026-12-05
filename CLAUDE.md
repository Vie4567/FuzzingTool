# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Sentinel Pentest / FuzzingTool is an adaptive web-discovery/pentest tool for **authorized targets only**. It grounds itself on a target (crawl + JS/sitemap/robots), generates and ranks path/endpoint candidates, fuzzes them under a strict HTTP budget, verifies hits (auth-aware, soft-404-aware), discovers parameters, then writes a report. The active engine is **V2 "Sentinel"** (`src/sentinel/`, `src/discovery/`, `src/engine/`); it orchestrates with a hand-written adaptive loop, not LangGraph. The older V1 LangGraph coordinator pipeline and the multi-origin (B1–B6) runner were **removed**; `src/coordinator/` now holds only shared infrastructure. Design docs (`Sentinel_Pentest_Design.md`, `docs/*.md`, `knowledge/README.md`) and many docstrings are in Vietnamese. Keep that style when editing them.

## Technology Stack

- CPython **3.12.10** on Windows x64, using the project `.venv`. There is no `pyproject.toml`, linter, type checker or pytest.
- Dependencies pinned in `requirements.txt` with constraints from `requirements.lock.txt`. `langchain-core`/`langchain-openai` drive the **optional** LLM advisor; `langgraph` is still pinned but no longer used by the active V2 engine (the V1 coordinator graph that used it was removed). The rest is stdlib, including the native HTTP client (`urllib`/`http.client`).
- LLM: an OpenAI-compatible endpoint (DeepSeek by default) through `langchain_openai`, configured in `.env`. See `.env.example` for the variable names. V2 runs fully **deterministic** with the LLM off.
- Optional CLI binaries: ffuf (`FFUF_PATH`/`PATH`), gobuster, katana, httpx, nmap and arjun. Each wrapper falls back to native code when its binary is missing.

## Architecture

The active pipeline is `HostRun._pipeline()` in `src/sentinel/hostrun.py`. Entry point: `scripts/run_sentinel.py scan --target <url>`. One host runs through:

```
_ground → _infer_context → _auth_early → _baseline → _plan → fuzz loop (_loop/_turn) → _differential → _lessons
```

- **Grounding (`src/discovery/grounding.py`)** crawls HTML links (BFS, bounded by `GroundingParams.budget_share` of the HTTP budget), extracts path literals and route tables from JS bundles, reads `robots.txt`/`sitemap.xml`, and fingerprints technologies from headers/cookies/DOM against `knowledge/tech_fingerprints.json`. It produces per-path observations with evidence sources, plus a tech counter. A Good-Turing template collapse (`_record_template`) stops crawling a template once its missing-mass drops.
- **Candidate generation (`src/discovery/candidates.py`, `lexicon.py`, `fragments.py`)** builds candidates tagged by `origin` (priority `grounding > feedback > llm_axis > combiner > tech_list > seclists`): observed paths, combinatorial chain×resource×action with naming-style mutation, sibling substitution, framework wordlists for detected tech (`tech_wordlist`), and a generic prior (bundled, or a local SecLists cache via `seclists_dir`).
- **Ranking (`src/discovery/ranking.py`)** scores each candidate `S(c)=sigmoid(w0 + w1·P_llm + w2·E + w3·K + w4·F)` — E=evidence tier (grounded 1.0 / auxiliary or `tech_list` 0.5 / else 0), K=Beta(1,9) hit-rate posterior (+ optional cross-run KG prior), F=token frequency, P_llm only with the LLM on. `select()` exploits the top `1−ρ` and explores `ρ=0.2` by Thompson sampling over resource groups.
- **Orchestration (`_loop`/`_turn`/`_plan`/`_review_plan` in `hostrun.py`)** is an adaptive multi-arm bandit over branch prefixes. Offline (LLM off) `agent_count()` is 1 and the loop is deterministic bandit steering + deterministic feedback branch-spawning (`_open(..., "feedback")`) + candidate regeneration. With the LLM on it adds an LLM planner re-plan, LLM path ranking, agent branch proposals, and concurrency (up to 6 agents). A deterministic critic (`_review`) detects uniform/repeated responses and recalibrates or closes branches.
- **Verification (`src/discovery/verifier.py`, `params.py`)** confirms a path only by multi-signal differential (never status/size alone), filters soft-404s, and probes parameters on crawled/verified endpoints. A hit verdict is `verified` or `auth_required`.
- **Knowledge graph (optional, `src/sentinel/graph.py`)** persists cross-run lessons; `--no-graph` disables it. This is unrelated to the removed LangGraph coordinator.
- **HTTP engine (`src/engine/`)** — `request_engine`, `aimd` (rate control), `breaker`, `canary`, `pinned_transport`, `authorization`, `scope_file`, `probe`. Every target request is budget/rate/stop controlled.

### Shared infrastructure (`src/coordinator/`, kept after the V1 removal)

`src/coordinator/` no longer contains a pipeline — only shared primitives the V2 engine depends on:

- **`runtime.py`** — a context-var `RuntimeBudget`: global HTTP budget, rate limit, cooperative deadline, and automatic stops on 401/403/407/429 and `Retry-After`. Every target request goes through `before_http()`/`observe_response()` with `cap_http_timeout()`. One runtime per run.
- **`validation.py`** — `validate_pipeline_input` and `InputValidationError` (fail-closed config validation).
- **`telemetry.py`** — counts HTTP attempts and LLM starts at dispatch boundaries.
- **`llm_logging.py`** — `invoke_logged`/`invoke_measured`; responses logged only after `sanitize_for_log`.
- **`logger.py`** — agent/run logging helpers (re-exported from `src/coordinator/__init__.py`).
- **`origins.py`**, **`recovery_units.py`** — legacy scope/observation and recovery primitives retained for their unit tests; no runner uses them now.

## Module Responsibilities

- `src/sentinel/`: `hostrun.py` (the pipeline + adaptive loop), `auth.py` (login/credential profiles), `brain.py` (optional LLM calls), `grounding`/`session` glue, `graph.py` (knowledge graph), `debuglog.py`, `recon.py`, `sources.py`, `mcp_server.py`.
- `src/discovery/`: `grounding.py`, `candidates.py`, `ranking.py`, `lexicon.py`, `fragments.py`, `verifier.py`, `params.py`, `session.py`, `kg.py`, `metrics.py`, `pipeline.py`.
- `src/engine/`: the native HTTP request engine and its controls (rate/breaker/canary/scope).
- `src/agents/` (legacy): `TechReconAgent`, `WordlistGenAgent`, `FuzzingAgent`, `ParamDiscoveryAgent`, `Soft404FilterAgent`, `BaseAutonomousAgent`, assemblers. The V2 pipeline does not drive these directly, but several `src/tools/*_helper.py` CLI wrappers and `registry.py` still import them, so they are kept.
- `src/tools/`:
  - Recon: `recon_http`, `recon_discovery`, `recon_observations`, `recon_records`, `tech_fingerprints`.
  - Native fuzzing: `http_fuzzing`. Proxy pools: `proxy_profiles`, `proxyscrape`.
  - Verification: `parameter_verification`, `verification_http`, `soft404`.
  - Auth: `auth_manager`. Diagnostics: `connection_diagnostics`.
  - CLI wrappers: the `*_helper.py` modules. Registry: `registry.py`.
  - Legacy multi-origin primitives (kept, unwired): `origin_scope`, `origin_dispatch`, `origin_parameters`, `origin_soft404`, `loopback_rotation_lab`.
- `src/coordinator/`: shared infrastructure only (see above).
- `knowledge/`: static JSON, fingerprints and wordlists loaded at runtime. Put new signatures, paths and patterns here, not in code.
- `scripts/`: V2 runners (`run_sentinel.py`, `run_discovery_v2.py`, `run_wordlist_check.py`, `run_engine_probe.py`, `run_mcp_server.py`) and real-traffic tools. The `verify_origin_*_evidence.py` scripts are stdlib-only, don't import `src`, and are now obsolete (the multi-origin runner they checked was removed).

## Development Commands

```powershell
.\.venv\Scripts\python.exe -m pip check          # do not reinstall/upgrade unless asked

# Offline test shell (no .env, no tracing)
$env:PYTHON_DOTENV_DISABLED = "1"; $env:PYTHONIOENCODING = "utf-8"
$env:LANGSMITH_TRACING = "false"; $env:LANGCHAIN_TRACING_V2 = "false"

.\.venv\Scripts\python.exe -B -m unittest discover -s tests -v                          # full suite
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p 'test_sentinel*.py' -v   # V2 engine group
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p 'test_discovery_v2*.py' -v
# Dotted form (tests.test_x.Class) only works for modules that don't import sibling test modules (no tests/__init__.py)

# Scan (needs explicit authorization + a named target; loopback for automated runs)
.\.venv\Scripts\python.exe -B scripts/run_sentinel.py scan --target https://<authorized> `
    --max-requests 1000 --rate 3 --timeout 12 --no-graph [--auth <auth.json>] [--har <file>]
```

Scripts that send real traffic need explicit authorization from the user and a named target: `run_sentinel.py scan` (without a loopback target), `run_discovery_v2.py`, `run_proxy_http_check.py`, `run_connection_diagnostic.py` and `import_proxyscrape_candidates.py`.

## Coding Conventions

- Fail closed. Validate config strictly and raise `ValueError` / `InputValidationError`. Prefer an explicit stop reason over a silent fallback.
- New modules start with a docstring that states the scope and what the module deliberately does *not* do.
- Secrets stay in private Python contexts (credential profiles, transports) and never go into `config`, state, artifacts or logs. Serialize only through `sanitize_for_log` and the artifact redaction, never with `repr()`.
- Reuse the existing engine, runtime and telemetry instead of adding parallel ones.
- Type hints are used sparingly. Match the surrounding file, use 3.12 syntax, and keep diffs minimal and local.
- Preserve existing line endings. Some working-copy files are LF while git uses autocrlf.

## Testing Strategy

- Tests use stdlib `unittest` (`TestCase`, `unittest.mock.patch`, `tempfile`, `subTest`). Don't introduce pytest, pytest-mock or Hypothesis; they aren't installed and would change dependencies.
- Everything in `tests/` is offline. HTTP tests start their own `ThreadingHTTPServer` on `127.0.0.1` port 0. Fake the LLM and agents with fixtures.
- V2 anchor suites: `test_sentinel*.py` and `test_discovery_v2*.py`. Localhost integration tests end in `*_http.py`.
- Test budgets, quotas, scope rejection, stop reasons and the deterministic/offline path, not just the happy path.

## Skill Selection Guidelines

Load only the skill that fits the task, never all of them. The project skills are in `.claude/skills/` and their sources are pinned in `skills-lock.json`. Don't install or remove skills.

**Project skills (written for this repo):**

| Task group | Skill |
|---|---|
| Adding/changing/reviewing code that sends, paces, times out, measures or records target HTTP (engine, transports, fuzzing, proxy, ffuf, new threads) | `http-dispatch-invariants` |
| Writing/fixing tests in `tests/` or producing localhost evidence for a change | `loopback-lab-tests` (replaces `write-tests` here) |
| `multi-origin-stage` | **Obsolete** — the multi-origin coordinator runner was removed. Don't use it; the production gate no longer exists. |

**Third-party skills:**

| Task | Use | Caveats for this repo |
|---|---|---|
| Locating code / explaining it | `codebase-research`, `explain-code` | — |
| Bug or failing test | `systematic-debugging` | `find-polluter.sh` assumes JS-style test globs; adapt it to `unittest`. |
| New behaviour | `test-driven-development` | Write the tests in `unittest`. |
| Adding tests to existing code | `loopback-lab-tests` | Don't use `write-tests`: it mandates pytest, `mocker` and `conftest.py`. |
| Planning multi-step work | `writing-plans`, then `executing-plans` | Drop the plan's `git commit` steps unless the user asks for commits. The `executing-plans/scripts/task-*` helpers will fail (missing `subagent-driven-development`). Track progress by hand. |
| Design of a new feature | `brainstorming` | Only for real design work. Its visual companion starts a local Node server, so ask first. It commits specs to `docs/superpowers/specs/`; ask first. |
| General code review | built-in `code-review`, or `requesting-code-review` | Avoid `python-code-review`: it assumes 3.13+, ruff, pyright and `~/.claude/CLAUDE.md`, none of which exist here. |
| Security review of a diff | `differential-review` | Have it write its report to the scratchpad, not the repo. |
| API or config footguns | `sharp-edges` | Read-only. |
| Static analysis of **this repo's source** | `semgrep` | `semgrep` and `jq` aren't installed, and `run-scans.sh` can clone third-party rule repos. Get approval first. |
| Before claiming done | `verification-before-completion` | — |
| Handling review feedback / asking for review | `receiving-code-review`, `requesting-code-review` | — |
| Session handoff | `task-handover` | Writes `.claude/HANDOVER.md`, uncommitted. |

The coverage-guided-fuzzing skills (`harness-writing`, `fuzzing-obstacles`, `coverage-analysis`, `fuzzing-dictionary`) are for libFuzzer/AFL campaigns, not this HTTP web fuzzer; at most `fuzzing-dictionary` offers token-extraction ideas for `knowledge/wordlists`. `modern-python` (uv/ruff/ty migration) and `property-based-testing` (Hypothesis) conflict with the pinned setup — use only if the user explicitly asks. Read a skill's bundled scripts before running them.

## Git Safety

- The working tree often holds uncommitted, in-progress user changes. Never `commit`, `push`, `stash`, `reset`, `checkout -- <file>`, `clean` or rebase unless the user explicitly asks.
- Never overwrite a modified file wholesale without reading it first. Make targeted edits.
- The branch is `feature/adaptive-discovery` and `main` is the base. Don't commit `.env`, `logs/`, `output_samples/`, `knowledge_store/` or proxy credentials; they are gitignored for a reason.

## Security Constraints

- Send HTTP traffic, fuzzing or scans only to targets the user has explicitly authorized. Automated runs are limited to loopback (`127.0.0.1` / `[::1]`) labs.
- Don't read or print the values in `.env`. `.env.example` lists the variable names.
- Don't bypass `before_http`, the runtime budget, rate limit, scope checks or stop-on-401/403/429 unless the user asks.
- Don't modify `.venv`, site-packages or the pinned dependencies.

## Definition of Done

1. The targeted tests pass, then the full offline suite: `unittest discover -s tests`.
2. No secrets appear in the new artifacts or logs.
3. Report the real results, including failures and anything skipped. Leave committing to the user.
