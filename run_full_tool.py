import os
import sys
import json
from pathlib import Path
from datetime import datetime, timezone

# Doc file .env
env_vars = {}
env_path = Path(".env")
if env_path.exists():
    with open(env_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env_vars[k.strip()] = v.strip()
                os.environ[k.strip()] = v.strip()

from src.coordinator.graph import run_pipeline

target = "https://jm.com.vn/"
config = {
    "api_key": env_vars.get("DEEPSEEK_API_KEY"),
    "base_url": env_vars.get("DEEPSEEK_BASE_URL", "https://api.deepseek.com"),
    "llm_model": env_vars.get("LLM_MODEL", "deepseek-flash"),
    "max_llm_calls": 80,
    "pipeline_timeout_seconds": None,
    "max_retries": 0,
    "http_max_requests": 350,
    "http_rate_limit": 2,
    "http_timeout_seconds": 5,
    "max_wordlist_entries": 10,
    "run_all_modules": True,
    "fuzzing_options": {
        # "auto" sẽ chọn ffuf nếu máy có cài; ffuf không dùng ngân sách/tốc độ HTTP chung.
        "engine": "python_http",
        "timeout_seconds": 5,
        "rate_limit": 2,
        "max_requests": 10,
        "stop_on_block": False
    },
    "parameter_options": {
        "enabled": True,
        "timeout_seconds": 5,
        "max_requests": 30
    },
    "soft404_options": {
        "timeout_seconds": 5,
        "max_requests": 15
    }
}

print("=" * 70)
print(f"[*] KHOI CHAY TOAN BO HE THONG SENTINEL PENTEST (FULL PIPELINE)")
print(f"[*] Target URL : {target}")
print(f"[*] LLM Model  : {config['llm_model']} @ {config['base_url']}")
print(f"[*] Proxy      : http://127.0.0.1:8080")
print("=" * 70)

res = run_pipeline(target, config)

print("\n" + "=" * 70)
print(f"[+] KET QUA HOAN TAT PHIEN QUET TOAN BO PIPELINE")
print("=" * 70)
print(f"Session ID        : {res.get('session_id')}")
print(f"Pipeline Status   : {res.get('pipeline_status')}")
print(f"Agent Statuses    : {json.dumps(res.get('agent_statuses', {}), indent=2, ensure_ascii=False)}")
print(f"LLM Decisions (D) : {len(res.get('decision_chain', []))} decisions made")
for d in res.get("decision_chain", []):
    print(f"  - Point: {d.get('decision_point')} | Action: {d.get('action')}")
print(f"Total HTTP Reqs   : {res.get('total_http_requests')}")
print(f"Total LLM Calls   : {res.get('llm_call_count')}")
print(f"Verified Results  : {len(res.get('verified_results', []))} genuine endpoints")
for v in res.get("verified_results", []):
    print(f"  [GENUINE] {v.get('url')} (Status: {v.get('status_code')})")
print(f"False Positives   : {len(res.get('false_positives', []))} filtered Soft 404 endpoints")
for fp in res.get("false_positives", []):
    print(f"  [FILTERED] {fp.get('url')} (Status: {fp.get('status_code')})")
print(f"Session Lessons   : {len(res.get('session_lessons', []))} lessons learned")
print(f"Artifacts Path    : {res.get('artifacts', {}).get('result')}")
print("=" * 70)
