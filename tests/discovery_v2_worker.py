"""Owned worker for the pipeline-v2 kill/resume test: runs one deterministic
discovery against a loopback lab started by the parent, until the parent kills it.

  python -B tests/discovery_v2_worker.py <origin> <output_dir> <max_requests>
"""
import os
from pathlib import Path
import sys

os.environ.update(PYTHON_DOTENV_DISABLED="1", LANGSMITH_TRACING="false", LANGCHAIN_TRACING_V2="false")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.discovery.pipeline import DiscoveryParams, run_discovery  # noqa: E402
from src.engine.aimd import AIMDParams  # noqa: E402
from src.engine.request_engine import EngineParams  # noqa: E402
from src.engine.target import authorize_target, parse_target_url  # noqa: E402

# Slow enough (10 rps) that the parent can kill it mid-round; bounded by its own deadline.
origin, output_dir, max_requests = sys.argv[1], sys.argv[2], int(sys.argv[3])
target = parse_target_url(origin + "/")
run_discovery(target, authorize_target(target),
              {"http_max_requests": max_requests, "http_rate_limit": 50, "http_timeout_seconds": 5,
               "pipeline_timeout_seconds": 60},
              output_dir=output_dir, params=DiscoveryParams(batch_size=300),
              engine_params=EngineParams(aimd=AIMDParams(start_rps=10, max_rps=10)))
