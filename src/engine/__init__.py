"""Pipeline v2, Layer 1 (Architecture.md §2.1): scope file, execution authorization
and the adaptive Request Engine (AIMD, circuit breaker, adaptive timeout, SPRT
block detector, network canary).

Stage P0 + P9 (docs/pipeline_v2_p9_production.md): production authorizations
are issued only by authorize_target with --production, a scope file with a time
window, and public pinned IPs; `authorization.PRODUCTION_GATE_ENABLED = False`
closes them again (`production_gate_closed`).
Without --production and a scope file, authorize_target issues a `direct`
authorization (same doc, §6): one target host and port, no scope checks.
Single-target and multi-origin (B1-B6) code paths do not import this package.
"""
