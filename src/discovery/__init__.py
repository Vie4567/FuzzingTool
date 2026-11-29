"""Pipeline v2, Layer 2 (Architecture.md §2.1): discovery capabilities on top of
the v2 Request Engine (src/engine): grounding (F-2), fragments and naming
convention (F-3), axis generation and combination (F-4), ranking (F-5),
calibration and multi-signal verification (F-6), the feedback loop (F-7),
parameter discovery (T-6.2), wordlist metrics (F-13) and an audit journal
(F-11, append-only part).

Every target request goes through RequestEngine.fetch; nothing here owns a
transport. The LLM is optional: without it the pipeline runs in the
deterministic mode of T-12.4 (also the ablation baseline).
"""
