"""F-3..F-5: context nghiệp vụ, seed theo trục, LLM chấm điểm, công thức S(c) của plan.

LLM chỉ chọn/chấm trong danh sách code đưa ra, hoặc trả danh sách ngắn đã kiểm
regex. Kết luận context không có evidence khớp dữ liệu bị hạ confidence <= 0.3.
S(c) = w1*P_LLM + w2*E + w3*K + w4*F (T-5, trọng số hiệu chỉnh ở §14).
"""
from src.discovery.ranking import Ranker

WEIGHTS = (0.35, 0.30, 0.20, 0.15)   # [TN] plan §6
RANK_TOP = 80                        # batch 50-100 mỗi lần chấm


class PlanRanker(Ranker):
    def __init__(self, grounded_words, auxiliary_words=(), *, plan_weights=WEIGHTS, kg_prior=None):
        super().__init__(grounded_words, auxiliary_words, kg_prior=kg_prior)
        self.plan_weights = tuple(plan_weights)
        self.llm_scores = {}   # path -> 0..1

    def score(self, candidate):
        _unused, evidence, prior, freq = self.features(candidate)
        w1, w2, w3, w4 = self.plan_weights
        llm = self.llm_scores.get(candidate.path, 0.0)
        candidate.score = w1 * llm + w2 * evidence + w3 * prior + w4 * freq
        return candidate.score


def clean_context(args, observed, title):
    """Làm sạch câu trả lời context.infer theo dữ liệu thật."""
    allowed = set(observed) | ({title, f"title: {title}"} - {"", "title: "})
    evidence = [e for e in args.get("evidence", []) if e in allowed][:10]
    confidence = args.get("confidence", 0.0)
    if not evidence:
        confidence = min(confidence, 0.3)
    return {"domain": args.get("domain"), "sub_domains": args.get("sub_domains", []),
            "api_style": args.get("api_style"), "confidence": round(confidence, 3), "evidence": evidence}


def apply_action_fragments(model, fragments):
    """T-3.1: LLM phân vai fragment mơ hồ; chỉ chuyển từ resource sang action."""
    moved = []
    for fragment in fragments:
        if fragment in model.resources:
            model.actions[fragment] += model.resources.pop(fragment)
            moved.append(fragment)
    return moved
