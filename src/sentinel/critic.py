"""Critic (plan v0.2 T-12.5): code đo tín hiệu trên từng nhánh, LLM quyết khi xấu.

Khác bản plan ở một chỗ (docs/sentinel.md): thêm sàn `zero_hits` (0 kết quả sau
>= 150 request cũng là yield thấp), vì riêng cận trên Wilson không xuống dưới
2.5% với 150 mẫu; P(0 hit | yield 2%, n=150) = 0.98^150 ≈ 4.8%.
Phản hồi đồng nhất chỉ tính trên phản hồi không bị coi là not_found.
Không gửi HTTP, không gọi LLM.
"""
from collections import Counter
import math

WINDOW = 3                 # [GT] batch
PATIENCE = 2               # [CS]
ZERO_HITS_AFTER = 150      # [GT]
DECISIVE_ZERO = 300        # [CS] = 2 * ZERO_HITS_AFTER: 0 reward sau ngần này là dứt khoát
UNIFORM_N, UNIFORM_SHARE = 50, 0.90
FP_SHARE, FP_MIN = 0.30, 5
CLAIM_RATIO = 0.5


def wilson_upper(hits, n, z=1.96):
    if n <= 0:
        return 1.0
    p = hits / n
    centre = p + z * z / (2 * n)
    spread = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return min(1.0, (centre + spread) / (1 + z * z / n))


def signals(history, recent, y_base):
    """history: [{sent, hits, rewarded, unstable, expected_new_tp}] theo thứ tự;
    recent: các verdict mới nhất của nhánh."""
    found = []
    window = history[-WINDOW:]
    sent, rewarded = sum(t["sent"] for t in window), sum(t["rewarded"] for t in window)
    if sent and y_base and wilson_upper(rewarded, sent) < y_base:
        found.append({"signal": "low_yield", "value": round(wilson_upper(rewarded, sent), 4)})
    elif sent >= ZERO_HITS_AFTER and rewarded == 0:
        found.append({"signal": "zero_hits", "value": sent})
    last = history[-2:]
    if len(last) == 2 and all(t.get("expected_new_tp") for t in last) \
            and all(t["hits"] / t["expected_new_tp"] < CLAIM_RATIO for t in last):
        found.append({"signal": "below_claim", "value": [t["hits"] for t in last]})
    unstable = sum(t["unstable"] for t in window)
    claims = unstable + sum(t["hits"] for t in window)
    if claims >= FP_MIN and unstable / claims > FP_SHARE:
        found.append({"signal": "high_fp", "value": round(unstable / claims, 3)})
    tail = recent[-UNIFORM_N:]
    if len(tail) >= UNIFORM_N:
        # độ dài gom theo bậc 2% (log)
        shapes = Counter((v["status_code"], round(math.log(max(1, v.get("content_length") or 1), 1.02)))
                         for v in tail if v["verdict"] != "not_found")
        if shapes and shapes.most_common(1)[0][1] / len(tail) >= UNIFORM_SHARE:
            found.append({"signal": "uniform_response", "value": shapes.most_common(1)[0][1]})
    return found


def tier(found, streak, replanned):
    """(bậc, streak mới). Riêng uniform_response không leo bậc: đó là lỗi baseline.

    Một zero_hits dứt khoát (>= DECISIVE_ZERO request trong window mà 0 reward) đóng
    nhánh ngay (orange) không chờ PATIENCE: trên site thật ngân sách thường chỉ đủ
    ~1 lượt/nhánh, nếu phải chờ 2 lượt thì nhánh chết không bao giờ kịp đóng và mọi
    phiên kết thúc vì cạn ngân sách thay vì all_branches_closed."""
    if not [s for s in found if s["signal"] != "uniform_response"]:
        return "green", 0
    streak += 1
    decisive = any(s["signal"] == "zero_hits" and s.get("value", 0) >= DECISIVE_ZERO for s in found)
    if decisive or streak >= PATIENCE:
        return ("red" if replanned else "orange"), streak
    return "yellow", streak
