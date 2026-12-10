"""Phản tỉnh tất định: đúc kết lesson bằng số từ journal + report của một host, và
biến lesson về prefix (đã kiểm chứng qua nhiều run) thành trọng số chia budget ban đầu.

Phạm vi:
- `distill` chạy cả khi LLM tắt và cả khi `--no-graph`: lesson đề xuất nằm trong report;
  có graph thì `proves()` kiểm chứng rồi mới lưu (xem `src/sentinel/graph.py`).
- `prefix_weights` chỉ DỊCH tỉ lệ chia budget của `_plan` cho chính host đó; không loại
  nhánh nào, không chạm `control_reserve`, không chạm thăm dò Thompson của ranker.

Cố ý KHÔNG làm:
- Không học từ run bị chặn/dừng bất thường (429/403/WAF/mất host/deadline): 0 hit ở đó
  là do bị chặn, không phải do nhánh chết — học vào sẽ đầu độc các run sau.
- Không đưa lesson prefix lên tầng công nghệ: prefix gần như luôn đặc thù host. Kinh
  nghiệm chuyển được giữa các host là fragment, vốn đã chảy qua `kg_prior` của ranker.
- Không lưu path cụ thể/giá trị: prefix chuẩn hóa qua `template`, chỉ kèm số đếm.
- Không gọi LLM, không gửi request.
"""
from collections import defaultdict

from src.discovery.fragments import template

MIN_TRIALS = 30          # [CS] candidate tối thiểu để một nhánh được tính là bằng chứng
SUCCESS_HITS = 3         # [CS] số hit tối thiểu để nhánh là productive
RETAIN_RUNS = 2          # [CS] số run lành mạnh liên tiếp gần nhất phải đồng thuận mới steer
FRAGMENT_MIN_TRIALS = 5  # [CS] trial gộp tối thiểu để chứng minh fragment_hit_rate
FRAGMENT_MIN_HITS = 3    # [CS] hit tối thiểu trong run để đề xuất lesson fragment
FAILURE_WEIGHT, SUCCESS_WEIGHT = 0.5, 1.5   # [CS] dịch ưu tiên, không bao giờ 0
MAX_LESSONS = 20
HEALTHY_STOPS = {None, "", "max_turns", "budget_reserve", "all_branches_closed", "http_request_budget"}


def healthy(stop_reason):
    """Run kết thúc bình thường (hết lượt/hết budget/đóng hết nhánh) mới là bằng chứng.

    Fail-closed: lý do lạ (blocked, unreachable, http_429, retry_after, deadline...) = không lành."""
    reason = stop_reason or None
    if isinstance(reason, str) and reason.startswith("stopped_"):
        reason = reason[len("stopped_"):]
    return reason in HEALTHY_STOPS


def _prefix(value):
    """Prefix chuẩn hóa: id/uuid/token thành {int}/{uuid}... (không lưu giá trị cụ thể)."""
    return template(value or "/")


def distill(report, records):
    """Danh sách lesson đề xuất {kind, query, text, prefix|fragment, support}, tất định."""
    if not healthy(report.get("stop_reason")):
        return []
    out = []
    for branch in sorted(report.get("branches", []), key=lambda b: b["prefix"]):
        prefix = _prefix(branch["prefix"])
        if prefix == "/":
            continue   # gốc chứa mọi thứ: không phải một vùng để kết luận
        sent = sum(t["sent"] for t in branch["history"])
        hits = sum(t["hits"] for t in branch["history"])
        if sent < MIN_TRIALS:
            continue
        if hits == 0:
            out.append({"kind": "failure", "query": "prefix_zero_hits", "prefix": prefix, "fragment": None,
                        "text": f"prefix {prefix}: 0 hit sau {sent} candidate",
                        "support": {"trials": sent, "hits": 0}})
        elif hits >= SUCCESS_HITS:
            out.append({"kind": "success", "query": "prefix_productive", "prefix": prefix, "fragment": None,
                        "text": f"prefix {prefix}: {hits} hit / {sent} candidate",
                        "support": {"trials": sent, "hits": hits}})
    stats = defaultdict(lambda: [0, 0])
    for record in records:
        if record.get("kind") != "verdict":
            continue
        _path, _origin, _group, words = record["payload"]["candidate"]
        hit = record["payload"]["verdict"]["verdict"] in ("verified", "auth_required")
        for word in set(words):
            stats[word][0] += hit
            stats[word][1] += 1
    strong = sorted(((h, t, w) for w, (h, t) in stats.items()
                     if h >= FRAGMENT_MIN_HITS and t >= FRAGMENT_MIN_TRIALS
                     and w.isalpha() and len(w) >= 3),   # bỏ '1', 'v', id: không phải từ có nghĩa
                    key=lambda x: (-x[0], x[1], x[2]))
    for hits, trials, word in strong:
        out.append({"kind": "success", "query": "fragment_hit_rate", "prefix": None, "fragment": word,
                    "text": f"fragment {word}: {hits} hit / {trials} lần thử",
                    "support": {"trials": trials, "hits": hits}})
    return out[:MAX_LESSONS]


def merge(llm_lessons, numeric):
    """Lesson số + lesson LLM, gộp theo (kind, query, prefix, fragment).

    Trùng khóa: giữ CHỮ của LLM (LLM là lớp đặt tên) và `support` của lesson số (sự thật)."""
    out = {}
    for lesson in numeric:
        out.setdefault((lesson["kind"], lesson["query"], lesson.get("prefix"), lesson.get("fragment")), lesson)
    for lesson in llm_lessons:
        key = (lesson["kind"], lesson["query"], lesson.get("prefix"), lesson.get("fragment"))
        out[key] = dict(out[key], text=lesson["text"]) if key in out else lesson
    return list(out.values())


def prefix_weights(history, prefixes):
    """Trọng số chia budget cho từng prefix từ lịch sử nhánh của CHÍNH host này.

    history: {prefix: [(run_id, requests, tp, healthy), ...]}. Chỉ xét RETAIN_RUNS run
    lành mạnh gần nhất có >= MIN_TRIALS request; cả hai cùng 0 hit -> FAILURE_WEIGHT, cùng
    >= SUCCESS_HITS -> SUCCESS_WEIGHT, còn lại 1.0. Một run mới trái chiều là đủ để gỡ
    steer (suy giảm theo run thay vì cộng dồn mãi), nên nhánh bị hạ vẫn có cơ hội hồi sinh."""
    weights = {}
    for prefix in prefixes:
        rows = sorted((r for r in history.get(_prefix(prefix), []) if r[3] and r[1] >= MIN_TRIALS),
                      key=lambda r: r[0])[-RETAIN_RUNS:]
        weight = 1.0
        if prefix != "/" and len(rows) == RETAIN_RUNS:
            if all(r[2] == 0 for r in rows):
                weight = FAILURE_WEIGHT
            elif all(r[2] >= SUCCESS_HITS for r in rows):
                weight = SUCCESS_WEIGHT
        weights[prefix] = weight
    return weights


def split_budget(total, weights):
    """Chia `total` theo trọng số; tổng không vượt total, mỗi nhánh >= 1 nếu total đủ."""
    order = list(weights)
    if not order:
        return {}
    mass = sum(weights.values())
    shares = {p: int(total * weights[p] / mass) for p in order}
    if total >= len(order):
        for p in order:
            shares[p] = max(1, shares[p])
        while sum(shares.values()) > total:
            richest = max(order, key=lambda p: shares[p])
            shares[richest] -= 1
    return shares
