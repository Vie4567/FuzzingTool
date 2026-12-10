"""P2.2 (recon-osint-plan): bộ dò loại XÁC ĐỊNH cho một giá trị slot.

Nhận một giá trị mẫu (và gợi ý từ tên slot) -> nhãn loại + độ tin. Thuần regex/
heuristic, không LLM, không mạng: tái lập và kiểm thử được. Slot trả `unknown`
sẽ do tầng LLM (`slot.classify`) xử lý riêng, và regex LLM sinh ra PHẢI qua
`safe_user_regex` trước khi dùng.

Deliberately NOT done: suy luận ngữ nghĩa (vai trò nghiệp vụ của tham số), đoán
kiểu từ phân phối nhiều giá trị (ở đây chỉ xét một giá trị + tên).
"""
import re

# Các nhãn loại tầng xác định biết. `unknown` = nhường cho LLM.
TYPES = ("email", "uuid", "numeric_id", "date", "slug", "hash_token", "filename", "url", "enum", "unknown")

_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\Z")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
_INT = re.compile(r"-?\d{1,19}\Z")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?Z?)?\Z")
_HEX = re.compile(r"[0-9a-fA-F]{16,}\Z")
_B64ISH = re.compile(r"[A-Za-z0-9_\-]{20,}={0,2}\Z")     # token/hash dạng base64url, JWT-part...
_SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)+\Z")
_FILENAME = re.compile(r"[A-Za-z0-9_\-.]+\.[A-Za-z0-9]{1,8}\Z")
_URL = re.compile(r"(?:https?:)?//", re.I)
_JWT = re.compile(r"[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\Z")

# Gợi ý từ tên slot: chỉ dùng khi giá trị không tự quyết (mẫu rỗng hoặc mơ hồ).
_NAME_HINTS = (
    ("email", re.compile(r"(?i)(?:^|_)(e?mail)(?:$|_|address)")),
    ("uuid", re.compile(r"(?i)uuid|guid")),
    ("filename", re.compile(r"(?i)file|filename|path|document|attachment|upload")),
    ("url", re.compile(r"(?i)url|uri|link|redirect|callback|return|next")),
    ("date", re.compile(r"(?i)date|time|from|to|since|until|start|end")),
    ("hash_token", re.compile(r"(?i)token|hash|sig|signature|secret|key|csrf|nonce")),
    ("numeric_id", re.compile(r"(?i)(?:^|_)(id|uid|pid|num|count|page|offset|limit|qty|quantity)(?:$|_)")),
)


def classify_value(value, name=None):
    """-> (type, confidence 0..1). confidence cao khi giá trị tự quyết; thấp khi chỉ suy từ tên."""
    v = value.strip() if isinstance(value, str) else ""
    if v:
        kind = _by_value(v)
        if kind is not None:
            return kind, 0.9
    hint = _by_name(name)
    if hint is not None:
        return hint, 0.4
    return "unknown", 0.0


def _by_value(v):
    if _EMAIL.match(v):
        return "email"
    if _UUID.match(v):
        return "uuid"
    if _JWT.match(v):
        return "hash_token"
    if _DATE.match(v):
        return "date"
    if _INT.match(v):
        return "numeric_id"
    if _URL.match(v):
        return "url"
    if _FILENAME.match(v) and "." in v and not _SLUG.match(v):
        return "filename"
    if _HEX.match(v) or _B64ISH.match(v):
        return "hash_token"
    if _SLUG.match(v):
        return "slug"
    return None


def _by_name(name):
    if not isinstance(name, str) or not name:
        return None
    for kind, pattern in _NAME_HINTS:
        if pattern.search(name):
            return kind
    return None


# -- An toàn cho regex do LLM sinh (P2.2 tầng LLM) ---------------------------------------
_REGEX_MAX_LEN = 400
# Mẫu dễ gây backtracking thảm hoạ: nhóm có lượng từ lồng nhau ((a+)+, (a*)*, (a+)*...).
_NESTED_QUANT = re.compile(r"\([^()]*[+*][^()]*\)\s*[+*]")


def safe_user_regex(pattern, samples=()):
    """Kiểm một chuỗi regex LLM trả về TRƯỚC khi dùng. Trả về đối tượng compiled hoặc None.

    Từ chối: quá dài, không compile được, có lượng từ lồng (nguy cơ ReDoS), hoặc không
    khớp mẫu nào trong `samples` (nếu có mẫu). KHÔNG dùng regex chưa qua hàm này."""
    if not isinstance(pattern, str) or not pattern or len(pattern) > _REGEX_MAX_LEN:
        return None
    if _NESTED_QUANT.search(pattern):
        return None
    try:
        compiled = re.compile(pattern)
    except re.error:
        return None
    if compiled.groups > 20:
        return None
    if samples:
        try:
            if not any(compiled.search(s) for s in samples if isinstance(s, str)):
                return None
        except re.error:
            return None
    return compiled
