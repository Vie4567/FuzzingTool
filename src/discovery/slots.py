"""P2.1 (recon-osint-plan): trích "slot" có thể bơm giá trị từ ngữ cảnh grounding.

Một slot là một VỊ TRÍ trong URL mà giá trị thay đổi được: một segment id trong
path (/users/123 -> segment "123"), hay một tham số query (?id=123). Mỗi slot
gắn kèm giá trị mẫu quan sát được và nhãn loại (qua `classify`), để P2.4 chọn
đúng bộ payload cho đúng vị trí.

Thuần tính toán trên dữ liệu đã thu, KHÔNG gửi HTTP. Deliberately NOT done: suy
luận quan hệ giữa các slot, hay sinh payload (đó là P2.3/P2.4).
"""
from dataclasses import dataclass

from .classify import classify_value
from .fragments import normalize_segment

_ID_TYPE = {"{int}": "numeric_id", "{uuid}": "uuid", "{hex}": "hash_token"}
_MAX_SLOTS = 200


@dataclass(frozen=True)
class Slot:
    endpoint: str          # path cụ thể đã quan sát, ví dụ "/users/123"
    position: str          # "path" | "query"
    locator: str           # path: chỉ số segment (chuỗi); query: tên tham số
    sample: str            # giá trị mẫu quan sát được
    type: str              # nhãn loại (classify)
    confidence: float

    @property
    def key(self):
        return (self.endpoint, self.position, self.locator)


def _path_slots(grounding):
    seen = set()
    for path in sorted(set(grounding.observations) | set(grounding.fetched)):
        segments = [s for s in path.split("/") if s]
        for index, segment in enumerate(segments):
            norm = normalize_segment(segment)
            if norm in _ID_TYPE:
                key = (path, "path", str(index))
                if key in seen:
                    continue
                seen.add(key)
                kind, confidence = _ID_TYPE[norm], 0.9
                # giá trị số vẫn qua classify để nhất quán; template id giữ độ tin cao
                yield Slot(path, "path", str(index), segment, kind, confidence)


def _query_slots(grounding):
    for endpoint in sorted(grounding.endpoint_parameters):
        for name in sorted(grounding.endpoint_parameters[endpoint]):
            sample = grounding.parameter_samples.get(name, "")
            kind, confidence = classify_value(sample, name)
            yield Slot(endpoint, "query", name, sample, kind, confidence)


def extract_slots(grounding, *, limit=_MAX_SLOTS):
    """Danh sách Slot đã khử trùng lặp: slot path trước (id-slot), rồi slot query."""
    out, keys = [], set()
    for slot in list(_path_slots(grounding)) + list(_query_slots(grounding)):
        if slot.key in keys:
            continue
        keys.add(slot.key)
        out.append(slot)
        if len(out) >= limit:
            break
    return out
