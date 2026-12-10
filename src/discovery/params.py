"""T-6.2 (Architecture.md §9): query-parameter discovery on verified endpoints.

Scope: for each verified GET endpoint (top `max_endpoints`), a control request
with a random unknown name `__sentinel_unknown_<32 hex>` is sent twice and must
be stable. Each candidate name (endpoint-specific seeds from forms / JSON keys /
specs first, then global seeds, then naming-style mutations) is sent once with a
random `sentinel_<32 hex>` value; it is a hit when the response differs from the
control (status, Content-Type, or both length beyond the floor and simhash
beyond Hamming 3) or reflects its own value while the control did not. A hit
is confirmed by one repeat with a fresh value. Bodies are compared after the
request's own name/value/query reflections are removed.

Names or endpoints matching the existing unsafe vocabulary of
parameter_verification (token, password, delete, redirect, logout, payment, ...)
are never probed. Deliberately NOT done: POST/body parameters, header or cookie
parameters, value-type inference.
"""
import secrets
from urllib.parse import quote, urlencode

from src.tools.parameter_verification import _UNSAFE_NAME, _UNSAFE_PATH
from .fragments import STYLES, render, split_words
from .verifier import HAMMING_MAX, LENGTH_FLOOR_BYTES, LENGTH_FLOOR_RATIO, Signature, hamming


def mutations(name):
    words = split_words(name)
    variants = [name] + ([render(words, style) for style in STYLES] if len(words) > 1 else [])
    return list(dict.fromkeys(v for v in variants if v))


def _differs(a, b):
    if a.status != b.status or a.content_type != b.content_type:
        return True
    tolerance = max(LENGTH_FLOOR_BYTES, LENGTH_FLOOR_RATIO * max(a.length, b.length))
    return abs(a.length - b.length) > tolerance and hamming(a.simhash, b.simhash) > HAMMING_MAX


class ParameterProber:
    def __init__(self, engine, origin, *, max_requests=200, max_endpoints=10, names_per_endpoint=40):
        self.engine, self.origin = engine, origin
        self.max_requests, self.max_endpoints, self.names_per_endpoint = max_requests, max_endpoints, names_per_endpoint
        self.requests = 0
        self.done = []   # endpoints actually attempted (a later pass with more budget skips them)
        self.coverage = {"endpoints_total": 0, "endpoints_probed": 0, "unsafe_path": 0, "unstable": 0,
                         "over_limit": 0}

    def _get(self, path, name, value):
        url = f"{self.origin}{quote(path)}?{urlencode([(name, value)])}"
        result = self.engine.fetch(url)
        if result.get("attempted"):
            self.requests += 1
        if result.get("status_code") is None:
            return None, False
        body = result.get("body") or ""
        return Signature.of(result, url, extra=(name, value, quote(name), quote(value))), value in body

    def _budget(self, needed=1, limit=None):
        return self.requests + needed <= min(self.max_requests, self.max_requests if limit is None else limit)

    def probe_values(self, endpoint, name, typed_values, *, value_type=None, limit=None):
        """P2.4 (value-fuzz): bơm các GIÁ TRỊ cho MỘT tham số đã biết, bắt giá trị cho response HỢP LỆ
        khác hẳn control ngẫu nhiên (tín hiệu object/branch khác reachable — dạng IDOR). Dùng chung
        `_get` (qua engine: budget/scope/stop) và `_differs` (chữ ký verifier); không đường HTTP mới."""
        if _UNSAFE_PATH.search(endpoint) or _UNSAFE_NAME.search(name):
            return []
        if not self._budget(4, limit):
            return []
        c1, c1_reflect = self._get(endpoint, name, f"sentinel_{secrets.token_hex(16)}")
        c2, _c2r = self._get(endpoint, name, f"sentinel_{secrets.token_hex(16)}")
        if c1 is None or c2 is None or _differs(c1, c2):
            return []   # control không ổn định: không kết luận được
        out, seen = [], set()
        for value in typed_values:
            if not self._budget(2, limit):
                break
            if not isinstance(value, str) or value in seen:
                continue
            seen.add(value)
            sig, _reflect = self._get(endpoint, name, value)
            if sig is None or sig.status is None or not (200 <= sig.status < 300):
                continue
            if not _differs(sig, c1):
                continue   # giống control (giá trị bất kỳ): không phải object riêng
            again, _r2 = self._get(endpoint, name, value)
            if again is not None and _differs(again, c1) and not _differs(again, sig):
                out.append({"endpoint": endpoint, "name": name, "value": value, "value_type": value_type,
                            "location": "query", "status": sig.status, "verdict": "verified"})
        return out

    def probe(self, endpoints, names_by_endpoint, global_names):
        """`max_endpoints` = 0 means every endpoint. The remaining budget is split evenly over the
        remaining endpoints, so the first ones can no longer starve the rest."""
        findings, seen = [], self.coverage
        safe = [p for p in endpoints if not _UNSAFE_PATH.search(p)]
        chosen = safe[: self.max_endpoints] if self.max_endpoints else safe
        seen.update(endpoints_total=len(endpoints), unsafe_path=len(endpoints) - len(safe),
                    over_limit=len(safe) - len(chosen))
        for index, path in enumerate(chosen):
            if not self._budget(4):   # 2 control + ít nhất một tên và lần lặp
                seen["over_limit"] += len(chosen) - index
                break
            self.done.append(path)
            share = (self.max_requests - self.requests) // (len(chosen) - index)
            limit = self.requests + max(4, share)
            control_name = f"__sentinel_unknown_{secrets.token_hex(16)}"
            c1, c1_reflect = self._get(path, control_name, f"sentinel_{secrets.token_hex(16)}")
            c2, c2_reflect = self._get(path, control_name, f"sentinel_{secrets.token_hex(16)}")
            if c1 is None or c2 is None or _differs(c1, c2):
                seen["unstable"] += 1
                continue  # unstable endpoint: no trustworthy control
            seen["endpoints_probed"] += 1
            names = list(names_by_endpoint.get(path, ())) + [n for n in global_names
                                                             if n not in names_by_endpoint.get(path, ())]
            expanded = list(names)   # observed spellings first; style variants use what is left
            for name in names:
                expanded.extend(mutations(name))
            expanded = [n for n in dict.fromkeys(expanded) if not _UNSAFE_NAME.search(n)][: self.names_per_endpoint]
            for name in expanded:
                if not self._budget(2, limit):
                    break
                sig, reflected = self._get(path, name, f"sentinel_{secrets.token_hex(16)}")
                if sig is None:
                    continue
                differs = _differs(sig, c1)
                reflects = reflected and not (c1_reflect or c2_reflect)
                if not (differs or reflects):
                    continue
                again, reflected2 = self._get(path, name, f"sentinel_{secrets.token_hex(16)}")
                if again is None:
                    continue
                if (differs and _differs(again, c1) and not _differs(again, sig)) or (reflects and reflected2):
                    findings.append({"endpoint": path, "name": name, "location": "query",
                                     "signals": {"differs_from_control": differs, "reflects_value": reflects},
                                     "verdict": "verified"})
        return findings
