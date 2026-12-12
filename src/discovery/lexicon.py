"""Load knowledge/discovery_lexicon.json and framework wordlists (knowledge/wordlists).

Scope: static, local data only. A SecLists cache is used if the operator points
`seclists_dir` at a local checkout (T-4.4); this module never downloads.
"""
from collections import Counter
from functools import lru_cache
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
KNOWLEDGE = ROOT / "knowledge"
_WORD = re.compile(r"[A-Za-z][A-Za-z0-9]*")
_MAX_LIST_LINES = 200_000


@lru_cache(maxsize=1)
def lexicon():
    data = json.loads((KNOWLEDGE / "discovery_lexicon.json").read_text(encoding="utf-8"))
    return {key: value for key, value in data.items() if not key.startswith("_")}


@lru_cache(maxsize=1)
def asset_segments():
    """Segment thư mục tài nguyên tĩnh (js/css/static/assets/fonts…): dùng để LOẠI khỏi các trục
    tổ hợp (chain × resource × action) ở build_axes, vì nhân chúng ra chỉ sinh ngõ cụt
    (/static/login, /customer/js/export). Path tĩnh thật vẫn vào qua grounding; list curated
    (seclists/tech/sensitive) không bị ảnh hưởng. Trả frozenset chữ thường."""
    return frozenset(s.lower() for s in lexicon().get("asset_segments", ()))


def _read_list(path):
    lines = []
    with open(path, encoding="utf-8", errors="replace") as handle:
        for index, line in enumerate(handle):
            if index >= _MAX_LIST_LINES:
                break
            item = line.strip()
            if item and not item.startswith("#"):
                lines.append(item.lstrip("/"))
    return lines


# Tên tech trong tech_fingerprints.json không trùng tên file knowledge/wordlists/*.txt:
# bí danh nối chúng lại. Trước đây join hụt lặng lẽ nên stack JS hiện đại (next_js,
# nuxt_js, node_express, java_spring, vue_js) không bao giờ nạp được wordlist.
TECH_WORDLIST_ALIASES = {
    "next_js": "nextjs",
    "nuxt_js": "nuxtjs",
    "node_express": "express",
    "java_spring": "spring_boot",
    "vue_js": "vuejs",
    "django_or_generic": "django",
}

# Server/CDN/WAF/tracker: cố ý KHÔNG có wordlist framework (không phải khung ứng dụng).
NON_FRAMEWORK_TECH = frozenset({
    "apache", "nginx", "openresty", "iis", "gunicorn", "uvicorn", "jetty",
    "cloudflare", "cloudflare_waf", "google_analytics",
})


def _wordlist_file(tech):
    name = TECH_WORDLIST_ALIASES.get(tech, re.sub(r"[^a-z0-9_]", "_", (tech or "").lower()))
    candidate = KNOWLEDGE / "wordlists" / f"{name}.txt"
    return candidate if candidate.is_file() else None


def tech_wordlist(techs):
    """Framework lists matching detected technologies (e.g. 'next_js' -> nextjs.txt)."""
    paths = []
    for tech in sorted(set(techs)):
        candidate = _wordlist_file(tech)
        if candidate is not None:
            paths.extend(_read_list(candidate))
    return list(dict.fromkeys(paths))


@lru_cache(maxsize=1)
def fingerprint_techs():
    """Mọi tên tech mà tech_fingerprints.json có thể phát ra (để kiểm tra độ phủ wordlist)."""
    data = json.loads((KNOWLEDGE / "tech_fingerprints.json").read_text(encoding="utf-8"))
    names = set()
    for rules in data.get("headers", {}).values():
        if isinstance(rules, dict):
            names.update(rules)
    for section in ("cookies", "dom_attributes", "body_patterns", "path_patterns"):
        names.update(v for v in data.get(section, {}).values() if isinstance(v, str))
    return frozenset(n for n in names if not n.startswith("_"))


def generic_paths(seclists_dir=None):
    """Generic prior: SecLists cache if configured, else the bundled list."""
    if seclists_dir:
        base = Path(seclists_dir)
        for relative in ("Discovery/Web-Content/common.txt", "Discovery/Web-Content/raft-small-words.txt"):
            if (base / relative).is_file():
                return _read_list(base / relative)
    return list(lexicon()["generic_paths"])


DEFAULT_SECLISTS = ROOT / "knowledge_store" / "SecLists"
# Thang wordlist generic theo tầng: nhánh cạn ứng viên ở tầng t thì leo lên t+1 thay vì đóng.
# Tầng 0 = list đóng gói (không cần SecLists); các tầng sau chỉ có khi file tồn tại.
TIER_FILES = (("Discovery/Web-Content/common.txt", 5_000),
              ("Discovery/Web-Content/raft-small-words.txt", 20_000))


@lru_cache(maxsize=8)
def generic_tiers(seclists_dir=None):
    """Các tầng path generic (tuple các tuple), tầng sau đã trừ path của tầng trước.

    `seclists_dir` None -> chỉ tầng 0 (CLI tự trỏ tới DEFAULT_SECLISTS nếu có, để test tất định).
    Không tải gì từ mạng, không gửi gì."""
    tiers, seen = [], set()
    bundled = tuple(dict.fromkeys(lexicon()["generic_paths"]))
    tiers.append(bundled)
    seen.update(bundled)
    if not seclists_dir:
        return tuple(tiers)
    base = Path(seclists_dir)
    for relative, cap in TIER_FILES:
        path = base / relative
        if not path.is_file():
            continue
        items = tuple(i for i in dict.fromkeys(_read_list(path)[:cap])
                      if i not in seen and " " not in i and not i.startswith("~"))
        seen.update(items)
        if items:
            tiers.append(items)
    return tuple(tiers)


@lru_cache(maxsize=1)
def sensitive_paths():
    """File/thư mục nhạy cảm phổ biến (knowledge/sensitive_files.json): .env, .git, backup, log, khoá…

    Trả về path tương đối (không '/' đầu), giữ thứ tự nhóm trong file, đã khử trùng lặp. Chỉ là
    tên path để GET qua engine như mọi ứng viên khác; module này không gửi gì."""
    data = json.loads((KNOWLEDGE / "sensitive_files.json").read_text(encoding="utf-8-sig"))
    items = []
    for key, group in data.items():
        if key.startswith("_") or not isinstance(group, dict):
            continue
        for path in group.get("paths", []):
            item = str(path).strip().strip("/")
            if item:
                items.append(item)
    return tuple(dict.fromkeys(items))


@lru_cache(maxsize=None)
def fuzz_values(kind):
    """Payload GIÁ TRỊ cho một loại slot (P2.4): knowledge/fuzz_values/<kind>.txt.

    Lành tính, dùng để thay vào slot đã phân loại (IDOR/kiểu tham số), KHÔNG phải payload
    injection. Trả tuple đã khử trùng lặp; loại không có file -> rỗng. Module này không gửi gì."""
    if not isinstance(kind, str) or not re.fullmatch(r"[a-z0-9_]{1,32}", kind):
        return ()
    path = KNOWLEDGE / "fuzz_values" / f"{kind}.txt"
    if not path.is_file():
        return ()
    values = []
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            item = line.rstrip("\n\r")
            if item.strip() and not item.lstrip().startswith("#"):
                values.append(item)
    return tuple(dict.fromkeys(values))


@lru_cache(maxsize=1)
def _token_frequency():
    counts = Counter()
    for path in (KNOWLEDGE / "wordlists").glob("*.txt"):
        for line in _read_list(path):
            counts.update(word.lower() for word in _WORD.findall(line))
    for line in lexicon()["generic_paths"]:
        counts.update(word.lower() for word in _WORD.findall(line))
    return counts


def token_frequency(token):
    return _token_frequency().get(token.lower(), 0)


def max_token_frequency():
    counts = _token_frequency()
    return max(counts.values()) if counts else 1
