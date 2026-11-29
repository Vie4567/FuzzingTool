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
    "apache", "nginx", "iis", "gunicorn", "uvicorn", "jetty",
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
