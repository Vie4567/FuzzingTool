"""F-4 (Architecture.md §7): axis-constrained candidate generation and combination.

Scope: T-4.1 axes (prefix chains, versions, resources, actions) come from the
PathModel and, optionally, from an advisor (LLM) capped at seed_per_axis = 30;
T-4.2 combinations
    chain x resource, chain x resource x action, observed_path x action,
    sibling resource substitution inside a cluster,
with naming-style mutation for multi-word items (styles with share >=
style_min_share = 0.15, or every style when the cluster is low_confidence);
T-4.4 the generic prior (bundled list or a local SecLists cache) and framework
lists for detected technologies. Candidates are normalized and deduplicated by
hash; nothing already tried is returned.

Deliberately NOT done: the budget cut N_max (the feedback loop sizes batches
from the remaining HTTP budget), LLM P_llm scoring (ranking.py).
"""
from dataclasses import dataclass, field
import hashlib
import re

from .fragments import STYLES, normalize_segment, render, split_words
from .lexicon import asset_segments, generic_paths, lexicon, sensitive_paths, tech_wordlist

SEED_PER_AXIS = 30        # [GT, budget] §7 T-4.1
STYLE_MIN_SHARE = 0.15    # [TN] §7 T-4.2
_SAFE = re.compile(r"[A-Za-z0-9_\-.~/]+")
# sensitive đứng SAU seclists: path well-known nằm trong cả generic_paths lẫn sensitive_files
# (/admin, /.env, /.git/config...) giữ origin "seclists" → vẫn vào _baseline. Chỉ path CHỈ có trong
# sensitive_files (backup.sql, id_rsa, .env.production...) mới mang origin "sensitive" và được nâng điểm.
_ORIGIN_PRIORITY = ("grounding", "feedback", "llm_axis", "combiner", "tech_list", "seclists", "sensitive")


@dataclass
class Candidate:
    path: str
    origin: str
    group: str
    words: tuple = ()
    parents: tuple = ()
    llm_score: float = None
    score: float = field(default=0.0, compare=False)
    sources: set = field(default_factory=set)   # every generator that produced this path (capture-recapture)


def normalize_path(path):
    """Canonical absolute path, or None when malformed (Normalization metric = 0 by construction)."""
    if not isinstance(path, str):
        return None
    path = path.strip().split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/"):
        path = "/" + path
    segments = [s for s in path.split("/") if s]
    if any(s in (".", "..") for s in segments) or len(path) > 200:
        return None
    clean = "/" + "/".join(segments)
    if not _SAFE.fullmatch(clean):
        return None
    return clean


def path_hash(path):
    return hashlib.sha256(path.encode("utf-8")).hexdigest()


def _has_asset_segment(path, assets):
    """True nếu path chứa một segment thư mục tài nguyên tĩnh (js/css/static…).

    Dùng để KHÔNG nhân segment asset trong tích Cartesian tự sinh (combiner/llm_axis):
    /static/login, /customer/js/export… gần như luôn là ngõ cụt. Path asset quan sát được
    vẫn vào qua grounding (origin='grounding'), không bị hàm này chặn."""
    return any(seg.lower() in assets for seg in path.split("/") if seg)


def _repeats_segment(path):
    """True nếu một segment xuất hiện lại trong path. Tổ hợp tự sinh kiểu này
    (/blog/blog, /x/feed/feed, /blog/js/wp/feed/feed) gần như luôn là ngõ cụt
    301/đệ quy: server điều hướng chúng về canonical và chúng không bao giờ là
    tài nguyên mới, nhưng lại nuôi vòng lặp sinh-ứng-viên bất tận. Tài nguyên
    thật hiếm khi lặp segment; path thật có lặp vẫn vào được qua grounding."""
    segments = [s for s in path.split("/") if s]
    return len(segments) != len(set(segments))


def _styled(item, shares, low_confidence, style_min_share):
    words = split_words(item) if not re.fullmatch(r"[a-z0-9]+", item) else [item]
    if len(words) <= 1:
        return [item]
    styles = STYLES if low_confidence else [s for s in STYLES if shares.get(s, 0) >= style_min_share] or ["kebab"]
    return list(dict.fromkeys(render(words, style) for style in styles))


def _axis(values, extra, limit):
    merged = list(dict.fromkeys(list(values) + list(extra or [])))
    return merged[:limit]


def build_axes(model, *, advisor_axes=None, seed_per_axis=SEED_PER_AXIS):
    lex = lexicon()
    assets = asset_segments()
    advisor_axes = advisor_axes or {}
    # Loại segment tài nguyên tĩnh khỏi trục tổ hợp: nhân /static, /js… ra action/resource chỉ
    # sinh ngõ cụt. Path tĩnh thật vẫn vào qua observed_paths (grounding) ở generate().
    resources = [r for r, _ in model.resources.most_common()
                 if normalize_segment(r) == r and r.lower() not in assets]
    actions = [a for a, _ in model.actions.most_common()]
    if len(actions) < 5:  # thin evidence: fall back to the core action prior (SecLists-like)
        actions += [a for a in lex["core_actions"] if a not in actions]
    chains = [c for c, _ in model.prefix_chains.most_common(5) if not _has_asset_segment(c, assets)]
    if "" not in chains:
        chains.append("")
    versions = sorted(model.versions)
    for version in list(versions):  # neighbour versions: v1 -> v2 (bounded, deterministic)
        match = re.fullmatch(r"v(\d{1,2})", version, re.I)
        if match:
            nxt = f"v{int(match.group(1)) + 1}"
            if nxt not in versions:
                versions.append(nxt)
    extra_chains = []
    for chain in chains:
        for version in versions:
            parts = chain.strip("/").split("/") if chain else []
            if parts and re.fullmatch(r"v\d{1,2}", parts[-1], re.I) and parts[-1] != version:
                extra_chains.append("/" + "/".join(parts[:-1] + [version]))
    return {
        "chains": list(dict.fromkeys(chains + extra_chains + list(advisor_axes.get("prefixes", []))))[:10],
        "resources": _axis(resources, advisor_axes.get("resources"), seed_per_axis * 2),
        "actions": _axis(actions, advisor_axes.get("actions"), seed_per_axis),
        "modifiers": _axis([m for m, _ in model.modifiers.most_common()], advisor_axes.get("modifiers"), seed_per_axis),
        "advisor_resources": set(advisor_axes.get("resources", [])),
        "advisor_actions": set(advisor_axes.get("actions", [])),
    }


def generate(model, *, observed_paths, tried, base_path="/", advisor_axes=None, techs=(),
             seclists_dir=None, style_min_share=STYLE_MIN_SHARE, seed_per_axis=SEED_PER_AXIS,
             include_generic=True, feedback_paths=()):
    """Return (candidates, duplicate_ratio). duplicate_ratio = generated-but-already-tried / generated (D4)."""
    axes = build_axes(model, advisor_axes=advisor_axes, seed_per_axis=seed_per_axis)
    assets = asset_segments()
    out, generated, duplicates = {}, set(), 0

    def add(path, origin, group, words=(), parents=()):
        nonlocal duplicates
        clean = normalize_path(path)
        if clean is None:
            return
        # Chỉ lọc tổ hợp tự sinh; path quan sát/feedback là thật, giữ nguyên.
        if origin not in ("grounding", "feedback") and _repeats_segment(clean):
            return
        if clean not in generated:
            generated.add(clean)
            if path_hash(clean) in tried:
                duplicates += 1
        if path_hash(clean) in tried:
            return
        existing = out.get(clean)
        if existing is None or _ORIGIN_PRIORITY.index(origin) < _ORIGIN_PRIORITY.index(existing.origin):
            sources = (existing.sources if existing else set()) | {origin}
            out[clean] = Candidate(clean, origin, group or "_root", tuple(words), tuple(parents), sources=sources)
        else:
            existing.sources.add(origin)

    for path in observed_paths:
        info = model.paths.get(path)
        group = next((s for s, r in zip(info.segments, info.roles) if r == "resource"), "_root") if info else "_root"
        add(path, "grounding", group, split_words(path), ())
    for path in feedback_paths:
        add(path, "feedback", "_feedback", split_words(path), ())

    def resource_origin(item):
        return "llm_axis" if item in axes["advisor_resources"] else "combiner"

    for chain in axes["chains"]:
        shares = model.style_for(chain or "/")
        for resource in axes["resources"]:
            for res in _styled(resource, shares["shares"], shares["low_confidence"], style_min_share):
                origin = resource_origin(resource)
                add(f"{chain}/{res}", origin, resource, split_words(res), (chain,))
                for action in axes["actions"]:
                    for act in _styled(action, shares["shares"], shares["low_confidence"], style_min_share):
                        act_origin = "llm_axis" if (origin == "llm_axis" or action in axes["advisor_actions"]) else "combiner"
                        add(f"{chain}/{res}/{act}", act_origin, resource, split_words(res) + split_words(act),
                            (chain, resource, action))
    for path, info in model.paths.items():
        if not info.segments or info.roles[-1] in ("id_slot", "extension", "action"):
            continue
        # Không mở rộng (thêm action / thay sibling) trên path tài nguyên tĩnh: /static/js/export… là ngõ cụt.
        if _has_asset_segment(path, assets):
            continue
        resource = next((s for s, r in zip(reversed(info.segments), reversed(info.roles)) if r == "resource"), None)
        for action in axes["actions"]:
            add(f"{path}/{action}", "combiner", resource or "_root", split_words(path) + [action], (path, action))
        # sibling substitution: same cluster, other resources
        if resource and info.roles[-1] == "resource":
            siblings = [r for r, _ in model.cluster_resources[info.cluster].most_common(seed_per_axis)
                        if r != resource and r.lower() not in assets]
            for sibling in siblings:
                add(path[: -len(resource)] + sibling, "combiner", sibling, split_words(sibling), (path, sibling))
    if include_generic:
        base = base_path.rstrip("/")
        for item in tech_wordlist(techs):
            add(f"{base}/{item}", "tech_list", "_tech", split_words(item))
        for item in sensitive_paths():
            add(f"{base}/{item}", "sensitive", "_sensitive", split_words(item))
        for item in generic_paths(seclists_dir):
            add(f"{base}/{item}", "seclists", "_generic", split_words(item))
    ratio = duplicates / len(generated) if generated else 1.0
    return list(out.values()), ratio
