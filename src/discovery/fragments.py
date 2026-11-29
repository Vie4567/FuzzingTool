"""F-3 (Architecture.md §6): fragmentation, roles, templates and naming convention.

Scope: T-3.1 split a path into segments and words (separators, camelCase,
letter/digit transitions only for version-like tokens), assign roles by
position + lexicon (prefix, version, resource, action, modifier, id_slot,
extension); T-3.2 measure naming style shares per prefix cluster
(naming_sample_n = 128, Thompson 1987; low_confidence below 30 identifiers;
clusters smaller than cluster_min merge into the root cluster).

Deliberately NOT done: LLM role labelling for ambiguous fragments (Cohen's
kappa gate of T-3.1); without it, ambiguous segments default to `resource`.
"""
from collections import Counter, defaultdict
from dataclasses import dataclass, field
import hashlib
import re

from .lexicon import lexicon

NAMING_SAMPLE_N = 128      # [GT] Thompson (1987), d = 0.10, alpha = 0.05
LOW_CONFIDENCE_N = 30      # [GT] below this the shares are not trusted
CLUSTER_MIN = 20           # [TN] Architecture.md §6, grid {10, 20, 40}
STYLES = ("snake", "kebab", "camel", "pascal")

_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_HEX = re.compile(r"[0-9a-fA-F]{16,}")
_INT = re.compile(r"\d+")
_VERSION = re.compile(r"v\d{1,2}(?:\.\d{1,2})?", re.I)
_EXT = re.compile(r"(.+?)(\.[A-Za-z0-9]{1,8})$")
_CAMEL_WORDS = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")
_ID_TEMPLATES = ("{int}", "{uuid}", "{hex}")


def normalize_segment(segment):
    if _UUID.fullmatch(segment):
        return "{uuid}"
    if _INT.fullmatch(segment):
        return "{int}"
    if _HEX.fullmatch(segment) and any(c.isdigit() for c in segment):
        return "{hex}"
    return segment


def template(path):
    """'/product/123/' -> '/product/{int}' (T-2.1 template collapse key)."""
    segments = [normalize_segment(s) for s in path.split("/") if s]
    return "/" + "/".join(segments)


def style_of(identifier):
    """Naming style of one identifier, or None when it carries no style information."""
    if "_" in identifier.strip("_") and "-" not in identifier:
        return "snake"
    if "-" in identifier.strip("-") and "_" not in identifier:
        return "kebab"
    if re.fullmatch(r"[a-z][a-z0-9]*(?:[A-Z][a-z0-9]+)+", identifier):
        return "camel"
    if re.fullmatch(r"(?:[A-Z][a-z0-9]+){2,}", identifier):
        return "pascal"
    return None  # single lowercase word, mixed, or upper: style-neutral


def split_words(identifier):
    words = []
    for part in re.split(r"[_\-.\s]+", identifier):
        if not part:
            continue
        if _VERSION.fullmatch(part):
            words.append(part.lower())
            continue
        words.extend(w.lower() for w in _CAMEL_WORDS.findall(part))
    return words


def render(words, style):
    """Render words in a naming style (T-4.2 mutation)."""
    words = [w for w in words if w]
    if not words:
        return ""
    if style == "snake":
        return "_".join(words)
    if style == "kebab":
        return "-".join(words)
    if style == "camel":
        return words[0] + "".join(w.capitalize() for w in words[1:])
    if style == "pascal":
        return "".join(w.capitalize() for w in words)
    return "".join(words)


def segment_role(segment, index, leading):
    """Role of one segment. `leading` is True while only prefixes/versions precede it."""
    lex = lexicon()
    norm = normalize_segment(segment)
    if norm in _ID_TEMPLATES:
        return "id_slot"
    if _VERSION.fullmatch(segment):
        return "version"
    word = segment.lower()
    if leading and word in lex["prefixes"]:
        return "prefix"
    if _EXT.fullmatch(segment) and not leading:
        stem = _EXT.fullmatch(segment).group(1)
        if stem.lower() in lex["actions"]:
            return "action"
        return "extension" if "." in segment else "resource"
    if word in lex["actions"]:
        return "action"
    if word in lex["modifiers"]:
        return "modifier"
    return "resource"


@dataclass
class PathInfo:
    path: str
    template: str
    segments: list
    roles: list
    prefix_chain: str     # e.g. "/api/v1"
    cluster: str


@dataclass
class PathModel:
    paths: dict = field(default_factory=dict)            # path -> PathInfo
    prefix_chains: Counter = field(default_factory=Counter)
    versions: Counter = field(default_factory=Counter)
    resources: Counter = field(default_factory=Counter)
    actions: Counter = field(default_factory=Counter)
    modifiers: Counter = field(default_factory=Counter)
    extensions: Counter = field(default_factory=Counter)
    resource_actions: dict = field(default_factory=lambda: defaultdict(Counter))
    cluster_resources: dict = field(default_factory=lambda: defaultdict(Counter))
    conventions: dict = field(default_factory=dict)       # cluster -> {shares, n, low_confidence}
    fragments: set = field(default_factory=set)           # all lowercase words seen

    def style_for(self, cluster):
        """The cluster's convention; when it lacks data, the global distribution "*"
        over all identifiers (T-3.2); low_confidence only if both lack data."""
        empty = {"shares": {}, "n": 0, "low_confidence": True}
        own = self.conventions.get(cluster)
        if own and not own["low_confidence"]:
            return own
        overall = self.conventions.get("*", empty)
        return overall if not overall["low_confidence"] else (own or overall)


def _clean(path):
    path = "/" + "/".join(s for s in path.split("?", 1)[0].split("#", 1)[0].split("/") if s)
    return path


def analyze_paths(paths):
    """Build the PathModel (T-3.1 + T-3.2) from observed/confirmed paths."""
    model = PathModel()
    identifiers = defaultdict(list)
    for raw in sorted(set(paths)):
        if not isinstance(raw, str) or not raw.startswith("/"):
            continue
        path = _clean(raw)
        segments = [s for s in path.split("/") if s]
        roles, chain, leading = [], [], True
        for index, segment in enumerate(segments):
            role = segment_role(segment, index, leading)
            roles.append(role)
            if leading and role in ("prefix", "version"):
                chain.append(segment)
            else:
                leading = False
        prefix_chain = "/" + "/".join(chain) if chain else ""
        cluster = prefix_chain or ("/" + segments[0] if segments else "/")
        info = PathInfo(path, template(path), segments, roles, prefix_chain, cluster)
        model.paths[path] = info
        model.prefix_chains[prefix_chain] += 1
        last_resource = None
        for segment, role in zip(segments, roles):
            stem = _EXT.fullmatch(segment).group(1) if role == "action" and _EXT.fullmatch(segment) else segment
            model.fragments.update(split_words(segment))
            if role == "version":
                model.versions[segment] += 1
            elif role == "resource":
                model.resources[segment] += 1
                model.cluster_resources[cluster][segment] += 1
                last_resource = segment
                identifiers[cluster].append(segment)
            elif role == "action":
                model.actions[stem] += 1
                identifiers[cluster].append(stem)
                if last_resource:
                    model.resource_actions[last_resource][stem] += 1
            elif role == "modifier":
                model.modifiers[segment] += 1
            elif role == "extension":
                model.extensions[_EXT.fullmatch(segment).group(2)] += 1
    # T-3.2: clusters with fewer than CLUSTER_MIN identifiers merge into the root cluster.
    merged = defaultdict(list)
    for cluster, names in identifiers.items():
        merged[cluster if len(names) >= CLUSTER_MIN else "/"].extend(names)
    merged.setdefault("/", [])
    merged["*"] = [name for names in identifiers.values() for name in names]
    for cluster, names in merged.items():
        styled = [style_of(name) for name in names]
        styled = [s for s in styled if s]
        if len(styled) > NAMING_SAMPLE_N:  # deterministic sample, independent of input order
            styled = [s for _, s in sorted((hashlib.sha256(f"{i}:{s}".encode()).hexdigest(), s)
                                           for i, s in enumerate(styled))[:NAMING_SAMPLE_N]]
        counts = Counter(styled)
        total = sum(counts.values())
        model.conventions[cluster] = {
            "shares": {style: counts[style] / total for style in STYLES if counts[style]} if total else {},
            "n": total, "low_confidence": total < LOW_CONFIDENCE_N}
    return model
