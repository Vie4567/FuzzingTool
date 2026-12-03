"""F-6 (Architecture.md §9): baseline calibration and multi-signal verification.

T-6.1: per baseline class (parent directory, extension class, method) send
calib_n = 8 controls `__sentinel_missing_<32 hex><ext>` (+8 when CV > 10%).
A response is a fallback when it has a baseline status and
    |len - mean| <= max(t * s * sqrt(1 + 1/n), 0.02 * mean, 20 B)   (prediction interval)
or its 64-bit simhash is within Hamming 3 of a control (Manku et al. 2007).
Bodies are normalized first: dynamic tokens and reflections of the requested
path are removed, so a fallback that echoes the path still matches.
Directories with fewer than calib_min_children = 10 planned candidates reuse the
nearest calibrated ancestor; when that inherited baseline yields a TP claim, the
path's own directory is calibrated and the claim re-evaluated (subtrees can route
differently, e.g. a JSON 404 API under an HTML soft-404 root).

T-6.3: a TP needs a status that does not deny existence (2xx, 3xx redirect,
401, 403, 405; never 404/410/5xx). Discriminative signals S1 (not a fallback), S2 (status in
{200,201,204,301,302,401,403,405} and not a baseline status), S3 (Content-Type
differs from every control). TP requires >= 2 discriminative signals AND S4
(a repeat request is stable). 401/403 that pass become `auth_required`;
a 403 that is the site's generic block page becomes `blocked`, never a TP.
A 301/302/3xx whose Location only adds a trailing slash (or echoes the request
path) is classified `redirect`, never a TP: it is navigation to a canonical form,
not a discovered resource, and must not count as a branch hit.

Deliberately NOT done: S5 (OPTIONS/Allow), WAF keyword-pattern controls.
"""
from collections import Counter
from dataclasses import dataclass, field
import hashlib
import json
import math
import posixpath
import re
import secrets
import statistics
from urllib.parse import quote, urlsplit

from .http_util import header
from .lexicon import KNOWLEDGE

CALIB_N = 8                  # [GT] §9 prediction interval
CV_EXTRA = 0.10              # [GT] switch threshold
LENGTH_FLOOR_RATIO = 0.02    # [TN]
LENGTH_FLOOR_BYTES = 20      # [TN]
HAMMING_MAX = 3              # [GT] Manku et al. 2007
CALIB_MIN_CHILDREN = 10      # [TN]
CALIB_PROBE = 2              # [TN] sequential calibration: probes before inheriting an ancestor
TP_STATUSES = {200, 201, 204, 301, 302, 401, 403, 405}
# Necessary condition for any TP claim: a status that does not deny existence.
EXISTENCE_STATUSES = {200, 201, 202, 203, 204, 206, 301, 302, 303, 307, 308, 401, 403, 405}
# two-sided 97.5% Student t quantiles by degrees of freedom
_T975 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262,
         10: 2.228, 11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131, 20: 2.086, 30: 2.042}

_DYNAMIC = [re.compile(p, re.I | re.S) for p in (
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b",
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    r"\b[0-9a-f]{16,}\b",
    r"\b\d{9,}\b",
    r"(?:nonce|csrf[_-]?token|authenticity_token|xsrf)[\"']?\s*[:=]\s*[\"'][^\"']*[\"']",
    r"<input\b[^>]*(?:csrf|xsrf|authenticity_token)[^>]*>",
    r"<meta\b[^>]*(?:csrf|xsrf)[^>]*>")]
_WORDS = re.compile(r"\w+")


def _block_patterns():
    try:
        data = json.loads((KNOWLEDGE / "waf_signatures.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ()
    return tuple(p.lower() for k, v in data.items() if not k.startswith("_") and isinstance(v, dict)
                 for p in v.get("body_patterns", []) if len(p) >= 8)


_BLOCK_PATTERNS = _block_patterns()


def t_quantile(df):
    if df in _T975:
        return _T975[df]
    keys = sorted(_T975)
    for low, high in zip(keys, keys[1:]):
        if low < df < high:
            return _T975[low]  # conservative: the lower tabulated df has the larger quantile
    return 1.96


def prediction_factor(n):
    return t_quantile(n - 1) * math.sqrt(1 + 1 / n) if n >= 2 else float("inf")


def simhash64(text):
    words = _WORDS.findall(text.lower())
    shingles = [" ".join(words[i:i + 3]) for i in range(max(1, len(words) - 2))] if words else [""]
    vector = [0] * 64
    for shingle in shingles:
        value = int.from_bytes(hashlib.blake2b(shingle.encode(), digest_size=8).digest(), "big")
        for bit in range(64):
            vector[bit] += 1 if value >> bit & 1 else -1
    return sum(1 << bit for bit in range(64) if vector[bit] > 0)


def hamming(a, b):
    return bin(a ^ b).count("1")


def normalize_body(body, url, extra=()):
    """Drop dynamic tokens and reflections of the request (path, query, given needles)."""
    text = body or ""
    parts = urlsplit(url)
    path = parts.path
    needles = {path, quote(path), posixpath.basename(path), parts.query, *extra}
    for needle in sorted((n for n in needles if n), key=len, reverse=True):
        if len(needle) >= 3:
            text = text.replace(needle, "{path}")
    for pattern in _DYNAMIC:
        text = pattern.sub("{dyn}", text)
    return text


@dataclass
class Signature:
    status: int
    length: int
    simhash: int
    content_type: str
    location: str

    @classmethod
    def of(cls, result, url, extra=()):
        text = normalize_body(result.get("body") or "", url, extra)
        ctype = header(result.get("headers"), "Content-Type").split(";", 1)[0].strip().lower()
        location = header(result.get("headers"), "Location")
        if location:
            location = normalize_body(urlsplit(location).path, url)
        return cls(result.get("status_code"), len(text.encode("utf-8")), simhash64(text), ctype, location)


@dataclass
class Baseline:
    key: tuple
    samples: list = field(default_factory=list)
    inherited_from: tuple = None

    @property
    def statuses(self):
        return {s.status for s in self.samples}

    @property
    def content_types(self):
        return {s.content_type for s in self.samples if s.content_type}

    def length_stats(self):
        lengths = [s.length for s in self.samples]
        mean = statistics.fmean(lengths)
        sd = statistics.stdev(lengths) if len(lengths) > 1 else 0.0
        return mean, sd

    @property
    def cv(self):
        mean, sd = self.length_stats()
        return sd / mean if mean else 0.0

    def is_fallback(self, sig):
        if sig.status not in self.statuses:
            return False
        same = [s for s in self.samples if s.status == sig.status]
        lengths = [s.length for s in same]
        mean = statistics.fmean(lengths)
        sd = statistics.stdev(lengths) if len(lengths) > 1 else 0.0
        tolerance = max(prediction_factor(len(lengths)) * sd if len(lengths) > 1 else 0.0,
                        LENGTH_FLOOR_RATIO * mean, LENGTH_FLOOR_BYTES)
        if sig.status in (301, 302) and sig.location:
            return any(sig.location == s.location for s in same)
        length_match = abs(sig.length - mean) <= tolerance
        simhash_match = any(hamming(sig.simhash, s.simhash) <= HAMMING_MAX for s in same)
        # Decide with the feature the controls themselves show to be stable:
        # a template-shaped fallback has a stable simhash, so a real page of similar
        # length is not swallowed by the length floor; a randomized fallback keeps
        # a stable length (CV <= 10%) but not a stable simhash.
        simhash_stable = all(hamming(a.simhash, b.simhash) <= HAMMING_MAX for a in same for b in same)
        cv = sd / mean if mean else 0.0
        if simhash_stable:
            return simhash_match
        if cv <= CV_EXTRA:
            return length_match
        return length_match or simhash_match

    def public(self):
        mean, sd = self.length_stats() if self.samples else (0, 0)
        return {"directory": self.key[0], "extension": self.key[1], "method": self.key[2], "n": len(self.samples),
                "inherited_from": self.inherited_from[0] if self.inherited_from else None,
                "statuses": sorted(self.statuses), "length_mean": round(mean, 1), "length_sd": round(sd, 1)}


def extension_class(path):
    name = posixpath.basename(path)
    ext = posixpath.splitext(name)[1].lower()
    return ext if 0 < len(ext) <= 8 and re.fullmatch(r"\.[a-z0-9]+", ext) else ""


def parent_dir(path):
    parent = posixpath.dirname(path.rstrip("/")) or "/"
    return parent if parent.endswith("/") else parent + "/"


def is_canonical_redirect(path, location):
    """A 3xx is navigation to a canonical form — not a newly discovered resource — when its
    target is the requested path itself (modulo a trailing slash) OR an ancestor directory of
    it (including the root). WordPress & co. 301 a path with a junk trailing segment
    (/blog/post/wp) back up to the real parent (/blog/post/); counting that as a hit inflates
    findings and feeds a recursive dead-end. Such a redirect is classified `redirect`, never a
    TP. A redirect to a deeper or sibling path may be a real resource, so it is NOT covered."""
    if not location:
        return False
    target = urlsplit(location).path
    if not target:
        return False
    req, tgt = path.rstrip("/"), target.rstrip("/")
    return tgt == req or req.startswith(tgt + "/")


class Verifier:
    def __init__(self, engine, origin, *, calib_n=CALIB_N, min_children=CALIB_MIN_CHILDREN, on_event=None):
        self.engine, self.origin = engine, origin
        self.calib_n, self.min_children = calib_n, min_children
        self._emit = on_event or (lambda name, payload: None)
        self.baselines = {}
        self.control_requests = 0
        self.repeat_requests = 0
        self._planned = Counter()
        self.force_own = set()

    def plan(self, paths):
        """Count planned candidates per directory (calib_min_children rule)."""
        for path in paths:
            self._planned[(parent_dir(path), extension_class(path))] += 1

    def recalibrate(self, directories):
        """Critic change (T-12.3): these directories drop any (inherited) baseline and
        are calibrated with their own controls on next use."""
        directories = set(directories)
        self.force_own |= directories
        for key in [k for k in self.baselines if k[0] in directories]:
            del self.baselines[key]
        self._emit("recalibrate", {"directories": sorted(directories)})

    def export_state(self):
        """Checkpoint form: lists only (redaction never rewrites list items that are numbers/paths)."""
        return {"baselines": [[list(b.key), [list(b.inherited_from) if b.inherited_from else None],
                               [[s.status, s.length, str(s.simhash), s.content_type, s.location] for s in b.samples]]
                              for b in self.baselines.values()],
                "planned": [[d, e, n] for (d, e), n in sorted(self._planned.items())],
                "force_own": sorted(self.force_own),
                "control_requests": self.control_requests, "repeat_requests": self.repeat_requests}

    def import_state(self, state):
        self.baselines = {}
        for key, (inherited,), samples in state["baselines"]:
            baseline = Baseline(tuple(key), [Signature(s[0], s[1], int(s[2]), s[3], s[4]) for s in samples],
                                tuple(inherited) if inherited else None)
            self.baselines[baseline.key] = baseline
        self._planned = Counter({(d, e): n for d, e, n in state["planned"]})
        self.force_own = set(state["force_own"])
        self.control_requests, self.repeat_requests = state["control_requests"], state["repeat_requests"]

    def _key_for(self, path):
        directory, ext = parent_dir(path), extension_class(path)
        if directory in self.force_own:
            return (directory, ext, "GET")
        while True:
            key = (directory, ext, "GET")
            if key in self.baselines or self._planned[(directory, ext)] >= self.min_children or directory == "/":
                return key
            directory = parent_dir(directory)

    def _control(self, directory, ext):
        return f"{self.origin}{quote(directory)}__sentinel_missing_{secrets.token_hex(16)}{ext}"

    def baseline_for(self, path, *, own=False):
        """Baseline of the planned/ancestor class, or (own=True) of the path's own directory."""
        key = (parent_dir(path), extension_class(path), "GET") if own else self._key_for(path)
        baseline = self.baselines.get(key)
        if baseline is None:
            baseline = self.baselines[key] = Baseline(key)
            ancestor = self._ancestor(key)
            if ancestor is not None:
                # Sequential calibration: a subtree that routes like its ancestor is
                # recognised with CALIB_PROBE controls instead of calib_n.
                self._sample(baseline, CALIB_PROBE)
                if len(baseline.samples) == CALIB_PROBE and all(ancestor.is_fallback(s) for s in baseline.samples):
                    baseline.samples = list(ancestor.samples) + baseline.samples
                    baseline.inherited_from = ancestor.key
                    self._emit("baseline", baseline.public())
                    return baseline
                self._sample(baseline, self.calib_n - len(baseline.samples))
            else:
                self._sample(baseline, self.calib_n)
            if baseline.samples and baseline.cv > CV_EXTRA:
                self._sample(baseline, self.calib_n)
            self._emit("baseline", baseline.public())
        return baseline

    def _ancestor(self, key):
        directory, ext, method = key
        while directory != "/":
            directory = parent_dir(directory)
            found = self.baselines.get((directory, ext, method))
            if found is not None and found.samples:
                return found
        return None

    def _sample(self, baseline, count):
        directory, ext, _method = baseline.key
        for _ in range(count):
            url = self._control(directory, ext)
            result = self.engine.fetch(url)
            if result.get("attempted"):
                self.control_requests += 1
            if result.get("status_code") is not None:
                baseline.samples.append(Signature.of(result, url))

    def matches_fallback(self, path, sig):
        """For pages fetched outside the candidate loop (crawl): True when the response
        is indistinguishable from its directory's controls. Calibrates, never repeats."""
        baseline = self.baseline_for(path, own=True)
        return bool(baseline.samples) and baseline.is_fallback(sig)

    def differs_from_known_controls(self, path, sig):
        """No HTTP: True when the nearest directory that already has controls does not match."""
        directory, ext = parent_dir(path), extension_class(path)
        while True:
            baseline = self.baselines.get((directory, ext, "GET"))
            if baseline is not None and baseline.samples:
                return not baseline.is_fallback(sig)
            if directory == "/":
                return False
            directory = parent_dir(directory)

    def _is_block_page(self, sig, body):
        """A 403 that is the site's generic refusal page (WAF text, or the same page that a
        random path got in any calibrated directory) says nothing about this path existing."""
        text = (body or "")[:5000].lower()
        if any(pattern in text for pattern in _BLOCK_PATTERNS):
            return True
        controls = [s for b in self.baselines.values() for s in b.samples if s.status == 403]
        return bool(controls) and Baseline(("/", "", "GET"), controls).is_fallback(sig)

    def signals(self, sig, baseline):
        if not baseline.samples:
            return {"S1": sig.status not in (404, 410), "S2": sig.status in TP_STATUSES, "S3": False}
        return {"S1": not baseline.is_fallback(sig),
                "S2": sig.status in TP_STATUSES and sig.status not in baseline.statuses,
                "S3": bool(sig.content_type) and bool(baseline.content_types)
                      and sig.content_type not in baseline.content_types}

    def verify(self, url, result):
        """Return a public verdict dict for one candidate response (may send one repeat)."""
        path = urlsplit(url).path or "/"
        sig = Signature.of(result, url)
        baseline = self.baseline_for(path)
        signals = self.signals(sig, baseline)
        discriminative = sum(signals.values())
        if discriminative >= 2 and baseline.key[0] != parent_dir(path):
            # An inherited ancestor baseline may not describe this subtree (e.g. /api/ answers JSON 404
            # while / is an HTML soft-404): calibrate the path's own directory before claiming a TP.
            baseline = self.baseline_for(path, own=True)
            signals = self.signals(sig, baseline)
            discriminative = sum(signals.values())
        verdict = "not_found"
        stable = None
        if sig.status in (301, 302, 303, 307, 308) and \
                is_canonical_redirect(path, header(result.get("headers"), "Location")):
            # Chuyển hướng canonical (thêm "/" / tự trỏ): điều hướng, không phải tài nguyên mới.
            verdict = "redirect"
        elif sig.status not in EXISTENCE_STATUSES:
            # Necessary condition: the server must not deny existence (404/410) or fail (5xx).
            verdict = "not_found" if sig.status in (404, 410) or sig.status is None or sig.status < 500 else "error"
        elif sig.status == 403 and discriminative >= 2 and self._is_block_page(sig, result.get("body")):
            verdict = "blocked"
        elif discriminative >= 2:
            again = self.engine.fetch(url)
            if again.get("attempted"):
                self.repeat_requests += 1
            if again.get("status_code") is not None:
                sig2 = Signature.of(again, url)
                stable = sig2.status == sig.status and (
                    hamming(sig2.simhash, sig.simhash) <= HAMMING_MAX
                    or abs(sig2.length - sig.length) <= max(LENGTH_FLOOR_BYTES, LENGTH_FLOOR_RATIO * sig.length))
            if stable:
                verdict = "auth_required" if sig.status in (401, 403) else "verified"
            else:
                verdict = "unstable"
        elif discriminative == 1:
            verdict = "inconclusive"
        return {"path": path, "status_code": sig.status, "content_type": sig.content_type,
                "content_length": result.get("content_length"), "signals": {**signals, "S4": stable},
                "verdict": verdict, "baseline": {"directory": baseline.key[0], "extension": baseline.key[1]}}
