"""F-5 (Architecture.md §8): candidate scoring and exploit/explore batch selection.

S(c) = sigmoid(w0 + w1 P_llm + w2 E + w3 K + w4 F)
  E: 1 if every word is grounded on this host, 0.5 if only via auxiliary
     sources (robots/sitemap), else 0;
  K: min over words of the Beta(1, 9) posterior (hits + 1) / (trials + 10);
  F: mean log-normalized frequency of the words in the local lists.
Initial w = (-2.2, 1.2, 1.0, 0.7, 0.5) [TN]; w1 is forced to 0 without an LLM
(deterministic mode, T-12.4). Exploration: a rho = 0.2 share of every batch is
chosen by Thompson sampling over resource groups (Beta posterior per group).

KG prior (F-14, §8.2): with a knowledge graph, K starts from the pooled
cross-run counts of the word for the detected technologies, shrunk to an
effective sample size of at most KG_ESS_MAX = 20 so another target's history
can inform but never outweigh what this target shows within a few requests.

Deliberately NOT done: fitting w by logistic regression (§17.3, needs labelled
lab runs).
"""
import math
import random

from .lexicon import max_token_frequency, token_frequency

WEIGHTS = (-2.2, 1.2, 1.0, 0.7, 0.5)   # [TN] §8.1
PRIOR = (1.0, 9.0)                     # [GT] Beta(1, 9): mean 0.1, ESS 10
RHO_EXPLORE = 0.20                     # [TN] §8.3
KG_ESS_MAX = 20                        # [CS] cap on the prior's pseudo-trials from other runs


def sigmoid(x):
    return 1.0 / (1.0 + math.exp(-x))


class Ranker:
    def __init__(self, grounded_words, auxiliary_words=(), *, weights=WEIGHTS, prior=PRIOR, use_llm=False,
                 kg_prior=None):
        self.kg_prior = kg_prior or {}   # word -> (hits, trials) pooled over earlier runs
        self.grounded = set(grounded_words)
        self.auxiliary = set(auxiliary_words)
        self.weights, self.prior, self.use_llm = weights, prior, use_llm
        self.word_stats = {}    # word -> [hits, trials]
        self.group_stats = {}   # group -> [hits, trials]
        self._fmax = math.log1p(max_token_frequency())

    def k(self, word):
        hits, trials = self.word_stats.get(word, (0, 0))
        alpha, beta = self.prior
        kg_hits, kg_trials = self.kg_prior.get(word, (0, 0))
        if kg_trials > KG_ESS_MAX:
            kg_hits, kg_trials = kg_hits * KG_ESS_MAX / kg_trials, KG_ESS_MAX
        return (hits + kg_hits + alpha) / (trials + kg_trials + alpha + beta)

    def export_state(self):
        return {"words": sorted([w, h, t] for w, (h, t) in self.word_stats.items()),
                "groups": sorted([g, h, t] for g, (h, t) in self.group_stats.items())}

    def import_state(self, state):
        self.word_stats = {w: [h, t] for w, h, t in state["words"]}
        self.group_stats = {g: [h, t] for g, h, t in state["groups"]}

    def features(self, candidate):
        words = [w for w in candidate.words if w] or [candidate.path.strip("/") or "_root"]
        if all(w in self.grounded for w in words):
            evidence = 1.0
        elif all(w in self.grounded or w in self.auxiliary for w in words):
            evidence = 0.5
        else:
            evidence = 0.0
        # Fingerprint khung đã xác nhận là bằng chứng GIÁN TIẾP rằng path đặc trưng của khung tồn tại:
        # nâng evidence của ứng viên từ wordlist-theo-tech (origin="tech_list") lên mức auxiliary (0.5),
        # ngang robots/sitemap. w2·0.5 = 0.5 vừa đủ bù bất lợi tần suất tối đa (w4·ΔF ≤ 0.5), nên path
        # Magento/Laravel… không bị path generic tần-suất-cao (/admin,/login,/api) chiếm hết suất fuzz.
        # File nhạy cảm (origin="sensitive": .env, .git/config, backup…) cùng mức: token của chúng
        # (env, git, sql, bak) hiếm trong wordlist nên F thấp, không nâng thì không bao giờ được thử.
        if evidence < 0.5 and getattr(candidate, "origin", None) in ("tech_list", "sensitive"):
            evidence = 0.5
        prior = min(self.k(w) for w in words)
        freq = sum(math.log1p(token_frequency(w)) for w in words) / (len(words) * self._fmax or 1)
        p_llm = candidate.llm_score if (self.use_llm and candidate.llm_score is not None) else 0.0
        return p_llm, evidence, prior, freq

    def score(self, candidate):
        w0, w1, w2, w3, w4 = self.weights
        p_llm, evidence, prior, freq = self.features(candidate)
        candidate.score = sigmoid(w0 + (w1 * p_llm if self.use_llm else 0.0) + w2 * evidence + w3 * prior + w4 * freq)
        return candidate.score

    def update(self, candidate, hit):
        for word in set(candidate.words):
            stats = self.word_stats.setdefault(word, [0, 0])
            stats[0] += int(hit)
            stats[1] += 1
        stats = self.group_stats.setdefault(candidate.group, [0, 0])
        stats[0] += int(hit)
        stats[1] += 1

    def select(self, candidates, size, *, rho=RHO_EXPLORE, rng=None):
        """Exploit the top (1 - rho) by S(c); explore rho by Thompson sampling over groups."""
        rng = rng or random.Random(0)
        for candidate in candidates:
            self.score(candidate)
        ranked = sorted(candidates, key=lambda c: (-c.score, c.path))
        size = min(size, len(ranked))
        exploit_n = size - int(round(size * rho))
        chosen = ranked[:exploit_n]
        remaining = ranked[exploit_n:]
        by_group = {}
        for candidate in remaining:
            by_group.setdefault(candidate.group, []).append(candidate)
        alpha, beta = self.prior
        while len(chosen) < size and by_group:
            draws = {}
            for group in sorted(by_group):
                hits, trials = self.group_stats.get(group, (0, 0))
                draws[group] = rng.betavariate(alpha + hits, beta + trials - hits)
            group = max(draws, key=lambda g: (draws[g], g))
            chosen.append(by_group[group].pop(0))
            if not by_group[group]:
                del by_group[group]
        return chosen
