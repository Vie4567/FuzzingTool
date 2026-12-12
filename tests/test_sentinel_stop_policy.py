"""Chính sách dừng theo budget: thang wordlist, critic co giãn, hồi sinh nhánh, chặn LLM tự đóng.

Hồi quy cho bench 10–11/12/2026: run budget 20k dừng `all_branches_closed` ở ~3.5k vì (1) chỉ có
118 path generic nên nhánh cạn ứng viên, (2) LLM đóng nhánh còn hàng nghìn ứng viên, (3) critic
đóng sau một chuỗi lượt trắng dù hit tới muộn. Offline, không gửi gì ra ngoài loopback.
"""
import json
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from discovery_lab import LabHandler, start_lab
from src.discovery.lexicon import generic_tiers, lexicon
from src.sentinel import critic, session
from src.sentinel.debuglog import DebugLog, read_log
from src.sentinel.hostrun import HostRun, Params

CONFIG = {"http_max_requests": 1500, "http_rate_limit": 200, "http_timeout_seconds": 3,
          "pipeline_timeout_seconds": 120}
HIDDEN = "zebra-vault"   # chỉ có ở tầng 1 (common.txt giả), không có trong lexicon đóng gói
HIDDEN_ROUTE = "/api/v1/" + HIDDEN   # nhánh /api/v1 ít ứng viên nên cạn tầng 0 trong budget


def write_tiers(root, words):
    path = Path(root) / "Discovery" / "Web-Content"
    path.mkdir(parents=True)
    (path / "common.txt").write_text("\n".join(words) + "\n", encoding="utf-8")
    return str(root)


class TierLab(LabHandler):
    def _get(self):
        if self.path.split("?", 1)[0] == HIDDEN_ROUTE:
            return self.json({"vault": "zebra", "items": [1, 2, 3]})
        return super()._get()


class UnitTests(unittest.TestCase):
    def test_wilson_lower_is_robust_to_noisy_baseline(self):
        # 2/50 = 4% thô làm một lượt 0/100 (cận trên 3.7%) thành low_yield; cận dưới thì không.
        floor = critic.wilson_lower(2, 50)
        self.assertLess(floor, critic.wilson_upper(0, 100))
        self.assertEqual(critic.wilson_lower(0, 50), 0.0)
        self.assertEqual(critic.wilson_lower(0, 0), 0.0)
        turn = {"sent": 100, "hits": 0, "rewarded": 0, "unstable": 0, "expected_new_tp": None}
        self.assertEqual(critic.signals([turn], [], floor), [])

    def test_below_claim_does_not_escalate(self):
        self.assertEqual(critic.tier([{"signal": "below_claim", "value": [0, 0]}], 3, True), ("green", 0))

    def test_patience_delays_closing_when_budget_is_plentiful(self):
        fat = {"sent": 300, "hits": 0, "rewarded": 0, "unstable": 0, "expected_new_tp": None}
        found = critic.signals([fat], [], 0.0)
        self.assertEqual(critic.tier(found, 0, False, patience=1.0)[0], "orange")   # budget chật: như cũ
        self.assertEqual(critic.tier(found, 0, False, patience=2.0), ("yellow", 1))  # dư: không dứt khoát
        self.assertEqual(critic.tier(found, 2, False, patience=2.0)[0], "yellow")    # cần ceil(2*2)=4 lượt
        self.assertEqual(critic.tier(found, 3, False, patience=2.0)[0], "orange")
        self.assertEqual(critic.tier(found, 3, True, patience=2.0)[0], "red")

    def test_generic_tiers_dedup_and_fall_back(self):
        bundled = tuple(dict.fromkeys(lexicon()["generic_paths"]))
        self.assertEqual(generic_tiers(None), (bundled,))
        self.assertEqual(generic_tiers(str(Path(tempfile.gettempdir()) / "no-such-seclists-dir")), (bundled,))
        with tempfile.TemporaryDirectory() as tmp:
            tiers = generic_tiers(write_tiers(tmp, ["#comment", bundled[0], "/" + HIDDEN, "a b", HIDDEN]))
            generic_tiers.cache_clear()
        self.assertEqual(tiers, (bundled, (HIDDEN,)))   # bỏ comment, trùng tầng 0, có khoảng trắng

    def test_params_validate_new_limits(self):
        for bad in ({"max_turns": -1}, {"max_revive": 11}, {"sweep_min_share": 1.5}, {"plentiful_share": -0.1}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                Params(**bad)


class ReviveTests(unittest.TestCase):
    """_revive/_turn_limit trên HostRun dựng tay (không mạng)."""

    def run_with(self, branches, *, requests=0, max_requests=10_000, **params):
        run = HostRun.__new__(HostRun)
        run.params = Params(**params)
        run.budget = SimpleNamespace(max_requests=max_requests, requests=requests, stop_reason=None)
        run.stop_reason, run.reserved_budget, run.branches = None, 0, branches
        run._state = threading.RLock()
        run.journal = SimpleNamespace(rows=[], append=lambda kind, payload: run.journal.rows.append((kind, payload)))
        run.log = SimpleNamespace(info=lambda *a, **k: None)
        return run

    def branch(self, prefix, closed, revived=0):
        return {"prefix": prefix, "budget": 100, "spent": 100, "closed": closed, "history": [{"sent": 100}],
                "recent": [1], "streak": 2, "replanned": True, "last_chance": True, "words": {}, "note": "x",
                "signatures": ["s"], "scores": {}, "revived": revived}

    def test_revive_reopens_soft_closures_only(self):
        branches = [self.branch("/a", "critic_red"), self.branch("/b", "agent_complete"),
                    self.branch("/c", "nothing_sent"), self.branch("/d", "critic_orange", revived=2)]
        run = self.run_with(branches)
        with patch.object(HostRun, "_candidates", lambda self, b: ["c"]):
            self.assertTrue(run._revive())
        self.assertEqual([b["prefix"] for b in branches if not b["closed"]], ["/a", "/b"])
        reopened = branches[0]
        # history giữ nguyên cho lesson/graph; critic chỉ nhìn từ mốc `since`
        self.assertEqual((reopened["history"], reopened["since"], reopened["streak"], reopened["replanned"],
                          reopened["revived"]), ([{"sent": 100}], 1, 0, False, 1))
        self.assertGreater(reopened["budget"], reopened["spent"])
        self.assertEqual(run.journal.rows[-1][0], "branch_revive")

    def test_revive_refuses_when_budget_is_low_or_nothing_left(self):
        run = self.run_with([self.branch("/a", "critic_red")], requests=9_200)   # fuzz còn < 5%
        with patch.object(HostRun, "_candidates", lambda self, b: ["c"]):
            self.assertFalse(run._revive())
        run = self.run_with([self.branch("/a", "no_candidates")])
        with patch.object(HostRun, "_candidates", lambda self, b: []):
            self.assertFalse(run._revive())                                       # không còn ứng viên
        self.assertEqual(run.branches[0]["closed"], "no_candidates")

    def test_turn_limit_scales_with_budget(self):
        self.assertEqual(self.run_with([], max_turns=7)._turn_limit(), 7)
        self.assertEqual(self.run_with([], max_turns=0, max_requests=20_000)._turn_limit(), 340)
        self.assertEqual(self.run_with([], max_turns=0, max_requests=500)._turn_limit(), 40)


class LoopbackTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name)
        self.addCleanup(generic_tiers.cache_clear)

    def test_tier_ladder_finds_path_outside_bundled_list(self):
        server = start_lab()
        server.RequestHandlerClass = TierLab
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        filler = [f"tierword{i}" for i in range(40)]
        tier_dir = write_tiers(self.tmp / "seclists", filler + [HIDDEN])
        directory = self.tmp / "s"
        directory.mkdir()
        session.write_json(directory / "hosts.json",
                           [{"url": server.origin + "/", "host": "127.0.0.1", "approved": True}])
        result = session.scan(directory, log=DebugLog(directory / "debug.jsonl", console="off"), config=CONFIG,
                              lab=[f"127.0.0.1:{server.server_port}"],
                              params=Params(agents=1, max_turns=0, tier_dir=tier_dir))[0]
        self.assertEqual(result["status"], "done", list(read_log(directory / "debug.jsonl", level="error")))
        self.assertIn(HIDDEN_ROUTE, result["verified"])
        self.assertLessEqual(len(server.rows), CONFIG["http_max_requests"])
        kinds = [json.loads(line)["kind"] for line in
                 next(directory.glob("hosts/*/journal.jsonl")).read_text(encoding="utf-8").splitlines()]
        self.assertIn("branch_tier", kinds)


if __name__ == "__main__":
    unittest.main()
