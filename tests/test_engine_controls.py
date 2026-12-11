"""P0 pipeline-v2 unit tests: scope file, ExecutionAuthorization (G0), AIMD,
circuit breaker, Wilks timeout, SPRT, network canary and the engine state
machine. No sockets (socket.create_connection is blocked), no LLM, no DNS.
"""
import html
import json
import math
import random
import unittest
from unittest.mock import patch

from src.coordinator.runtime import PipelineStopped, current_runtime, runtime_session
from src.coordinator.validation import InputValidationError
from src.engine import authorization as auth_mod
from src.engine.aimd import AIMDController, AIMDParams
from src.engine.authorization import (DispatchNotAuthorized, ExecutionAuthorization, ProductionGateClosed,
                                      engine_session, issue_production_authorization,
                                      require_dispatch_authorization)
from src.engine.breaker import CLOSED, HALF_OPEN, OPEN, UNREACHABLE, BreakerParams, CircuitBreaker
from src.engine.canary import OFFLINE, ONLINE, UNAVAILABLE, CanaryParams, NetworkMonitor
from src.engine.request_engine import (EngineParams, HostUnavailable, RequestEngine, classify,
                                       error_fingerprint, parse_retry_after)
from src.engine.target import authorize_target, parse_target_url, read_paths
from src.engine.scope_file import ScopeFile, is_denied_ip
from src.engine.sprt import BLOCKED, CLEAR, CONTINUE, BlockDetector
from src.engine.timeouts import WILKS_N, AdaptiveTimeout


OPEN_WINDOW = {"start": "2020-01-01T00:00:00+00:00", "end": "2099-01-01T00:00:00+00:00"}


def scope_data(**overrides):
    data = {"version": 1, "authorization_ref": "ENG-2026-001",
            "operator_attestation": {"operator": "lab operator", "statement": "authorized test",
                                     "date": "2026-11-26"},
            "allow": ["example.com", "*.example.com"], "deny": ["legacy.example.com"],
            "time_window": OPEN_WINDOW}
    data.update(overrides)
    return data


class NoSocketTestCase(unittest.TestCase):
    def setUp(self):
        blocker = patch("socket.create_connection", side_effect=AssertionError("network used in unit test"))
        blocker.start()
        self.addCleanup(blocker.stop)


class ScopeFileTests(NoSocketTestCase):
    def test_wildcard_deny_and_idna(self):
        scope = ScopeFile(scope_data(allow=["example.com", "*.example.com", "bücher.de"]))
        cases = {"example.com": True, "api.example.com": True, "a.b.example.com": True,
                 "EXAMPLE.COM.": True, "legacy.example.com": False, "evil-example.com": False,
                 "example.com.evil.net": False, "xn--bcher-kva.de": True, "bücher.de": True,
                 "127.0.0.1": False, "": False}
        for host, expected in cases.items():
            with self.subTest(host=host):
                self.assertEqual(scope.host_decision(host)[0], expected)
        self.assertEqual(scope.host_decision("legacy.example.com")[1], "scope_denied_host")

    def test_wildcard_does_not_match_apex(self):
        scope = ScopeFile(scope_data(allow=["*.example.com"], deny=[]))
        self.assertFalse(scope.host_decision("example.com")[0])
        self.assertTrue(scope.host_decision("www.example.com")[0])

    def test_non_global_ips_always_denied(self):
        scope = ScopeFile(scope_data(deny_cidrs=["203.0.113.0/24"]))
        for ip in ("10.0.0.1", "172.16.5.4", "192.168.1.1", "127.0.0.1", "169.254.169.254", "100.64.0.1",
                   "::1", "fe80::1", "fc00::1", "::ffff:10.0.0.1", "224.0.0.1", "0.0.0.0", "203.0.113.7"):
            with self.subTest(ip=ip):
                self.assertEqual(scope.ip_decision(ip), (False, "scope_denied_ip"))
        self.assertEqual(scope.ip_decision("93.184.216.34"), (True, "scope_allowed"))
        self.assertTrue(is_denied_ip("::ffff:127.0.0.1"))

    def test_strict_validation_fails_closed(self):
        bad = [scope_data(extra=True), {k: v for k, v in scope_data().items() if k != "authorization_ref"},
               scope_data(version=2), scope_data(allow=[]), scope_data(allow=["*"]),
               scope_data(allow=["a.*.example.com"]), scope_data(allow=["10.0.0.1"]),
               scope_data(allow=["example.com", "EXAMPLE.com"]), scope_data(methods=["GET", "POST"]),
               scope_data(methods=[]), scope_data(rate_ceiling=51), scope_data(rate_ceiling=0),
               scope_data(operator_attestation={"operator": "x", "statement": "", "date": "2026-11-26"}),
               scope_data(time_window={"start": "2026-11-26T00:00:00", "end": "2026-11-27T00:00:00"}),
               scope_data(budget={"max_requests": -1}), scope_data(deny_cidrs=["not-a-net"])]
        for index, data in enumerate(bad):
            with self.subTest(case=index), self.assertRaises(InputValidationError):
                ScopeFile(data)

    def test_scope_hash_is_canonical(self):
        a = ScopeFile(scope_data())
        reordered = dict(reversed(list(scope_data().items())))
        self.assertEqual(a.scope_hash, ScopeFile(reordered).scope_hash)
        self.assertNotEqual(a.scope_hash, ScopeFile(scope_data(deny=[])).scope_hash)
        self.assertEqual(a.journal_record()["authorization_ref"], "ENG-2026-001")


class AuthorizationTests(NoSocketTestCase):
    def test_production_gate_conditions(self):
        """P9: open for pipeline v2, but only with the CLI flag, a time window containing now,
        and every resolved address public; closing the constant closes production again."""
        self.assertTrue(auth_mod.PRODUCTION_GATE_ENABLED)
        hosts = {"api.example.com": ["93.184.216.34"]}
        with patch.object(auth_mod, "PRODUCTION_GATE_ENABLED", False), self.assertRaises(ProductionGateClosed) as c:
            issue_production_authorization(ScopeFile(scope_data()), hosts, operator_cli_flag=True)
        self.assertEqual(c.exception.args[0], "production_gate_closed")
        no_window = {k: v for k, v in scope_data().items() if k != "time_window"}
        past = scope_data(time_window={"start": "2020-01-01T00:00:00+00:00", "end": "2020-02-01T00:00:00+00:00"})
        for data, code in ((no_window, "production_requires_time_window"), (past, "production_outside_time_window")):
            with self.subTest(code), self.assertRaises(ProductionGateClosed) as c:
                issue_production_authorization(ScopeFile(data), hosts, operator_cli_flag=True)
            self.assertEqual(c.exception.args[0], code)
        # IPv4 preferred for the pin; both families were checked
        both = issue_production_authorization(ScopeFile(scope_data()), {"api.example.com": [
            "2606:2800:220:1:248:1893:25c8:1946", "93.184.216.34"]}, operator_cli_flag=True)
        self.assertEqual(both.pins(), {"api.example.com": "93.184.216.34"})
        with self.assertRaises(DispatchNotAuthorized):   # one internal AAAA denies the host
            issue_production_authorization(ScopeFile(scope_data()), {"api.example.com": ["93.184.216.34", "fd00::1"]},
                                           operator_cli_flag=True)
        custom = issue_production_authorization(ScopeFile(scope_data(ports=[8443], user_agent="ACME-Pentest/1")),
                                                hosts, operator_cli_flag=True)
        self.assertEqual(custom.check("https://api.example.com:8443/", "GET")[2], 8443)
        self.assertEqual(custom.user_agent, "ACME-Pentest/1")
        with self.assertRaises(DispatchNotAuthorized):
            custom.check("https://api.example.com/", "GET")

    def test_authorize_target_resolves_only_after_scope_checks(self):
        calls = []
        resolver = lambda host, port: calls.append((host, port)) or ["93.184.216.34"]
        scope = ScopeFile(scope_data())
        for url, error in (("https://legacy.example.com/", InputValidationError),
                           ("https://other.test/", InputValidationError),
                           ("https://93.184.216.34/", InputValidationError),
                           ("https://api.example.com:8443/", InputValidationError)):
            with self.subTest(url), self.assertRaises(error):
                authorize_target(parse_target_url(url), production=True, scope=scope, resolver=resolver)
        no_window = ScopeFile({k: v for k, v in scope_data().items() if k != "time_window"})
        with self.assertRaises(ProductionGateClosed):
            authorize_target(parse_target_url("https://api.example.com/"), production=True, scope=no_window,
                             resolver=resolver)
        self.assertEqual(calls, [])
        granted = authorize_target(parse_target_url("https://api.example.com/x/"), production=True, scope=scope,
                                   resolver=resolver)
        self.assertEqual(calls, [("api.example.com", 443)])
        self.assertEqual(granted.kind, "production")
        with self.assertRaises(DispatchNotAuthorized):   # private address behind a public name
            authorize_target(parse_target_url("https://api.example.com/"), production=True, scope=scope,
                             resolver=lambda h, p: ["10.0.0.7"])
        with self.assertRaises(InputValidationError):    # NXDOMAIN
            authorize_target(parse_target_url("https://api.example.com/"), production=True, scope=scope,
                             resolver=lambda h, p: (_ for _ in ()).throw(OSError("nx")))

    def test_production_issuance_rules(self):
        scope = ScopeFile(scope_data())
        if True:
            with self.assertRaises(ProductionGateClosed):
                issue_production_authorization(scope, {"api.example.com": ["93.184.216.34"]}, operator_cli_flag="yes")
            for hosts, code in (({"legacy.example.com": ["93.184.216.34"]}, "scope_denied_host"),
                                ({"api.example.com": ["93.184.216.34", "10.0.0.5"]}, "scope_denied_ip"),
                                ({"api.example.com": []}, "scope_unresolved_host")):
                with self.subTest(code=code), self.assertRaises(DispatchNotAuthorized) as caught:
                    issue_production_authorization(scope, hosts, operator_cli_flag=True)
                self.assertEqual(caught.exception.args[0], code)
            granted = issue_production_authorization(scope, {"API.example.com": ["93.184.216.34"]},
                                                     operator_cli_flag=True)
        self.assertEqual(granted.check("https://api.example.com/x", "GET"), ("api.example.com", "93.184.216.34", 443))
        for url, method, code in (("https://api.example.com:8443/", "GET", "dispatch_port_denied"),
                                  ("https://www.example.com/", "GET", "dispatch_host_denied"),
                                  ("https://api.example.com/", "DELETE", "dispatch_method_denied"),
                                  ("https://u:p@api.example.com/", "GET", "dispatch_invalid_url"),
                                  ("ftp://api.example.com/", "GET", "dispatch_invalid_url")):
            with self.subTest(url=url), self.assertRaises(DispatchNotAuthorized) as caught:
                granted.check(url, method)
            self.assertEqual(caught.exception.args[0], code)
        self.assertEqual(granted.scope_hash, scope.scope_hash)

    def test_lab_accepts_only_loopback_literals_on_listed_ports(self):
        lab = ExecutionAuthorization.for_loopback_lab([8080])
        self.assertEqual(lab.check("http://127.0.0.1:8080/a", "GET")[1], "127.0.0.1")
        self.assertEqual(lab.check("http://[::1]:8080/a", "HEAD")[1], "::1")
        for url, code in (("http://localhost:8080/", "dispatch_lab_requires_loopback_ip"),
                          ("http://127.0.0.2:8080/", "dispatch_lab_requires_loopback_ip"),
                          ("http://127.1:8080/", "dispatch_lab_requires_loopback_ip"),
                          ("http://10.0.0.1:8080/", "dispatch_lab_requires_loopback_ip"),
                          ("http://127.0.0.1:8081/", "dispatch_lab_port_denied")):
            with self.subTest(url=url), self.assertRaises(DispatchNotAuthorized) as caught:
                lab.check(url, "GET")
            self.assertEqual(caught.exception.args[0], code)
        with self.assertRaises(ValueError):
            ExecutionAuthorization.for_loopback_lab([])
        with self.assertRaises(ValueError):
            ExecutionAuthorization.for_loopback_lab([80], methods={"POST"})

    def test_authorization_is_immutable(self):
        lab = ExecutionAuthorization.for_loopback_lab([8080])
        with self.assertRaises(AttributeError):
            lab.kind = "production"
        with self.assertRaises(AttributeError):
            lab._hosts = {"example.com": "1.2.3.4"}

    def test_assertion_requires_runtime_authorization(self):
        with self.assertRaises(DispatchNotAuthorized):
            require_dispatch_authorization("http://127.0.0.1:8080/", "GET")
        with runtime_session({}):
            with self.assertRaises(DispatchNotAuthorized) as caught:
                require_dispatch_authorization("http://127.0.0.1:8080/", "GET")
            self.assertEqual(caught.exception.args[0], "dispatch_not_authorized")
            current_runtime().execution_authorization = object()  # not a real capability
            with self.assertRaises(DispatchNotAuthorized):
                require_dispatch_authorization("http://127.0.0.1:8080/", "GET")
        lab = ExecutionAuthorization.for_loopback_lab([8080], rate_ceiling=5)
        with engine_session({"http_rate_limit": 5}, lab):
            self.assertEqual(require_dispatch_authorization("http://127.0.0.1:8080/", "GET")[2], 8080)
        with self.assertRaises(ValueError):
            with engine_session({"http_rate_limit": 6}, lab):
                pass

    def test_legacy_runtime_unchanged(self):
        with runtime_session({}) as budget:
            self.assertIsNone(budget.execution_authorization)
            self.assertNotIn("execution_authorization", budget.snapshot())


class AIMDTests(unittest.TestCase):
    def test_additive_increase_to_ceiling(self):
        aimd = AIMDController(AIMDParams(window=10), ceiling=20)
        for _ in range(100):
            aimd.record(latency=0.05)
        self.assertEqual(aimd.rps, 20)  # 10 -> 20 in 5 windows, then capped
        self.assertEqual(aimd.increases, 10)

    def test_multiplicative_decrease_once_per_window(self):
        aimd = AIMDController(AIMDParams(window=10))
        for _ in range(3):
            aimd.record(overloaded=True)
        self.assertEqual(aimd.rps, 5)
        for _ in range(7):
            aimd.record(latency=0.05)
        self.assertEqual(aimd.rps, 5)  # no increase in a window that decreased
        aimd.record(overloaded=True)
        self.assertEqual(aimd.rps, 2.5)

    def test_error_rate_and_latency_decrease(self):
        aimd = AIMDController(AIMDParams(window=10))
        for i in range(10):
            aimd.record(error=i < 2, latency=0.05)  # 20% > 15%
        self.assertEqual(aimd.rps, 5)
        aimd = AIMDController(AIMDParams(window=10))
        for _ in range(10):
            aimd.record(latency=0.05)
        for _ in range(10):
            aimd.record(latency=0.2)  # p50 4x baseline
        self.assertEqual(aimd.rps, 6)

    def test_floor_slots_and_littles_law(self):
        aimd = AIMDController(AIMDParams(window=1))
        for _ in range(20):
            aimd.record(overloaded=True)
        self.assertEqual(aimd.rps, 1)
        aimd = AIMDController()
        self.assertEqual(aimd.next_wait(100.0), 0)
        aimd.commit(100.0)
        self.assertAlmostEqual(aimd.next_wait(100.0), 0.1)
        aimd.commit(100.13)  # woke up late: the next slot follows the real dispatch
        self.assertAlmostEqual(aimd.next_wait(100.13), 0.1)
        self.assertEqual(aimd.concurrency(0.35), 4)
        self.assertEqual(aimd.concurrency(100), 32)
        with self.assertRaises(ValueError):
            AIMDParams(factor=1.0)


class BreakerTests(unittest.TestCase):
    def setUp(self):
        self.rng = random.Random(7)

    def test_five_consecutive_failures_open(self):
        breaker = CircuitBreaker(rng=self.rng)
        for _ in range(4):
            breaker.record(True, 0)
        self.assertEqual(breaker.state, CLOSED)
        breaker.record(True, 0)
        self.assertEqual(breaker.state, OPEN)
        self.assertTrue(24 <= breaker.reopen_at <= 36)  # 30s +/- 20%

    def test_fifteen_of_fifty_opens_without_runs(self):
        breaker = CircuitBreaker(rng=self.rng)
        pattern = ([True, True, False, False, False, False, False] * 8)[:50]  # never 5 in a row
        for failed in pattern:
            breaker.record(failed, 0)
            if breaker.state == OPEN:
                break
        self.assertEqual(breaker.state, OPEN)
        breaker = CircuitBreaker(rng=self.rng)
        for i in range(200):
            breaker.record(i % 4 == 0, 0)  # 25% < 30%
        self.assertEqual(breaker.state, CLOSED)

    def test_half_open_single_probe_and_backoff_growth(self):
        breaker = CircuitBreaker(BreakerParams(jitter=0), rng=self.rng)
        for _ in range(5):
            breaker.record(True, 0)
        self.assertFalse(breaker.allow(29.9))
        self.assertTrue(breaker.allow(30))
        self.assertEqual(breaker.state, HALF_OPEN)
        self.assertFalse(breaker.allow(30))  # one probe only
        breaker.record(True, 30)
        self.assertEqual((breaker.state, breaker.reopen_at), (OPEN, 90))  # 30 + 60
        self.assertTrue(breaker.allow(90))
        self.assertEqual(breaker.record(False, 90), "closed_after_probe")
        self.assertEqual(breaker.state, CLOSED)

    def test_unreachable_after_five_opens(self):
        breaker = CircuitBreaker(BreakerParams(jitter=0), rng=self.rng)
        now, backoffs = 0, []
        for _ in range(5):
            breaker.record(True, now)
        while breaker.state != UNREACHABLE:
            backoffs.append(breaker.reopen_at - now)
            now = breaker.reopen_at
            self.assertTrue(breaker.allow(now))
            breaker.record(True, now)
        self.assertEqual(backoffs, [30, 60, 120, 240])
        self.assertFalse(breaker.allow(10 ** 6))

    def test_clean_recovery_resets_streak(self):
        breaker = CircuitBreaker(BreakerParams(jitter=0), rng=self.rng)
        for _ in range(5):
            breaker.record(True, 0)
        breaker.allow(30)
        breaker.record(False, 30)
        for _ in range(50):
            breaker.record(False, 31)
        self.assertEqual(breaker.open_streak, 0)

    def test_binomial_rationale_matches_design(self):
        tail = lambda n, p, k: sum(math.comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k, n + 1))
        self.assertLess(tail(50, 0.05, 15), 2e-8)
        self.assertGreater(tail(50, 0.40, 15), 0.94)


class TimeoutAndSPRTTests(unittest.TestCase):
    def test_wilks_sample_size_and_timeout(self):
        self.assertEqual(WILKS_N, 59)
        self.assertGreaterEqual(1 - 0.95 ** WILKS_N, 0.95)
        timeout = AdaptiveTimeout()
        for _ in range(58):
            timeout.observe(1.0)
        self.assertEqual((timeout.value, timeout.calibrated), (30.0, False))
        timeout.observe(5.0)
        self.assertEqual((timeout.value, timeout.calibrated), (15.0, True))
        fast = AdaptiveTimeout()
        for _ in range(59):
            fast.observe(0.1)
        self.assertEqual(fast.value, 10.0)  # floor

    def test_sprt_two_failures_block_and_clear_resets(self):
        detector = BlockDetector()
        self.assertAlmostEqual(detector.upper, 6.8977, places=3)
        self.assertAlmostEqual(detector.lower, -4.6042, places=3)
        self.assertEqual(detector.observe(True), CONTINUE)
        self.assertEqual(detector.observe(True), BLOCKED)
        detector = BlockDetector()
        verdicts = [detector.observe(False) for _ in range(7)]
        self.assertEqual(verdicts[-1], CLEAR)
        self.assertEqual(detector.llr, 0.0)
        detector = BlockDetector()
        # 2 failures with <= 1 success between them decide H1 (7.824 - 0.683 >= 6.898) ...
        self.assertEqual([detector.observe(x) for x in (True, False, True)], [CONTINUE, CONTINUE, BLOCKED])
        # ... with 2 successes between them they do not (7.824 - 1.366 < 6.898).
        detector = BlockDetector()
        self.assertEqual([detector.observe(x) for x in (True, False, False, True)], [CONTINUE] * 4)
        self.assertEqual(detector.observe(True), BLOCKED)


class CanaryTests(unittest.TestCase):
    def test_unavailable_without_three_canaries(self):
        self.assertEqual(NetworkMonitor([lambda: True]).check(), UNAVAILABLE)

    def test_offline_only_when_all_fail_all_rounds(self):
        sleeps = []
        monitor = NetworkMonitor([lambda: False] * 3, sleep=sleeps.append)
        self.assertEqual(monitor.check(), OFFLINE)
        self.assertEqual(sleeps, [5.0, 5.0])
        calls = iter([False, False, False, False, False, True])
        monitor = NetworkMonitor([lambda: next(calls)] * 3, sleep=lambda s: None)
        self.assertEqual(monitor.check(), ONLINE)
        raising = NetworkMonitor([lambda: 1 / 0] * 3, sleep=lambda s: None)
        self.assertEqual(raising.check(), OFFLINE)

    def test_wait_backoff_and_deadline(self):
        sleeps, state = [], iter([False] * 6 + [True])
        monitor = NetworkMonitor([lambda: next(state)] * 3, sleep=sleeps.append)
        monitor.wait_until_online()
        self.assertEqual(sleeps, [5.0, 10.0, 20.0])
        def stop():
            raise PipelineStopped("pipeline_deadline")
        stuck = NetworkMonitor([lambda: False] * 3, CanaryParams(), sleep=lambda s: None, check_deadline=stop)
        with self.assertRaises(PipelineStopped):
            stuck.wait_until_online()


class FakeTransport:
    """Scripted results; never opens a socket. Consumes the runtime reservation like the real one."""
    script = []
    sent = []

    def __init__(self, origin):
        self.origin = origin

    def fetch_result(self, url, timeout=10, method="GET"):
        from src.coordinator.telemetry import record_http_attempt
        record_http_attempt(kind="target")
        item = FakeTransport.script.pop(0)
        extra = {}
        if isinstance(item, dict):   # {"status", "body", "response_time"}
            extra = {k: v for k, v in item.items() if k != "status"}
            item = item["status"]
        status, headers = item if isinstance(item, tuple) else (item, {})
        FakeTransport.sent.append((url, method, timeout))
        result = {"url": url, "method": method, "attempted": True, "status_code": status, "headers": headers,
                  "response_time": 0.01, "error": None, "stop_reason": None}
        result.update(extra)
        if status is None:
            result["error"] = {"error_type": "transport_error"}
        return result


class EngineStateTests(NoSocketTestCase):
    def setUp(self):
        super().setUp()
        FakeTransport.script, FakeTransport.sent = [], []
        self.now = [0.0]
        self.lab = ExecutionAuthorization.for_loopback_lab([9000], rate_ceiling=50)
        self.config = {"http_rate_limit": 50, "http_max_requests": 1000}

    def engine(self, **kwargs):
        def sleep(seconds):
            self.now[0] += seconds
        return RequestEngine(clock=lambda: self.now[0], sleep=sleep, rng=random.Random(1),
                             transport_factory=FakeTransport, **kwargs)

    def test_classify(self):
        cases = [({"attempted": False}, "not_sent"), ({"attempted": True, "status_code": 200}, "response"),
                 ({"attempted": True, "status_code": 404}, "response"),
                 ({"attempted": True, "status_code": 403}, "access_denied"),
                 ({"attempted": True, "status_code": 401}, "access_denied"),
                 ({"attempted": True, "status_code": 407}, "response"),
                 ({"attempted": True, "status_code": 429}, "rate_limited"),
                 ({"attempted": True, "status_code": 503}, "overloaded"),
                 ({"attempted": True, "status_code": 500}, "server_error"),
                 ({"attempted": True, "status_code": 501}, "response"),
                 ({"attempted": True, "status_code": None, "error": {"error_type": "transport_error"}}, "connection_error"),
                 ({"attempted": True, "status_code": None, "error": {"error_type": "pipeline_stopped"}}, "stopped")]
        for result, expected in cases:
            with self.subTest(result=result):
                self.assertEqual(classify(result), expected)

    def test_unauthorized_spends_no_budget(self):
        engine = self.engine()
        with engine_session(self.config, self.lab) as budget:
            for url in ("http://127.0.0.1:9001/", "http://localhost:9000/", "http://127.0.0.1:9000/?x"):
                if url.endswith("?x"):
                    with self.assertRaises(DispatchNotAuthorized):
                        engine.fetch(url, method="POST")
                else:
                    with self.assertRaises(DispatchNotAuthorized):
                        engine.fetch(url)
            self.assertEqual(budget.requests, 0)
        self.assertEqual(FakeTransport.sent, [])

    def test_breaker_opens_then_half_open_halves_rate(self):
        engine = self.engine()
        FakeTransport.script = [500] * 5 + [200]
        url = "http://127.0.0.1:9000/x"
        with engine_session(self.config, self.lab):
            for _ in range(5):
                engine.fetch(url)
            with self.assertRaises(HostUnavailable) as caught:
                engine.fetch(url)
            self.assertEqual(caught.exception.args[0], "host_breaker_open")
            self.now[0] += 40
            rps_before = engine.snapshot()["127.0.0.1"]["rps"]
            result = engine.fetch(url)
        self.assertEqual(result["engine"]["breaker"], CLOSED)
        self.assertEqual(engine.snapshot()["127.0.0.1"]["rps"], rps_before / 2)
        self.assertEqual(len(FakeTransport.sent), 6)

    @staticmethod
    def app500(path, response_time=0.005, text="Unexpected path"):
        return {"status": 500, "response_time": response_time,
                "body": f"<title>Error: {text}: {path}</title><p>{text}: {html.escape(path)}</p>"}

    def test_error_fingerprint_removes_request_path(self):
        a = error_fingerprint({"status_code": 500, "body": self.app500("/api/a b")["body"]}, "/api/a b")
        b = error_fingerprint({"status_code": 500, "body": self.app500("/rest/x/<y>")["body"]}, "/rest/x/<y>")
        c = error_fingerprint({"status_code": 500, "body": self.app500("/q", text="Boom")["body"]}, "/q")
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertIsNone(error_fingerprint({"status_code": 502, "body": "x"}, "/q"))
        self.assertIsNone(error_fingerprint({"status_code": 500, "body": ""}, "/q"))

    def test_app_500_learned_only_after_healthy_sentinel(self):
        engine = self.engine()
        events = []
        engine._on_event = lambda name, payload: events.append(name)
        base = "http://127.0.0.1:9000"
        paths = [f"/api/p{i}" for i in range(12)]
        FakeTransport.script = ([self.app500(p) for p in paths[:5]] + [200]   # 5 x 500 open, sentinel 200
                                + [self.app500(p) for p in paths[5:12]]        # learned: app_error
                                + [self.app500("/api/slow", response_time=2.0)]  # slow: still a failure
                                + [self.app500("/api/new", text="Database down")])  # new page: failure
        with engine_session(self.config, self.lab):
            engine.register_sentinel(base + "/", latency=0.01)
            first = [engine.fetch(base + p)["engine"]["outcome"] for p in paths[:5]]
            later = [engine.fetch(base + p)["engine"]["outcome"] for p in paths[5:12]]
            slow = engine.fetch(base + "/api/slow")["engine"]["outcome"]
            new = engine.fetch(base + "/api/new")["engine"]["outcome"]
        self.assertEqual(first, ["server_error"] * 5)
        self.assertEqual(later, ["app_error"] * 7)
        self.assertEqual((slow, new), ("server_error", "server_error"))
        self.assertIn("breaker_dismissed", events)
        self.assertEqual(events.count("app_error_learned"), 1)
        snap = engine.snapshot()["127.0.0.1"]
        self.assertEqual((snap["breaker"], snap["open_streak"]), (CLOSED, 0))
        self.assertEqual(len(FakeTransport.sent), 15)   # 14 candidates + 1 sentinel probe

    def test_evidence_diagnoses_app_errors_vs_host_strain(self):
        base = "http://127.0.0.1:9000"
        with self.subTest("fast uniform 500s, healthy sentinel"):
            FakeTransport.script = [self.app500(f"/api/p{i}") for i in range(5)] + [200] + [404] * 3
            engine = self.engine()
            with engine_session(self.config, self.lab):
                engine.register_sentinel(base + "/", latency=0.01)
                for i in range(5):
                    engine.fetch(base + f"/api/p{i}")
                for i in range(3):
                    engine.fetch(base + f"/x{i}")
            found = engine.evidence("127.0.0.1")
            self.assertEqual(found["diagnosis"], "app_errors")
            self.assertEqual((found["distinct_500_pages"], found["known_app_error_pages"]), (1, 1))
            self.assertTrue(found["sentinel"]["healthy"])
            self.assertEqual(found["status_5xx"], {"500": 5})
            self.assertNotIn("body", json.dumps(found))
        with self.subTest("slow 500s"):
            FakeTransport.script = [self.app500(f"/api/p{i}", response_time=3.0) for i in range(4)]
            engine = self.engine()
            with engine_session(self.config, self.lab):
                engine.register_sentinel(base + "/", latency=0.01)
                for i in range(4):
                    engine.fetch(base + f"/api/p{i}")
            self.assertEqual(engine.evidence("127.0.0.1")["diagnosis"], "host_strain")
        with self.subTest("failing sentinel"):
            FakeTransport.script = [self.app500(f"/api/p{i}") for i in range(5)] + [502]
            engine = self.engine()
            with engine_session(self.config, self.lab):
                engine.register_sentinel(base + "/", latency=0.01)
                for i in range(5):
                    engine.fetch(base + f"/api/p{i}")
            found = engine.evidence("127.0.0.1")
            self.assertFalse(found["sentinel"]["healthy"])
            self.assertEqual(found["diagnosis"], "host_strain")
        with self.subTest("no sentinel probe yet: never claims app_errors"):
            FakeTransport.script = [self.app500(f"/api/p{i}") for i in range(3)]
            engine = self.engine()
            with engine_session(self.config, self.lab):
                for i in range(3):
                    engine.fetch(base + f"/api/p{i}")
            self.assertEqual(engine.evidence("127.0.0.1")["diagnosis"], "unclear")
        self.assertIsNone(self.engine().evidence("10.0.0.1"))

    def test_app_500_never_learned_without_sentinel(self):
        engine = self.engine()
        base = "http://127.0.0.1:9000"
        FakeTransport.script = [self.app500(f"/api/p{i}") for i in range(5)]
        with engine_session(self.config, self.lab):
            outcomes = [engine.fetch(base + f"/api/p{i}")["engine"]["outcome"] for i in range(5)]
            with self.assertRaises(HostUnavailable) as caught:
                engine.fetch(base + "/api/p5")
        self.assertEqual(outcomes, ["server_error"] * 5)
        self.assertEqual(caught.exception.args[0], "host_breaker_open")
        self.assertEqual(engine._hosts["127.0.0.1"].app_errors, set())

    def test_app_500_not_learned_when_sentinel_fails(self):
        engine = self.engine()
        base = "http://127.0.0.1:9000"
        FakeTransport.script = [self.app500(f"/api/p{i}") for i in range(5)] + [500]
        with engine_session(self.config, self.lab):
            engine.register_sentinel(base + "/", latency=0.01)
            for i in range(5):
                engine.fetch(base + f"/api/p{i}")
            with self.assertRaises(HostUnavailable):
                engine.fetch(base + "/api/p5")
        self.assertEqual(engine._hosts["127.0.0.1"].app_errors, set())

    def test_sentinel_sprt_blocks_host(self):
        engine = self.engine(params=EngineParams(sentinel_every=2))
        events = []
        engine._on_event = lambda name, payload: events.append(name)
        FakeTransport.script = [404, 404, 418, 404, 404, 418]  # sentinel expected 200 gets 418 twice
        with engine_session(self.config, self.lab):
            engine.register_sentinel("http://127.0.0.1:9000/")
            for _ in range(4):
                engine.fetch("http://127.0.0.1:9000/c")
            with self.assertRaises(HostUnavailable) as caught:
                engine.fetch("http://127.0.0.1:9000/c")
        self.assertEqual(caught.exception.args[0], "stopped_blocked")
        self.assertEqual(events.count("sentinel"), 2)
        self.assertIn("host_blocked", events)

    def test_network_outage_not_counted_against_host(self):
        probes = iter([False] * 9 + [True])
        canary = NetworkMonitor([lambda: next(probes)] * 3, sleep=lambda s: None)
        engine = self.engine(canary=canary)
        FakeTransport.script = [None, None, None, None, None]
        with engine_session(self.config, self.lab):
            outcomes = [engine.fetch("http://127.0.0.1:9000/n")["engine"]["outcome"] for _ in range(5)]
        self.assertEqual(outcomes[2], "network_outage")
        self.assertEqual(engine.snapshot()["127.0.0.1"]["breaker"], CLOSED)  # 2 + 2 failures, not 5 in a row
        self.assertEqual(canary.outages, 1)

    def test_aimd_spacing_uses_engine_clock(self):
        engine = self.engine()
        FakeTransport.script = [200] * 3
        with engine_session(self.config, self.lab):
            for _ in range(3):
                engine.fetch("http://127.0.0.1:9000/p")
        self.assertAlmostEqual(self.now[0], 0.2, places=6)  # 10 rps start -> 0.1 s slots


    # -- docs/pipeline_v2_p0_stop_policy.md ------------------------------------------------
    def test_runtime_policy_only_407_stops_v2(self):
        for status, headers in ((401, {}), (403, {}), (429, {}), (200, {"Retry-After": "5"}), (503, {"retry-after": "1"})):
            with self.subTest(status=status), engine_session(self.config, self.lab) as budget:
                budget.response(status, headers)
                self.assertIsNone(budget.stop_reason)
        with engine_session(self.config, self.lab) as budget:
            budget.response(407, {})
            self.assertEqual(budget.stop_reason, "http_407")
        for status, headers, reason in ((401, {}, "http_401"), (403, {}, "http_403"), (429, {}, "http_429"),
                                        (407, {}, "http_407"), (200, {"Retry-After": "5"}, "retry_after")):
            with self.subTest(legacy=status), runtime_session({}) as budget:
                budget.response(status, headers)
                self.assertEqual(budget.stop_reason, reason)

    def test_parse_retry_after(self):
        from datetime import datetime, timedelta, timezone
        from email.utils import format_datetime
        now = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)
        cases = [({"Retry-After": "5"}, 5.0), ({"retry-after": "0"}, 0.0), ({}, None), (None, None),
                 ({"Retry-After": "-1"}, None), ({"Retry-After": "1.5"}, None), ({"Retry-After": "soon"}, None),
                 ({"Retry-After": format_datetime(now + timedelta(seconds=30), usegmt=True)}, 30.0),
                 ({"Retry-After": format_datetime(now - timedelta(seconds=30), usegmt=True)}, 0.0)]
        for headers, expected in cases:
            with self.subTest(headers=headers):
                self.assertEqual(parse_retry_after(headers, now), expected)

    def fetch_all(self, engine, count, path="/c"):
        return [engine.fetch("http://127.0.0.1:9000" + path)["engine"] for _ in range(count)]

    def test_403_is_access_denied_and_never_trips_breaker(self):
        engine = self.engine()
        FakeTransport.script = [403] * 10 + [401] * 10
        with engine_session(self.config, self.lab):
            outcomes = {e["outcome"] for e in self.fetch_all(engine, 20)}
        self.assertEqual(outcomes, {"access_denied"})
        self.assertEqual(engine.snapshot()["127.0.0.1"]["breaker"], CLOSED)

    def test_429_cooldown_default_and_retry_after(self):
        engine = self.engine()
        FakeTransport.script = [429, 200, (429, {"Retry-After": "5"}), 200]
        with engine_session(self.config, self.lab):
            start = self.now[0]
            engine.fetch("http://127.0.0.1:9000/a")
            engine.fetch("http://127.0.0.1:9000/b")
            self.assertGreaterEqual(self.now[0] - start, 60.0)
            mark = self.now[0]
            engine.fetch("http://127.0.0.1:9000/c")
            engine.fetch("http://127.0.0.1:9000/d")
            self.assertGreaterEqual(self.now[0] - mark, 5.0)
            self.assertLess(self.now[0] - mark, 6.0)
        self.assertEqual(engine.snapshot()["127.0.0.1"]["cooldowns"], 2)
        self.assertLess(engine.snapshot()["127.0.0.1"]["rps"], 10)  # AIMD halved

    def test_cooldown_streak_resets_and_third_signal_stops_host(self):
        engine = self.engine()
        FakeTransport.script = [(429, {"Retry-After": "0"}), 200] * 3
        with engine_session(self.config, self.lab):
            self.fetch_all(engine, 6)
            self.assertEqual(engine.host_state("127.0.0.1"), "scanning")
        engine = self.engine()
        FakeTransport.sent = []
        FakeTransport.script = [(429, {"Retry-After": "0"})] * 3
        with engine_session(self.config, self.lab):
            self.fetch_all(engine, 3)
            with self.assertRaises(HostUnavailable):
                engine.fetch("http://127.0.0.1:9000/c")
        self.assertEqual(engine.snapshot()["127.0.0.1"]["stop_reason"], "cooldown_exhausted")
        self.assertEqual(len(FakeTransport.sent), 3)  # rate-limited requests are never resent

    def test_503_retry_after_cools_down_and_counts_as_failure(self):
        engine = self.engine()
        FakeTransport.script = [(503, {"Retry-After": "2"}), 503, 200]
        with engine_session(self.config, self.lab):
            first = engine.fetch("http://127.0.0.1:9000/a")["engine"]
            self.assertGreater(first["cooldown_seconds"], 1.9)
            second = engine.fetch("http://127.0.0.1:9000/a")["engine"]
            self.assertEqual(second["cooldown_seconds"], 0)  # 503 without Retry-After: no cooldown
            engine.fetch("http://127.0.0.1:9000/a")
        breaker = engine._hosts["127.0.0.1"].breaker
        self.assertEqual(list(breaker._window), [True, True, False])

    def test_overlong_retry_after_and_deadline_bound(self):
        engine = self.engine()
        FakeTransport.script = [(429, {"Retry-After": "601"})]
        with engine_session(self.config, self.lab):
            engine.fetch("http://127.0.0.1:9000/a")
        self.assertEqual(engine.snapshot()["127.0.0.1"]["stop_reason"], "retry_after_exceeds_max")
        engine = self.engine()
        FakeTransport.sent = []
        FakeTransport.script = [(429, {"Retry-After": "100"})]
        with engine_session(dict(self.config, pipeline_timeout_seconds=30), self.lab):
            engine.fetch("http://127.0.0.1:9000/a")
            with self.assertRaises(HostUnavailable) as caught:
                engine.fetch("http://127.0.0.1:9000/b")
        self.assertEqual(caught.exception.args[0], "host_cooldown_exceeds_deadline")
        self.assertEqual(len(FakeTransport.sent), 1)


class TargetUrlTests(NoSocketTestCase):
    def test_parse_target_url(self):
        t = parse_target_url("http://127.0.0.1:8080/app/index.html?x=1")
        self.assertEqual((t.origin, t.host, t.port, t.base_path, t.loopback),
                         ("http://127.0.0.1:8080", "127.0.0.1", 8080, "/app/", True))
        self.assertEqual(parse_target_url("http://[::1]:9/").origin, "http://[::1]:9")
        self.assertEqual(parse_target_url("https://WWW.Example.COM/").origin, "https://www.example.com")
        self.assertFalse(parse_target_url("https://www.example.com/").loopback)
        self.assertFalse(parse_target_url("http://127.0.0.2/").loopback)
        self.assertEqual(parse_target_url("https://www.example.com").base_path, "/")
        for bad in ("", "ftp://example.com/", "//example.com/", "http://u:p@127.0.0.1/", "http://127.0.0.1/#f",
                    "http://localhost/", "http://127.0.0.1:99999/", "example.com"):
            with self.subTest(bad=bad), self.assertRaises(InputValidationError):
                parse_target_url(bad)

    def test_candidate_urls_stay_under_base(self):
        t = parse_target_url("http://127.0.0.1:8080/app/")
        self.assertEqual(t.candidate_url("admin"), "http://127.0.0.1:8080/app/admin")
        self.assertEqual(t.candidate_url("/api/v1/users?id=1"), "http://127.0.0.1:8080/app/api/v1/users?id=1")
        for bad in ("../etc/passwd", "a/../../x", "./a", "http://evil.test/", "//evil.test/x", "a\\b", "a#f", "",
                    "a b", "a\tb"):
            with self.subTest(bad=bad), self.assertRaises(InputValidationError):
                t.candidate_url(bad)

    def test_read_paths(self):
        self.assertEqual(read_paths("a\n\n# c\n b \na\n/x\n"), ["a", "b", "/x"])

    def test_direct_mode_without_scope(self):
        calls = []
        resolver = lambda host, port: calls.append((host, port)) or ["2606:2800:220:1:248:1893:25c8:1946", "10.0.0.7"]
        direct = authorize_target(parse_target_url("https://www.example.com/"), resolver=resolver)
        self.assertEqual((direct.kind, direct.scope_hash, calls), ("direct", None, [("www.example.com", 443)]))
        self.assertEqual(direct.check("https://www.example.com/x", "GET"), ("www.example.com", "10.0.0.7", 443))
        for url, method, code in (("https://api.example.com/", "GET", "dispatch_host_denied"),
                                  ("https://www.example.com:8443/", "GET", "dispatch_port_denied"),
                                  ("https://www.example.com/", "POST", "dispatch_method_denied")):
            with self.subTest(url=url, method=method), self.assertRaises(DispatchNotAuthorized) as caught:
                direct.check(url, method)
            self.assertEqual(caught.exception.args[0], code)
        literal = authorize_target(parse_target_url("http://192.168.1.10:8080/"),
                                   resolver=lambda h, p: self.fail("IP literal must not resolve"))
        self.assertEqual(literal.check("http://192.168.1.10:8080/a", "HEAD")[1], "192.168.1.10")
        with patch.object(auth_mod, "PRODUCTION_GATE_ENABLED", False), self.assertRaises(ProductionGateClosed):
            authorize_target(parse_target_url("https://www.example.com/"),
                             resolver=lambda h, p: self.fail("DNS while gate closed"))

    def test_authorize_target_modes(self):
        lab = authorize_target(parse_target_url("http://127.0.0.1:8080/"))
        self.assertEqual(lab.kind, "lab")
        self.assertEqual(lab.check("http://127.0.0.1:8080/x", "GET")[2], 8080)
        with self.assertRaises(DispatchNotAuthorized):
            lab.check("http://127.0.0.1:8081/x", "GET")
        remote = parse_target_url("https://www.example.com/")
        scope = ScopeFile(scope_data())
        with self.assertRaises(InputValidationError):   # a scope is never silently ignored
            authorize_target(remote, scope=scope)
        with self.assertRaises(InputValidationError):
            authorize_target(remote, production=True)
        with self.assertRaises(InputValidationError):
            authorize_target(parse_target_url("https://legacy.example.com/"), production=True, scope=scope)
        with patch("socket.getaddrinfo", side_effect=AssertionError("DNS before gate")):
            with patch.object(auth_mod, "PRODUCTION_GATE_ENABLED", False), self.assertRaises(ProductionGateClosed):
                authorize_target(remote, production=True, scope=scope)
            granted = authorize_target(remote, production=True, scope=scope,
                                       resolver=lambda host, port: ["93.184.216.34"])
        self.assertEqual(granted.pins(), {"www.example.com": "93.184.216.34"})
        with self.assertRaises(InputValidationError):
            authorize_target(parse_target_url("http://127.0.0.1:8080/"), production=True, scope=scope)

if __name__ == "__main__":
    unittest.main()
