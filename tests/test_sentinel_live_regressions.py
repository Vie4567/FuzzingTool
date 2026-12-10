"""Hồi quy từ hai phiên thật ngày 29/11/2026 (bc464184, ec0ef2c0).

Thật: số đo (status, length, ms) trích từ debug.jsonl, đã bỏ tên đường dẫn;
engine, verifier, prober. Giả: transport (không mở socket). Không gọi LLM,
không gửi gì ra Internet.
"""
from contextlib import contextmanager
import json
from pathlib import Path
import random
import threading
from types import SimpleNamespace
import unittest

from src.discovery.params import ParameterProber
from src.discovery.verifier import Baseline, Signature, Verifier
from src.engine.authorization import ExecutionAuthorization, engine_session
from src.engine.request_engine import HostUnavailable, RequestEngine
from src.sentinel import hostrun
from src.sentinel.auth import AuthError, Profile
from src.sentinel.hostrun import Params, _Journaled, render_markdown
from src.sentinel.network import WafDetector

FIXTURE = Path(__file__).parent / "fixtures" / "sentinel_live_replay.json"
HOST = "http://127.0.0.1:9000"
CONFIG = {"http_rate_limit": 50, "http_max_requests": 1000}


def replay_rows(name):
    for i, (status, length, ms, kind, directory) in enumerate(json.loads(FIXTURE.read_text())[name]):
        leaf = {"c": f"__sentinel_missing_{i:032x}", "s": f"a{i}.js", "d": f"p{i}"}[kind]
        yield {"status_code": status, "content_length": length, "response_time": ms / 1000, "body": "",
               "url": f"https://h.example/d{directory}/{leaf}"}


def row(status, length, seconds, path):
    return {"status_code": status, "content_length": length, "response_time": seconds, "body": "",
            "url": "https://h.example" + path}


class TarpitTests(unittest.TestCase):
    def warmed(self):
        detector = WafDetector()
        for i in range(50):
            detector.observe(row(200, 1000 + 37 * i, 0.2, f"/p{i}"))
        return detector

    def test_replay_of_both_live_sessions_is_not_a_tarpit(self):
        for name in ("bc464184", "ec0ef2c0"):
            with self.subTest(session=name):
                detector = WafDetector()
                self.assertEqual({detector.observe(r) for r in replay_rows(name)}, {None})

    def test_static_assets_do_not_set_the_latency_baseline(self):
        detector = WafDetector()
        for i in range(50):
            detector.observe(row(200, 1000 + 37 * i, 0.2, f"/a{i}.js"))
        signals = {detector.observe(row(404 if i % 3 else 200, 900 + 53 * i, 3.0, f"/d{i % 4}/p{i}"))
                   for i in range(120)}
        self.assertNotIn("tarpit", signals)

    def test_own_controls_are_not_evidence_of_a_tarpit(self):
        detector = self.warmed()
        signals = {detector.observe(row(404, 64, 3.0, f"/d{i % 4}/__sentinel_missing_{i:032x}")) for i in range(80)}
        self.assertNotIn("tarpit", signals)

    def test_real_tarpit_is_still_detected(self):
        detector = self.warmed()
        self.assertIn("tarpit", [detector.observe(row(200, 64, 5.0, f"/q{i}")) for i in range(50)])

    def test_controls_still_count_for_a_403_burst(self):
        detector = WafDetector()
        for i in range(50):
            detector.observe(row(404, 100, 0.01, f"/p{i}"))
        signals = {detector.observe(row(403, 4000, 0.01, f"/d{i % 4}/__sentinel_missing_{i:032x}"))
                   for i in range(50)}
        self.assertIn("waf_403_burst", signals)


class Scripted:
    """Transport giả theo kịch bản; vẫn tiêu ngân sách runtime như transport thật."""

    def __init__(self, answer):
        self.answer, self.sent = answer, []

    def __call__(self, origin):
        return self

    def fetch_result(self, url, timeout=10, method="GET"):
        from src.coordinator.telemetry import record_http_attempt
        record_http_attempt(kind="target")
        self.sent.append(url)
        status, seconds = self.answer(url)
        return {"url": url, "method": method, "attempted": True, "status_code": status, "headers": {},
                "response_time": seconds, "body": "", "content_length": 64, "stop_reason": None,
                "error": None if status else {"error_type": "transport_error"}}


class EngineTests(unittest.TestCase):
    def engine(self, answer, **sentinel):
        self.now = [0.0]
        self.transport = Scripted(answer)

        def sleep(seconds):
            self.now[0] += seconds
        self.current, self.sentinel = RequestEngine(clock=lambda: self.now[0], sleep=sleep, rng=random.Random(1),
                                                    transport_factory=self.transport), sentinel
        return self.current

    @contextmanager
    def session(self):
        grant = ExecutionAuthorization.for_loopback_lab([9000], rate_ceiling=50)
        with engine_session(CONFIG, grant) as budget:
            self.current.register_sentinel(HOST + "/", 200, **self.sentinel)
            yield budget

    def test_5xx_on_unknown_paths_does_not_stop_a_host_whose_sentinel_is_healthy(self):
        engine = self.engine(lambda url: (200 if url == HOST + "/" else 500, 0.01))
        with self.session() as budget:
            try:
                for i in range(40):
                    engine.fetch(f"{HOST}/p{i}")
            except HostUnavailable as exc:
                self.fail(f"host đang khỏe bị dừng: {exc}")
            self.assertEqual(budget.requests, len(self.transport.sent))
        state = engine.snapshot()["127.0.0.1"]
        self.assertEqual((state["state"], state["breaker"], state["open_streak"]), ("scanning", "closed", 0))
        self.assertLessEqual(self.transport.sent.count(HOST + "/"), 8)

    def test_5xx_still_opens_the_breaker_when_the_sentinel_fails_too(self):
        engine = self.engine(lambda url: (500, 0.01))
        with self.session():
            for i in range(5):
                engine.fetch(f"{HOST}/p{i}")
            with self.assertRaises(HostUnavailable):
                engine.fetch(f"{HOST}/p5")

    def test_connection_errors_open_the_breaker_without_a_sentinel_request(self):
        engine = self.engine(lambda url: (200 if url == HOST + "/" else None, 0.01))
        with self.session():
            for i in range(5):
                engine.fetch(f"{HOST}/p{i}")
        self.assertEqual(engine.snapshot()["127.0.0.1"]["breaker"], "open")
        self.assertNotIn(HOST + "/", self.transport.sent)

    def test_sentinel_healthy_needs_status_and_normal_latency(self):
        for status, seconds, expected in ((200, 2.5, True), (200, 9.0, False), (403, 0.1, False),
                                          (None, 0.1, False)):
            with self.subTest(status=status, seconds=seconds):
                engine = self.engine(lambda url: (status, seconds), latency=2.0)
                with self.session():
                    self.assertIs(engine.sentinel_healthy("127.0.0.1", 9000), expected)

    def test_sentinel_healthy_fails_closed_without_a_latency_reference(self):
        engine = self.engine(lambda url: (200, 0.01))
        with self.session():
            self.assertIs(engine.sentinel_healthy("127.0.0.1", 9000), False)
        self.assertEqual(self.transport.sent, [])

    def journaled(self, engine, signal):
        log = SimpleNamespace(**{n: (lambda *a, **k: None) for n in ("debug", "info", "warning")})
        self.events = []
        run = SimpleNamespace(seq=0, epoch=1, _seq=threading.Lock(), log=log, spent=lambda: 0,
                              phase=SimpleNamespace(get=lambda: "candidate"),
                              target=SimpleNamespace(host="127.0.0.1", port=9000),
                              waf=SimpleNamespace(observe=lambda r: signal),
                              journal=SimpleNamespace(append=lambda k, p: self.events.append((k, p))),
                              _gate=lambda: None,
                              _incident=lambda k, p: self.events.append(("incident", dict(p, event=k))))
        return _Journaled(run, engine)

    def test_tarpit_is_dismissed_when_the_sentinel_is_healthy(self):
        engine = self.engine(lambda url: (200, 0.01), latency=2.0)
        with self.session():
            self.journaled(engine, "tarpit").fetch(HOST + "/p")
        self.assertEqual(engine.host_state("127.0.0.1"), "scanning")
        self.assertIn(("waf", {"signal": "tarpit", "dismissed": "sentinel_healthy"}), self.events)

    def test_tarpit_stops_when_the_sentinel_is_slow_too(self):
        engine = self.engine(lambda url: (200, 9.0), latency=2.0)
        with self.session():
            self.journaled(engine, "tarpit").fetch(HOST + "/p")
        self.assertEqual(engine.host_state("127.0.0.1"), "stopped_blocked")

    def test_403_block_signals_are_never_dismissed(self):
        for signal in ("waf_403_burst", "waf_challenge"):
            with self.subTest(signal=signal):
                engine = self.engine(lambda url: (200, 0.01))
                with self.session():
                    self.journaled(engine, signal).fetch(HOST + "/p")
                self.assertEqual(engine.host_state("127.0.0.1"), "stopped_blocked")
                incidents = [p for k, p in self.events if k == "incident"]
                self.assertEqual([(i["event"], i["signal"], i["path"]) for i in incidents],
                                 [("waf", signal, "/p")])


def page(status, body, ctype="text/html"):
    return {"status_code": status, "body": body, "content_length": len(body), "attempted": True,
            "headers": {"Content-Type": ctype}}


SHELL = "<html><body>" + "storefront shell " * 40 + "</body></html>"
BLOCK = "<html><body>This address is closed to visitors. Please contact the owner of this shop.</body></html>"


class Site:
    def __init__(self, answer):
        self.answer, self.sent = answer, []

    def fetch(self, url, method="GET"):
        self.sent.append(url)
        return dict(self.answer(url))


class BlockPageTests(unittest.TestCase):
    def verify(self, answer, path, warm=()):
        verifier = Verifier(Site(answer), "http://h")
        for item in warm:
            verifier.baseline_for(item, own=True)
        return verifier.verify("http://h" + path, answer("http://h" + path))["verdict"]

    def test_403_that_matches_a_403_control_elsewhere_is_blocked(self):
        def answer(url):
            return page(403, BLOCK) if "/.git/" in url or url.endswith("/.htaccess") else page(200, SHELL)
        self.assertEqual(self.verify(answer, "/.htaccess", warm=["/.git/x"]), "blocked")

    def test_403_with_a_waf_signature_is_blocked(self):
        def answer(url):
            if url.endswith("/.DS_Store"):
                return page(403, "<title>Attention Required! | Cloudflare</title>")
            return page(404, "nothing here")
        self.assertEqual(self.verify(answer, "/.DS_Store"), "blocked")

    def test_403_with_its_own_content_stays_auth_required(self):
        def answer(url):
            if url.endswith("/admin"):
                return page(403, "<h1>Admin console</h1> Sign in with a staff account to continue working.")
            return page(403, BLOCK) if "/.git/" in url else page(404, "nothing here")
        self.assertEqual(self.verify(answer, "/admin", warm=["/.git/x"]), "auth_required")

    def test_blocked_is_reported_apart_from_auth_required(self):
        report = {"target": "t", "mode": "lab", "stop_reason": None, "requests": 1, "turns": 0, "tech": [],
                  "context": {}, "llm": {"calls": 0, "failures": 0}, "verified": [], "auth_required": [],
                  "blocked": [{"path": "/.DS_Store", "status_code": 403, "branch": None}],
                  "auth_differential": [], "parameters": [], "branches": [], "lessons": [], "metrics": {}}
        self.assertIn("/.DS_Store", render_markdown(report).partition("## Trang chặn 403")[2])


class CrawlConfirmedTests(unittest.TestCase):
    def rows(self, samples, pages):
        verifier = Verifier(Site(lambda url: self.fail("must not send HTTP")), "http://h")
        if samples:
            verifier.baselines[("/", "", "GET")] = Baseline(("/", "", "GET"), [
                Signature.of(page(200, b), "http://h/x") for b in samples])
        signatures = {p: Signature.of(r, "http://h" + p) for p, r in pages.items()}
        function = getattr(hostrun, "crawl_confirmed", lambda *a: None)
        return function(verifier, sorted(pages), signatures)

    def test_crawled_page_unlike_controls_is_confirmed_without_http(self):
        pages = {"/product/a": page(200, "<h1>Linen shirt</h1> price size colour stock reviews and delivery"),
                 "/ghost": page(200, SHELL), "/gone": page(404, "other text entirely here now"),
                 "/app.js": page(200, "var a=1", "text/javascript")}
        self.assertEqual(self.rows([SHELL] * 8, pages), ["/product/a"])

    def test_no_controls_means_nothing_is_confirmed(self):
        self.assertEqual(self.rows([], {"/product/a": page(200, "x y z")}), [])


class ParameterCoverageTests(unittest.TestCase):
    def site(self):
        def answer(url):
            hit = "/e9" in url and "name7=" in url
            return page(200, "<h1>hit</h1> filtered listing with a very different body" * 3 if hit
                        else "plain page " * 30)
        return Site(answer)

    def test_budget_is_shared_so_the_last_endpoint_is_probed(self):
        site = self.site()
        prober = ParameterProber(site, "http://h", max_requests=200, max_endpoints=10)
        found = prober.probe([f"/e{i}" for i in range(10)], {}, [f"name{i}" for i in range(40)])
        self.assertEqual([(f["endpoint"], f["name"]) for f in found], [("/e9", "name7")])
        self.assertLessEqual(len(site.sent), 200)
        self.assertEqual(prober.coverage, {"endpoints_total": 10, "endpoints_probed": 10, "unsafe_path": 0,
                                           "unstable": 0, "over_limit": 0})

    def test_coverage_counts_what_was_not_probed(self):
        prober = ParameterProber(self.site(), "http://h", max_requests=200, max_endpoints=2)
        prober.probe(["/a", "/logout", "/b", "/c"], {}, ["q"])
        coverage = getattr(prober, "coverage", {})
        self.assertEqual((coverage.get("endpoints_probed"), coverage.get("unsafe_path"),
                          coverage.get("over_limit")), (2, 1, 1))

    def test_zero_means_every_endpoint(self):
        prober = ParameterProber(self.site(), "http://h", max_requests=500, max_endpoints=0)
        prober.probe([f"/x{i}" for i in range(25)], {}, ["q"])
        self.assertEqual(getattr(prober, "coverage", {}).get("endpoints_probed"), 25)

    def test_limits_are_validated(self):
        self.assertEqual(Params(param_endpoints=0).param_endpoints, 0)
        for bad in ({"param_endpoints": -1}, {"param_max_requests": -1}, {"param_max_requests": 100_001}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                Params(**bad)


class SpoofHeaderTests(unittest.TestCase):
    def test_auth_profile_cannot_set_a_client_ip_header(self):
        for name in ("X-Forwarded-For", "cf-connecting-ip", "Forwarded", "X-Real-IP"):
            with self.subTest(name=name), self.assertRaises(AuthError):
                Profile("p", {"type": "header", "name": name, "env": "K"}, "h", env={"K": "203.0.113.9"}).headers()
        self.assertEqual(Profile("p", {"type": "header", "name": "X-Api-Key", "env": "K"}, "h",
                                 env={"K": "v"}).headers(), {"X-Api-Key": "v"})


class RunnerTests(unittest.TestCase):
    def test_full_tool_pins_the_budgeted_engine(self):
        source = (Path(__file__).parents[1] / "run_full_tool.py").read_text(encoding="utf-8")
        self.assertRegex(source, r'"engine":\s*"python_http"')


if __name__ == "__main__":
    unittest.main()
