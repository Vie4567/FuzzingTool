"""P0 pipeline-v2 real localhost chain: RequestEngine -> EngineTransport ->
ScopedReconTransport -> ThreadingHTTPServer on 127.0.0.1. No HTTP mocks, no
public Internet, no DNS (the pinning test fails if any non-loopback name is
resolved), no LLM. Counts come from the servers' own access logs.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import socket
import tempfile
from threading import Lock, Thread
import random
import time
import unittest
from unittest.mock import patch

from src.coordinator.runtime import PipelineStopped, runtime_session
from src.engine import pinned_transport
from src.engine.authorization import DispatchNotAuthorized, ExecutionAuthorization, engine_session
from src.engine.pinned_transport import EngineTransport
from src.engine.aimd import AIMDParams
from src.engine.probe import run_target_probe
from src.engine.request_engine import EngineParams, HostUnavailable, RequestEngine
from src.engine.target import authorize_target, parse_target_url, read_paths


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _serve(self):
        server = self.server
        path = self.path.split("?", 1)[0]
        fault = server.faults.get(path, 200)
        status, extra = fault if isinstance(fault, tuple) else (fault, {})
        with server.lock:
            server.rows.append({"monotonic": time.perf_counter(),  # QPC; monotonic ticks at 15.6 ms on Windows
                                "role": server.role, "path": path,
                                "method": self.command, "status": status, "host": self.headers.get("Host"),
                                "credential_identity": "unexpected" if self.headers.get("Authorization") else "anonymous"})
        body = b"" if self.command == "HEAD" else f"{server.role}:{path}".encode()
        self.send_response(status)
        if status in (301, 302):
            self.send_header("Location", server.redirect_to + "/landing")
        for name, value in extra.items():
            self.send_header(name, value)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_HEAD = do_OPTIONS = _serve


class _IPv6Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def start(role, address="127.0.0.1"):
    server = (_IPv6Server if ":" in address else ThreadingHTTPServer)((address, 0), Handler)
    server.daemon_threads = True
    server.role, server.rows, server.lock, server.faults, server.redirect_to = role, [], Lock(), {}, ""
    Thread(target=server.serve_forever, daemon=True).start()
    return server


class _LabBase(unittest.TestCase):
    """Shared loopback servers; holds no tests."""
    @classmethod
    def setUpClass(cls):
        cls.target, cls.unapproved, cls.second = start("target"), start("unapproved"), start("second", "::1")
        cls.base = f"http://127.0.0.1:{cls.target.server_port}"
        cls.other = f"http://127.0.0.1:{cls.unapproved.server_port}"
        cls.base2 = f"http://[::1]:{cls.second.server_port}"  # a different host (state is per host)
        cls.target.redirect_to = cls.other
        cls.target.faults = {"/fail": 500, "/limited": 429, "/redir": 302, "/sentinel-bad": 418,
                             "/forbidden": 403, "/auth": 401, "/proxy-auth": 407,
                             "/limited-1s": (429, {"Retry-After": "1"}),
                             "/limited-0s": (429, {"Retry-After": "0"}),
                             "/limited-long": (429, {"Retry-After": "900"})}

    @classmethod
    def tearDownClass(cls):
        for server in (cls.target, cls.unapproved, cls.second):
            server.shutdown()
            server.server_close()

    def setUp(self):
        for server in (self.target, self.unapproved, self.second):
            with server.lock:
                server.rows.clear()
        self.lab = ExecutionAuthorization.for_loopback_lab([self.target.server_port], rate_ceiling=50)
        self.config = {"http_rate_limit": 20, "http_max_requests": 50, "http_timeout_seconds": 5,
                       "pipeline_timeout_seconds": 60}

    def rows(self, server):
        with server.lock:
            return list(server.rows)


class EngineLoopbackTests(_LabBase):
    def test_dispatch_counts_and_pacing_match_server_log(self):
        # 0.4 s slots: loopback connect + server thread start jitter on Windows reaches
        # ~25 ms after the reservation, so keep the suite's 10% margin on a longer slot.
        engine = RequestEngine(EngineParams(aimd=AIMDParams(start_rps=2.5)), rng=random.Random(3))
        paths = ["/a", "/b", "/c", "/d", "/e", "/f"]
        with engine_session(self.config, self.lab) as budget:
            results = [engine.fetch(self.base + path) for path in paths]
            engine.fetch(self.base + "/a", method="HEAD")
            engine.fetch(self.base + "/a", method="OPTIONS")
            self.assertEqual(budget.requests, 8)
        rows = self.rows(self.target)
        self.assertEqual([r["path"] for r in rows[:6]], paths)
        self.assertEqual([r["method"] for r in rows[6:]], ["HEAD", "OPTIONS"])
        self.assertEqual(len(rows), 8)
        self.assertEqual({r["credential_identity"] for r in rows}, {"anonymous"})
        self.assertEqual(self.rows(self.unapproved), [])
        self.assertTrue(all(r["status_code"] == 200 and r["engine"]["outcome"] == "response" for r in results))
        gaps = [b["monotonic"] - a["monotonic"] for a, b in zip(rows, rows[1:])]
        self.assertGreaterEqual(min(gaps), 0.36)  # AIMD 2.5 rps (< runtime ceiling 20 rps)

    def test_unlisted_port_and_methods_never_reach_any_server(self):
        engine = RequestEngine()
        with engine_session(self.config, self.lab) as budget:
            for url, method in ((self.other + "/x", "GET"), (self.base + "/x", "POST"),
                                (self.base + "/x", "DELETE"),
                                (f"http://localhost:{self.target.server_port}/x", "GET")):
                with self.subTest(url=url, method=method), self.assertRaises(DispatchNotAuthorized):
                    engine.fetch(url, method=method)
            self.assertEqual(budget.requests, 0)
        self.assertEqual(self.rows(self.target) + self.rows(self.unapproved), [])

    def test_transport_assertion_without_authorization(self):
        transport = EngineTransport(self.base)
        outside = transport.fetch_result(self.base + "/no-runtime")
        with runtime_session(self.config) as budget:
            inside = transport.fetch_result(self.base + "/no-authorization")
            self.assertEqual(budget.requests, 0)
        for result in (outside, inside):
            self.assertFalse(result["attempted"])
            self.assertEqual(result["error"]["error_type"], "request_rejected")
            self.assertIn("dispatch_not_authorized", result["error"]["message"])
        self.assertEqual(self.rows(self.target), [])

    def test_redirect_is_never_followed(self):
        with engine_session(self.config, self.lab):
            result = RequestEngine().fetch(self.base + "/redir")
        self.assertEqual(result["status_code"], 302)
        self.assertEqual(len(self.rows(self.target)), 1)
        self.assertEqual(self.rows(self.unapproved), [])

    # -- docs/pipeline_v2_p0_stop_policy.md -------------------------------------------------
    def test_401_and_403_are_observations_not_stops(self):
        engine = RequestEngine(rng=random.Random(1))
        with engine_session(self.config, self.lab) as budget:
            outcomes = [engine.fetch(self.base + p)["engine"]["outcome"]
                        for p in ("/forbidden", "/auth", "/forbidden", "/a")]
            self.assertIsNone(budget.stop_reason)
            self.assertEqual(budget.requests, 4)
        self.assertEqual(outcomes, ["access_denied", "access_denied", "access_denied", "response"])
        self.assertEqual(engine.snapshot()["127.0.0.1"]["breaker"], "closed")
        self.assertEqual([r["path"] for r in self.rows(self.target)], ["/forbidden", "/auth", "/forbidden", "/a"])

    def test_legacy_runtime_still_stops_on_403(self):
        """Same transport without the v2 policy: the old global stop is unchanged."""
        with runtime_session(self.config) as budget:
            budget.execution_authorization = self.lab   # authorization only, no response_policy
            result = RequestEngine().fetch(self.base + "/forbidden")
            self.assertEqual((budget.stop_reason, result["stop_reason"]), ("http_403", "http_403"))

    def test_429_retry_after_delays_only_that_host(self):
        lab = ExecutionAuthorization.for_loopback_lab([self.target.server_port, self.second.server_port])
        engine = RequestEngine(rng=random.Random(2))
        with engine_session(self.config, lab) as budget:
            first = engine.fetch(self.base + "/limited-1s")
            self.assertEqual(first["engine"]["outcome"], "rate_limited")
            self.assertGreater(first["engine"]["cooldown_seconds"], 0.9)
            engine.fetch(self.base2 + "/other-host")   # different host: no cooldown
            engine.fetch(self.base + "/after")         # same host: waits out Retry-After
            self.assertIsNone(budget.stop_reason)
        a, b = self.rows(self.target), self.rows(self.second)
        self.assertEqual([r["path"] for r in a], ["/limited-1s", "/after"])
        self.assertLess(b[0]["monotonic"] - a[0]["monotonic"], 0.5)
        self.assertGreaterEqual(a[1]["monotonic"] - a[0]["monotonic"], 0.95)  # 1 s, 5% margin
        self.assertEqual(engine.snapshot()["127.0.0.1"]["cooldowns"], 1)

    def test_third_consecutive_429_stops_host_without_resending(self):
        engine = RequestEngine(rng=random.Random(3))
        with engine_session(self.config, self.lab) as budget:
            for _ in range(3):
                engine.fetch(self.base + "/limited-0s")
            with self.assertRaises(HostUnavailable) as caught:
                engine.fetch(self.base + "/after")
            self.assertEqual(caught.exception.args[0], "stopped_blocked")
            self.assertIsNone(budget.stop_reason)       # the run itself goes on
            self.assertEqual(budget.requests, 3)
        self.assertEqual(engine.snapshot()["127.0.0.1"]["stop_reason"], "cooldown_exhausted")
        self.assertEqual([r["path"] for r in self.rows(self.target)], ["/limited-0s"] * 3)

    def test_overlong_retry_after_stops_host(self):
        engine = RequestEngine()
        with engine_session(self.config, self.lab):
            engine.fetch(self.base + "/limited-long")
            with self.assertRaises(HostUnavailable):
                engine.fetch(self.base + "/after")
        self.assertEqual(engine.snapshot()["127.0.0.1"]["stop_reason"], "retry_after_exceeds_max")
        self.assertEqual(len(self.rows(self.target)), 1)

    def test_407_still_stops_the_whole_run(self):
        engine = RequestEngine()
        with engine_session(self.config, self.lab) as budget:
            result = engine.fetch(self.base + "/proxy-auth")
            self.assertEqual(result["stop_reason"], "http_407")
            with self.assertRaises(PipelineStopped):
                engine.fetch(self.base + "/after-stop")
            self.assertEqual(budget.stop_reason, "http_407")
        self.assertEqual([r["path"] for r in self.rows(self.target)], ["/proxy-auth"])

    def test_sentinel_403_now_reaches_sprt(self):
        engine = RequestEngine(EngineParams(sentinel_every=1))
        with engine_session(self.config, self.lab) as budget:
            engine.register_sentinel(self.base + "/forbidden")   # expected 200, gets 403
            engine.fetch(self.base + "/one")
            engine.fetch(self.base + "/two")
            with self.assertRaises(HostUnavailable):
                engine.fetch(self.base + "/three")
            self.assertIsNone(budget.stop_reason)
        self.assertEqual(engine.snapshot()["127.0.0.1"]["stop_reason"], "sentinel_sprt_blocked")
        self.assertEqual([r["path"] for r in self.rows(self.target)], ["/one", "/forbidden", "/two", "/forbidden"])

    def test_breaker_opens_after_five_real_500s(self):
        engine = RequestEngine(rng=random.Random(5))
        with engine_session(self.config, self.lab) as budget:
            for _ in range(5):
                self.assertEqual(engine.fetch(self.base + "/fail")["engine"]["outcome"], "server_error")
            with self.assertRaises(HostUnavailable) as caught:
                engine.fetch(self.base + "/fail")
            self.assertEqual(caught.exception.args[0], "host_breaker_open")
            self.assertEqual(budget.requests, 5)
        self.assertEqual(len(self.rows(self.target)), 5)

    def test_sentinel_block_detection_over_http(self):
        engine = RequestEngine(EngineParams(sentinel_every=1))
        with engine_session(self.config, self.lab) as budget:
            engine.register_sentinel(self.base + "/sentinel-bad")
            engine.fetch(self.base + "/one")
            engine.fetch(self.base + "/two")
            with self.assertRaises(HostUnavailable) as caught:
                engine.fetch(self.base + "/three")
            self.assertEqual(caught.exception.args[0], "stopped_blocked")
            self.assertEqual(budget.requests, 4)  # sentinel probes are budgeted attempts
        self.assertEqual([r["path"] for r in self.rows(self.target)],
                         ["/one", "/sentinel-bad", "/two", "/sentinel-bad"])

    def test_pinned_hostname_connects_to_pinned_ip_without_dns(self):
        port = self.target.server_port
        resolved = []
        real_getaddrinfo = pinned_transport.socket.getaddrinfo

        def guarded(host, *args, **kwargs):
            resolved.append(host)
            if host != "127.0.0.1":
                raise AssertionError(f"unexpected DNS lookup for {host!r}")
            return real_getaddrinfo(host, *args, **kwargs)

        with patch.object(pinned_transport, "require_dispatch_authorization",
                          return_value=("lab.invalid", "127.0.0.1", port)), \
                patch("socket.getaddrinfo", side_effect=guarded), runtime_session(self.config) as budget:
            result = EngineTransport(f"http://lab.invalid:{port}").fetch_result(f"http://lab.invalid:{port}/pin")
            self.assertEqual(budget.requests, 1)
        self.assertEqual(result["status_code"], 200)
        self.assertEqual(set(resolved), {"127.0.0.1"})
        self.assertEqual(self.rows(self.target)[0]["host"], f"lab.invalid:{port}")



class TargetUrlRunnerTests(_LabBase):
    """One target URL in: src.engine.probe and scripts/run_engine_probe.py."""
    ROOT = Path(__file__).resolve().parents[1]

    def paths_file(self, *lines):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "paths.txt"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def cli(self, *args):
        env = dict(os.environ, PYTHON_DOTENV_DISABLED="1", PYTHONIOENCODING="utf-8",
                   LANGSMITH_TRACING="false", LANGCHAIN_TRACING_V2="false")
        return subprocess.run([sys.executable, "-B", str(self.ROOT / "scripts" / "run_engine_probe.py"), *args],
                              cwd=self.ROOT, env=env, capture_output=True, text=True, timeout=120)

    def test_probe_runs_target_then_relative_paths(self):
        target = parse_target_url(self.base + "/app/")
        paths = read_paths(self.paths_file("a", "/forbidden", "sub/x", "# comment", "", "a").read_text())
        summary = run_target_probe(target, authorize_target(target), paths, self.config)
        rows = [r["path"] for r in self.rows(self.target)]
        self.assertEqual(rows, ["/app/", "/app/a", "/app/forbidden", "/app/sub/x"])
        self.assertEqual((summary["planned_requests"], summary["http_dispatches"], summary["not_attempted"]), (4, 4, 0))
        self.assertEqual((summary["mode"], summary["verification_status"]), ("lab", "not_verified"))
        self.assertEqual([r["path"] for r in summary["results"]], ["<target>", "a", "/forbidden", "sub/x"])
        self.assertNotIn("headers", json.dumps(summary))
        self.assertEqual(self.rows(self.unapproved), [])

    def test_probe_reports_host_stop_and_unsent_candidates(self):
        target = parse_target_url(self.base + "/")
        paths = ["limited-0s?a=1", "limited-0s?a=2", "limited-0s?a=3", "after"]
        summary = run_target_probe(target, authorize_target(target), paths, self.config)
        self.assertEqual(summary["host_stop_reason"], "cooldown_exhausted")
        self.assertIsNone(summary["stop_reason"])
        self.assertEqual((summary["http_dispatches"], summary["not_attempted"]), (4, 1))
        self.assertEqual(len(self.rows(self.target)), 4)
        self.assertEqual(summary["outcome_counts"], {"rate_limited": 3, "response": 1})

    def test_probe_budget_stop(self):
        target = parse_target_url(self.base + "/")
        summary = run_target_probe(target, authorize_target(target), ["a", "b", "c"],
                                   dict(self.config, http_max_requests=2))
        self.assertEqual(summary["stop_reason"], "http_request_budget")
        self.assertEqual((summary["http_dispatches"], summary["not_attempted"]), (2, 2))
        self.assertEqual(len(self.rows(self.target)), 2)

    def test_cli_check_sends_nothing(self):
        done = self.cli("--target", self.base + "/app/", "--paths", str(self.paths_file("a", "b")), "--check")
        self.assertEqual(done.returncode, 0, done.stderr)
        report = json.loads(done.stdout)
        self.assertEqual((report["mode"], report["planned_requests"], report["requests_sent"]), ("lab", 3, 0))
        self.assertEqual(self.rows(self.target), [])

    def test_cli_lab_run_matches_server_log(self):
        done = self.cli("--target", self.base + "/app/", "--paths", str(self.paths_file("a", "forbidden")),
                        "--rate", "20")
        self.assertEqual(done.returncode, 0, done.stderr)
        report = json.loads(done.stdout)
        self.assertEqual(report["http_dispatches"], len(self.rows(self.target)))
        self.assertEqual([r["path"] for r in self.rows(self.target)], ["/app/", "/app/a", "/app/forbidden"])

    def test_cli_refuses_non_loopback_targets(self):
        scope = self.paths_file()  # placeholder dir; write a real scope next to it
        scope_path = scope.with_name("scope.json")
        scope_path.write_text(json.dumps({"version": 1, "authorization_ref": "ENG-TEST-1",
                                          "operator_attestation": {"operator": "lab", "statement": "test",
                                                                   "date": "2026-11-26"},
                                          "allow": ["www.example.com"]}), encoding="utf-8")
        # P9: a scope without a time_window is refused before any DNS query (offline test)
        gate = self.cli("--target", "https://www.example.com/", "--production", "--scope", str(scope_path))
        self.assertEqual(gate.returncode, 3, gate.stderr)
        self.assertIn("production_requires_time_window", gate.stderr)
        for args in (["--target", "https://www.example.com/", "--scope", str(scope_path)],
                     ["--target", "http://localhost:%d/" % self.target.server_port],
                     ["--target", "https://user:pw@127.0.0.1/"],
                     ["--target", self.base + "/", "--paths", str(self.paths_file("../etc/passwd"))],
                     ["--target", self.base + "/", "--rate", "51"]):
            with self.subTest(args=args):
                done = self.cli(*args, "--check")
                self.assertEqual(done.returncode, 2, done.stderr)
        self.assertEqual(self.rows(self.target), [])


if __name__ == "__main__":
    unittest.main()
