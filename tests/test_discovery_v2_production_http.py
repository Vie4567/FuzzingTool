"""P9 production path and concurrency on loopback labs only (docs/pipeline_v2_p9_production.md).

The production chain is exercised for real: scope file -> authorize_target(production)
-> one DNS resolution (test resolver: the lab hostname -> 127.0.0.1) -> pinned IP ->
HTTPS with SNI + certificate verified against the HOSTNAME (a test CA generated here)
-> discovery. Two test-only substitutions, nothing else: the resolver, and the
public-IP rule (127.0.0.1 is allowed for this lab only). During the run every DNS
lookup of a hostname is forbidden, which proves the session never re-resolves
(anti-rebinding). No public Internet, no LLM provider.
"""
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import discovery_lab as lab
from src.discovery.journal import read_journal
from src.discovery.pipeline import DiscoveryParams, run_discovery
from src.engine.aimd import AIMDParams
from src.engine.request_engine import EngineParams
from src.engine.scope_file import ScopeFile
from src.engine.target import authorize_target, parse_target_url

HOST = "app.fuzz-lab.test"
HIDDEN = {"/api/v1/users/export", "/api/v1/orders/export", "/api/v1/orders/history", "/api/v2/users"}
FAST = EngineParams(aimd=AIMDParams(start_rps=50))
ROOT = Path(__file__).resolve().parents[1]
_real_getaddrinfo = socket.getaddrinfo


def _key():
    return ec.generate_private_key(ec.SECP256R1())


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_pki(directory, server_names):
    """A throwaway CA and one leaf per name; returns (ca_path, {name: (cert, key)})."""
    now = datetime.now(timezone.utc)
    ca_key = _key()
    ca = (x509.CertificateBuilder().subject_name(_name("fuzz-lab test CA")).issuer_name(_name("fuzz-lab test CA"))
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .sign(ca_key, hashes.SHA256()))
    ca_path = directory / "ca.pem"
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    leaves = {}
    for name in server_names:
        key = _key()
        cert = (x509.CertificateBuilder().subject_name(_name(name)).issuer_name(ca.subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
                .sign(ca_key, hashes.SHA256()))
        cert_path, key_path = directory / f"{name}.pem", directory / f"{name}.key"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        leaves[name] = (cert_path, key_path)
    return ca_path, leaves


def _server_context(cert, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return context


def _no_hostname_dns(host, *args, **kwargs):
    ipaddress.ip_address(host)   # raises for a hostname: the session must use the pinned IP
    return _real_getaddrinfo(host, *args, **kwargs)


class _Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.config = {"http_max_requests": 3000, "http_rate_limit": 50, "http_timeout_seconds": 5,
                       "pipeline_timeout_seconds": 300}

    def start(self, **kwargs):
        server = lab.start_lab(**kwargs)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    @staticmethod
    def rows(server):
        with server.lock:
            return list(server.rows)


class ProductionPathTests(_Base):
    def setUp(self):
        super().setUp()
        self.ca, self.leaves = make_pki(self.tmp, [HOST, "other.test"])
        allow_lab_ip = patch("src.engine.scope_file.is_denied_ip", lambda ip, extra=(): ip != "127.0.0.1")
        allow_lab_ip.start()
        self.addCleanup(allow_lab_ip.stop)

    def scope(self, port, **extra):
        data = {"version": 1, "authorization_ref": "LAB-P9-001",
                "operator_attestation": {"operator": "lab", "statement": "loopback lab", "date": "2026-11-27"},
                "allow": [HOST], "ports": [port], "user_agent": "FuzzLab-Assessment/1",
                "time_window": {"start": "2020-01-01T00:00:00+00:00", "end": "2099-01-01T00:00:00+00:00"}}
        data.update(extra)
        return ScopeFile(data)

    def authorize(self, server):
        target = parse_target_url(server.origin + "/")
        resolved = []
        authorization = authorize_target(target, production=True, scope=self.scope(target.port),
                                         resolver=lambda h, p: resolved.append(h) or ["127.0.0.1"])
        self.assertEqual(resolved, [HOST])
        return target, authorization

    def test_https_production_run_pins_ip_and_verifies_hostname(self):
        server = self.start(ssl_context=_server_context(*self.leaves[HOST]), hostname=HOST)
        target, authorization = self.authorize(server)
        self.assertEqual(authorization.kind, "production")
        with patch("socket.getaddrinfo", _no_hostname_dns):
            report = run_discovery(target, authorization, self.config, output_dir=self.tmp / "p9",
                                   params=DiscoveryParams(batch_size=300), engine_params=FAST,
                                   ground_truth=sorted(lab.GROUND_TRUTH), tls_ca_file=str(self.ca))
        rows = self.rows(server)
        self.assertTrue(rows)
        self.assertEqual({r["host"] for r in rows}, {f"{HOST}:{target.port}"})   # Host header = hostname
        self.assertEqual({r["ua"] for r in rows}, {"FuzzLab-Assessment/1"})
        self.assertEqual(report["mode"], "production")
        self.assertEqual(report["http_dispatches"], len(rows))
        self.assertTrue(HIDDEN <= {f["path"] for f in report["endpoints"]["verified"]})
        self.assertEqual(report["metrics"]["precision"], 1.0, report["metrics"].get("false_positives"))
        start = read_journal(self.tmp / "p9" / "journal.jsonl")[0]["payload"]
        self.assertEqual(start["scope"]["authorization_ref"], "LAB-P9-001")
        self.assertEqual(start["grant"]["kind"], "production")

    def test_tls_failures_send_no_http(self):
        cases = {"untrusted_ca": (self.leaves[HOST], None), "wrong_hostname": (self.leaves["other.test"], self.ca)}
        for name, ((cert, key), ca) in cases.items():
            with self.subTest(name):
                server = self.start(ssl_context=_server_context(cert, key), hostname=HOST)
                target, authorization = self.authorize(server)
                report = run_discovery(target, authorization, dict(self.config, http_max_requests=40),
                                       output_dir=self.tmp / name, params=DiscoveryParams(batch_size=300),
                                       engine_params=FAST, tls_ca_file=str(ca) if ca else None)
                self.assertEqual(self.rows(server), [])          # no HTTP request reached the server
                self.assertEqual(report["endpoints"]["verified"], [])

    def test_scope_rejections_happen_before_dns(self):
        calls = []
        resolver = lambda h, p: calls.append(h) or ["127.0.0.1"]
        target = parse_target_url(f"https://{HOST}:8443/")
        from src.coordinator.validation import InputValidationError
        from src.engine.authorization import ProductionGateClosed
        for scope, error in ((self.scope(9443), InputValidationError),                      # port not listed
                             (self.scope(8443, allow=["other.test"]), InputValidationError),   # host not allowed
                             (self.scope(8443, time_window={"start": "2020-01-01T00:00:00+00:00",
                                                            "end": "2020-01-02T00:00:00+00:00"}),
                              ProductionGateClosed)):
            with self.subTest(error.__name__), self.assertRaises(error):
                authorize_target(target, production=True, scope=scope, resolver=resolver)
        self.assertEqual(calls, [])

    def test_cli_refuses_limits_above_scope_before_dns(self):
        scope_path = self.tmp / "scope.json"
        scope_path.write_text(json.dumps({
            "version": 1, "authorization_ref": "LAB-P9-002",
            "operator_attestation": {"operator": "lab", "statement": "t", "date": "2026-11-27"},
            "allow": ["app.example.com"], "rate_ceiling": 5, "budget": {"max_requests": 100},
            "time_window": {"start": "2020-01-01T00:00:00+00:00", "end": "2099-01-01T00:00:00+00:00"}}),
            encoding="utf-8")
        env = dict(os.environ, PYTHON_DOTENV_DISABLED="1", PYTHONIOENCODING="utf-8")
        base = [sys.executable, "-B", str(ROOT / "scripts" / "run_discovery_v2.py"), "--target",
                "https://app.example.com/", "--production", "--scope", str(scope_path), "--check"]
        for extra, needle in ((["--max-requests", "2000", "--rate", "5"], "scope budget"),
                              (["--max-requests", "100", "--rate", "10"], "rate_ceiling")):
            with self.subTest(needle):
                done = subprocess.run(base + extra, cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
                self.assertEqual(done.returncode, 2, done.stderr)
                self.assertIn(needle, done.stderr)


class ConcurrencyTests(_Base):
    def test_parallel_candidates_keep_pacing_and_accounting(self):
        server = self.start(delay=0.08)   # 80 ms simulated RTT: Little's law asks for ceil(50 * 0.08) = 4
        target = parse_target_url(server.origin + "/")
        report = run_discovery(target, authorize_target(target), dict(self.config, http_max_requests=1000),
                               output_dir=self.tmp / "c", params=DiscoveryParams(batch_size=300),
                               engine_params=FAST, ground_truth=sorted(lab.GROUND_TRUTH))
        rows = self.rows(server)
        self.assertGreater(server.max_in_flight, 1)
        self.assertLessEqual(server.max_in_flight, 32)
        self.assertGreater(report["concurrency_max"], 1)
        self.assertEqual(report["http_dispatches"], len(rows))
        self.assertLessEqual(len(rows), 1000)
        with server.lock:
            times = sorted(server.arrivals)
        # Server-side rate: no 1-second window holds more than the 50/s ceiling (+1 for the boundary).
        # Dispatch slots are exactly >= 20 ms apart; arrival gaps alone also carry TCP/accept jitter.
        import bisect
        busiest = max(bisect.bisect_left(times, start + 1.0) - i for i, start in enumerate(times))
        self.assertLessEqual(busiest, 51)
        self.assertEqual(report["metrics"]["precision"], 1.0, report["metrics"].get("false_positives"))
        self.assertTrue(HIDDEN <= {f["path"] for f in report["endpoints"]["verified"]})
        records = read_journal(self.tmp / "c" / "journal.jsonl")
        reserved = [r for r in records if r["kind"] == "reserved"]
        settled = {r["payload"]["id"] for r in records if r["kind"] in ("measured", "released")}
        self.assertEqual({r["payload"]["id"] for r in reserved}, settled)
        self.assertEqual(len({r["payload"]["id"] for r in reserved}), len(reserved))


if __name__ == "__main__":
    unittest.main()
