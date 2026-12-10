"""Pipeline-v2 discovery unit tests (F-3, F-4, F-5, F-6, T-6.2, F-11 journal,
F-13 metrics, advisor validation). No sockets: a FakeEngine answers from a
routing function; no LLM provider (the advisor gets a fake model).
"""
import json
import random
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.discovery import advisor as advisor_mod
from src.discovery.advisor import LLMAdvisor
from src.discovery.candidates import Candidate, generate, normalize_path, path_hash
from src.discovery.fragments import analyze_paths, render, segment_role, split_words, style_of, template
from src.discovery.grounding import GroundingResult
from src.discovery.journal import AuditJournal, verify_journal
from src.discovery.metrics import auc_norm, chao2, chapman, compute
from src.discovery.params import ParameterProber, mutations
from src.discovery.ranking import Ranker
from src.discovery.verifier import (Baseline, Signature, Verifier, hamming, normalize_body, prediction_factor,
                                    simhash64)


class FakeEngine:
    """fetch(url) -> fetch_result-like dict from route(path, query) -> (status, content_type, body)."""

    def __init__(self, route):
        self.route, self.sent = route, []

    def fetch(self, url, method="GET"):
        from urllib.parse import urlsplit
        parts = urlsplit(url)
        self.sent.append(parts.path + ("?" + parts.query if parts.query else ""))
        status, ctype, body = self.route(parts.path, parts.query)
        return {"attempted": True, "status_code": status, "headers": {"Content-Type": ctype}, "body": body,
                "content_length": len(body.encode()), "engine": {"outcome": "response"}}


SHELL = "<html><head><title>Shop</title></head><body>{}</body><footer>(c) shop</footer></html>"


def lab_route(path, query):
    if path in ("/api/v1/users", "/api/v1/users/export"):
        return 200, "application/json", json.dumps({"users": [1, 2], "path": path, "q": query})
    if path == "/admin":
        return 403, "text/html", SHELL.format("forbidden")
    if path.startswith("/api/"):
        return 404, "application/json", json.dumps({"error": "not found", "path": path})
    if path == "/flaky":
        return (200, "application/json", json.dumps({"n": random.random()}) * random.randint(1, 50))
    return 200, "text/html", SHELL.format(f"We could not find {path} here")


class FragmentTests(unittest.TestCase):
    def test_split_style_render(self):
        self.assertEqual(split_words("getUserById"), ["get", "user", "by", "id"])
        self.assertEqual(split_words("order_items"), ["order", "items"])
        self.assertEqual(split_words("HTMLParser"), ["html", "parser"])
        self.assertEqual(split_words("v2"), ["v2"])
        cases = {"order_items": "snake", "order-items": "kebab", "orderItems": "camel", "OrderItems": "pascal",
                 "orders": None, "ORDERS": None}
        for identifier, style in cases.items():
            with self.subTest(identifier=identifier):
                self.assertEqual(style_of(identifier), style)
        self.assertEqual([render(["order", "items"], s) for s in ("snake", "kebab", "camel", "pascal")],
                         ["order_items", "order-items", "orderItems", "OrderItems"])

    def test_template_and_roles(self):
        self.assertEqual(template("/product/123/"), "/product/{int}")
        self.assertEqual(template("/u/3f2504e0-4f89-11d3-9a0c-0305e82c3301"), "/u/{uuid}")
        self.assertEqual(segment_role("api", 0, True), "prefix")
        self.assertEqual(segment_role("v1", 1, True), "version")
        self.assertEqual(segment_role("users", 2, False), "resource")
        self.assertEqual(segment_role("export", 3, False), "action")
        self.assertEqual(segment_role("42", 3, False), "id_slot")

    def test_model_axes_and_convention_clusters(self):
        paths = ["/api/v1/users", "/api/v1/users/export", "/api/v1/orders/42", "/about"]
        paths += [f"/admin/user_item_{i}" for i in range(35)] + ["/admin/orderItems"]
        model = analyze_paths(paths)
        self.assertEqual(model.prefix_chains["/api/v1"], 3)
        self.assertIn("users", model.resources)
        self.assertEqual(model.actions["export"], 1)
        self.assertEqual(model.resource_actions["users"]["export"], 1)
        admin = model.conventions["/admin"]
        self.assertGreater(admin["shares"]["snake"], 0.9)
        self.assertFalse(admin["low_confidence"])
        self.assertTrue(model.conventions["/"]["low_confidence"])  # small clusters merged into root
        self.assertIs(model.style_for("/api/v1"), model.conventions["*"])  # thin cluster -> global shares


class CandidateTests(unittest.TestCase):
    def test_normalize_path(self):
        self.assertEqual(normalize_path("api//v1/users/"), "/api/v1/users")
        for bad in ("/a/../b", "/a b", "/a<b", "/" + "x" * 300, None):
            with self.subTest(bad=bad):
                self.assertIsNone(normalize_path(bad))

    def test_combinations_feedback_and_tried(self):
        model = analyze_paths(["/api/v1/users", "/api/v1/orders", "/api/v1/users/export"])
        observed = ["/api/v1/users", "/api/v1/orders"]
        cands, dup = generate(model, observed_paths=observed, tried=set(), include_generic=False)
        paths = {c.path: c for c in cands}
        self.assertIn("/api/v1/orders/export", paths)   # resource x observed action
        self.assertIn("/api/v2/users", paths)           # neighbour version
        self.assertEqual(paths["/api/v1/users"].origin, "grounding")
        self.assertEqual(dup, 0.0)
        tried = {path_hash(p) for p in paths}
        again, dup2 = generate(model, observed_paths=observed, tried=tried, include_generic=False)
        self.assertEqual(again, [])
        self.assertEqual(dup2, 1.0)

    def test_sources_union_for_capture_recapture(self):
        model = analyze_paths(["/admin"])
        cands, _ = generate(model, observed_paths=[], tried=set(), include_generic=True)
        admin = next(c for c in cands if c.path == "/admin")
        self.assertIn("seclists", admin.sources)
        self.assertIn("combiner", admin.sources)

    def test_style_mutation_follows_cluster(self):
        model = analyze_paths([f"/x/order_item_{i}" for i in range(30)])
        cands, _ = generate(model, observed_paths=[], tried=set(), include_generic=False,
                            advisor_axes={"resources": ["user profile"]})
        paths = {c.path for c in cands}
        self.assertIn("/user_profile", paths)
        self.assertNotIn("/userProfile", paths)


class RankingTests(unittest.TestCase):
    def test_grounded_beats_generic_and_thompson_explores(self):
        ranker = Ranker({"api", "v1", "users"})
        grounded = Candidate("/api/v1/users", "grounding", "users", ("api", "v1", "users"))
        generic = Candidate("/zzz", "seclists", "_generic", ("zzz",))
        self.assertGreater(ranker.score(grounded), ranker.score(generic))
        many = [Candidate(f"/g{i}", "combiner", f"group{i % 4}", (f"g{i}",)) for i in range(40)]
        batch = ranker.select(many, 10, rho=0.2, rng=random.Random(1))
        self.assertEqual(len(batch), 10)
        self.assertEqual(len({c.path for c in batch}), 10)

    def test_confirmed_tech_fingerprint_lifts_framework_paths_over_generic(self):
        ranker = Ranker(set())   # không gì grounded: generic chỉ hơn nhờ tần suất token
        generic = Candidate("/admin", "seclists", "_generic", ("admin",))
        tech = Candidate("/customer/account/login", "tech_list", "_tech",
                         ("customer", "account", "login"))
        self.assertGreater(ranker.score(tech), ranker.score(generic),
                           "path khung (fingerprint đã xác nhận) phải vượt generic tần-suất-cao")
        # boost CHỈ do origin=tech_list: cùng path nhưng origin seclists thì không được nâng
        as_generic = Candidate("/customer/account/login", "seclists", "_generic",
                               ("customer", "account", "login"))
        self.assertGreater(ranker.score(tech), ranker.score(as_generic),
                           "chỉ origin=tech_list mới được evidence 0.5")

    def test_sensitive_files_are_generated_and_lifted_over_generic(self):
        model = analyze_paths([])
        candidates, _ = generate(model, observed_paths=[], tried=set())
        by_path = {c.path: c for c in candidates}
        # path CHỈ có trong sensitive_files: origin "sensitive" (được nâng điểm)
        for path in ("/.env.production", "/.git/index", "/backup.sql.gz", "/.ssh/id_rsa"):
            self.assertIn(path, by_path)
            self.assertEqual(by_path[path].origin, "sensitive")
        # path nằm trong CẢ generic_paths lẫn sensitive_files giữ origin "seclists" (ưu tiên hơn),
        # nên vẫn vào _baseline; cả hai nguồn đều được ghi nhận (capture-recapture)
        self.assertEqual(by_path["/.env"].origin, "seclists")
        self.assertEqual(by_path["/.env"].sources, {"sensitive", "seclists"})
        self.assertFalse(any(c.origin == "sensitive" for c in
                             generate(model, observed_paths=[], tried=set(), include_generic=False)[0]))
        ranker = Ranker(set())
        sensitive = Candidate("/backup.sql.gz", "sensitive", "_sensitive", tuple(split_words("backup.sql.gz")))
        generic = Candidate("/admin", "seclists", "_generic", ("admin",))
        self.assertGreater(ranker.score(sensitive), ranker.score(generic))

    def test_beta_prior_update(self):
        ranker = Ranker(set())
        c = Candidate("/export", "combiner", "export", ("export",))
        self.assertAlmostEqual(ranker.k("export"), 0.1)
        for _ in range(10):
            ranker.update(c, True)
        self.assertAlmostEqual(ranker.k("export"), 11 / 20)


class VerifierTests(unittest.TestCase):
    def test_simhash_normalization_and_prediction_factor(self):
        self.assertEqual(hamming(simhash64("a b c d e"), simhash64("a b c d e")), 0)
        self.assertGreater(hamming(simhash64("completely different words here"), simhash64("a b c d e")), 3)
        body = normalize_body("not found: /foo/bar.php at 2026-11-26T10:00:00Z", "http://h/foo/bar.php")
        self.assertNotIn("bar.php", body)
        self.assertNotIn("2026", body)
        self.assertAlmostEqual(prediction_factor(8), 2.508, places=3)

    def test_soft404_echo_404_api_auth_and_real(self):
        engine = FakeEngine(lab_route)
        verifier = Verifier(engine, "http://lab")
        verdicts = {}
        for path in ("/backup", "/api/v1/nothing", "/api/v1/users/export", "/admin", "/api/v1/users"):
            result = engine.fetch("http://lab" + path)
            verdicts[path] = verifier.verify("http://lab" + path, result)["verdict"]
        self.assertEqual(verdicts["/backup"], "not_found")            # soft-404 200 echoing the path
        self.assertEqual(verdicts["/api/v1/nothing"], "not_found")    # 404 never a TP, even vs a 200 root
        self.assertEqual(verdicts["/api/v1/users/export"], "verified")
        self.assertEqual(verdicts["/api/v1/users"], "verified")
        self.assertEqual(verdicts["/admin"], "auth_required")

    def test_unstable_response_is_not_verified(self):
        random.seed(3)
        engine = FakeEngine(lab_route)
        verifier = Verifier(engine, "http://lab")
        verdict = verifier.verify("http://lab/flaky", engine.fetch("http://lab/flaky"))
        self.assertIn(verdict["verdict"], ("unstable", "verified"))
        self.assertIs(verdict["signals"]["S4"] is False, verdict["verdict"] == "unstable")

    def test_sequential_calibration_inherits_identical_subtree(self):
        engine = FakeEngine(lab_route)
        verifier = Verifier(engine, "http://lab")
        verifier.baseline_for("/x")                       # root: 8 controls
        self.assertEqual(verifier.control_requests, 8)
        sub = verifier.baseline_for("/docs/x", own=True)  # same fallback: 2 probes, then inherit
        self.assertEqual(verifier.control_requests, 10)
        self.assertEqual(sub.inherited_from[0], "/")
        api = verifier.baseline_for("/api/v1/x", own=True)  # different routing: full 8
        self.assertEqual(verifier.control_requests, 18)
        self.assertIsNone(api.inherited_from)

    def test_stable_feature_choice(self):
        same = [Signature(200, 100, simhash64("oops page not found {path}"), "text/html", "") for _ in range(8)]
        base = Baseline(("/", "", "GET"), same)
        real = Signature(200, 101, simhash64("about acme we sell things since forever"), "text/html", "")
        self.assertFalse(base.is_fallback(real))     # stable simhash decides, not the length floor
        self.assertTrue(base.is_fallback(same[0]))


class ParameterTests(unittest.TestCase):
    def test_probe_finds_real_parameter_and_skips_unsafe(self):
        def route(path, query):
            if path == "/api/items":
                page = "2" if "page=" in query else "1"
                return 200, "application/json", json.dumps({"page": page, "items": [page] * (5 if page == "2" else 1)})
            return 404, "text/plain", "no"
        engine = FakeEngine(route)
        prober = ParameterProber(engine, "http://lab", max_requests=100)
        found = prober.probe(["/api/items", "/logout"], {}, ["page", "token", "zzz"])
        self.assertEqual([(f["endpoint"], f["name"]) for f in found], [("/api/items", "page")])
        self.assertFalse(any("token=" in s or s.startswith("/logout") for s in engine.sent))
        self.assertLessEqual(prober.requests, 100)
        self.assertEqual(mutations("user_id"), ["user_id", "user-id", "userId", "UserId"])
        self.assertEqual(mutations("page"), ["page"])


class SlotClassifyTests(unittest.TestCase):
    def test_classifier_labels_values_and_falls_back_to_name(self):
        from src.discovery.classify import classify_value, safe_user_regex
        cases = {("admin@x.com", None): "email", ("123", None): "numeric_id",
                 ("00000000-0000-0000-0000-000000000000", None): "uuid", ("2024-01-01", None): "date",
                 ("my-post", None): "slug", ("a.pdf", None): "filename", ("https://x/y", None): "url",
                 ("deadbeefdeadbeef", None): "hash_token", ("", "user_email"): "email",
                 ("", "redirect_url"): "url", ("zzz", "color"): "unknown"}
        for (value, name), expected in cases.items():
            with self.subTest(value=value, name=name):
                self.assertEqual(classify_value(value, name)[0], expected)
        self.assertEqual(classify_value("x", "color"), ("unknown", 0.0))
        # regex do LLM trả về: hợp lệ qua, ReDoS/không-khớp bị chặn
        self.assertIsNotNone(safe_user_regex(r"[a-z]+\d+", ["ab12"]))
        self.assertIsNone(safe_user_regex(r"(a+)+"))
        self.assertIsNone(safe_user_regex(r"\d+", ["abc"]))
        self.assertIsNone(safe_user_regex("x" * 500))

    def test_extract_slots_from_grounding_and_fuzz_values(self):
        from src.discovery.grounding import GroundingResult
        from src.discovery.slots import extract_slots
        from src.discovery.lexicon import fuzz_values
        r = GroundingResult()
        r.observe("/users/123", "html", "u")
        r.observe("/orders/550e8400-e29b-41d4-a716-446655440000", "html", "u")
        r.add_parameter("email", "html_link", "/search", "me@x.com")
        r.add_parameter("color", "html_link", "/search", "navy")
        slots = {(s.position, s.endpoint, s.locator): s for s in extract_slots(r)}
        self.assertEqual(slots[("path", "/users/123", "1")].type, "numeric_id")
        self.assertEqual(slots[("path", "/orders/550e8400-e29b-41d4-a716-446655440000", "1")].type, "uuid")
        self.assertEqual(slots[("query", "/search", "email")].type, "email")
        self.assertEqual(slots[("query", "/search", "color")].type, "unknown")
        self.assertIn("1", fuzz_values("numeric_id"))
        self.assertTrue(all("@" in v for v in fuzz_values("email")))
        self.assertEqual(fuzz_values("../etc"), ())


class JsApiRerootTests(unittest.TestCase):
    """SPA để path API tương đối trong bundle (axios baseURL) -> grounding phải re-root chúng
    ở '/' và dưới mỗi service-base quan sát được, thay vì nối nhầm vào thư mục bundle tĩnh."""

    def _grounding(self):
        from types import SimpleNamespace
        from src.discovery.grounding import Grounding
        target = SimpleNamespace(url="http://lab.test/", origin="http://lab.test")
        return Grounding(engine=None, target=target)

    def test_regex_captures_relative_api_literals_with_placeholders_and_unversioned(self):
        from src.discovery.grounding import _JS_API_REL
        body = ('x="api/v2/user/dashboard";y=`api/v2/community/posts/recent`;a="api/v2/user/videos";'
                "z='api/v2/user/videos/<videoId>';w='/identity/api/v2/vehicle/vehicles';"
                'l="api/auth/login";s="api/shop/orders/{orderId}";n="apis/x";q="myapi/v1/x"')
        got = {m.group(1).split("?")[0].rstrip("/") for m in _JS_API_REL.finditer(body)}
        self.assertIn("api/v2/user/dashboard", got)
        self.assertIn("api/v2/community/posts/recent", got)
        self.assertIn("api/v2/user/videos", got)                  # dạng collection đứng riêng
        self.assertIn("api/v2/user/videos/<videoId>", got)        # placeholder giữ lại -> id-slot khi re-root
        self.assertIn("identity/api/v2/vehicle/vehicles", got)    # literal tuyệt đối cũng gom (bỏ '/')
        self.assertIn("api/auth/login", got)                      # API không version (workshop/auth)
        self.assertIn("api/shop/orders/{orderId}", got)
        self.assertNotIn("apis/x", got)
        self.assertFalse(any(g.startswith("myapi") for g in got))  # 'api' phải là segment trọn vẹn

    def test_js_service_base_constants_reroot_literals(self):
        """Mẫu crAPI: bundle khai báo base `og="identity/",lg="community/"` cạnh bảng route tương đối,
        không có path quan sát nào dạng /<base>/api/v -> base phải lấy từ chính bundle."""
        g = self._grounding()
        body = ('var u="images/";' + "x" * 3000 +   # "images/" xa literal API + là asset -> không nhận
                ',og="identity/",ig="workshop/",lg="community/",sg={LOGIN:"api/auth/login",'
                'DASH:"api/v2/user/dashboard",POST:"api/v2/community/posts/<postId>",'
                'SHOP:"api/shop/products",LOGO:"api/static/logo.png"}')
        g._javascript("http://lab.test/static/js/main.js", body)
        self.assertEqual(list(g._js_bases), ["identity", "workshop", "community"])
        g._expand_api_literals()
        obs = g.result.observations
        # literal có segment trùng tên base -> CHỈ base đó; placeholder -> "1" (id-slot)
        self.assertIn("/community/api/v2/community/posts/1", obs)
        self.assertNotIn("/identity/api/v2/community/posts/1", obs)
        # literal không chỉ ra service -> thử dưới mọi base (<= 4)
        for base in ("identity", "workshop", "community"):
            self.assertIn(f"/{base}/api/v2/user/dashboard", obs)
            self.assertIn(f"/{base}/api/auth/login", obs)
            self.assertIn(f"/{base}/api/shop/products", obs)
        rerooted = [p for p, row in obs.items() if "js_api" in row["sources"]]
        self.assertFalse(any(p.startswith("/images/") for p in rerooted))
        self.assertFalse(any(p.endswith(".png") for p in rerooted))   # asset không phải API
        self.assertNotIn("/api/v2/user/dashboard", obs)                # không đoán ở root

    def test_cross_assignment_capped_and_far_bases_ignored(self):
        from src.discovery.grounding import _MAX_CROSS_BASES
        g = self._grounding()
        names = ["svca", "svcb", "svcc", "svcd", "svce", "svcf"]
        body = ",".join(f'b{i}="{n}/"' for i, n in enumerate(names)) + ',r="api/v1/items"'
        g._javascript("http://lab.test/main.js", body + "y" * 5000 + 'far="faraway/"')
        self.assertNotIn("faraway", g._js_bases)
        g._expand_api_literals()
        placed = [p for p, row in g.result.observations.items()
                  if p.endswith("/api/v1/items") and "js_api" in row["sources"]]
        self.assertEqual(len(placed), _MAX_CROSS_BASES)

    def test_relative_api_literals_rerooted_under_evidenced_service_base(self):
        g = self._grounding()
        # BẰNG CHỨNG cấu trúc: đã quan sát /identity/api/v2/... (như extract_javascript giải được 1 service)
        g.result.observe("/identity/api/v2/user/videos", "javascript", "http://lab.test/")
        g.result.observe("/identity/health", "crawl", "http://lab.test/")
        g.result.observe("/community/about", "crawl", "http://lab.test/")      # không có /community/api/v -> không là base
        g.result.observe("/static/js/api/v2/user/dashboard", "javascript", "http://lab.test/")  # misjoin cũ, static bị loại
        g._api_literals = {"api/v2/user/dashboard", "api/v2/community/posts/recent",
                           "identity/api/v2/vehicle/vehicles"}
        g._expand_api_literals()
        obs = g.result.observations
        # re-root dưới base CÓ bằng chứng (identity)
        self.assertIn("/identity/api/v2/user/dashboard", obs)
        self.assertIn("/identity/api/v2/community/posts/recent", obs)
        self.assertIn("/identity/api/v2/vehicle/vehicles", obs)   # literal tuyệt đối -> chuẩn hoá về tail
        self.assertIn("js_api", obs["/identity/api/v2/user/dashboard"]["sources"])
        # KHÔNG re-root ở root, KHÔNG dùng base không có bằng chứng (community) hay thư mục tĩnh (static)
        self.assertNotIn("/api/v2/user/dashboard", obs)
        self.assertNotIn("/community/api/v2/user/dashboard", obs)
        self.assertNotIn("/static/api/v2/user/dashboard", obs)

    def test_static_json_keys_not_taken_as_parameters(self):
        g = self._grounding()
        g._fp = {}
        manifest = ('{"short_name":"React App","name":"Create React App Sample",'
                    '"icons":[{"src":"x","sizes":"64x64"}],"theme_color":"#000"}')
        g._json("http://lab.test/manifest.json", manifest)
        self.assertEqual(g.result.parameters, {})                       # manifest = cấu hình build, bỏ
        # JSON của một endpoint API thật thì key vẫn được nhặt làm ứng viên tham số
        g._json("http://lab.test/api/v2/user", '{"page":1,"limit":10}')
        self.assertIn("page", g.result.parameters)
        # JSON nằm dưới thư mục asset tĩnh cũng bỏ
        g._json("http://lab.test/static/config.json", '{"build":"abc"}')
        self.assertNotIn("build", g.result.parameters)

    def test_openresty_and_react_cra_fingerprints(self):
        from src.discovery.grounding import _fingerprints
        from src.tools.recon_observations import parse_dom
        fp = _fingerprints()
        self.assertEqual(fp["headers"]["Server"].get("openresty"), ["openresty"])
        html = ('<!doctype html><html><head><title>crAPI</title>'
                '<link rel="manifest" href="/manifest.json">'
                '<script defer src="/static/js/main.8c78208c.js"></script></head>'
                '<body><div id="root"></div></body></html>')
        hints = parse_dom(html, "http://lab.test/", fp)["cms_hints"]
        self.assertIn("react", hints)

    def test_noop_without_evidence_or_literals(self):
        # không có literal -> no-op
        g = self._grounding()
        g.result.observe("/identity/api/v2/user/videos", "javascript", "http://lab.test/")
        before = set(g.result.observations)
        g._expand_api_literals()
        self.assertEqual(set(g.result.observations), before)
        # có literal nhưng KHÔNG có bằng chứng /<base>/api/v -> no-op (không đụng site khác mẫu)
        g2 = self._grounding()
        g2.result.observe("/home", "crawl", "http://lab.test/")
        g2._api_literals = {"api/v2/user/dashboard"}
        g2._expand_api_literals()
        self.assertEqual(set(g2.result.observations), {"/home"})


class BranchPrefixTests(unittest.TestCase):
    """Nhánh fuzz không được bắt đầu ở thư mục tài nguyên tĩnh (/static, /images): fuzz dưới đó
    gần như luôn ngõ cụt. Fix này bổ sung cho asset-penalty vốn chỉ chặn ở tầng sinh ứng viên."""

    def test_prefixes_exclude_static_asset_clusters(self):
        from types import SimpleNamespace
        from src.sentinel.hostrun import HostRun
        model = analyze_paths(["/identity/api/v2/user/dashboard", "/identity/api/auth/login",
                               "/workshop/api/shop/orders", "/community/api/v2/community/posts",
                               "/static/js/main.js", "/static/css/app.css", "/images/logo.png"])
        prefixes = HostRun._prefixes(SimpleNamespace(model=model))
        self.assertNotIn("/static", prefixes)
        self.assertNotIn("/images", prefixes)
        self.assertTrue(any(p.startswith("/identity") for p in prefixes))
        self.assertTrue(any(p.startswith("/workshop") or p.startswith("/community") for p in prefixes))


class JournalAndMetricsTests(unittest.TestCase):
    def test_journal_chain_and_tamper_detection(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "j.jsonl"
        journal = AuditJournal(path)
        for i in range(3):
            journal.append("event", {"i": i, "authorization": "Bearer secret-should-redact"})
        journal.close()
        self.assertEqual(verify_journal(path), (True, 3, None))
        self.assertNotIn("secret-should-redact", path.read_text())
        lines = path.read_text().splitlines()
        path.write_text("\n".join([lines[0], lines[2], lines[1]]) + "\n")
        self.assertEqual(verify_journal(path)[2], "chain_broken")
        path.write_text("\n".join([lines[0], lines[1].replace('"i":1', '"i":9'), lines[2]]) + "\n")
        self.assertEqual(verify_journal(path)[2], "hash_mismatch")
        with self.assertRaises(FileExistsError):
            AuditJournal(path)

    def test_metric_formulas(self):
        self.assertEqual(chapman(10, 10, 5), 11 * 11 / 6 - 1)
        self.assertIsNone(chapman(0, 3, 0))
        self.assertEqual(chao2(15, 10, 5), 15 + 0.5 * 100 / 10)
        self.assertAlmostEqual(auc_norm([(0, 1)], 10), 1.0)
        self.assertAlmostEqual(auc_norm([(5, 1)], 10), 0.5)

    def test_compute_with_ground_truth(self):
        sent = [Candidate("/a", "grounding", "a", ("a",), sources={"grounding"}),
                Candidate("/b", "seclists", "_g", ("b",), sources={"seclists", "combiner"}),
                Candidate("/c", "combiner", "c", ("c",), sources={"combiner"})]
        findings = {"/a": {"verdict": "verified"}, "/b": {"verdict": "auth_required"}, "/c": {"verdict": "not_found"}}
        m = compute(sent, findings, total_requests=10, curve=[(1, 1), (2, 2)], grounded_words={"a"},
                    context_words={"a"}, ground_truth=["/a", "/z"], extra_discovered=["/home"])
        self.assertEqual(m["true_positive_claims"], 2)
        self.assertEqual(m["coverage"]["sources"], {"context": 2, "generic": 1, "overlap": 1})
        self.assertEqual(m["precision"], round(1 / 3, 4))
        self.assertEqual(m["recall"], 0.5)
        self.assertEqual(m["false_positives"], ["/b", "/home"])


class FakeLLM:
    def __init__(self, replies):
        self.replies = list(replies)

    def invoke(self, messages):
        from types import SimpleNamespace
        return SimpleNamespace(content=self.replies.pop(0))


class AdvisorTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(advisor_mod, "invoke_logged",
                               side_effect=lambda llm, messages, **kw: llm.invoke(messages))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.grounding = GroundingResult()
        self.grounding.title = "Acme Shop"
        self.grounding.observe("/api/v1/users", "javascript", "http://lab/app.js")
        self.model = analyze_paths(["/api/v1/users"])

    def test_axes_are_validated_and_capped(self):
        reply = json.dumps({"resources": ["invoices", "../etc", "a" * 80, "order items", "x/y"] + [f"r{i}" for i in range(40)],
                            "actions": "not-a-list", "unknown_axis": ["zzz"]})
        axes = LLMAdvisor(FakeLLM(["```json\n" + reply + "\n```"])).suggest_axes(self.grounding, self.model)
        self.assertIn("invoices", axes["resources"])
        self.assertTrue(all(len(i) <= 40 and ".." not in i and " " not in i for i in axes["resources"]))
        self.assertLessEqual(len(axes["resources"]), 30)
        self.assertNotIn("actions", axes)
        self.assertNotIn("unknown_axis", axes)

    def test_context_evidence_must_match_observations(self):
        advisor = LLMAdvisor(FakeLLM([json.dumps({"domain": "ecommerce", "confidence": 0.9,
                                                  "evidence": ["/api/v1/invented"]}),
                                      json.dumps({"domain": "ecommerce", "confidence": 0.9,
                                                  "evidence": ["/api/v1/users", "title: Acme Shop"]})]))
        weak = advisor.infer_context(self.grounding, self.model)
        self.assertEqual((weak["confidence"], weak["evidence"]), (0.3, []))
        strong = advisor.infer_context(self.grounding, self.model)
        self.assertEqual(strong["confidence"], 0.9)
        self.assertEqual(strong["evidence"], ["/api/v1/users", "title: Acme Shop"])

    def test_failures_fall_back_and_call_cap(self):
        advisor = LLMAdvisor(FakeLLM(["not json", "{}"]), max_calls=1)
        self.assertEqual(advisor.suggest_axes(self.grounding, self.model), {})
        self.assertEqual(advisor.suggest_axes(self.grounding, self.model), {})  # cap reached: no call
        self.assertEqual((advisor.calls, advisor.failures), (1, 1))


if __name__ == "__main__":
    unittest.main()
