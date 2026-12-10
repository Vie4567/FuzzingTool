"""Sentinel phần mở rộng: auth, proxy router, WAF, nguồn grounding, graph, đánh giá,
recon, agent song song, MCP. Offline: chỉ lab trên 127.0.0.1, LLM giả."""
import asyncio
from collections import Counter
import json
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from discovery_lab import GROUND_TRUTH, LabHandler, start_lab
from src.discovery.candidates import generate
from src.discovery.fragments import analyze_paths
from src.discovery.grounding import GroundingResult
from src.discovery.lexicon import NON_FRAMEWORK_TECH, fingerprint_techs, tech_wordlist
from src.discovery.verifier import Verifier, is_canonical_redirect
from src.engine.target import parse_target_url
from src.sentinel import critic, evaluate, session, sources
from src.sentinel.auth import AuthError, Profile, load_profiles
from src.sentinel.debuglog import DebugLog, read_log
from src.sentinel.graph import FileGraph, extract, open_graph
from src.sentinel.hostrun import Params, plan_parameter_endpoints, render_markdown
from src.sentinel.mcp_server import build
from src.sentinel.network import ProxyRouter, WafDetector, parse_proxy
from src.sentinel.recon import permutations, probe_hosts
from src.sentinel.seclists import fetch

CONFIG = {"http_max_requests": 600, "http_rate_limit": 50, "http_timeout_seconds": 3,
          "pipeline_timeout_seconds": 120}
LAB_CREDENTIAL = "lab-test-credential-value"   # chỉ dùng trong biến môi trường của test này


def quiet(path=None):
    return DebugLog(path, console="off")


class SmartLLM:
    """LLM giả trả lời đúng schema cho mọi tool được chào."""

    def __init__(self):
        self.offered = Counter()
        self.lock = threading.Lock()

    def invoke(self, messages, *args, **kwargs):
        prompt = messages[-1][1]
        offered = json.loads(prompt.split("\n", 1)[0][len("TOOLS: "):])
        data = json.loads(prompt.split(">\n", 1)[1].rsplit("\n</data>", 1)[0]) \
            if prompt.rstrip().endswith("</data>") else {}
        name = next(iter(offered))
        with self.lock:
            self.offered.update(offered.keys())
        if name == "context.infer":
            reply = {"domain": "ecommerce", "confidence": 0.9, "evidence": ["/api/v1/users", "invented"],
                     "words": {"resources": ["invoices"]}}
        elif name == "plan.write":
            reply = {"branches": [{"prefix": "/api/v1", "budget": 250}, {"prefix": "/", "budget": 150}]}
        elif name == "wordlist.rank":
            reply = {"scores": {p: 9 for p in data.get("candidates", []) if "invoices" in p}}
        elif name == "fuzz.endpoints":
            reply = {"batch": 30, "words": {"actions": ["export"]}}
        elif name == "plan.revise":
            reply = {"decision": "close"}
        elif name == "lessons.write":
            reply = {"lessons": [
                {"kind": "success", "text": "api exposes users", "query": "fragment_hit_rate", "fragment": "users"},
                {"kind": "success", "text": "invented", "query": "fragment_hit_rate", "fragment": "nothinghere"}]}
        else:
            reply = {}
        return SimpleNamespace(content=json.dumps({"action": name, "args": reply, "why": "n=1",
                                                   "expected": {"new_tp": 1, "requests": 30}}))


class ProtectedLab(LabHandler):
    """Giống lab chuẩn, trừ /admin yêu cầu đúng Authorization header của test."""

    def _get(self):
        if self.path.split("?")[0] == "/admin" and self.headers.get("Authorization") == \
                f"Bearer {LAB_CREDENTIAL}":
            return self.json({"users": [], "audit": True})
        return super()._get()


class UnitTests(unittest.TestCase):
    def test_auth_profiles_keep_secrets_in_memory(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp, "auth.json")
            file.write_text(json.dumps({"profiles": {"u": {"type": "bearer", "env": "T"}},
                                        "hosts": {"a.example": ["u"]}}), encoding="utf-8")
            profile = load_profiles(file, "a.example", env={"T": LAB_CREDENTIAL})[0]
            self.assertEqual(profile.headers(), {"Authorization": f"Bearer {LAB_CREDENTIAL}"})
            self.assertNotIn(LAB_CREDENTIAL, repr(profile))
            self.assertEqual(load_profiles(file, "b.example", env={}), [])
            with self.assertRaises(AuthError):
                load_profiles(file, "a.example", env={})[0].headers()
            with self.assertRaises(AuthError):
                Profile("o", {"type": "oauth2", "token_url": "http://auth.example/t"}, "a", env={}).headers()
            Path(tmp, "x.har").write_text(json.dumps({"log": {"entries": [
                {"request": {"url": "https://other/", "headers": [{"name": "Cookie", "value": "no"}]}},
                {"request": {"url": "https://a.example/", "headers": [{"name": "cookie", "value": "s=1"}]}}]}}),
                encoding="utf-8")
            har = Profile("h", {"type": "har", "file": "x.har"}, "a.example", base=tmp)
            self.assertEqual(har.headers(), {"Cookie": "s=1"})

    def test_waf_detector_needs_a_floor_and_same_shape(self):
        def row(status, length=100, body="", path="/a/x"):
            return {"status_code": status, "content_length": length, "body": body, "response_time": 0.01,
                    "url": "https://h.example" + path}

        challenge = "Attention Required! | Cloudflare"
        detector = WafDetector()
        for _ in range(60):
            self.assertIsNone(detector.observe(row(404)))
        self.assertIsNone(detector.observe(row(403)))             # một 403 thật không phải bị chặn
        signals = {detector.observe(row(403, 4000, path=f"/d{i % 4}/x")) for i in range(30)}
        self.assertIn("waf_403_burst", signals)
        # luật chặn theo path (/.git/*) trên một thư mục: không phải chặn IP
        detector = WafDetector()
        signals = [detector.observe(row(403, body=challenge, path=f"/.git/c{i}")) for i in range(20)]
        self.assertEqual(set(signals), {None})
        detector = WafDetector()
        signals = [detector.observe(row(403, body=challenge, path=f"/d{i % 3}/x")) for i in range(5)]
        self.assertEqual(signals[-1], "waf_challenge")

    def test_tarpit_ignores_slow_but_healthy_varied_site(self):
        # Hồi quy cho coolmate (run 20261127T093246Z): site chậm thật (Next.js + Cloudflare),
        # baseline ghim trên homepage/asset đã cache rồi trang động chạy chậm hơn 3x -> tarpit nhầm.
        def row(status, length, rt, path):
            return {"status_code": status, "content_length": length, "body": "", "response_time": rt,
                    "url": "https://h.example" + path}

        detector = WafDetector()
        for i in range(50):                                   # baseline: nhanh, đã cache
            self.assertIsNone(detector.observe(row(200, 1000 + i * 37, 0.2, f"/p{i}")))
        slow = {detector.observe(row(200, 5000 + i * 53, 3.0, f"/q{i}")) for i in range(50)}
        self.assertEqual(slow, {None})                        # 200 + thân đa dạng = chậm, không phải bẫy
        # ngược lại: chậm VÀ vô ích (trang câu giờ đồng dạng / lỗi) mới là tarpit thật
        detector = WafDetector()
        for i in range(50):
            self.assertIsNone(detector.observe(row(200, 1000, 0.2, f"/p{i}")))
        self.assertIn("tarpit", [detector.observe(row(503, 64, 3.0, f"/q{i}")) for i in range(50)])

    def test_tech_wordlist_covers_every_framework_fingerprint(self):
        # Mọi tech mà fingerprints có thể phát ra (trừ server/CDN/WAF) phải nối được tới
        # một file wordlist. Trước đây join hụt lặng lẽ: next_js -> next_js.txt (không có).
        missing = sorted(t for t in fingerprint_techs() - NON_FRAMEWORK_TECH if not tech_wordlist([t]))
        self.assertEqual(missing, [], f"thiếu wordlist cho tech: {missing}")
        for tech in ("next_js", "nuxt_js", "node_express", "java_spring", "vue_js", "react", "php"):
            self.assertTrue(tech_wordlist([tech]), tech)          # stack JS/PHP từng nối hụt
        self.assertIn("_next/static/", "\n".join(tech_wordlist(["next_js"])))
        self.assertFalse(tech_wordlist(["cloudflare_waf"]))       # WAF: cố ý không có wordlist

    def test_generate_injects_tech_paths_for_detected_tech(self):
        model = analyze_paths([])
        detected, _ = generate(model, observed_paths=[], tried=set(), base_path="/", techs=["next_js"])
        tech_paths = [c.path for c in detected if c.origin == "tech_list"]
        self.assertTrue(any("_next" in p for p in tech_paths), tech_paths[:5])
        none, _ = generate(model, observed_paths=[], tried=set(), base_path="/", techs=[])
        self.assertEqual([c for c in none if c.origin == "tech_list"], [])

    def test_verifier_canonical_redirect_is_not_a_finding(self):
        # Hồi quy coolmate (run 20261128T045652Z): ~19/36 "verified" là 301 thêm dấu "/"
        # (/wp-content -> /wp-content/). Chuyển hướng canonical không phải endpoint phát hiện.
        self.assertTrue(is_canonical_redirect("/wp-content", "http://h/wp-content/"))
        self.assertTrue(is_canonical_redirect("/blog/x", "/blog/x/"))
        self.assertFalse(is_canonical_redirect("/old", "http://h/new-page"))
        self.assertFalse(is_canonical_redirect("/a", ""))

        def resp(status, location=None, body="body", ctype="text/html"):
            headers = {"Content-Type": ctype}
            if location:
                headers["Location"] = location
            return {"status_code": status, "body": body, "content_length": len(body),
                    "headers": headers, "attempted": True}

        class Replay:
            def __init__(self, control, answers):
                self.control, self.answers = control, list(answers)

            def fetch(self, url, method="GET"):
                if "__sentinel_missing_" in url:
                    return dict(self.control)
                return dict(self.answers.pop(0))

        control = resp(404, body="Not Found - the page does not exist on this site at all")
        # 301 canonical (chỉ thêm "/"): phân loại redirect, không tính là verified
        canonical = resp(301, location="http://h/wp-content/", body="")
        verdict = Verifier(Replay(control, [canonical]), "http://h").verify("http://h/wp-content", canonical)
        self.assertEqual(verdict["verdict"], "redirect")
        # 301 tới nơi khác hẳn: vẫn là một phát hiện thật
        other = resp(301, location="http://h/somewhere-else", body="")
        verdict = Verifier(Replay(control, [other]), "http://h").verify("http://h/old-path", other)
        self.assertEqual(verdict["verdict"], "verified")

    def test_verifier_ancestor_redirect_is_not_a_finding(self):
        # Hồi quy coolmate (run 095930Z): WordPress 301 một path thừa đuôi (/blog/bai/wp)
        # VỀ tổ tiên (/blog/bai/). Đó là điều hướng canonical, không phải tài nguyên mới.
        self.assertTrue(is_canonical_redirect("/blog/bai-viet/wp", "/blog/bai-viet/"))   # về cha
        self.assertTrue(is_canonical_redirect("/blog/x/y/z", "http://h/blog/x/"))        # về tổ tiên xa
        self.assertTrue(is_canonical_redirect("/blog/bai/wp", "/"))                      # về gốc
        self.assertFalse(is_canonical_redirect("/blog", "/blog/bai-viet"))              # xuống sâu hơn = thật
        self.assertFalse(is_canonical_redirect("/a", "/b/a"))                           # không phải tiền tố

        def resp(status, location=None, body="body"):
            headers = {"Content-Type": "text/html"}
            if location:
                headers["Location"] = location
            return {"status_code": status, "body": body, "content_length": len(body),
                    "headers": headers, "attempted": True}

        class Replay:
            def __init__(self, control, answers):
                self.control, self.answers = control, list(answers)

            def fetch(self, url, method="GET"):
                return dict(self.control) if "__sentinel_missing_" in url else dict(self.answers.pop(0))

        control = resp(404, body="Not Found - page does not exist on this site at all")
        ancestor = resp(301, location="http://h/blog/bai-viet/", body="")
        verdict = Verifier(Replay(control, [ancestor]), "http://h").verify("http://h/blog/bai-viet/wp", ancestor)
        self.assertEqual(verdict["verdict"], "redirect")

    def test_generate_drops_recursive_segment_repeats(self):
        # B-fix 2: tổ hợp lặp segment (/blog/feed/feed, /blog/blog) là ngõ cụt 301/đệ quy;
        # không sinh. Nhưng tổ hợp hợp lệ và path thật (qua grounding) vẫn giữ.
        from src.discovery.candidates import generate as gen
        model = analyze_paths(["/products/item", "/products/thing"])
        cands, _ = gen(model, observed_paths=["/products/item"], tried=set(),
                       include_generic=False, advisor_axes={"actions": ["item", "list"]})
        paths = {c.path for c in cands}
        self.assertIn("/products/item/list", paths)        # tổ hợp hợp lệ vẫn sinh
        self.assertNotIn("/products/item/item", paths)     # lặp segment -> bỏ
        real, _ = gen(analyze_paths(["/a/a/b"]), observed_paths=["/a/a/b"], tried=set(), include_generic=False)
        self.assertIn("/a/a/b", {c.path for c in real})    # path thật có lặp vẫn vào qua grounding

    def test_generate_skips_asset_segments_in_combinatorial_product(self):
        # Phạt tầng sinh: segment tài nguyên tĩnh (js/css/static…) KHÔNG được nhân trong tích
        # Cartesian (chain × resource × action). /js/export, /static/login là ngõ cụt đẻ từ việc
        # crawl bắt được URL asset. Path asset quan sát được vẫn vào qua grounding; tổ hợp trên
        # resource thật vẫn sinh bình thường.
        from src.discovery.candidates import generate as gen
        model = analyze_paths(["/js/main", "/js/vendor", "/orders/item", "/orders/thing"])
        cands, _ = gen(model, observed_paths=["/js/main", "/orders/item"], tried=set(),
                       include_generic=False, advisor_axes={"actions": ["list", "export"]})
        paths = {c.path for c in cands}
        combiner = {c.path for c in cands if c.origin in ("combiner", "llm_axis")}
        self.assertIn("/js/main", paths)                        # path asset thật -> grounding, giữ
        self.assertFalse(any("js" in p.split("/") for p in combiner),
                         sorted(p for p in combiner if "js" in p))   # không nhân segment asset
        self.assertIn("/orders/item/list", paths)               # tổ hợp trên resource thật vẫn sinh

    def test_critic_closes_decisively_dead_branch_in_one_turn(self):
        # Hồi quy all_branches_closed: trên site thật ngân sách chỉ đủ ~1 lượt/nhánh, nên một
        # nhánh gửi rất nhiều mà 0 reward phải đóng ngay, không chờ PATIENCE=2 lượt.
        fat = {"sent": 300, "hits": 0, "rewarded": 0, "unstable": 0, "expected_new_tp": None}
        found = critic.signals([fat], [], 0.0)
        self.assertEqual(found[0]["signal"], "zero_hits")
        self.assertEqual(critic.tier(found, 0, False)[0], "orange")      # dứt khoát -> đóng ngay lượt đầu
        self.assertEqual(critic.tier(found, 0, True)[0], "red")
        small = {"sent": 150, "hits": 0, "rewarded": 0, "unstable": 0, "expected_new_tp": None}
        self.assertEqual(critic.tier(critic.signals([small], [], 0.0), 0, False), ("yellow", 1))  # chưa dứt khoát

    def test_param_endpoint_plan_prioritizes_dynamic_with_observed_params(self):
        # B: endpoint động có query quan sát được phải lên đầu; asset tĩnh (js/css/ảnh/font)
        # bị loại để không chiếm trần top-N của prober.
        crawled = ["/products/5", "/static/app.js", "/static/style.css", "/collection/ao", "/logo.png"]
        verified = ["/_next/a.js", "/_next/b.js", "/feed"]          # verified-200, đa phần tĩnh
        endpoint_params = {"/products/5": {"variant_sku"}, "/search": {"q"}}
        plan = plan_parameter_endpoints(crawled, verified, endpoint_params)
        self.assertEqual(plan[:2], ["/products/5", "/search"])      # có param -> ưu tiên tuyệt đối
        self.assertIn("/collection/ao", plan)
        self.assertIn("/feed", plan)
        for static in ("/static/app.js", "/static/style.css", "/logo.png", "/_next/a.js", "/_next/b.js"):
            self.assertNotIn(static, plan)                          # tĩnh bị loại hẳn
        self.assertEqual(len(plan), len(set(plan)))                 # không trùng

    def test_param_plan_prefers_fetched_endpoints_over_link_only_tracking(self):
        # Hồi quy run 20261128T150954Z: link ngoài/tracking mang query (fbclid, /dp/<asin>,
        # trang ASP.NET) KHÔNG được chiếm trần top-N trước endpoint thật đã crawl. Endpoint đã
        # fetch + có param phải đứng trước mọi endpoint chỉ-quan-sát-làm-link.
        crawled = ["/product/ao-polo", "/collection/ao-nam"]        # thật, đã fetch
        endpoint_params = {"/product/ao-polo": {"color"},
                           "/collection/ao-nam": {"filter-checkbox-group", "gender_type"},
                           "/3226680515728614042": {"fbclid"},      # link tracking, chưa fetch
                           "/x-coolmate/dp/B0DP6D7PSF": {"psc", "ref_", "th"},  # Amazon, chưa fetch
                           "/(X(1)S(abc))/Home/WebDetails/5": {"AspxAutoDetectCookieSupport"}}
        plan = plan_parameter_endpoints(crawled, [], endpoint_params)
        self.assertEqual(set(plan[:2]), {"/product/ao-polo", "/collection/ao-nam"})   # đã fetch -> trước
        for junk in ("/3226680515728614042", "/x-coolmate/dp/B0DP6D7PSF", "/(X(1)S(abc))/Home/WebDetails/5"):
            self.assertGreater(plan.index(junk), 1)                 # link-only xuống sau endpoint thật

    def test_render_markdown_lists_crawled_dynamic_endpoints(self):
        # C: báo cáo phải nêu đường dẫn động crawl được (kèm tham số quan sát được) để còn dò.
        report = {"target": "http://127.0.0.1/", "mode": "direct", "stop_reason": "max_turns",
                  "requests": 10, "turns": 1, "llm": {"calls": 0, "failures": 0}, "tech": [], "context": {},
                  "verified": [], "auth_required": [], "auth_differential": [], "parameters": [],
                  "crawled_endpoints": [{"path": "/products/5", "params": ["color", "variant_sku"]},
                                        {"path": "/about", "params": []}],
                  "branches": [], "lessons": [], "metrics": {}}
        text = render_markdown(report)
        self.assertIn("/products/5", text)
        self.assertIn("variant_sku", text)
        self.assertIn("/about", text)

    def test_proxy_router_limits_and_health(self):
        self.assertEqual(parse_proxy("http://u:p@10.0.0.1:8080")[:2], ("10.0.0.1", 8080))
        with self.assertRaises(ValueError):
            parse_proxy("socks5://10.0.0.1:1")
        calls = []

        def connector(proxy, address, port, timeout):
            calls.append(proxy[1])
            if proxy[1] == 1:
                raise OSError("down")
            return SimpleNamespace(close=lambda: None)

        proxies = [("p", n, None) for n in (1, 2, 3, 4, 5)]
        router = ProxyRouter(proxies, log=quiet(), max_switches=3, connector=connector)
        router.pins["h"] = ("127.0.0.1", 80)
        self.assertIsNone(router.route("h"))
        self.assertFalse(router.switch("h", "retry_after_exceeds_max"))   # tôn trọng Retry-After dài
        self.assertEqual([router.switch("h", "cooldown_exhausted") for _ in range(4)], [True] * 3 + [False])
        self.assertEqual(calls, [1, 2, 3, 4])
        self.assertEqual(router.route("h")[1], 4)

    def test_grounding_sources_parse(self):
        target = parse_target_url("http://127.0.0.1:81/")
        result = GroundingResult()
        schema = {"data": {"__schema": {"types": [{"name": "Query", "fields": [
            {"name": "orders", "args": [{"name": "limit"}]}]}, {"name": "__Type", "fields": [{"name": "x"}]}]}}}
        self.assertTrue(sources.graphql_schema(result, "/graphql", json.dumps(schema)))
        self.assertEqual(set(result.parameters), {"orders", "limit"})
        with tempfile.TemporaryDirectory() as tmp:
            har = Path(tmp, "h.har")
            har.write_text(json.dumps({"log": {"entries": [
                {"request": {"url": "http://127.0.0.1:81/api/x?page=1", "method": "POST"},
                 "response": {"content": {"text": "{\"total\": 1}"}}},
                {"request": {"url": "http://evil.example/steal", "method": "GET"}, "response": {}}]}}),
                encoding="utf-8")
            self.assertEqual(sources.import_har(har, target, result), 1)
        self.assertIn("/api/x", result.observations)
        self.assertNotIn("/steal", result.observations)
        self.assertTrue({"page", "total"} <= set(result.parameters))

    def test_passive_feeds_observe_same_origin_and_propose_foreign(self):
        import contextlib
        target = parse_target_url("https://shop.example/")

        def opener_for(payload):
            @contextlib.contextmanager
            def opener(request, timeout=None):
                self.assertIn("shop.example", request.full_url)   # chỉ gửi tên host, không chạm target
                yield SimpleNamespace(read=lambda n=None: payload.encode("utf-8"))
            return opener

        # URLScan: path cùng origin -> quan sát + tham số; host khác -> đề xuất
        r = GroundingResult()
        urlscan = json.dumps({"results": [
            {"page": {"url": "https://shop.example/account/orders?ref=mail"}},
            {"task": {"url": "https://cdn.other.test/a.js"}}]})
        self.assertEqual(sources.urlscan_paths("shop.example", r, target, quiet(), opener=opener_for(urlscan)), 1)
        self.assertIn("/account/orders", r.observations)
        self.assertEqual(r.observations["/account/orders"]["sources"], {"urlscan"})
        self.assertIn("ref", r.parameters)
        self.assertIn("cdn.other.test", r.foreign_origins)
        # OTX
        otx = json.dumps({"url_list": [{"url": "https://shop.example/api/v1/cart"}]})
        self.assertEqual(sources.otx_paths("shop.example", r, target, quiet(), opener=opener_for(otx)), 1)
        self.assertIn("/api/v1/cart", r.observations)
        # CommonCrawl: NDJSON
        cc = '{"url": "https://shop.example/wishlist"}\n{"url": "https://shop.example/checkout"}\n'
        self.assertEqual(sources.commoncrawl_paths("shop.example", r, target, quiet(), opener=opener_for(cc)), 2)
        self.assertTrue({"/wishlist", "/checkout"} <= set(r.observations))
        # Lỗi mạng: best-effort, trả 0, không ném
        def boom(request, timeout=None):
            raise OSError("down")
        self.assertEqual(sources.otx_paths("shop.example", r, target, quiet(), opener=boom), 0)

    def test_calibration_prefers_simpler_within_one_deviation(self):
        order = ["a", "b"]
        self.assertEqual(evaluate.choose({"a": [0.50, 0.50], "b": [0.52, 0.40]}, order), "a")
        self.assertEqual(evaluate.choose({"a": [0.1, 0.1], "b": [0.6, 0.61]}, order), "b")
        outcome = evaluate.calibrate({"template_k": [5, 3]}, [{"url": "x"}, {"url": "y"}],
                                     lambda p, lab, d: p["template_k"] / 10, repeats=2)
        self.assertEqual(outcome["selected"], {"template_k": 5})
        self.assertEqual(len(outcome["leave_one_out"]), 2)

    def test_recon_permutation_and_probe_flags(self):
        names = ["api.example.com", "example.com"]
        out = permutations(names, "example.com")
        self.assertIn("api-dev.example.com", out)
        self.assertFalse(set(out) & set(names))
        hosts = [{"url": "https://10.example.com/", "host": "10.example.com", "addresses": ["10.0.0.1"],
                  "flags": ["non_public_ip"]}]
        self.assertEqual(len(probe_hosts(hosts, "example.com", log=quiet())), 1)   # không gửi tới IP nội bộ

    def test_seclists_runs_sparse_checkout(self):
        commands = []

        def runner(command, **kwargs):
            commands.append(command[1])
            return SimpleNamespace(returncode=0, stdout="abc 2026-01-01", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(fetch(Path(tmp, "s"), log=quiet(), runner=runner), "abc 2026-01-01")
        self.assertEqual(commands, ["clone", "sparse-checkout", "log"])

    def test_neo4j_requires_configuration(self):
        with self.assertRaises(ValueError):
            open_graph("neo4j", env={})


class LoopbackTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name)
        env = patch.dict("os.environ", {"LLM_RESPONSE_LOG_PATH": str(self.tmp / "llm.jsonl")})
        env.start()
        self.addCleanup(env.stop)

    def lab(self, handler=LabHandler, delay=0.0):
        server = start_lab(delay=delay)
        server.RequestHandlerClass = handler
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def scan(self, server, name="s", **kwargs):
        directory = self.tmp / name
        directory.mkdir(exist_ok=True)
        session.write_json(directory / "hosts.json",
                           [{"url": server.origin + "/", "host": "127.0.0.1", "approved": True}])
        kwargs.setdefault("config", CONFIG)
        result = session.scan(directory, log=quiet(directory / "debug.jsonl"),
                              lab=[f"127.0.0.1:{server.server_port}"], **kwargs)[0]
        self.assertEqual(result["status"], "done", list(read_log(directory / "debug.jsonl", level="error")))
        report = json.loads(next(directory.glob("hosts/*/report.json")).read_text(encoding="utf-8"))
        return directory, result, report

    def test_parallel_agents_llm_graph_and_lessons(self):
        server, llm = self.lab(), SmartLLM()
        graph = FileGraph(self.tmp / "graph.json")
        directory, result, report = self.scan(server, llm=llm, graph=graph, max_llm_calls=80,
                                              params=Params(agents=3, max_turns=12), ground_truth=GROUND_TRUTH)
        self.assertLessEqual(len(server.rows), CONFIG["http_max_requests"])
        self.assertTrue({"/api/v1/orders", "/api/v1/users", "/health"} <= set(result["verified"]))
        self.assertEqual(report["context"]["evidence"], ["/api/v1/users"])
        for tool in ("context.infer", "plan.write", "wordlist.rank", "fuzz.endpoints", "lessons.write"):
            self.assertTrue(llm.offered[tool], tool)
        # trục LLM ("invoices", không có trong grounding) thật sự được áp dụng vào candidate
        self.assertTrue(any("invoices" in row["path"] for row in server.rows))
        journal = next(directory.glob("hosts/*/journal.jsonl"))
        candidates = Counter(json.loads(line)["payload"]["path"] for line in journal.read_text().splitlines()
                             if '"kind":"reserved"' in line and '"kind":"candidate"' in line)
        self.assertEqual([p for p, n in candidates.items() if n > 1], [])
        texts = [x["text"] for x in report["lessons"]]
        self.assertIn("api exposes users", texts)      # lesson LLM được truy vấn chứng minh
        self.assertNotIn("invented", texts)            # lesson bịa (fragment không có hit) bị loại
        # lesson số (reflect.distill) cũng có mặt, nhưng không có fragment vô nghĩa
        self.assertFalse([x for x in report["lessons"] if (x.get("fragment") or "x").isdigit()])
        self.assertTrue(graph.prior(report["tech"], "ecommerce") or not report["tech"])
        self.assertTrue(graph.prior((), "ecommerce"))
        self.assertTrue(graph.cooccur("users"))
        self.assertTrue(graph.lessons((), "ecommerce"))
        self.assertTrue(graph.decision_history("/api/v1"))
        nodes, edges = extract(journal.parent, "again")
        self.assertTrue({"Decision", "Plan", "Branch", "Endpoint"} <= {n[0] for n in nodes})
        self.assertIn("PRODUCED", {e[0] for e in edges})
        self.assertEqual(evaluate.compare([directory])[0]["host"], "127.0.0.1")

    def test_auth_unlocks_endpoint_without_leaking_credential(self):
        server = self.lab(ProtectedLab)
        auth = self.tmp / "auth.json"
        auth.write_text(json.dumps({"profiles": {"admin": {"type": "bearer", "env": "LAB_T"}},
                                    "hosts": {"127.0.0.1": ["admin"]}}), encoding="utf-8")
        directory, _result, report = self.scan(server, auth_file=auth, env={"LAB_T": LAB_CREDENTIAL},
                                               params=Params(agents=1, max_turns=6))
        unlocked = [r for r in report["auth_differential"] if r["path"] == "/admin"]
        self.assertEqual((unlocked[0]["anonymous"], unlocked[0]["authenticated"]), (403, 200))
        self.assertTrue(any(r["auth"] for r in server.rows))
        for file in directory.rglob("*"):
            if file.is_file():
                self.assertNotIn(LAB_CREDENTIAL, file.read_text(encoding="utf-8", errors="replace"), file.name)

    def test_source_map_and_graphql_are_grounded(self):
        class Extra(LabHandler):
            def _get(self):
                if self.path == "/static/app.js.map":
                    return self.json({"sourcesContent": ["const r = '/api/v1/secretmap';"]})
                if self.path.startswith("/graphql"):
                    return self.json({"data": {"__schema": {"types": [{"name": "Query", "fields": [
                        {"name": "viewer", "args": []}]}]}}})
                return super()._get()

        directory, _result, _report = self.scan(self.lab(Extra), params=Params(agents=1, max_turns=2))
        checkpoint = sorted(directory.glob("hosts/*/checkpoints/*grounding.json"))[0]
        observed = json.loads(checkpoint.read_text())["observed"]
        self.assertIn("/api/v1/secretmap", observed)
        self.assertIn("/graphql", observed)

    def test_value_fuzz_substitutes_typed_values_into_path_id_slot(self):
        # P2.4: từ /users/1 quan sát được, value-fuzz thay id bằng bộ numeric_id (0,2,3...) và
        # tìm ra các object khác; chỉ GET, qua _send nên không vượt scope/budget.
        class Idor(LabHandler):
            def _get(self):
                path = urlsplit(self.path).path
                if path == "/":
                    return self.html('<h1>Home</h1><a href="/users/1">tôi</a>')
                if path.startswith("/users/") and path[len("/users/"):].isdigit():
                    uid = int(path[len("/users/"):])
                    if 0 <= uid <= 4:
                        return self.json({"id": uid, "name": "user%d" % uid, "email": "u%d@x.test" % uid})
                    return self.html("<h1>Oops</h1><p>no user %s</p>" % path)   # soft-404
                return super()._get()

        server = self.lab(Idor)
        directory, result, report = self.scan(server, params=Params(agents=1, max_turns=3, value_fuzz=True))
        sent = {r["path"] for r in server.rows}
        self.assertTrue({"/users/0", "/users/2"} <= sent, sent)      # đã thay giá trị vào id-slot
        self.assertTrue(all(p.startswith("/") for p in sent))        # mọi request trong lab, không rời scope
        # value-fuzz từ /users/1 (seed) tìm ra >=2 object khác qua bộ numeric_id
        verified = set(result["verified"])
        self.assertGreaterEqual(len(verified & {"/users/0", "/users/2", "/users/3", "/users/4"}), 2, verified)
        self.assertLessEqual(len(server.rows), CONFIG["http_max_requests"])

    def test_foreign_origins_become_host_proposals_without_being_scanned(self):
        # P0: host khác origin thấy trong link/script/CSP/JS phải thành đề xuất host (approved=false),
        # KHÔNG phát sinh request nào tới chúng. Vá chỗ hụt multi-origin (api.beta.cab.vn).
        class Foreign(LabHandler):
            def _send_html_with_csp(self, body):
                data = body.encode()
                with self.server.lock:
                    self.server.rows.append({"path": urlsplit(self.path).path, "status": 200,
                                             "host": self.headers.get("Host")})
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Security-Policy",
                                 "default-src 'self'; connect-src https://ws.foreign.test")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _get(self):
                path = urlsplit(self.path).path
                if path == "/":
                    return self._send_html_with_csp(
                        '<h1>Home</h1><a href="https://api.foreign.test/v1/users">api</a>'
                        '<script src="https://cdn.foreign.test/vendor.js"></script>'
                        '<script src="/local.js"></script><a href="/about">about</a>')
                if path == "/local.js":
                    return self._send(200, 'const u = "/api/v1/users";\nfetch("https://xhr.foreign.test/data");',
                                      "application/javascript")
                return super()._get()

        server = self.lab(Foreign)
        directory, _result, report = self.scan(server, params=Params(agents=1, max_turns=3))
        proposed = {h["host"]: h for h in report["host_proposals"]}
        self.assertEqual(set(proposed),
                         {"api.foreign.test", "cdn.foreign.test", "ws.foreign.test", "xhr.foreign.test"})
        self.assertEqual(proposed["api.foreign.test"]["sources"], ["html_link"])
        self.assertIn("html_script", proposed["cdn.foreign.test"]["sources"])
        self.assertIn("js_api_origin", proposed["xhr.foreign.test"]["sources"])
        self.assertEqual(proposed["ws.foreign.test"]["sources"], ["csp"])
        # không request nào rời khỏi host lab: không path nào của host lạ lọt vào server lab
        sent = {r["path"] for r in server.rows}
        self.assertFalse(sent & {"/v1/users", "/vendor.js", "/data"})
        self.assertIn("/local.js", sent)   # script CÙNG origin vẫn được tải
        # hosts.json được bổ sung host đề xuất với approved=false, không tự quét
        rows = json.loads((directory / "hosts.json").read_text(encoding="utf-8"))
        by_host = {r["host"]: r for r in rows}
        for host in ("api.foreign.test", "cdn.foreign.test", "ws.foreign.test", "xhr.foreign.test"):
            self.assertIn(host, by_host)
            self.assertFalse(by_host[host]["approved"])
            self.assertTrue(by_host[host]["proposed"])
        self.assertEqual(_result["status"], "done")

    def test_link_query_params_are_grounded_and_probed(self):
        # A+B+C đầu-cuối: một link động mang query (?variant_sku=) phải được thu làm tham số,
        # endpoint động đó phải được dò (không bị asset tĩnh chèn), và báo cáo phải nêu nó.
        class Shop(LabHandler):
            def _get(self):
                parts = urlsplit(self.path)
                if parts.path == "/":
                    return self.html('<a href="/products/5?variant_sku=navy">p5</a> '
                                     '<a href="/products">all</a>')
                if parts.path == "/products/5":
                    sku = parse_qs(parts.query).get("variant_sku", [""])[0]
                    # chỉ phản chiếu tham số đã biết -> control (tên lạ) ổn định, probe variant_sku thì khác
                    body = "<h1>P5</h1>" + (f"<p>sku:{sku}</p>" if sku else "<p>chọn mẫu</p>")
                    return self.html(body)
                return super()._get()

        server = self.lab(Shop)
        _directory, _result, report = self.scan(server, params=Params(agents=1, max_turns=8))
        probed = {(p["endpoint"], p["name"]) for p in report["parameters"]}
        self.assertIn(("/products/5", "variant_sku"), probed)          # A (thu) + B (dò) + xác minh
        dynamic = {e["path"]: e["params"] for e in report["crawled_endpoints"]}
        self.assertIn("/products/5", dynamic)                          # C: báo cáo nêu path động
        self.assertIn("variant_sku", dynamic["/products/5"])
        self.assertNotIn("/static/app.js", dynamic)                    # asset tĩnh không nằm trong danh sách
        self.assertFalse(any(r["path"] == "/static/app.js" and r["query"] for r in server.rows))  # không dò js

    def test_parameters_probed_before_the_fuzz_loop(self):
        # S5 sớm: param trên endpoint crawl được phải chạy TRƯỚC vòng fuzz, để không mất trắng
        # khi fuzz kích WAF làm host chết (run coolmate 20261128T134105Z). Bằng chứng: bản ghi
        # `parameter` trong journal đứng trước `decision_result` đầu tiên (lượt nhánh fuzz).
        class Shop(LabHandler):
            def _get(self):
                parts = urlsplit(self.path)
                if parts.path == "/":
                    return self.html('<a href="/items/7?q=navy">i7</a> <a href="/items">all</a>')
                if parts.path == "/items/7":
                    q = parse_qs(parts.query).get("q", [""])[0]
                    return self.html("<h1>I7</h1>" + (f"<p>q:{q}</p>" if q else "<p>chọn</p>"))
                return super()._get()

        directory, _result, report = self.scan(self.lab(Shop), params=Params(agents=1, max_turns=8))
        self.assertIn(("/items/7", "q"), {(p["endpoint"], p["name"]) for p in report["parameters"]})
        journal = next(directory.glob("hosts/*/journal.jsonl"))
        kinds = [json.loads(line)["kind"] for line in journal.read_text(encoding="utf-8").splitlines()]
        first_param = kinds.index("parameter")
        first_turn = kinds.index("decision_result") if "decision_result" in kinds else len(kinds)
        self.assertLess(first_param, first_turn)   # param hoàn tất trước lượt fuzz đầu tiên

    def test_planner_cannot_skip_the_parameter_stage(self):
        # Param là pha giá trị nhất; planner LLM KHÔNG được phép bỏ. Dù plan.write trả skip=["params"],
        # pha param vẫn chạy và báo cáo vẫn có tham số thật (run coolmate 20261129T002936Z bỏ "params"
        # rồi đốt budget vào path 0-hit). Không có fix, skip sẽ được tôn trọng và report["parameters"] rỗng.
        class SkipParamsLLM(SmartLLM):
            def invoke(self, messages, *a, **k):
                prompt = messages[-1][1]
                offered = json.loads(prompt.split("\n", 1)[0][len("TOOLS: "):])
                if next(iter(offered)) == "plan.write":
                    return SimpleNamespace(content=json.dumps({"action": "plan.write", "why": "bỏ params",
                        "expected": {"new_tp": 1, "requests": 30}, "args": {"skip": ["params"],
                        "branches": [{"prefix": "/items", "budget": 120}, {"prefix": "/", "budget": 80}]}}))
                return super().invoke(messages, *a, **k)

        class Shop(LabHandler):
            def _get(self):
                parts = urlsplit(self.path)
                if parts.path == "/":
                    return self.html('<a href="/items/7?q=navy">i7</a> <a href="/items">all</a>')
                if parts.path == "/items/7":
                    q = parse_qs(parts.query).get("q", [""])[0]
                    return self.html("<h1>I7</h1>" + (f"<p>q:{q}</p>" if q else "<p>chọn</p>"))
                return super()._get()

        directory, _result, report = self.scan(self.lab(Shop), llm=SkipParamsLLM(),
                                               graph=FileGraph(self.tmp / "g2.json"), max_llm_calls=40,
                                               params=Params(agents=1, max_turns=8))
        self.assertEqual(report["skipped_stages"], [])                      # "params" bị lọc khỏi skip
        self.assertIn(("/items/7", "q"), {(p["endpoint"], p["name"]) for p in report["parameters"]})

    def test_branch_propose_does_not_crash_the_turn(self):
        # Khi branch agent trả `branch.propose`, code lùi về default nhưng vẫn fuzz tiếp trong lượt đó;
        # default thiếu khóa "n"/"source" nên _send gây KeyError 'n' (run coolmate 20261129T020021Z chết
        # giữa _loop). Fix giữ n/source -> phiên chạy trọn thay vì abort.
        class ProposeOnceLLM(SmartLLM):
            def __init__(self):
                super().__init__()
                self.proposed = False

            def invoke(self, messages, *a, **k):
                prompt = messages[-1][1]
                offered = json.loads(prompt.split("\n", 1)[0][len("TOOLS: "):])
                if "branch.propose" in offered:
                    with self.lock:
                        first, self.proposed = not self.proposed, True
                    if first:
                        return SimpleNamespace(content=json.dumps({"action": "branch.propose",
                            "why": "thử nhánh mới", "expected": {}, "args": {"prefix": "/api/v1"}}))
                return super().invoke(messages, *a, **k)

        llm = ProposeOnceLLM()
        _directory, result, _report = self.scan(self.lab(), llm=llm,
                                               graph=FileGraph(self.tmp / "g3.json"), max_llm_calls=60,
                                               params=Params(agents=1, max_turns=8), ground_truth=GROUND_TRUTH)
        self.assertEqual(result["status"], "done")       # không còn abort vì KeyError 'n'
        self.assertTrue(llm.proposed)                     # đường branch.propose thật sự được đi qua

    def test_parallel_dispatch_overlaps_io_within_a_branch(self):
        # Hướng B: với RTT giả, MỘT nhánh (agents=1) + inflight>1 cho các fetch gối lên nhau
        # (max_in_flight > 1) mà KHÔNG vượt budget và KHÔNG gửi trùng path.
        server = self.lab(delay=0.05)
        directory, _result, _report = self.scan(server, params=Params(agents=1, inflight=4, max_turns=4))
        self.assertGreaterEqual(server.max_in_flight, 2)                      # I/O gối nhau
        self.assertLessEqual(len(server.rows), CONFIG["http_max_requests"])   # budget giữ nguyên
        # bất biến thật: không candidate nào bị reserve (gửi) hai lần, dù fetch chạy song song
        journal = next(directory.glob("hosts/*/journal.jsonl"))
        reserved = Counter(json.loads(line)["payload"]["path"]
                           for line in journal.read_text(encoding="utf-8").splitlines()
                           if '"kind":"reserved"' in line and '"kind":"candidate"' in line)
        self.assertEqual([p for p, n in reserved.items() if n > 1], [])

    def test_parallel_dispatch_respects_budget_under_tiny_limit(self):
        # An toàn context-propagation: worker phải thấy current_runtime(). Budget nhỏ + inflight
        # cao vẫn dừng ĐÚNG mốc; nếu worker mất context thì limit biến mất và vượt mốc / lỗi.
        server = self.lab()
        tiny = dict(CONFIG, http_max_requests=25)
        _directory, result, _report = self.scan(server, config=tiny,
                                                 params=Params(agents=1, inflight=8, max_turns=6))
        self.assertEqual(result["status"], "done")
        self.assertLessEqual(len(server.rows), 25)

    def test_inflight_one_is_sequential(self):
        # Tương thích ngược: inflight=1 tái lập hành vi tuần tự (không gối I/O).
        server = self.lab(delay=0.05)
        self.scan(server, params=Params(agents=1, inflight=1, max_turns=3))
        self.assertEqual(server.max_in_flight, 1)

    def test_mcp_server_exposes_no_approval(self):
        server = build(self.tmp, config=CONFIG, log=quiet(), graph=FileGraph(self.tmp / "g.json"))
        names = {t.name for t in asyncio.run(server.list_tools())}
        self.assertIn("scan.start", names)
        self.assertIn("kg.prior", names)
        self.assertFalse([n for n in names if "approve" in n])


if __name__ == "__main__":
    unittest.main()
