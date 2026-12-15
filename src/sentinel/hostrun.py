"""Một host đã duyệt, theo playbook S1..S6 của plan v0.2:

S1 grounding -> S2 context -> S3 baseline + lập nhánh -> (S5 parameter: lượt sớm trên
endpoint crawl được) -> S4 agent nhánh song song (hàng đợi) -> differential theo
credential -> S5 parameter (dự phòng, idempotent) -> S6 lesson + graph.

Crawl lại theo hit: path S4 vừa xác minh được tách link/JS/form từ body đã tải rồi crawl tiếp
(`_feedback_crawl`, trần riêng `feedback_crawl_share`); quan sát mới quay lại vòng fuzz và S5.

S5 chạy sớm (trước S4) có chủ đích: param trên endpoint đã biết là phát hiện giá trị cao
nhất và độc lập với fuzz, nên không được để mất khi S4 kích WAF làm host chết giữa chừng.

LLM (qua MCP tool) lập kế hoạch, chia ngân sách, chọn batch/từ vựng, chấm điểm
và trả lời critic; code sinh candidate, gửi qua một RequestEngine, xác minh, đo
và ghi cả quyết định tất định bên cạnh quyết định LLM (act / shadow).

Journal: `reserved` được ghi trước khi gửi; khi resume, request đã reserve không
bao giờ được gửi lại.

Khoá: `_state` bảo vệ trạng thái dùng chung giữa các agent; `_verify` tuần tự hoá
verifier (baseline dùng chung). Thứ tự khi cần cả hai: _verify rồi _state.
Request mạng và lời gọi LLM không giữ `_state`.
"""
from collections import Counter, deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import contextvars
from dataclasses import asdict, dataclass
import hashlib
import json
import math
from pathlib import Path
import random
import re
import statistics
import threading
import time
from urllib.parse import parse_qsl, quote, urlsplit

from src.coordinator.runtime import PipelineStopped, current_runtime
from src.discovery.candidates import Candidate, generate, normalize_path, path_hash
from src.discovery.fragments import analyze_paths, split_words, template
from src.discovery.grounding import Grounding, GroundingParams, GroundingResult
from src.discovery.http_util import header
from src.discovery.journal import AuditJournal, JournalCorrupt, SessionLock, load_checkpoint
from src.discovery.lexicon import asset_segments, fuzz_values, generic_paths, generic_tiers, lexicon
from src.discovery.slots import extract_slots
from src.discovery.classify import safe_user_regex
from src.discovery.params import ParameterProber
from src.discovery import reflect
from src.tools.parameter_verification import _UNSAFE_PATH
from src.discovery.verifier import HAMMING_MAX, Signature, Verifier, hamming, parent_dir
from src.engine.authorization import DispatchNotAuthorized, engine_session
from src.engine.canary import NetworkMonitor
from src.engine.request_engine import EngineParams, HostUnavailable, RequestEngine
from . import critic, sources
from .auth import AuthError
from .evaluate import host_metrics
from .graph import sync_run
from .network import STATIC_EXT, RoutedTransport, WafDetector
from .semantics import RANK_TOP, WEIGHTS, PlanRanker, apply_action_fragments, clean_context
from .tools import MAX_PAUSE, ROLE_TOOLS, TUNE_RANGES, VALUE_TYPES

HIT = ("verified", "auth_required")
STOPS = (PipelineStopped, HostUnavailable, DispatchNotAuthorized)
# Thứ tự ưu tiên reveal auth-sớm: endpoint do operator seed (HAR/spec) đáng tin nhất, rồi mới tới
# path tự quan sát (robots/sitemap/crawl/html/JS). Dùng khi trần reveal cắt bớt (xem _probe_with_token).
_SOURCE_RANK = {"har": 0, "spec": 1, "auth_crawl": 2, "robots": 3, "sitemap": 4, "crawl": 5, "html": 6,
                "javascript": 7, "feedback_crawl": 8}   # auth_crawl: link thấy trong vùng sau login -> đáng thử bằng token

def _is_dynamic(path):
    return not path.lower().endswith(STATIC_EXT)


def plan_parameter_endpoints(crawled, verified, endpoint_params):
    """Thứ tự dò tham số (B). Endpoint có query quan sát được lên trước, NHƯNG trong đó endpoint
    đã THỰC SỰ được fetch (crawled/verified) ưu tiên tuyệt đối trên endpoint chỉ-quan-sát-làm-link:
    link ngoài/tracking (fbclid, /dp/<asin> của Amazon, trang ASP.NET /(X(..))/...) cũng mang query
    nhưng không phải mục tiêu, và vì sort theo chữ-số chúng từng chiếm sạch trần top-N khiến
    /product?color, /collection?filter thật không bao giờ được dò (run 20261128T150954Z). Trong mỗi
    nhóm: nhiều tham số trước rồi tới path (tất định). Asset tĩnh bị loại hẳn.
    Nhóm: (1a) có param + đã fetch, (1b) có param + chỉ là link, (2) crawl động khác, (3) verified động."""
    fetched = set(crawled) | set(verified)
    with_params = [p for p in endpoint_params if _is_dynamic(p)]

    def rich(p):
        return (-len(endpoint_params.get(p) or ()), p)

    ordered, seen = [], set()
    groups = (sorted((p for p in with_params if p in fetched), key=rich),
              sorted((p for p in with_params if p not in fetched), key=rich),
              [p for p in crawled if _is_dynamic(p)],
              [p for p in verified if _is_dynamic(p)])
    for group in groups:
        for p in group:
            if p not in seen:
                seen.add(p)
                ordered.append(p)
    return ordered


def crawl_confirmed(verifier, crawled, signatures):
    """Trang động crawl được, mã 200, khác hẳn các đối chứng ĐÃ CÓ. Không gửi HTTP và không tính
    vào `verified` (chưa có lần đo lặp); không có đối chứng thì không kết luận."""
    return [p for p in crawled if _is_dynamic(p) and p in signatures and signatures[p].status == 200
            and verifier.differs_from_known_controls(p, signatures[p])]


_LOGIN_RX = re.compile(
    r"(?<![a-z0-9])(login|signin|sign-in|log-in|logon|authenticate|oauth2?|openid|sso|auth|token|session)"
    r"(?![a-z0-9])", re.I)
_LOGIN_STRONG = {"login", "signin", "sign-in", "log-in", "logon", "authenticate", "oauth", "oauth2",
                 "openid", "sso"}


def find_login_endpoints(observations):
    """Ứng viên endpoint đăng nhập suy từ quan sát recon (JS/HTML/crawl/spec), KHÔNG gửi HTTP — dò
    chủ động endpoint đăng nhập bằng credential có thể khoá tài khoản. Path tĩnh bị loại; 'author'
    không tính là 'auth' nhờ ranh giới token. Xếp theo điểm giảm dần rồi theo path (tất định)."""
    found = []
    for path, row in observations.items():
        if not _is_dynamic(path):
            continue
        hints = {m.group(1).lower() for m in _LOGIN_RX.finditer(path)}
        if not hints:
            continue
        methods = {str(x).upper() for x in (row.get("methods") or ())}
        score = 5 if hints & _LOGIN_STRONG else 2
        if hints & {"login", "signin", "sign-in", "log-in", "logon"}:
            score += 1
        if "POST" in methods:
            score += 1
        found.append({"path": path, "sources": sorted(row.get("sources") or ()),
                      "methods": sorted(methods), "score": score, "hints": sorted(hints)})
    found.sort(key=lambda e: (-e["score"], e["path"]))
    return found


@dataclass(frozen=True)
class Params:
    rollout: str = "act"             # act | shadow (T-12.8)
    agents: int = 0                  # 0 = tự tính n_max (T-12.4); 1 = tuần tự
    inflight: int = 0                # số fetch gối nhau trong một lượt (0 = auto theo RTT, kẹp [1,16])
    baseline_batch: int = 50         # [TN]
    batch: int = 100                 # [TN] batch tất định mỗi lượt
    max_turns: int = 40              # [CS] chống lặp vô tận
    max_branches: int = 8            # [CS]
    max_rewind: int = 2              # [CS] max_stage_rewind
    template_k: int = 5              # [TN] TP thứ 6 cùng template không tính vào yield
    style_min_share: float = 0.15    # [TN] §14
    weights: tuple = WEIGHTS         # [TN] §14
    control_reserve: float = 0.15    # [CS] ngân sách cho control, lặp, auth, parameter
    generic_per_branch: int = 100    # [TN]
    param_max_requests: int = 200    # [CS]
    param_endpoints: int = 10        # [CS]
    auth_batch: int = 50             # [TN] candidate fuzz thêm cho mỗi credential
    reveal_share: float = 0.25       # [CS] trần ngân sách reveal auth-sớm = phần của B (xem _probe_with_token)
    reveal_min: int = 24             # [CS] sàn tuyệt đối để budget nhỏ vẫn reveal đủ HAR seed
    max_incidents: int = 8           # [CS] số lần planner LLM xử lý sự cố (WAF/429/breaker) mỗi host
    auth_crawl_share: float = 0.15   # [CS] trần crawl có đăng nhập = phần của B (mỗi profile)
    auth_crawl_pages: int = 60       # [CS] số trang tối đa của crawl có đăng nhập (mỗi profile)
    seclists_dir: str = None
    har: str = None
    browser: bool = False
    wayback: bool = False
    passive: bool = False            # URLScan/OTX/CommonCrawl (gửi tên host cho bên thứ ba)
    value_fuzz: bool = False         # P2.4: fuzz GIÁ TRỊ theo vị trí (id-slot trong path); xâm nhập, opt-in
    value_fuzz_max: int = 60         # [CS] trần request cho pha value-fuzz
    prefix_steer: bool = True        # P3: lesson prefix đã kiểm chứng dịch tỉ lệ chia budget ban đầu
    max_revive: int = 2              # [CS] số lần một nhánh đã đóng được mở lại ở tầng wordlist sau
    sweep_min_share: float = 0.05    # [CS] chỉ hồi sinh nhánh khi phần fuzz còn >= tỉ lệ này của budget
    plentiful_share: float = 0.25    # [CS] phần fuzz còn >= tỉ lệ này = budget dư: LLM không tự đóng nhánh
    tier_dir: str = None             # thư mục SecLists cho thang wordlist (None -> dùng seclists_dir)
    feedback_crawl_share: float = 0.05   # [CS] trần crawl lại theo hit = phần của B cho cả run; 0 = tắt
    feedback_crawl_depth: int = 2        # [CS] độ sâu crawl tính từ trang hit (trang hit = 0)

    def __post_init__(self):
        if self.rollout not in ("act", "shadow"):
            raise ValueError("rollout must be act or shadow")
        if not 0 <= self.agents <= 6:
            raise ValueError("agents must be 0..6")
        if not (0 <= self.param_endpoints <= 10_000 and 0 <= self.param_max_requests <= 100_000):
            raise ValueError("param_endpoints must be 0..10000 and param_max_requests 0..100000")
        if not (0.0 <= self.reveal_share <= 1.0 and self.reveal_min >= 0):
            raise ValueError("reveal_share must be 0..1 and reveal_min >= 0")
        if not 0 <= self.inflight <= 16:
            raise ValueError("inflight must be 0..16")
        if not 0 <= self.max_incidents <= 100:
            raise ValueError("max_incidents must be 0..100")
        if not (0.0 <= self.auth_crawl_share <= 0.5 and 0 <= self.auth_crawl_pages <= 1000):
            raise ValueError("auth_crawl_share must be 0..0.5 and auth_crawl_pages 0..1000")
        if not 0 <= self.value_fuzz_max <= 10_000:
            raise ValueError("value_fuzz_max must be 0..10000")
        if not (0 <= self.max_turns <= 10_000 and 0 <= self.max_revive <= 10):
            raise ValueError("max_turns must be 0..10000 and max_revive 0..10")
        if not (0.0 <= self.sweep_min_share <= 1.0 and 0.0 <= self.plentiful_share <= 1.0):
            raise ValueError("sweep_min_share and plentiful_share must be 0..1")
        if not (0.0 <= self.feedback_crawl_share <= 0.5 and 1 <= self.feedback_crawl_depth <= 3):
            raise ValueError("feedback_crawl_share must be 0..0.5 and feedback_crawl_depth 1..3")
        object.__setattr__(self, "weights", tuple(self.weights))
        if len(self.weights) != 4 or any(w < 0 for w in self.weights):
            raise ValueError("weights must be four non-negative numbers")


# Sự kiện engine khiến planner phải xử lý ngay (ngoài tín hiệu WAF của _Journaled).
INCIDENT_EVENTS = ("cooldown", "breaker_open", "rerouted")


_LOGIN_HINT = re.compile(r"(?i)/(log-?in|sign-?in|account/login)(/|$)")
_PARAM_EARLY_MIN = 20   # [TN] dưới mức này lượt dò tham số sớm vô ích -> hoãn sang lượt muộn


class _CredentialDropped(Exception):
    """Phiên của một profile mất và planner/code chọn bỏ credential đó (nội bộ HostRun)."""


class _AuthCrawlExclude:
    """Path crawl có đăng nhập không bao giờ gửi: hành động nguy hiểm (logout/delete/checkout...),
    file tĩnh không phải JS (css/ảnh/font, /static/, /media/ — như nhau khi ẩn danh; live elise.vn:
    ~50/60 request phí vào đây), và JS đã tải khi crawl ẩn danh. JS chỉ trang sau login mới có thì
    vẫn tải (có thể chứa route riêng của vùng đăng nhập)."""

    def __init__(self, anonymous_fetched):
        self.known = frozenset(anonymous_fetched)

    def search(self, path):
        lower = path.lower()
        if _UNSAFE_PATH.search(path):
            return True
        if lower.endswith((".js", ".mjs")):
            return path in self.known
        return lower.endswith(STATIC_EXT) or lower.startswith(("/static/", "/media/"))


class _FeedbackFetch:
    """Engine cho Grounding khi crawl lại theo hit. Trang hit đã tải lúc verify được trả lại từ bộ nhớ
    (`attempted=False`: 0 request). Trang khác đi qua engine ẩn danh của HostRun (journal, budget,
    rate, scope như mọi request) và chỉ khi: còn trần `feedback_crawl_share`, còn budget fuzz, path
    chưa từng thử và không nguy hiểm (`_UNSAFE_PATH`). Path gửi đi được đánh dấu `tried` NGAY khi
    nhận, để vòng fuzz song song không gửi lại."""

    _REFUSED = {"attempted": False, "status_code": None}

    def __init__(self, run):
        self.run, self.cached, self.fetched = run, {}, []

    def fetch(self, url, method="GET"):
        run = self.run
        if url in self.cached:
            return dict(self.cached.pop(url), attempted=False)
        path = urlsplit(url).path or "/"
        with run._state:
            if (_UNSAFE_PATH.search(path) or path_hash(path) in run.tried or self._known_asset(path)
                    or run.affordable() <= 0 or run.remaining() <= 6
                    or run._feedback_spent >= run._feedback_cap()):
                return dict(self._REFUSED)
            run._mark(path)
            run._feedback_spent += 1
        run.phase.value = "feedback_crawl"
        result = run.http.fetch(url, method)
        if result.get("attempted"):
            self.fetched.append(path)
        return result

    def _known_asset(self, path):
        """Không có tri thức mới: file tĩnh không phải JS (css/ảnh/font...), hoặc JS trùng TÊN một bundle
        đã tải (SPA nối asset tương đối vào route: `/2fa/main.js` = `/main.js`; bench Juice 13/12/2026)."""
        lower = path.lower()
        if not lower.endswith((".js", ".mjs")):
            return lower.endswith(STATIC_EXT) and not lower.endswith((".txt", ".xml"))
        name = lower.rsplit("/", 1)[-1]
        grounding = self.run.grounding
        return grounding is not None and any(p.lower().rsplit("/", 1)[-1] == name
                                             for p in grounding.fetched if p.lower().endswith((".js", ".mjs")))


class _AuthedCrawl:
    """Engine giả cho Grounding khi crawl có đăng nhập: mọi fetch qua `HostRun._authed_fetch`
    (theo dõi phiên); giữ response 2xx (tối đa 200) để verifier xét trang mở được nhờ auth."""

    def __init__(self, run, http, profile):
        self.run, self.http, self.profile, self.pages = run, http, profile, {}

    def fetch(self, url, method="GET"):
        result = self.run._authed_fetch(self.http, self.profile, url=url)
        path = urlsplit(url).path or "/"
        if 200 <= (result.get("status_code") or 0) < 300 and len(self.pages) < 200:
            self.pages.setdefault(path, (url, result))
        return result


class SessionRefused(RuntimeError):
    """Mã công khai cố định."""


class _Journaled:
    """Proxy của một engine: reserve trước, đo sau, trace vào log, soi dấu hiệu chặn."""

    def __init__(self, run, engine, kind=None):
        self.run, self.engine, self.kind = run, engine, kind

    def __getattr__(self, name):
        return getattr(self.engine, name)

    def fetch(self, url, method="GET"):
        run = self.run
        with run._seq:
            run.seq += 1
            rid = f"{run.epoch}:{run.seq}"
        parts = urlsplit(url)
        public = {"id": rid, "kind": self.kind or run.phase.get(), "path": parts.path or "/",
                  "query_names": sorted({k for k, _ in parse_qsl(parts.query)})}
        run._gate()   # sự cố đang chờ: planner quyết xong mới gửi request này
        self.engine.wait_for_breaker(run.target.host)
        run.journal.append("reserved", public)
        started = time.perf_counter()
        try:
            result = self.engine.fetch(url, method)
        except STOPS as exc:
            reason = str(exc.args[0]) if exc.args else type(exc).__name__
            run.journal.append("released", {"id": rid, "reason": reason})   # chưa rời tiến trình
            run.log.warning("http", "refused", reason=reason, **public)
            raise
        elapsed = time.perf_counter() - started
        info = result.get("engine") or {}
        run.journal.append("measured", {"id": rid, "attempted": bool(result.get("attempted")),
                                        "status": result.get("status_code"), "outcome": info.get("outcome"),
                                        "requests_total": run.spent()})
        run.log.debug("http", "fetch", method=method, status=result.get("status_code"),
                      ms=round(elapsed * 1000, 1), outcome=info.get("outcome"), rps=info.get("rps"),
                      breaker=info.get("breaker"), length=result.get("content_length"),
                      error=(result.get("error") or {}).get("error_type"), **public)
        if result.get("response_time") is not None:
            blocked = run.waf.observe(result)
            if blocked == "tarpit" and self.engine.sentinel_healthy(run.target.host, run.target.port):
                run.log.info("waf", "tarpit_dismissed", status=result.get("status_code"))
                run.journal.append("waf", {"signal": "tarpit", "dismissed": "sentinel_healthy"})
                blocked = None
            if blocked:
                run.log.warning("waf", blocked, status=result.get("status_code"))
                run.journal.append("waf", {"signal": blocked})
                run._incident("waf", {"signal": blocked, "status": result.get("status_code"),
                                      "path": public["path"], "kind": public["kind"]})
                self.engine.block(run.target.host, blocked)   # đổi route hoặc dừng host
        run._gate()
        return result


class _Phase(threading.local):
    """Pha hiện tại của từng luồng (đi vào bản ghi reserved)."""
    value = "setup"

    def get(self):
        return self.value


class HostRun:
    def __init__(self, target, authorization, config, *, output_dir, log, brain, tools, params=None,
                 engine_params=None, tls_ca_file=None, ground_truth=None, rng_seed=0, router=None,
                 profiles=(), canaries=(), graph=None):
        self.target, self.authorization, self.config = target, authorization, dict(config)
        self.output = Path(output_dir)
        self.log = log.bind(host=f"{target.host}:{target.port}")
        self.brain, self.tools = brain, tools
        self.params = params or Params()
        self.engine_params = engine_params or EngineParams()
        self.tls_ca_file, self.ground_truth, self.rng_seed = tls_ca_file, ground_truth, rng_seed
        self.router, self.profiles, self.canaries, self.graph = router, list(profiles), list(canaries), graph
        self.waf = WafDetector()
        self._state, self._verify, self._seq = threading.RLock(), threading.RLock(), threading.Lock()
        self.phase = _Phase()
        self.epoch, self.seq, self.requests_offset = 1, 0, 0
        self.grounding = self.model = self.ranker = None
        self.observed, self.crawled_ok, self.confirmed = [], [], []
        self.aux_words, self.grounded_words = set(), set()
        self.tried, self.tried_paths = set(), []
        self.findings, self.branches, self.interrupted = {}, [], []
        self.context, self.global_words = {}, {}
        self.priors = {"lessons_success": [], "lessons_failure": [], "similar": []}
        self.y_base, self.turn, self.planned, self.decisions = None, 0, False, 0
        self.skip_stages, self.rewinds, self.reserved_budget = [], 0, 0
        self.stop_reason = None
        self.parameters, self.parameters_done = [], False
        self.value_fuzz_done, self.value_findings = False, []
        self._param_endpoints_done, self._param_spent = set(), 0   # chung cho lượt sớm + muộn
        self.parameter_coverage = None
        self.login_endpoints = None
        self.auth_results, self.auth_done, self.auth_probed, self.lessons = [], [], [], []
        self.skip_grounding, self.verifier_state = set(), None
        self.llm_latency = []
        self.tuning = {}   # chỉ số chạy do planner chọn, đã kẹp (rate, timeout, inflight, agents)
        self._incidents, self.incident_calls = [], 0
        # phiên đăng nhập: path đã 2xx với từng profile (kiểm chéo), profile re-login vô ích, profile bỏ
        self._auth_good, self._auth_unproven, self.auth_dropped, self.auth_events = {}, set(), [], []
        self._auth_streak = {}   # profile -> path vừa nhận 401/redirect liên tiếp
        self._engines = []   # (engine, rate_factor) mọi engine của host: tune/pause áp cho cả engine có auth
        self._latest_engine = {}   # profile (None = ẩn danh) -> engine mới nhất, cho bằng chứng sự cố
        self._incident_lock, self._react_lock = threading.Lock(), threading.Lock()
        self._dispatch_pool = None
        # crawl lại theo hit: một Grounding dùng suốt run (giữ trạng thái template Good-Turing),
        # hàng đợi trang hit, số request đã tiêu (khôi phục từ journal khi resume)
        self._feedback_crawler, self._feedback_queue, self._feedback_spent = None, [], 0
        self._feedback_lock = threading.Lock()
        self._feedback_shapes = []   # Signature các trang HTML đã crawl lại (bỏ trang trùng nội dung)

    # ------------------------------------------------------------ lifecycle ----------
    def run(self):
        resume = (self.output / "journal.jsonl").is_file()
        self.output.mkdir(parents=True, exist_ok=True)
        with SessionLock(self.output, wait=10.0 if resume else 0.0):
            return self._locked(resume)

    def _locked(self, resume):
        start = {"target_digest": hashlib.sha256(self.target.url.encode()).hexdigest(),
                 "budget": self.config["http_max_requests"], "rollout": self.params.rollout}
        path = self.output / "journal.jsonl"
        if resume:
            self.journal, records = AuditJournal.reopen(path)
        else:
            self.journal, records = AuditJournal(path), []
        try:
            if records:
                finished = self._restore(records, start)
                if finished is not None:
                    self._sync_graph()   # ghi bù
                    return finished
                self.journal.append("session_resume", {"epoch": self.epoch, "spent": self.requests_offset,
                                                       "interrupted": len(self.interrupted)})
                self.log.info("session", "resume", epoch=self.epoch, spent=self.requests_offset,
                              interrupted=len(self.interrupted))
            else:
                params = {k: v for k, v in asdict(self.params).items() if k not in ("har", "seclists_dir", "tier_dir")}
                self.journal.append("session_start", dict(start, params=params, llm=self.brain.enabled,
                                                          profiles=[p.name for p in self.profiles]))
                self.log.info("session", "start", target=self.target.url, budget=start["budget"],
                              rollout=self.params.rollout, llm=self.brain.enabled,
                              profiles=[p.name for p in self.profiles])
            left = self.config["http_max_requests"] - self.requests_offset
            config = dict(self.config, http_max_requests=max(1, left))
            with engine_session(config, self.authorization) as budget:
                self.budget = budget
                if left <= 0:
                    budget.stop_reason = "http_request_budget"
                if self.router is not None:
                    self.router.pins[self.target.host] = (self.authorization.pins()[self.target.host],
                                                          self.target.port)
                self._build_engine()
                try:
                    self._pipeline()
                except HostUnavailable as exc:
                    self.stop_reason = str(exc.args[0])
                except PipelineStopped as exc:
                    self.stop_reason = "stopped_" + str(exc.args[0])
                report = self._finish()
            self._sync_graph()
            return report
        except BaseException:
            # journal giữ nguyên: chạy lại cùng thư mục để resume
            self.log.exception("session", "aborted", phase=self.phase.get(), turn=self.turn)
            raise
        finally:
            if self._dispatch_pool is not None:
                self._dispatch_pool.shutdown(wait=True)
                self._dispatch_pool = None
            self.journal.close()

    def _new_engine(self, credentials=None, label=None, rate_factor=1.0):
        def on_engine(name, payload):
            self.journal.append("engine." + name, dict(payload, profile=label))
            self.log.info("engine", name, profile=label, **{k: v for k, v in payload.items() if k != "host"})
            if name in INCIDENT_EVENTS:
                self._incident(name, dict(payload, profile=label))
            elif name == "breaker_dismissed":
                self._resolve_incident("breaker_open", label)

        params = self.engine_params
        if rate_factor != 1.0:   # request có auth đi chậm hơn (rps_auth = rps / 2)
            from dataclasses import replace
            top = max(1.0, min(params.aimd.max_rps, self.authorization.rate_ceiling) * rate_factor)
            params = replace(params, aimd=replace(params.aimd, max_rps=top,
                                                  start_rps=min(params.aimd.start_rps, top)))
        canary = NetworkMonitor(self.canaries) if self.canaries else None

        def factory(origin):
            return RoutedTransport(origin, router=self.router, tls_ca_file=self.tls_ca_file,
                                   credentials=credentials)

        engine = RequestEngine(params, on_event=on_engine, canary=canary,
                               rng=random.Random(self.rng_seed + self.epoch), transport_factory=factory,
                               reroute=self.router.switch if self.router else None)
        if "rate" in self.tuning or "timeout" in self.tuning:
            rate = self.tuning.get("rate")
            engine.tune(self.target.host, rate=None if rate is None else rate * rate_factor,
                        timeout=self.tuning.get("timeout"))
        with self._state:
            self._engines.append((engine, rate_factor))
            self._latest_engine[label] = engine
        return engine

    def _new_verifier(self, engine):
        def on_verifier(name, payload):
            self.journal.append("verifier." + name, payload)
            self.log.debug("verifier", name, **payload)

        return Verifier(engine, self.target.origin, on_event=on_verifier)

    def _build_engine(self):
        self.engine = self._new_engine()
        self.http = _Journaled(self, self.engine)
        self.verifier = self._new_verifier(self.http)
        if self.verifier_state:
            self.verifier.import_state(self.verifier_state)
        self.rng = random.Random(self.rng_seed * 7919 + self.epoch + self.turn)
        if self.grounding is not None:
            self._register_sentinel()

    def _register_sentinel(self):
        first = self.grounding.fetched.get(urlsplit(self.target.url).path or "/")
        if first and 200 <= first["status_code"] < 400:
            self.engine.register_sentinel(self.target.url, first["status_code"],
                                          latency=first.get("response_time"))

    def _profile_sentinel(self, http):
        """Engine có credential là engine riêng (breaker riêng): không có sentinel thì 5xx của app
        trên path đoán không bao giờ được sentinel bác bỏ và breaker mở tới UNREACHABLE (bằng chứng:
        Juice Shop 20261210, 500 "Unexpected path" làm profile juice_lab unreachable). Gửi trang gốc
        một lần QUA engine đó (tính budget, có credential) và lấy status/latency đó làm sentinel."""
        if self.grounding is None:
            return
        try:
            result = http.fetch(self.target.url)
        except STOPS:
            return
        status = result.get("status_code")
        if status is not None and 200 <= status < 400:
            http.engine.register_sentinel(self.target.url, status, latency=result.get("response_time"))

    def spent(self):
        return self.requests_offset + self.budget.requests

    def remaining(self):
        return 0 if self.budget.stop_reason else max(0, self.budget.max_requests - self.budget.requests)

    def affordable(self):
        """Số candidate còn gửi được sau phần control/parameter và phần agent khác đang giữ."""
        return int(self.remaining() - self.budget.max_requests * self.params.control_reserve
                   - self.reserved_budget)

    def _pipeline(self):
        if self.grounding is None:
            self._ground()
        if not self.stop_reason:
            self._discover_login()
            # Pha xác thực chạy SỚM — ngay sau grounding/login-discovery, TRƯỚC context (crawl có
            # đăng nhập bổ sung link/form/JS của vùng sau login vào ngữ cảnh), TRƯỚC cả baseline
            # và vòng fuzz ẩn danh: với gateway trả 401 đồng nhất, chỉ token mới tách endpoint thật
            # khỏi tường 401, nên phải dùng token khi host còn phản hồi. Baseline + vòng fuzz gửi
            # hàng chục request ẩn danh có thể kích WAF/breaker làm host unreachable và tiêu hết
            # deadline trước khi tới auth nếu auth nằm sau (bằng chứng: run cab.vn 20261202, breaker
            # nổ ở 79 request = baseline + loop, token chưa kịp dùng).
            self._auth_early()
            if not self.context:
                self._infer_context()
            if self.y_base is None:
                self._baseline()
            if self.params.value_fuzz and not self.value_fuzz_done:
                # TRƯỚC _plan: value-fuzz lấy suất riêng (value_fuzz_max) từ budget chung, rồi _plan
                # chia phần còn lại cho nhánh. Slot lấy từ grounding nên không cần đợi vòng fuzz.
                self._value_fuzz()
            if not self.planned:
                self._plan()
            if "params" not in self.skip_stages:
                # S5 sớm: dò tham số trên endpoint crawl được TRƯỚC vòng fuzz. Đây là phát hiện
                # giá trị cao nhất, ít nhiễu nhất (endpoint đã biết tồn tại + query quan sát được)
                # và không phụ thuộc vào fuzz; chạy trước để nó không mất trắng khi vòng fuzz kích
                # WAF làm host thành unreachable/blocked (xem run coolmate 20261128T134105Z).
                self._parameters(early=True)
            self._loop()
            self._differential()
        if "params" not in self.skip_stages:
            self._parameters()   # dự phòng: idempotent qua parameters_done nếu lượt sớm đã chạy
        if not self.budget.stop_reason:
            self._lessons()

    # ------------------------------------------------------------ S1 grounding -------
    def _ground(self):
        self.phase.value = "grounding"
        grounding = Grounding(self.http, self.target, params=GroundingParams(), skip_paths=self.skip_grounding,
                              on_event=lambda n, p: self.log.debug("grounding", n, **p))
        result = grounding.run()
        self.grounding = result
        if result.stop_reason:
            self.stop_reason = result.stop_reason
        else:
            self._register_sentinel()
            sources.extra_http_sources(self.http, self.target, result, self.log)
        if self.params.har:
            try:
                count = sources.import_har(self.params.har, self.target, result)
                self.log.info("grounding", "har", entries=count)
            except (OSError, ValueError, KeyError, TypeError):
                self.log.exception("grounding", "har_failed")
        if self.params.wayback or self.params.passive:
            sources.wayback_paths(self.target.host, result, self.target, self.log)
        if self.params.passive:
            sources.urlscan_paths(self.target.host, result, self.target, self.log)
            sources.otx_paths(self.target.host, result, self.target, self.log)
            sources.commoncrawl_paths(self.target.host, result, self.target, self.log)
        if self.params.browser and not self.stop_reason:
            self.phase.value = "browser"
            sources.browse(self.http, self.target, result, self.log,
                           max_requests=max(0, self.affordable() // 5),
                           paths=(urlsplit(self.target.url).path or "/",))
        self._absorb_grounding()
        self.log.info("grounding", "done", observed=len(self.observed), fetched=len(result.fetched),
                      tech=dict(result.tech.most_common(8)), title=result.title,
                      parameters=len(result.parameters))
        if not result.fetched or not self.observed:
            self.log.warning("grounding", "empty", hint="target không trả trang nào dùng được",
                             redirects=result.redirects)
        self._checkpoint("grounding")

    def _discover_login(self):
        """Pha sớm nhất sau grounding: liệt kê ứng viên endpoint đăng nhập từ quan sát recon.
        Thuần tính toán, không gửi HTTP. Idempotent trong một tiến trình qua cờ login_endpoints."""
        if self.login_endpoints is not None:
            return
        self.phase.value = "login_discovery"
        self.login_endpoints = find_login_endpoints(self.grounding.observations)
        self.journal.append("login_discovery", {"candidates": self.login_endpoints})
        self.log.info("login", "candidates", count=len(self.login_endpoints),
                      top=[e["path"] for e in self.login_endpoints[:5]])

    def _absorb_grounding(self):
        result = self.grounding
        self.observed = sorted(p for p in result.observations if normalize_path(p))
        self.crawled_ok = sorted(p for p, m in result.fetched.items()
                                 if m["valid"] and 200 <= m["status_code"] < 300)
        for path, row in result.observations.items():
            weak = {"robots", "sitemap", "wayback", "urlscan", "otx", "commoncrawl"}
            words = self.grounded_words if set(row["sources"]) - weak else self.aux_words
            words.update(split_words(path))
        for path in result.fetched:
            self._mark(path)
        self._rebuild()

    def _rebuild(self):
        self.model = analyze_paths(self.observed + self.confirmed)
        apply_action_fragments(self.model, self.context.get("action_fragments", []))
        if self.ranker is None:
            self.ranker = PlanRanker(self.grounded_words, self.aux_words, plan_weights=self.params.weights)

    def _techs(self):
        return [t for t, _ in self.grounding.tech.most_common(8)]

    # ------------------------------------------------------------ S2 context ---------
    def _load_priors(self):
        """Prior và lesson từ graph (truy vấn định sẵn)."""
        if self.graph is None:
            return
        try:
            techs, domain = self._techs(), self.context.get("domain")
            self.ranker.kg_prior = self.graph.prior(techs, domain)
            host = f"{self.target.host}:{self.target.port}"
            self.priors = {"lessons_success": self.graph.lessons(techs, domain, "success", host=host),
                           "lessons_failure": self.graph.lessons(techs, domain, "failure", host=host),
                           "similar": self.graph.similar_targets(techs, domain)}
            self.log.info("graph", "priors", words=len(self.ranker.kg_prior),
                          lessons=len(self.priors["lessons_success"]) + len(self.priors["lessons_failure"]),
                          similar=len(self.priors["similar"]))
        except Exception:
            self.log.exception("graph", "read_failed")

    def _infer_context(self):
        default = {"action": "context.infer", "why": "không dùng LLM: chỉ dùng dữ liệu quan sát",
                   "expected": {}, "args": {"domain": None, "sub_domains": [], "api_style": None,
                                            "confidence": 0.0, "evidence": [], "action_fragments": [],
                                            "words": {}}}
        state = {"title": self.grounding.title, "description": self.grounding.description,
                 "technologies": self._techs(), "observed_paths": self.observed[:100],
                 "confirmed": self.confirmed[-50:], "resource_fragments":
                     [r for r, _ in self.model.resources.most_common(40)],
                 "conventions": {k: v["shares"] for k, v in self.model.conventions.items()}}
        plan = self._decide("planner", "context", ["context.infer"], state, default, turn=self.turn)
        args = plan["args"]
        with self._state:   # rewind chạy trong luồng agent khi agent khác đang đọc mô hình
            self.context = dict(clean_context(args, self.observed + self.confirmed, self.grounding.title),
                                action_fragments=args["action_fragments"])
            self.global_words = args["words"]
            self._rebuild()
            self._load_priors()
            self.journal.append("context", {"context": self.context, "words": self.global_words})
        self.log.info("context", "done", **{k: self.context[k] for k in ("domain", "confidence", "evidence")})

    # ------------------------------------------------------------ S3 baseline/plan ---
    def _generate(self, words, include_generic=True, observed=()):
        generated, _ = generate(self.model, observed_paths=observed, tried=self.tried,
                                base_path=self.target.base_path, advisor_axes=words,
                                techs=self._techs(), seclists_dir=self.params.seclists_dir,
                                style_min_share=self.params.style_min_share, include_generic=include_generic)
        return generated

    def _baseline(self):
        base = self.target.base_path
        order = {normalize_path(base + item): i
                 for i, item in enumerate(generic_paths(self.params.seclists_dir))}
        batch = sorted((c for c in self._generate({}) if c.origin == "seclists"),
                       key=lambda c: order.get(c.path, 1 << 30))
        batch = batch[:max(0, min(self.params.baseline_batch, self.affordable()))]
        sent, hits, _ = self._send(batch, None, None)
        self.y_base = hits / sent if sent else 0.0
        self.log.info("baseline", "done", sent=sent, hits=hits, y_base=round(self.y_base, 4))
        self.journal.append("baseline", {"sent": sent, "hits": hits, "y_base": self.y_base})
        self._checkpoint("baseline")

    def _mark(self, path):
        digest = path_hash(path)
        if digest not in self.tried:
            self.tried.add(digest)
            self.tried_paths.append(path)

    def _record(self, candidate, verdict, branch):
        self._mark(candidate.path)
        prior = self.findings.get(candidate.path)
        if not (prior and prior.get("source") == "auth_probe"):
            # Không hạ cấp kết quả auth_probe (200 có token) xuống verdict ẩn danh (401/403): auth
            # giờ chạy sớm, vòng fuzz sau đó có thể dò lại chính path đó ẩn danh và ghi đè tín hiệu.
            self.findings[candidate.path] = dict(verdict, branch=branch)
        hit = verdict["verdict"] in HIT
        self.ranker.update(candidate, hit)
        if hit and candidate.path not in self.confirmed:
            self.confirmed.append(candidate.path)
        return hit

    def _pool(self):
        """Dispatch pool dùng chung cho cả phiên; đóng ở `finally` của `_locked`."""
        if self._dispatch_pool is None:
            self._dispatch_pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="dispatch")
        return self._dispatch_pool

    def _inflight(self, http):
        """Số fetch gối nhau: planner chọn, hoặc ép cấu hình, hoặc auto = concurrency(host) theo
        Little's law. `--inflight` (nếu có) là trần của lựa chọn planner."""
        base = self.tuning.get("inflight") or self.params.inflight or http.concurrency(self.target.host)
        return max(1, min(self.params.inflight or 16, base))

    def _send(self, batch, branch, decision, *, http=None, verifier=None, profile=None):
        """Gửi và xác minh một batch. Fetch gối lên nhau trong cửa sổ `inflight` (Hướng B);
        rate/budget/stop do engine giữ (mọi fetch vẫn qua http.fetch), verify/record tuần tự
        dưới khóa và theo đúng thứ tự batch. Trả về (sent, hits, verdicts)."""
        http, verifier = http or self.http, verifier or self.verifier
        with self._verify:
            verifier.plan([c.path for c in batch])
        sent = hits = 0
        verdicts, harvest = [], []
        pending, cursor = deque(), 0

        def fetch_task(url):
            self.phase.value = "candidate"   # threading.local: đặt pha trên chính worker (vào `reserved`)
            return http.fetch(url)

        def submit_next():
            nonlocal cursor
            if cursor >= len(batch) or self.remaining() <= 3 or self.budget.stop_reason:
                return False
            candidate = batch[cursor]
            cursor += 1
            url = self.target.origin + quote(candidate.path)
            # copy_context MỚI mỗi lần (Context.run không reentrant) để worker thừa kế
            # runtime/telemetry/origin — thiếu nó, mọi giới hạn HTTP biến mất.
            future = self._pool().submit(contextvars.copy_context().run, fetch_task, url)
            pending.append((candidate, url, future))
            return True

        for _ in range(self._inflight(http)):
            if not submit_next():
                break
        error = None
        while pending:
            candidate, url, future = pending.popleft()
            try:
                result = future.result()
            except STOPS as exc:
                error = error or exc
                continue
            if error is not None or not result.get("attempted"):
                continue   # dừng/không gửi: không nạp thêm, drain nốt các future đã submit
            sent += 1
            with self._verify:
                self.phase.value = "verify"
                verdict = verifier.verify(url, result)
            verdict.update(origin=candidate.origin, score=round(candidate.score, 4), requests_at=self.spent())
            if profile:
                verdict["profile"] = profile
            row = [candidate.path, candidate.origin, candidate.group, list(candidate.words)]
            with self._state:
                if profile is None:
                    self.journal.append("verdict", {"candidate": row, "verdict": verdict, "branch": branch,
                                                    "decision": decision})
                    hit = self._record(candidate, verdict, branch)
                else:
                    self._mark(candidate.path)
                    hit = verdict["verdict"] in HIT
            verdicts.append(verdict)
            if hit:
                hits += 1
                self.log.info("finding", verdict["verdict"], path=candidate.path, profile=profile,
                              status=verdict["status_code"], signals=verdict["signals"],
                              origin=candidate.origin)
            else:
                self.log.debug("verdict", verdict["verdict"], path=candidate.path,
                               status=verdict["status_code"], signals=verdict["signals"],
                               baseline=verdict["baseline"])
            if self._harvestable(verdict, result, candidate, profile, http):
                harvest.append((url, result))
            submit_next()   # nạp lượt mới SAU verify, để inflight=1 thật sự tuần tự
        if error is not None:
            raise error
        self._feedback_crawl(harvest)
        return sent, hits, verdicts

    # ------------------------------------------------------------ crawl lại theo hit -
    def _feedback_cap(self):
        return int(self.budget.max_requests * self.params.feedback_crawl_share)

    def _harvestable(self, verdict, result, candidate, profile, http):
        """Trang ẩn danh 2xx có body (đã tải khi verify) đáng tách link: `verified`, hoặc `inconclusive`
        mà S1 đúng (khác hẳn trang fallback). Site có soft-404 dạng 200 HTML chỉ cho trang HTML thật
        đúng S1 (cùng status, cùng Content-Type) nên chỉ lấy `verified` sẽ bỏ đúng loại trang nhiều
        link nhất. Verdict không đổi: trang chỉ là nguồn link, không thành finding."""
        if profile is not None or http is not self.http or candidate.origin == "value_fuzz" \
                or self._feedback_cap() <= 0 or not result.get("body") \
                or not 200 <= (result.get("status_code") or 0) < 300:
            return False
        return verdict["verdict"] == "verified" or (
            verdict["verdict"] == "inconclusive" and verdict["signals"].get("S1") is True)

    def _feedback_duplicate(self, url, result):
        """Trang HTML gần trùng (simhash, Hamming <= HAMMING_MAX) một trang đã biết thì không có link
        mới: SPA trả cùng index.html cho mọi route (`/address/static` = `/`), crawl từ đó chỉ tải lại
        asset với đường dẫn tương đối sai (bench Juice 13/12/2026: 84 request phí). JSON/JS luôn
        giữ: tách key/literal không tốn request."""
        if "html" not in (header(result.get("headers"), "Content-Type") or "").lower():
            return False
        sig = Signature.of(result, url)
        path = urlsplit(url).path or "/"
        with self._state:
            known = [s for p, s in self.grounding.signatures.items() if p != path] + self._feedback_shapes
            duplicate = any(s.status == sig.status and hamming(s.simhash, sig.simhash) <= HAMMING_MAX
                            for s in known)
            if not duplicate:
                self._feedback_shapes.append(sig)
        return duplicate

    def _feedback_crawl(self, pages):
        """Path vừa xác minh là nguồn tri thức mới: tách link/JS/form từ body đã tải (0 request), crawl
        tiếp tối đa `feedback_crawl_depth` cấp dưới trần `feedback_crawl_share` (cả run), rồi nhập
        quan sát vào grounding (nguồn `feedback_crawl`) để vòng fuzz và S5 dùng. Một agent crawl tại
        một thời điểm; agent khác chỉ xếp trang vào hàng đợi và đi tiếp, không chờ."""
        if not pages or self._feedback_cap() <= 0 or self.grounding is None:
            return
        with self._state:
            self._feedback_queue.extend(pages)
        if not self._feedback_lock.acquire(blocking=False):
            return
        try:
            while not self.budget.stop_reason:
                with self._state:
                    batch, self._feedback_queue = self._feedback_queue, []
                if not batch:
                    break
                self._feedback_round(batch)
        finally:
            self._feedback_lock.release()

    def _feedback_round(self, batch):
        if self._feedback_crawler is None:
            self._feedback_crawler = Grounding(
                _FeedbackFetch(self), self.target,
                params=GroundingParams(max_depth=self.params.feedback_crawl_depth, max_pages=500,
                                       budget_share=self.params.feedback_crawl_share, max_scripts=20),
                on_event=lambda n, p: self.log.debug("feedback_crawl", n, **p))
        crawler = self._feedback_crawler
        adapter, start, spent = crawler.engine, len(crawler.engine.fetched), self._feedback_spent
        seeds, skipped = [], 0
        for url, result in batch:
            if self._feedback_duplicate(url, result):
                skipped += 1
                continue
            adapter.cached[url] = result
            crawler._seen_urls.discard(url)   # link từng bị từ chối (đang fuzz) nay là hit: xét lại
            seeds.append(url)
        if not seeds:
            self.journal.append("feedback_crawl", {"seeds": [], "skipped_duplicate": skipped, "requests": 0,
                                                   "spent_total": self._feedback_spent})
            return
        try:
            crawler.run(seeds=seeds, auxiliary=False)
        except STOPS as exc:
            self.log.warning("feedback_crawl", "stopped", reason=str(exc.args[0]) if exc.args else type(exc).__name__)
        finally:
            adapter.cached.clear()
        found = crawler.result
        with self._state:
            before = set(self.grounding.observations)
            for path, row in found.observations.items():
                for evidence in row["evidence"][:1] or [self.target.origin + path]:
                    self.grounding.observe(path, "feedback_crawl", evidence, next(iter(row["methods"]), None))
            for path in adapter.fetched[start:]:   # trang ẩn danh thật: số đo như grounding đầu run
                if path in found.fetched:
                    self.grounding.fetched.setdefault(path, found.fetched[path])
                if path in found.signatures:
                    self.grounding.signatures.setdefault(path, found.signatures[path])
            for name in found.parameters:
                self.grounding.add_parameter(name, "feedback_crawl")
            for path, names in found.endpoint_parameters.items():
                for name in names:
                    self.grounding.add_parameter(name, "feedback_crawl", path)
            self._absorb_grounding()
            row = {"seeds": [urlsplit(u).path or "/" for u in seeds][:20], "pages": len(adapter.fetched) - start,
                   "skipped_duplicate": skipped,
                   "requests": self._feedback_spent - spent, "spent_total": self._feedback_spent,
                   "cap": self._feedback_cap(), "new_paths": len(set(self.grounding.observations) - before),
                   "parameters": len(found.parameters)}
            self.journal.append("feedback_crawl", row)
        self.log.info("feedback_crawl", "round", **row)

    # ------------------------------------------------------------ branches -----------
    def _new_branch(self, prefix, budget=0):
        return {"prefix": prefix, "budget": budget, "spent": 0, "closed": None, "history": [],
                "recent": [], "streak": 0, "replanned": False, "last_chance": False, "words": {},
                "note": None, "signatures": [], "scores": {}}

    def _prefixes(self):
        """Cụm path có ít nhất một cấp dưới (prefix chain hoặc segment đầu). Bỏ cụm là thư mục
        tài nguyên tĩnh (/static, /images…): fuzz dưới đó gần như luôn ngõ cụt, không nên thành nhánh."""
        assets = asset_segments()
        counts = Counter(info.cluster for info in self.model.paths.values()
                         if len(info.segments) >= 2 and info.cluster != "/"
                         and info.cluster.strip("/").split("/")[0].lower() not in assets)
        return [p for p, _ in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]

    def _owner(self, path):
        best = "/"
        for branch in self.branches:
            prefix = branch["prefix"]
            if prefix != "/" and (path == prefix or path.startswith(prefix + "/")) and len(prefix) > len(best):
                best = prefix
        return best

    def _candidates(self, branch):
        unfetched = [p for p in self.observed if path_hash(p) not in self.tried]
        words = {axis: list(dict.fromkeys(self.global_words.get(axis, []) + branch["words"].get(axis, [])))
                 for axis in set(self.global_words) | set(branch["words"])}
        pool = {c.path: c for c in self._generate(words, observed=unfetched)
                if self._owner(c.path) == branch["prefix"]}
        items = []
        if branch["prefix"] != "/":
            items.extend(generic_paths(self.params.seclists_dir)[:self.params.generic_per_branch])
        # Tầng wordlist (generic_tiers): tầng 0 là list đóng gói (đã có trong _generate / ở trên);
        # nhánh cạn ứng viên thì leo tầng (_escalate) thay vì đóng `no_candidates`.
        for tier in generic_tiers(self.params.tier_dir or self.params.seclists_dir)[1:branch.get("tier", 0) + 1]:
            items.extend(tier)
        base = branch["prefix"] if branch["prefix"] != "/" else self.target.base_path
        for item in items:
            path = normalize_path(base.rstrip("/") + "/" + item)
            if path and path not in pool and path_hash(path) not in self.tried \
                    and self._owner(path) == branch["prefix"]:
                pool[path] = Candidate(path, "seclists", "_generic", tuple(split_words(item)),
                                       sources={"seclists"})
        return list(pool.values())

    def _escalate(self, branch):
        """Leo một tầng wordlist nếu còn; trả True khi đã leo. Gọi dưới self._state."""
        if branch.get("tier", 0) + 1 >= len(generic_tiers(self.params.tier_dir or self.params.seclists_dir)):
            return False
        branch["tier"] = branch.get("tier", 0) + 1
        self.journal.append("branch_tier", {"prefix": branch["prefix"], "tier": branch["tier"]})
        self.log.info("branch", "tier_up", branch=branch["prefix"], tier=branch["tier"])
        return True

    def _plentiful(self):
        """Budget fuzz còn dư: request gần như không tốn, đừng đóng nhánh còn ứng viên."""
        return self.affordable() >= self.budget.max_requests * self.params.plentiful_share

    def _patience(self):
        """Hệ số kiên nhẫn của critic theo budget còn lại trên mỗi nhánh mở (1 = chật, tối đa 3)."""
        open_count = max(1, sum(not b["closed"] for b in self.branches))
        return max(1.0, min(3.0, max(0, self.affordable()) / open_count / 1500))

    def _turn_limit(self):
        """max_turns=0: tự tính theo budget (cầu chì chống lặp, không phải điều kiện dừng thường)."""
        if self.params.max_turns:
            return self.params.max_turns
        fuzz = self.budget.max_requests * (1 - self.params.control_reserve)
        return max(40, math.ceil(2 * fuzz / max(1, self.params.batch)))

    def _revive(self):
        """Mọi nhánh đã đóng mà budget fuzz còn dư: mở lại nhánh đóng vì critic/LLM/hết ứng viên ở
        tầng wordlist kế tiếp (mỗi nhánh tối đa max_revive lần). Nhánh đóng vì host (nothing_sent,
        sự cố) không hồi sinh. Trả True nếu có nhánh được mở lại."""
        floor = max(2 * self.params.batch, self.budget.max_requests * self.params.sweep_min_share)
        if self.stop_reason or self.budget.stop_reason or self.affordable() < floor:
            return False
        with self._state:
            revived = []
            for branch in self.branches:
                reason = branch["closed"] or ""
                if not reason or reason in ("nothing_sent", "planner_incident") \
                        or branch.get("revived", 0) >= self.params.max_revive:
                    continue
                branch["revived"] = branch.get("revived", 0) + 1
                self._escalate(branch)
                if not self._candidates(branch):
                    continue
                # Giữ nguyên history (lesson prefix/graph/báo cáo tính tổng trên nó); critic và _pick
                # chỉ nhìn các lượt từ mốc `since` — xoá history làm lesson ghi "/api: 0 hit" dù có 15.
                branch.update(closed=None, streak=0, replanned=False, last_chance=False, signatures=[],
                              note=None, recent=[], since=len(branch["history"]))
                revived.append(branch)
            if not revived:
                return False
            share = max(0, self.affordable()) // len(revived)
            for branch in revived:
                branch["budget"] = branch["spent"] + share
            self.journal.append("branch_revive", {"prefixes": [b["prefix"] for b in revived],
                                                  "budget": share,
                                                  "tiers": {b["prefix"]: b.get("tier", 0) for b in revived}})
        self.log.info("branch", "revived", branches=[b["prefix"] for b in revived], budget=share)
        return True

    def _decide(self, role, operation, allowed, state, default, *, branch=None, turn=None, **meta):
        """Hỏi LLM (qua MCP), ghi cả hai lựa chọn, trả về quyết định được dùng."""
        llm = None
        started = time.monotonic()
        raw = self.brain.ask(role, operation, {n: ROLE_TOOLS[role][n] for n in allowed}, state)
        if raw is not None:
            self.llm_latency = (self.llm_latency + [time.monotonic() - started])[-10:]
            llm = self.tools.call(role, raw)
            if llm is not None and llm["action"] not in allowed:
                self.log.warning("tools", "denied", action=llm["action"], reason="not_valid_now")
                llm = None
        use_llm = llm is not None and self.params.rollout == "act"
        used = llm if use_llm else default
        deviates = bool(use_llm and (used["args"].get("skip") or used["args"].get("rewind")))
        if use_llm and operation == "plan_write":
            deviates = deviates or [r["prefix"] for r in used["args"]["branches"]] != \
                [r["prefix"] for r in default["args"]["branches"]]
        with self._state:
            self.decisions += 1
            number = f"{self.epoch}:{self.decisions}"
            self.journal.append("decision", dict(meta, n=number, actor=role if branch is None else
                                                 f"branch:{branch}", type=operation, branch=branch, turn=turn,
                                                 source="llm" if use_llm else "code", used=used,
                                                 llm_choice=llm, baseline_choice=default, deviates=deviates))
        self.log.info("decision", operation, n=number, source="llm" if use_llm else "code", branch=branch,
                      action=used["action"], why=used["why"], expected=used["expected"], args=used["args"])
        return dict(used, source="llm" if use_llm else "code", n=number)

    def _plan(self):
        prefixes = self._prefixes()[:self.params.max_branches - 1] + ["/"]
        self.branches = [self._new_branch(p) for p in prefixes]
        share = max(0, self.affordable()) // len(self.branches)
        weights = self._prefix_weights(prefixes)
        shares = reflect.split_budget(max(0, self.affordable()), weights)
        steered = {p: w for p, w in weights.items() if w != 1.0}
        why = (f"chia {max(0, self.affordable())} request cho {len(prefixes)} nhánh theo lesson prefix {steered}"
               if steered else f"chia đều {share} request cho {len(prefixes)} nhánh")
        default = {"action": "plan.write", "why": why, "expected": {},
                   "args": {"branches": [{"prefix": p, "budget": shares[p]} for p in prefixes], "skip": []}}
        state = {"playbook": ["grounding", "context", "plan", "fuzz endpoints", "fuzz params", "lessons"],
                 "branches": [{"prefix": p, "observed": sum(self._owner(x) == p for x in self.observed)}
                              for p in prefixes],
                 "affordable_requests": self.affordable(), "y_base": self.y_base,
                 "context": self.context, "technologies": self._techs(), "knowledge": self.priors,
                 "prefix_steer": steered,
                 "observed_paths": self.observed[:80]}
        plan = self._decide("planner", "plan_write", ["plan.write"], state, default)
        wanted = {r["prefix"]: r["budget"] for r in plan["args"]["branches"] if r["prefix"] in prefixes}
        order = list(wanted) + [p for p in prefixes if p not in wanted]
        total = sum(wanted.get(p, shares[p]) for p in order) or 1
        scale = min(1.0, max(0, self.affordable()) / total)
        self.branches = [self._new_branch(p, int(wanted.get(p, shares[p]) * scale)) for p in order]
        # Param là pha rẻ nhất và giá trị nhất (tham số thật trên endpoint crawl được: /register,
        # /cart, bộ lọc collection...). KHÔNG cho planner LLM bỏ nó — run coolmate 20261129T002936Z
        # bỏ "params" rồi đốt ~2000 request vào nhánh path 0-hit, báo cáo mất sạch tham số.
        self.skip_stages = [s for s in plan["args"]["skip"] if s != "params"]
        self.planned = True
        self.log.info("plan", "branches", skip=self.skip_stages,
                      branches=[{k: b[k] for k in ("prefix", "budget")} for b in self.branches])
        self._tune("plan")
        self._checkpoint("plan")

    def _prefix_weights(self, prefixes):
        """P3: trọng số chia budget từ lịch sử nhánh của CHÍNH host này (reflect.prefix_weights).

        Không graph / tắt steer / lỗi đọc -> chia đều. Chỉ dịch, không bao giờ về 0."""
        weights = {p: 1.0 for p in prefixes}
        if self.graph is None or not self.params.prefix_steer:
            return weights
        try:
            weights = reflect.prefix_weights(self.graph.prefix_history(self.target.host, self.target.port),
                                             prefixes)
        except Exception:
            self.log.exception("graph", "steer_read_failed")
            return {p: 1.0 for p in prefixes}
        steered = {p: w for p, w in weights.items() if w != 1.0}
        if steered:
            self.journal.append("steer", {"weights": steered})
            self.log.info("plan", "steer", weights=steered)
        return weights

    def _close(self, branch, reason):
        with self._state:
            if branch["closed"]:
                return
            branch["closed"] = reason
            left = max(0, branch["budget"] - branch["spent"])
            open_branches = [b for b in self.branches if not b["closed"]]
            for other in open_branches:   # trả ngân sách còn lại về hàng đợi
                other["budget"] += left // len(open_branches)
            self.journal.append("branch_closed", {"prefix": branch["prefix"], "reason": reason,
                                                  "spent": branch["spent"], "returned": left})
        self.log.info("branch", "closed", branch=branch["prefix"], reason=reason, spent=branch["spent"],
                      returned=left)

    def _open(self, prefix, reason):
        """Mở nhánh nếu prefix là cha của dữ liệu đã thấy và còn chỗ."""
        with self._state:
            known = {b["prefix"] for b in self.branches}
            seen = self.observed + self.confirmed
            if prefix in known or prefix == "/" or len(self.branches) >= self.params.max_branches \
                    or not any(p == prefix or p.startswith(prefix + "/") for p in seen):
                return
            share = max(0, self.affordable()) // (1 + sum(not b["closed"] for b in self.branches))
            self.branches.append(self._new_branch(prefix, share))
            self.journal.append("branch_open", {"prefix": prefix, "budget": share, "reason": reason})
        self.log.info("branch", "opened", branch=prefix, budget=share, reason=reason)

    def _pick(self, busy):
        """Nhánh chưa chạy theo thứ tự kế hoạch, sau đó Thompson Beta(1, 9) (T-8.0)."""
        free = [b for b in self.branches if not b["closed"] and b["prefix"] not in busy]
        for branch in free:
            if not branch["history"][branch.get("since", 0):]:
                return branch

        def draw(branch):
            hits = sum(t["rewarded"] for t in branch["history"])
            sent = sum(t["sent"] for t in branch["history"])
            return self.rng.betavariate(1 + hits, 9 + max(0, sent - hits))

        return max(free, key=draw) if free else None

    def agent_count(self):
        """n_max = min(6, ceil(1 + r*L/b)), L đo từ các lượt LLM gần nhất."""
        if self.tuning.get("agents"):
            return max(1, min(self.params.agents or 6, self.tuning["agents"]))
        if self.params.agents:
            return self.params.agents
        if not self.llm_latency:
            return 1   # không có thời gian "nghĩ" thì thêm agent chỉ xếp hàng chờ token
        rate = float(self.config["http_rate_limit"])
        latency = statistics.mean(self.llm_latency)
        return max(1, min(6, math.ceil(1 + rate * latency / self.params.batch)))

    def _loop(self):
        """S4: hàng đợi nhánh; agent nào xong lượt thì nhả slot."""
        busy, since_review = {}, 0
        with ThreadPoolExecutor(max_workers=6, thread_name_prefix="agent") as pool:
            while True:
                while len(busy) < self.agent_count() and not self.stop_reason:
                    with self._state:
                        if self.budget.stop_reason:
                            self.stop_reason = "stopped_" + self.budget.stop_reason
                        elif self.affordable() <= 0:
                            self.stop_reason = None if busy else "budget_reserve"
                            break
                        elif self.turn >= self._turn_limit():
                            self.stop_reason = "max_turns"
                        if self.stop_reason:
                            break
                        branch = self._pick({b["prefix"] for b in busy.values()})
                        if branch is None:
                            break
                        self.turn += 1
                        number = self.turn
                    context = contextvars.copy_context()
                    busy[pool.submit(context.run, self._turn, branch, number)] = branch
                if not busy:
                    # Không còn nhánh mở: budget dư thì hồi sinh nhánh ở tầng wordlist sau
                    # thay vì dừng all_branches_closed khi mới dùng ~20% budget.
                    if not self.stop_reason and self._revive():
                        continue
                    break
                done, _ = wait(list(busy), return_when=FIRST_COMPLETED)
                for future in done:
                    busy.pop(future)
                    error = future.exception()
                    if isinstance(error, HostUnavailable):
                        self.stop_reason = str(error.args[0])
                    elif isinstance(error, PipelineStopped):
                        self.stop_reason = "stopped_" + str(error.args[0])
                    elif error is not None:
                        wait(list(busy))
                        raise error
                    since_review += 1
                    self._checkpoint(f"turn_{self.turn}_{since_review}")
                open_count = sum(not b["closed"] for b in self.branches)
                if since_review >= max(3, open_count) and not busy and not self.stop_reason:
                    since_review = 0
                    self._review_plan()
        if not self.stop_reason:
            self.stop_reason = "all_branches_closed"

    def _review_plan(self):
        """Giữa các vòng: planner chuyển ngân sách, đóng/mở nhánh."""
        if not self.brain.enabled or all(b["closed"] for b in self.branches):
            return
        default = {"action": "budget.allocate", "why": "giữ nguyên phân bổ", "expected": {},
                   "args": {"budgets": {}, "close": [], "open": []}}
        state = {"affordable_requests": self.affordable(), "confirmed": self.confirmed[-40:],
                 "branches": [{"prefix": b["prefix"], "budget": b["budget"], "spent": b["spent"],
                               "closed": b["closed"], "history": b["history"][-3:]} for b in self.branches]}
        args = self._decide("planner", "budget", ["budget.allocate"], state, default, turn=self.turn)["args"]
        for branch in [b for b in self.branches if not b["closed"]]:
            if branch["prefix"] in args["budgets"]:
                branch["budget"] = branch["spent"] + min(args["budgets"][branch["prefix"]],
                                                         max(0, self.affordable()))
            if branch["prefix"] in args["close"]:
                self._close(branch, "planner")
        for prefix in args["open"]:
            self._open(prefix.rstrip("/"), "planner")
        self._tune("review")

    def _limits(self):
        """Trần người điều hành cho run.tune: --rate (qua engine), --timeout, --inflight, --agents."""
        return {"rate": float(self.engine.rate_limit(self.target.host)),
                "inflight": self.params.inflight or 16, "agents": self.params.agents or 6,
                "timeout": float(self.config["http_timeout_seconds"])}

    def _tune(self, reason):
        """Planner chọn chỉ số chạy cho tình hình hiện tại; code kẹp dưới trần người điều hành.
        Không LLM thì không làm gì (đường tất định giữ nguyên). AIMD/breaker/cooldown vẫn chạy bên
        dưới: trần ở đây chỉ là mức tối đa planner cho phép, target quá tải thì engine vẫn lùi."""
        if not self.brain.enabled or self.budget.stop_reason:
            return
        host = self.engine.snapshot().get(self.target.host, {})
        with self._state:
            current = {"rate": host.get("rate_ceiling"), "rps_now": host.get("rps"),
                       "timeout": self.tuning.get("timeout"), "inflight": self._inflight(self.http),
                       "agents": self.agent_count()}
            state = {"reason": reason, "operator_limits": self._limits(), "current": current,
                     "engine": host, "requests_spent": self.spent(), "requests_left": self.remaining(),
                     "confirmed": len(self.confirmed), "y_base": self.y_base,
                     "llm_seconds": round(statistics.mean(self.llm_latency), 2) if self.llm_latency else None,
                     "branches": [{"prefix": b["prefix"], "spent": b["spent"], "closed": b["closed"],
                                   "hits": sum(t["hits"] for t in b["history"]),
                                   "unstable": sum(t["unstable"] for t in b["history"])}
                                  for b in self.branches]}
        default = {"action": "run.tune", "why": "giữ nguyên chỉ số", "expected": {}, "args": {}}
        plan = self._decide("planner", "tune", ["run.tune"], state, default, turn=self.turn)
        if plan["source"] == "llm" and plan["args"]:
            self._apply_tuning(plan["args"], plan["n"])

    def _apply_tuning(self, wanted, decision):
        limits = self._limits()
        applied = dict(self.tuning)
        for key in ("inflight", "agents"):
            if key in wanted:
                applied[key] = max(1, min(limits[key], int(wanted[key])))
        if "timeout" in wanted:
            applied["timeout"] = max(1.0, min(limits["timeout"], float(wanted["timeout"])))
        if "rate" in wanted or "timeout" in wanted:
            done = self.engine.tune(self.target.host, rate=wanted.get("rate"), timeout=applied.get("timeout"))
            applied.update(done)
            for engine, factor in list(self._engines):
                if engine is not self.engine:
                    engine.tune(self.target.host, rate=None if "rate" not in done else done["rate"] * factor,
                                timeout=applied.get("timeout"))
        with self._state:
            self.tuning = applied
            self.journal.append("tuning", {"n": decision, "requested": dict(wanted), "applied": applied,
                                           "limits": limits})
        self.log.info("tuning", "applied", n=decision, requested=wanted, applied=applied, limits=limits)

    def _incident(self, kind, payload):
        """Ghi nhận sự cố (có thể từ callback engine đang giữ khoá): chỉ xếp hàng, KHÔNG gọi LLM ở đây."""
        if not self.brain.enabled:
            return
        with self._incident_lock:
            self._incidents = (self._incidents + [dict(payload, event=kind)])[-20:]

    def _resolve_incident(self, kind, label):
        """Sentinel đã chứng minh host khỏe ngay sau lần mở breaker (5xx là câu trả lời của app):
        rút sự cố đó khỏi hàng đợi để planner không pause/hạ rate vì một sự cố đã bị bác bỏ (bằng
        chứng: Juice Shop 20261210T2200, planner hạ 16 -> 0,5 rps sau 6 lần mở đã được dismiss)."""
        with self._incident_lock:
            for index in range(len(self._incidents) - 1, -1, -1):
                item = self._incidents[index]
                if item.get("event") == kind and item.get("profile") == label:
                    del self._incidents[index]
                    self.log.info("incident", "resolved", incident=kind, profile=label, reason="sentinel_healthy")
                    return

    def _gate(self):
        """Gọi quanh mỗi fetch. Có sự cố chờ: luồng này xử lý; luồng khác đang xử lý: chờ quyết định.
        Bỏ qua nếu luồng đang giữ `_state` (planner cần khoá đó, chờ ở đây sẽ deadlock). Giữ `_verify`
        thì vẫn xử lý: thứ tự khoá luôn là _verify → _state và `_react` không lấy `_verify` — nhờ vậy
        sự cố xảy ra giữa lúc verifier gửi request (sentinel/baseline) không bị bỏ lỡ."""
        if not self._incidents and not self._react_lock.locked():
            return
        if self._state._is_owned():
            return
        if self._incidents:
            self._react()
        if self._react_lock.locked():
            with self._react_lock:
                pass

    def _react(self):
        """Planner LLM xử lý các sự cố đang chờ (gọi từ `_gate`, không giữ khoá HostRun); một luồng
        xử lý, luồng khác chờ ở `_gate`. Mặc định (code) là để engine tự lùi (AIMD/cooldown/breaker)."""
        if not self._incidents or not self._react_lock.acquire(blocking=False):
            return
        try:
            with self._incident_lock:
                events, self._incidents = self._incidents, []
            if not events or self.budget.stop_reason or self.incident_calls >= self.params.max_incidents:
                if events:
                    self.log.info("incident", "skipped", events=[e["event"] for e in events],
                                  reason="stopped" if self.budget.stop_reason else "max_incidents")
                return
            self.incident_calls += 1
            host = self.engine.snapshot().get(self.target.host, {})
            evidence = self._incident_evidence()
            with self._state:
                state = {"events": events, "operator_limits": self._limits(), "current_tuning": self.tuning,
                         "engine": host, "evidence": evidence, "requests_spent": self.spent(), "requests_left": self.remaining(),
                         "seconds_left": round(current_runtime().deadline - time.monotonic(), 1),
                         "phase": self.phase.get(), "incidents_handled": self.incident_calls - 1,
                         "branches": [{"prefix": b["prefix"], "spent": b["spent"], "closed": b["closed"],
                                       "hits": sum(t["hits"] for t in b["history"]),
                                       "recent_status": dict(Counter(str(r.get("status_code"))
                                                                     for r in b["recent"]))}
                                      for b in self.branches]}
            default = {"action": "incident.respond", "why": "để engine tự lùi (AIMD/cooldown/breaker)",
                       "expected": {}, "args": {"pause": 0.0, "close": []}}
            plan = self._decide("planner", "incident", ["incident.respond"], state, default, turn=self.turn,
                                events=sorted({e["event"] for e in events}))
            if plan["source"] != "llm":
                return
            args = plan["args"]
            tune = {k: args[k] for k in TUNE_RANGES if k in args}
            if tune:
                self._apply_tuning(tune, plan["n"])
            if args.get("pause"):
                self._pause(args["pause"], plan["n"])
            for branch in [b for b in self.branches if not b["closed"] and b["prefix"] in args.get("close", [])]:
                self._close(branch, "planner_incident")
        finally:
            self._react_lock.release()

    def _incident_evidence(self):
        """Bằng chứng đo được cho planner, theo từng engine (ẩn danh / mỗi profile): planner chỉ thấy
        tên sự cố thì coi mọi breaker_open là "target đang chặn" và hạ rate, kể cả khi 5xx là câu trả
        lời nhanh, đồng dạng của ứng dụng (Juice Shop 20261210T2200: 16 -> 0,5 rps vô ích)."""
        with self._state:
            engines = dict(self._latest_engine)
        rows = {}
        for label, engine in engines.items():
            try:
                found = engine.evidence(self.target.host)
            except Exception:   # bằng chứng là phụ: lỗi ở đây không được chặn xử lý sự cố
                self.log.exception("incident", "evidence_failed", profile=label)
                continue
            if found is not None:
                rows[label or "anonymous"] = found
        return rows

    def _pause(self, seconds, decision):
        """Ngưng gửi theo yêu cầu planner; không quá MAX_PAUSE và 1/4 thời gian còn lại của phiên."""
        left = max(0.0, current_runtime().deadline - time.monotonic())
        wanted = float(seconds)
        seconds = max(0.0, min(wanted, MAX_PAUSE, left * 0.25))
        remaining = self.engine.pause(self.target.host, seconds)
        for engine, _factor in list(self._engines):
            if engine is not self.engine:
                engine.pause(self.target.host, seconds)
        self.journal.append("pause", {"n": decision, "requested": wanted, "applied": round(seconds, 3),
                                      "cooldown_seconds": remaining})
        self.log.info("incident", "pause", n=decision, requested=wanted, applied=round(seconds, 3))

    def _rank(self, branch, candidates):
        """LLM chấm top 80 theo thứ tự tất định; chỉ nhận path có trong danh sách."""
        if not self.brain.enabled:
            return
        with self._state:
            ordered = sorted(candidates, key=lambda c: (-self.ranker.score(c), c.path))
            top = [c.path for c in ordered if c.path not in self.ranker.llm_scores][:RANK_TOP]
        if len(top) < 10:
            return
        default = {"action": "wordlist.rank", "why": "thứ tự S(c) không có P_LLM", "expected": {},
                   "args": {"scores": {}}}
        state = {"branch": branch["prefix"], "context": self.context, "candidates": top,
                 "confirmed": self.confirmed[-30:]}
        scores = self._decide("branch agent", "rank", ["wordlist.rank"], state, default,
                              branch=branch["prefix"])["args"]["scores"]
        with self._state:
            for path in top:
                if path in scores:
                    self.ranker.llm_scores[path] = scores[path] / 10

    def _turn(self, branch, number):
        prefix = branch["prefix"]
        with self._state:
            room = min(branch["budget"] - branch["spent"], self.affordable())
            if room > 0:
                candidates = self._candidates(branch)
                while not candidates and self._escalate(branch):
                    candidates = self._candidates(branch)
            plentiful = self._plentiful()
        if room <= 0:
            return self._close(branch, "branch_budget")
        size = min(self.params.batch, room, len(candidates))
        default = ({"action": "fuzz.endpoints", "why": f"{len(candidates)} candidate chưa thử",
                    "expected": {}, "args": {"batch": size, "words": {}}} if candidates else
                   {"action": "branch.complete", "why": "0 candidate chưa thử", "expected": {}, "args": {}})
        with self._state:
            state = {"your_branch": prefix,
                     "other_branches": [b["prefix"] for b in self.branches if b is not branch],
                     "budget_left": room, "y_base": self.y_base, "history": branch["history"][-3:],
                     "critic_note": branch["note"], "candidates_available": len(candidates),
                     "confirmed": [p for p in self.confirmed if self._owner(p) == prefix][-30:],
                     "observed": [p for p in self.observed if self._owner(p) == prefix][:40],
                     "cooccurring": self._cooccurring(prefix), "naming": self.model.style_for(prefix),
                     "budget_plentiful": plentiful,
                     "request_cost": ("cheap: budget is plentiful; keep fuzzing while candidates remain, "
                                      "late hits after empty batches are normal" if plentiful else
                                      "scarce: prefer the best candidates")}
        allowed = ["fuzz.endpoints", "verify.calibrate", "branch.propose", "branch.complete"]
        plan = self._decide("branch agent", "branch_turn", allowed, state, default, branch=prefix, turn=number)
        if plan["action"] == "branch.complete" and plan["source"] == "llm" and candidates and plentiful:
            # Bằng chứng bench 10–11/12: LLM đóng VAmPI `/` khi còn 6251 ứng viên, crAPI /community
            # còn 3535 ("not worth the remaining budget") rồi run dừng ở ~18% budget. Budget dư
            # thì code từ chối; LLM vẫn chọn batch/từ vựng ở lượt sau.
            self.journal.append("complete_overridden", {"n": plan["n"], "branch": prefix,
                                                        "candidates": len(candidates)})
            self.log.info("decision", "complete_overridden", branch=prefix, candidates=len(candidates))
            plan = dict(default, n=plan["n"], source=plan["source"])
        if plan["action"] == "branch.complete":
            return self._close(branch, "agent_complete" if plan["source"] == "llm" else "no_candidates")
        if plan["action"] == "branch.propose":
            self._open(plan["args"]["prefix"], "proposed_by:" + prefix)
            # đề xuất không tốn lượt fuzz: lùi về default nhưng GIỮ n/source của quyết định này,
            # vì _send (dòng dưới) và decision_result cần plan["n"]/plan["source"] (nếu không -> KeyError 'n').
            plan = dict(default, n=plan["n"], source=plan["source"])
            if plan["action"] == "branch.complete":
                return self._close(branch, "no_candidates")
        if plan["action"] == "verify.calibrate":
            with self._verify:
                self.verifier.recalibrate([prefix.rstrip("/") + "/"])
            with self._state:
                branch["history"].append({"sent": 0, "hits": 0, "rewarded": 0, "unstable": 0,
                                          "expected_new_tp": None})
            return None
        with self._state:
            if plan["args"]["words"]:
                for axis, items in plan["args"]["words"].items():
                    branch["words"][axis] = list(dict.fromkeys(branch["words"].get(axis, []) + items))[-60:]
                candidates = self._candidates(branch)
            while not candidates and self._escalate(branch):
                candidates = self._candidates(branch)
        if not candidates:
            return self._close(branch, "no_candidates")
        self._rank(branch, candidates)
        with self._state:
            room = max(0, min(plan["args"]["batch"], room, self.affordable()))
            batch = self.ranker.select(candidates, room, rng=self.rng) if room else []
            # Đánh dấu `tried` ngay khi chọn (dưới khóa): hai nhánh song song mà prefix cùng phủ
            # một path sẽ không còn cùng reserve nó — dedup phải ở thời điểm chọn, không phải sau verify.
            for candidate in batch:
                self._mark(candidate.path)
            self.reserved_budget += len(batch)
        try:
            sent, hits, verdicts = self._send(batch, prefix, plan["n"])
        finally:
            with self._state:
                self.reserved_budget -= len(batch)
        with self._state:
            # request của nhánh = candidate + lần lặp xác minh (control tính vào phần dự trữ)
            cost = sent + sum(v["signals"].get("S4") is not None for v in verdicts)
            branch["spent"] += cost
            mine = {v["path"] for v in verdicts}
            templates = Counter(template(p) for p in self.confirmed
                                if self._owner(p) == prefix and p not in mine)
            rewarded = 0
            for verdict in verdicts:
                if verdict["verdict"] in HIT:
                    key = template(verdict["path"])
                    templates[key] += 1
                    rewarded += templates[key] <= self.params.template_k
            result = {"sent": sent, "hits": hits, "rewarded": rewarded,
                      "unstable": sum(v["verdict"] == "unstable" for v in verdicts),
                      "expected_new_tp": plan["expected"].get("new_tp") if plan["source"] == "llm" else None}
            branch["history"].append(result)
            branch["recent"] = (branch["recent"] + [{k: v.get(k) for k in
                                ("path", "status_code", "content_length", "verdict")} for v in verdicts])[-50:]
            self.journal.append("decision_result", {"n": plan["n"], "branch": prefix, "requests": cost, **result})
            self.log.info("branch", "turn", branch=prefix, turn=number, requests=cost,
                          budget_left=self.remaining(), **result)
            self._rebuild()
            for found in self._prefixes():
                if any(p.startswith(found + "/") for p in self.confirmed):
                    self._open(found, "feedback")
            signature = json.dumps([plan["args"]["words"], plan["args"]["batch"]], sort_keys=True)
            branch["signatures"] = (branch["signatures"] + [signature])[-3:]
        if sent == 0:
            return self._close(branch, "nothing_sent")
        self._review(branch, plan["n"])
        return None

    def _cooccurring(self, prefix):
        if self.graph is None:
            return []
        words = split_words(prefix)
        try:
            return self.graph.cooccur(words[-1]) if words else []
        except Exception:
            self.log.exception("graph", "read_failed")
            return []

    def _review(self, branch, decision):
        n = self.params.baseline_batch
        y_floor = critic.wilson_lower(round((self.y_base or 0.0) * n), n)   # baseline 50 req rất nhiễu
        window = branch["history"][branch.get("since", 0):]   # sau hồi sinh: chỉ các lượt mới
        found = critic.signals(window, branch["recent"], y_floor)
        recent = window[-3:]
        if len(branch["signatures"]) == 3 and len(set(branch["signatures"])) == 1 \
                and not sum(t["hits"] for t in recent):
            found.append({"signal": "repeated_call", "value": 3})
        level, branch["streak"] = critic.tier(found, branch["streak"], branch["replanned"],
                                              patience=self._patience())
        # repeated_call ép leo bậc chỉ khi budget chật: offline mọi lượt đều cùng chữ ký (words {},
        # batch 100) nên tín hiệu này chỉ là bản sao của "3 lượt trắng" (Juice `/` bị đóng vì nó).
        if any(s["signal"] == "repeated_call" for s in found) and level in ("green", "yellow") \
                and self._patience() <= 1.0:
            level = "red" if branch["replanned"] else "orange"
        branch["note"] = found or None
        if found:
            self.journal.append("critic", {"prefix": branch["prefix"], "tier": level, "signals": found})
            self.log.info("critic", level, branch=branch["prefix"], signals=found)
        if any(s["signal"] == "uniform_response" for s in found):
            with self._verify:
                self.verifier.recalibrate(sorted({parent_dir(v["path"]) for v in branch["recent"]}))
            branch["recent"] = []
        if branch["last_chance"] and level != "green":
            return self._close(branch, "critic_red")
        branch["last_chance"] = False
        if level not in ("orange", "red"):
            return None
        if level == "orange":
            default = {"action": "plan.revise", "why": "tín hiệu kéo dài: hiệu chỉnh lại baseline",
                       "expected": {}, "args": {"decision": "replan", "words": {}, "recalibrate": True,
                                                "rewind": None,
                                                "hypotheses": ["baseline sai", "nhánh thật sự ít endpoint"]}}
        else:
            default = {"action": "plan.revise", "why": "đã re-plan mà vẫn kém: đóng nhánh", "expected": {},
                       "args": {"decision": "close", "words": {}, "recalibrate": False, "rewind": None,
                                "hypotheses": []}}
        history = []
        if self.graph is not None:
            try:
                history = self.graph.decision_history(branch["prefix"])[-5:]
            except Exception:
                self.log.exception("graph", "read_failed")
        state = {"branch": branch["prefix"], "tier": level, "signals": found, "history": branch["history"][-5:],
                 "words_so_far": branch["words"], "y_base": self.y_base, "past_decisions": history,
                 "rewinds_left": self.params.max_rewind - self.rewinds,
                 "confirmed": [p for p in self.confirmed if self._owner(p) == branch["prefix"]][-30:]}
        args = self._decide("planner", "critic_" + level, ["plan.revise"], state, default,
                            branch=None, tier=level, triggered_by=decision)["args"]
        if args["decision"] == "close":
            return self._close(branch, "critic_" + level)
        with self._state:
            for axis, items in args["words"].items():
                branch["words"][axis] = list(dict.fromkeys(branch["words"].get(axis, []) + items))[-60:]
            rewind = args["rewind"] and self.rewinds < self.params.max_rewind
            if rewind:
                self.rewinds += 1
        if args["recalibrate"]:
            with self._verify:
                self.verifier.recalibrate([branch["prefix"].rstrip("/") + "/"])
        if rewind:
            self.log.info("plan", "rewind", stage="context", count=self.rewinds)
            self._infer_context()
        branch["last_chance"] = level == "red"   # đỏ: đúng một batch cuối
        branch["replanned"], branch["streak"], branch["signatures"] = True, 0, []
        return None

    # ------------------------------------------------------------ F-9 auth -----------
    def _auth_early(self):
        """Pha xác thực SỚM — ngay sau plan, TRƯỚC vòng fuzz ẩn danh. Với mỗi credential: đăng nhập
        (hoặc dùng token cấp sẵn) rồi gửi lại các endpoint client đã lộ (HAR/JS/crawl/spec) kèm token
        qua `_probe_with_token`. Gateway trả 401 đồng nhất nên chỉ token mới tách endpoint thật (200)
        khỏi tường 401; phải dùng token khi host còn phản hồi vì vòng fuzz có thể kích WAF/breaker làm
        host unreachable và tiêu hết deadline/ngân sách trước khi tới auth. Idempotent qua `auth_probed`
        (at-most-once cả khi resume); không có profile thì no-op, nên scan không-auth giữ nguyên hành vi.
        Lỗi host giữa chừng được `_probe_with_token` nuốt qua STOPS, không làm abort pipeline."""
        if not self.profiles or self.budget.stop_reason:
            return
        self.phase.value = "auth_probe"
        for profile in self.profiles:
            if profile.name in self.auth_probed or profile.name in self.auth_dropped or self.remaining() <= 10:
                continue
            try:
                self._ensure_recipe(profile)
                profile.headers()
            except AuthError as exc:
                # chưa gửi request nào qua engine: KHÔNG ghi auth_probed, pha differential (hoặc lần
                # resume sau khi operator sửa env/cấu hình) còn được thử reveal với profile này
                self.log.error("auth", "profile_unusable", profile=profile.name, reason=str(exc))
                self.journal.append("auth_unusable", {"profile": profile.name, "reason": str(exc)})
                continue
            self.auth_probed.append(profile.name)
            engine = self._new_engine(credentials=profile.headers, label=profile.name, rate_factor=0.5)
            http = _Journaled(self, engine, kind="auth")
            verifier = self._new_verifier(http)
            start = self.budget.requests   # crawl có auth + reveal dùng CHUNG trần reveal_cap
            self._profile_sentinel(http)
            if self._auth_crawl(profile, _Journaled(self, engine, kind="auth_crawl"), verifier):
                self._probe_with_token(http, verifier, profile, with_parameters=False, start=start)
            self._rebuild()
            self._checkpoint("auth_early_" + profile.name)

    def _differential(self):
        """Mỗi credential: gọi lại endpoint 401/403, rồi fuzz một batch dưới các prefix đó."""
        if not self.profiles or self.budget.stop_reason:
            return
        closed = sorted(p for p, f in self.findings.items() if f["verdict"] == "auth_required")
        verified = sorted(p for p, f in self.findings.items() if f["verdict"] == "verified")
        for profile in self.profiles:
            if profile.name in self.auth_done or profile.name in self.auth_dropped or self.remaining() <= 10:
                continue
            try:
                self._ensure_recipe(profile)
                profile.headers()
            except AuthError as exc:
                self.log.error("auth", "profile_unusable", profile=profile.name, reason=str(exc))
                self.journal.append("auth_unusable", {"profile": profile.name, "reason": str(exc)})
                continue
            self.auth_done.append(profile.name)
            engine = self._new_engine(credentials=profile.headers, label=profile.name, rate_factor=0.5)
            http = _Journaled(self, engine, kind="auth")
            verifier = self._new_verifier(http)
            self._profile_sentinel(http)
            expired = False
            for path in (closed + verified)[:40]:
                if self.remaining() <= 6:
                    break
                try:
                    response = self._authed_fetch(http, profile, path)
                except _CredentialDropped:
                    expired = True
                    break
                status = response.get("status_code")
                anonymous = self.findings[path]["status_code"]
                row = {"profile": profile.name, "path": path, "anonymous": anonymous, "authenticated": status}
                self.auth_results.append(row)
                self.journal.append("auth_diff", row)
                if status == 200 and anonymous in (401, 403):
                    self.log.info("finding", "auth_unlocked", **row)
                if status == 200:
                    try:
                        keys = json.loads(response.get("body") or "")
                    except ValueError:
                        continue
                    for key in keys if isinstance(keys, dict) else ():
                        self.grounding.add_parameter(key, "auth_json", path)
            if not expired and closed and self.affordable() > 0:
                pool = [Candidate(normalize_path(p + "/" + item), "feedback", "_auth",
                                  tuple(split_words(item)), sources={"feedback"})
                        for p in closed[:5] for item in generic_paths(self.params.seclists_dir)[:60]
                        if normalize_path(p + "/" + item)]
                pool = [c for c in pool if path_hash(c.path) not in self.tried]
                batch = self.ranker.select(pool, min(self.params.auth_batch, self.affordable()), rng=self.rng)
                _sent, _hits, verdicts = self._send(batch, None, None, http=http, verifier=verifier,
                                                    profile=profile.name)
                for verdict in verdicts:
                    if verdict["verdict"] in HIT:
                        row = {"profile": profile.name, "path": verdict["path"], "anonymous": None,
                               "authenticated": verdict["status_code"]}
                        self.auth_results.append(row)
                        self.journal.append("auth_diff", row)
                        self.confirmed.append(verdict["path"])   # đưa lại vào mô hình
            if not expired:
                if profile.name in self.auth_probed:
                    # reveal đã chạy sớm; giờ mới dò tham số có token (tốn kém) để không bỏ đói vòng fuzz
                    revealed = [p for p, f in sorted(self.findings.items())
                                if f.get("source") == "auth_probe" and f.get("status_code") == 200
                                and f.get("profile") == profile.name]
                    self._token_parameters(http, profile, revealed)
                else:
                    self._probe_with_token(http, verifier, profile)
            self._rebuild()
            self._checkpoint("auth_" + str(len(self.auth_done)))

    # ------------------------------------------------------------ phiên đăng nhập -----
    def _ensure_recipe(self, profile):
        """Profile `auto`: planner suy ra cách đăng nhập từ bản tóm tắt trang login (chỉ tên/kiểu
        field, không giá trị). Code kiểm công thức theo form thật (Profile.set_recipe); bị từ chối thì
        dùng heuristic tất định. LLM tắt: heuristic. AuthError lan ra để người gọi đánh dấu unusable."""
        if not getattr(profile, "needs_recipe", False):
            return
        summary = profile.inspect()
        fallback = profile.default_recipe(summary)
        default = {"action": "auth.recipe", "why": "heuristic: form có ô password, giữ cookie phiên",
                   "expected": {}, "args": fallback or {}}
        plan = self._decide("planner", "auth_recipe", ["auth.recipe"],
                            {"profile": profile.name, "login_page": summary}, default, profile=profile.name)
        chosen = plan["args"] or None
        try:
            recipe = profile.set_recipe(chosen) if chosen else None
        except AuthError as exc:
            self.log.warning("auth", "recipe_rejected", profile=profile.name, reason=str(exc), source=plan["source"])
            recipe = None
        if recipe is None and fallback and chosen is not fallback:
            recipe = profile.set_recipe(fallback)
        if recipe is None:
            raise AuthError(f"profile {profile.name}: no usable login recipe")
        row = {"profile": profile.name, "event": "recipe", "source": plan["source"],
               "form": recipe["form"], "format": recipe["format"], "result": recipe["result"],
               "fields": recipe["fields"]}   # tên field + vai trò, không có giá trị
        self.auth_events.append(row)
        self.journal.append("auth_recipe", row)
        self.log.info("auth", "recipe", **{k: v for k, v in row.items() if k != "event"})

    def _auth_crawl(self, profile, http, verifier):
        """Crawl CÓ đăng nhập để lấy ngữ cảnh vùng sau login: BFS từ trang đích sau khi đăng nhập,
        trang chủ và các trang ẩn danh bị 401/403/đẩy về login. Dùng lại Grounding với engine có
        credential, qua `_authed_fetch` (phát hiện mất phiên). Không bao giờ gửi path nguy hiểm
        (`_UNSAFE_PATH`: logout, delete, checkout...). Chỉ NHẬP quan sát (link/form/tham số/JS/tech)
        vào grounding dưới nguồn `auth_crawl`; số đo ẩn danh (`fetched`) giữ nguyên. Trang ẩn danh
        bị chặn mà có đăng nhập mở được -> finding `auth_probe` (via crawl). Trả False nếu credential
        bị bỏ giữa chừng."""
        if not self.params.auth_crawl_pages or self.params.auth_crawl_share <= 0 or self.remaining() <= 10:
            return True
        self.phase.value = "auth_crawl"
        login = set(profile.login_paths())
        gated = []
        for path, row in sorted(self.grounding.fetched.items()):
            status = row.get("status_code") or 0
            redirect = self.grounding.redirects.get(path, {})
            to_login = 300 <= status < 400 and redirect.get("same_origin") and (
                redirect.get("path") in login or _LOGIN_HINT.search(redirect.get("path") or ""))
            if (status in (401, 403) or to_login) and not _UNSAFE_PATH.search(path) and _is_dynamic(path):
                gated.append(path)
        seeds = [p for p in [profile.landing, urlsplit(self.target.url).path or "/"] + gated[:20] if p]
        seeds = [self.target.origin + quote(p) for p in dict.fromkeys(seeds)]
        adapter = _AuthedCrawl(self, http, profile)
        # chung trần với reveal (xem _probe_with_token): crawl tối đa 60% trần, reveal còn phần còn lại
        cap = max(self.params.reveal_min, int(self.params.reveal_share * self.budget.max_requests))
        share = min(self.params.auth_crawl_share, 0.6 * cap / max(1, self.budget.max_requests))
        crawl = Grounding(adapter, self.target, exclude=_AuthCrawlExclude(self.grounding.fetched),
                          params=GroundingParams(max_pages=self.params.auth_crawl_pages, max_depth=2,
                                                 budget_share=share, max_scripts=10),
                          on_event=lambda n, p: self.log.debug("auth_crawl", n, **p))
        kept = True
        try:
            result = crawl.run(seeds=seeds, auxiliary=False)
        except _CredentialDropped:
            result, kept = crawl.result, False
        except STOPS as exc:
            self.log.warning("auth", "crawl_stopped", reason=str(exc.args[0]), profile=profile.name)
            result = crawl.result
        before = set(self.grounding.observations)
        for path, row in result.observations.items():
            for evidence in row["evidence"][:1] or [self.target.origin + path]:
                self.grounding.observe(path, "auth_crawl", evidence, next(iter(row["methods"]), None))
        for name in result.parameters:
            self.grounding.add_parameter(name, "auth_crawl")
        for path, names in result.endpoint_parameters.items():
            for name in names:
                self.grounding.add_parameter(name, "auth_crawl", path)
        self.grounding.tech.update(result.tech)
        unlocked = []
        for path, (url, response) in sorted(adapter.pages.items()):
            same = {path, path.rstrip("/") or "/", path.rstrip("/") + "/"}   # /a và /a/ là một trang
            if same & set(self.findings) or _UNSAFE_PATH.search(path) or self.remaining() <= 6:
                continue
            anon = self._anon_status(path)
            if anon is None:   # một request ẩn danh (không tốn phiên) thay vì để reveal gửi lại có auth
                try:
                    anon = self.http.fetch(url).get("status_code")
                except STOPS:
                    break
            if anon is None or 200 <= anon < 300:
                continue   # công khai: không phải nhờ auth
            verdict = verifier.verify(url, response)
            if verdict["verdict"] in HIT:
                self.findings[path] = dict(verdict, branch=None, source="auth_probe", profile=profile.name,
                                           via="auth_crawl")
                if path not in self.confirmed:
                    self.confirmed.append(path)
                unlocked.append(path)
                self.log.info("finding", "auth_crawl", path=path, status=verdict["status_code"],
                              profile=profile.name)
        self.phase.value = "auth_probe"
        self._absorb_grounding()
        row = {"profile": profile.name, "seeds": len(seeds), "pages": len(adapter.pages),
               "requests": result.requests, "new_paths": len(set(self.grounding.observations) - before),
               "parameters": len(result.parameters), "unlocked": len(unlocked),
               "tech": dict(result.tech.most_common(5))}
        self.auth_events.append(dict(row, event="auth_crawl"))
        self.journal.append("auth_crawl", row)
        self.log.info("auth", "crawl", **row)
        return kept

    def _lost_signal(self, profile, result):
        """Dấu hiệu request CÓ credential bị coi như chưa đăng nhập: 401, hoặc 3xx về trang login."""
        status = result.get("status_code")
        if status == 401:
            return "status_401"
        if status is not None and 300 <= status < 400:
            location = next((v for k, v in (result.get("headers") or {}).items() if k.lower() == "location"), "")
            path = urlsplit(location or "").path
            if path and (any(path.rstrip("/").startswith(p.rstrip("/")) for p in profile.login_paths()
                             if p.rstrip("/")) or _LOGIN_HINT.search(path)):
                return "login_redirect"
        return None

    def _authed_fetch(self, http, profile, path=None, *, url=None):
        """Gửi request có credential và theo dõi phiên. 401/redirect-về-login lẻ ngay sau một 2xx
        được coi là path đòi quyền khác (không tốn thêm request); từ lần thứ hai liên tiếp thì kiểm
        chéo bằng path đã 2xx với profile này. Chưa có path đối chứng: chỉ profile re-login được mới
        thử. Mất thật -> sự cố `auth_lost` (`_auth_lost`): re-login rồi gửi lại path hiện tại một
        lần, hoặc bỏ credential (`_CredentialDropped`). Giới hạn: path lẻ đầu tiên sau khi phiên hết
        hạn không được gửi lại."""
        url = url or self.target.origin + quote(path)
        path = urlsplit(url).path or "/"
        result = http.fetch(url)
        signal = self._lost_signal(profile, result)
        name = profile.name
        streak = self._auth_streak.setdefault(name, [])
        if signal is None:
            if 200 <= (result.get("status_code") or 0) < 300:
                self._auth_good[name] = path
                streak.clear()
            return result
        good = self._auth_good.get(name)
        if good and good != path:
            if not streak:
                streak.append(path)   # lẻ ngay sau 2xx: tạm coi là path đòi quyền khác, chưa tốn request
                return result
            if self._lost_signal(profile, http.fetch(self.target.origin + quote(good))) is None:
                streak.clear()
                return result         # phiên còn sống (kiểm chéo)
        elif not good and (name in self._auth_unproven or not profile.can_relogin()):
            # chưa có path đối chứng: token tĩnh không kết luận được; re-login trước đó không đổi gì
            return result
        if self._auth_lost(profile, path, signal) != "relogin":
            raise _CredentialDropped(profile.name)
        streak.clear()
        retry = http.fetch(url)
        if self._lost_signal(profile, retry) is None:
            if 200 <= (retry.get("status_code") or 0) < 300:
                self._auth_good[name] = path
        elif not good:
            self._auth_unproven.add(name)
        return retry

    def _auth_lost(self, profile, path, signal):
        """Sự cố `auth_lost`: planner chọn qua incident.respond (auth: relogin|drop); mặc định code =
        re-login nếu còn lượt. Số lần và khoảng nghỉ re-login do Profile giữ (chống khoá tài khoản)."""
        can = profile.can_relogin()
        choice = "relogin" if can else "drop"
        source = "code"
        event = {"event": "auth_lost", "signal": signal, "profile": profile.name, "path": path,
                 "can_relogin": can, "relogins_left": profile.relogins_left()}
        self.journal.append("auth_lost", event)
        self.log.warning("auth", "session_lost", **{k: v for k, v in event.items() if k != "event"})
        if self.brain.enabled and self.incident_calls < self.params.max_incidents:
            self.incident_calls += 1
            state = {"events": [event], "requests_left": self.remaining(), "phase": self.phase.get(),
                     "confirmed": len(self.confirmed), "profiles": [p.name for p in self.profiles],
                     "dropped": list(self.auth_dropped)}
            default = {"action": "incident.respond", "why": "re-login nếu còn lượt, hết lượt thì bỏ credential",
                       "expected": {}, "args": {"pause": 0.0, "close": [], "auth": choice}}
            plan = self._decide("planner", "auth_lost", ["incident.respond"], state, default,
                                turn=self.turn, events=["auth_lost"])
            source = plan["source"]
            if source == "llm":
                choice = plan["args"].get("auth") or choice
                if plan["args"].get("pause"):
                    self._pause(plan["args"]["pause"], plan["n"])
        if choice == "relogin":
            try:
                if not (can and profile.refresh()):
                    choice = "drop"
            except AuthError as exc:
                self.log.error("auth", "relogin_failed", profile=profile.name, reason=str(exc))
                choice = "drop"
        if choice == "drop" and profile.name not in self.auth_dropped:
            self.auth_dropped.append(profile.name)
        row = {"profile": profile.name, "event": "auth_lost", "signal": signal, "path": path,
               "action": choice, "source": source}
        self.auth_events.append(row)
        self.journal.append("auth_session", row)
        self.log.info("auth", "session_" + choice, profile=profile.name, source=source)
        return choice

    def _anon_status(self, path):
        """Mã trạng thái khi chưa đăng nhập, lấy từ dữ liệu đã đo (không gửi thêm request)."""
        finding = self.findings.get(path)
        if finding is not None and finding.get("status_code") is not None:
            return finding["status_code"]
        fetched = self.grounding.fetched.get(path)
        return fetched.get("status_code") if fetched else None

    def _probe_with_token(self, http, verifier, profile, *, with_parameters=True, start=None):
        """Gửi lại các đường dẫn client để lộ (HAR/JS/crawl/spec) kèm token, qua verifier có token.
        Gateway trả 401 đồng nhất làm dò ẩn danh bị mù; chỉ token mới tách endpoint thật (200) khỏi
        tường 401. Endpoint lộ ra là finding nguồn 'auth_probe'. Đường dẫn nhạy cảm không bao giờ gửi.

        `with_parameters=False` (pha auth sớm) chỉ reveal — rẻ, tối quan trọng, phải xong trước khi
        host chết. Dò tham số có token (tốn kém) được hoãn sang pha differential muộn qua
        `_token_parameters`, để không chiếm ngân sách của vòng fuzz ẩn danh."""
        hit = {p for p, f in self.findings.items() if f["verdict"] in HIT}
        hit |= {p.rstrip("/") + "/" for p in hit} | {p.rstrip("/") or "/" for p in hit}   # /a và /a/
        sources_ok = {"har", "javascript", "spec", "html", "robots", "sitemap", "crawl", "auth_crawl",
                      "feedback_crawl"}
        candidates = [(p, row) for p, row in self.grounding.observations.items()
                      if _is_dynamic(p) and not _UNSAFE_PATH.search(p) and p not in hit
                      and (row["sources"] & sources_ok)]
        # Ưu tiên nguồn do chuyên gia cung cấp (HAR/spec) rồi tới robots/sitemap/crawl/html/JS:
        # khi chạm trần ngân sách, các endpoint quý nhất (do operator seed) vẫn được reveal trước,
        # không bị path rác xếp trước theo alphabet (vd /abbr.htm) chiếm chỗ.
        seeded = [p for p, _ in sorted(candidates,
                  key=lambda pr: (min((_SOURCE_RANK.get(s, 9) for s in pr[1]["sources"]), default=9), pr[0]))]
        # Trần ngân sách reveal = phần của ngân sách toàn cục B. reveal là phụ so với fuzz có định
        # hướng, nên không được hút cạn: trên API nhỏ (cab.vn: vài path seed) không bao giờ chạm trần,
        # còn trên storefront lớn (hàng trăm path quan sát) nó chừa sàn cho baseline + vòng fuzz.
        reveal_cap = max(self.params.reveal_min, int(self.params.reveal_share * self.budget.max_requests))
        reveal_start = self.budget.requests if start is None else start   # start: tính cả crawl có auth
        found = []
        for path in seeded:
            if self.remaining() <= 6 or (self.budget.requests - reveal_start) >= reveal_cap:
                break
            twin = path[:-1] if path.endswith("/") and len(path) > 1 else path + "/"
            if self.findings.get(twin, {}).get("verdict") in HIT:
                continue   # /a và /a/ là một trang: vừa ghi bản kia trong chính vòng này
            url = self.target.origin + quote(path)
            anon = self._anon_status(path)
            try:
                if anon is None:
                    anon = self.http.fetch(url).get("status_code")   # đo ẩn danh một lần
                if anon is not None and 200 <= anon < 300:
                    continue   # công khai: 200 cả khi chưa đăng nhập, token không phải thứ mở ra
                result = self._authed_fetch(http, profile, path)
                if self._lost_signal(profile, result):
                    # có credential mà vẫn 401/đẩy về login: không phải "mở được nhờ auth"
                    self.journal.append("auth_probe", {"path": path, "status": result.get("status_code"),
                                                       "verdict": "still_gated", "profile": profile.name})
                    continue
                verdict = verifier.verify(url, result)
            except STOPS as exc:
                self.log.warning("auth", "probe_stopped", reason=str(exc.args[0]), profile=profile.name)
                break
            except _CredentialDropped:
                break
            self.journal.append("auth_probe", {"path": path, "status": verdict["status_code"],
                                               "verdict": verdict["verdict"], "profile": profile.name})
            if verdict["verdict"] in HIT:
                self.findings[path] = dict(verdict, branch=None, source="auth_probe", profile=profile.name)
                if path not in self.confirmed:
                    self.confirmed.append(path)
                found.append(self.findings[path])
                self.log.info("finding", "auth_probe", path=path, status=verdict["status_code"],
                              profile=profile.name)
        if with_parameters:
            self._token_parameters(http, profile, [f["path"] for f in found if f["status_code"] == 200])
        return found

    def _token_parameters(self, http, profile, endpoints):
        """Dò tham số có token trên các endpoint đã lộ. Tốn kém (tới param_max_requests), nên pha
        auth sớm KHÔNG gọi — việc này chạy ở pha differential muộn khi vòng fuzz đã xong."""
        if not endpoints or self.remaining() <= 6:
            return
        names = sorted(self.grounding.parameters) + lexicon()["parameter_seeds"]
        prober = ParameterProber(http, self.target.origin,
                                 max_requests=max(0, min(self.params.param_max_requests, self.remaining() - 2)),
                                 max_endpoints=self.params.param_endpoints)
        for item in prober.probe(endpoints, self.grounding.endpoint_parameters, names):
            item = dict(item, profile=profile.name, source="auth_param")
            self.parameters.append(item)
            self.journal.append("parameter", item)
            self.log.info("finding", "parameter", **item)

    # ------------------------------------------------------------ S5 parameters ------
    def _committed(self):
        """Request planner đã giao cho các nhánh đang mở mà chưa tiêu."""
        with self._state:
            return sum(max(0, (b["budget"] or 0) - b["spent"]) for b in self.branches if not b["closed"])

    # ------------------------------------------------------------ P2.4 value fuzz ---
    def _value_path(self, endpoint, index, value):
        """Thay segment thứ `index` của path bằng `value` (fuzz id-slot). None nếu không hợp lệ."""
        segments = [s for s in endpoint.split("/") if s]
        if not (0 <= index < len(segments)):
            return None
        segments = list(segments)
        segments[index] = value
        return normalize_path("/" + "/".join(segments))

    def _classify_unknown(self, unknown):
        """Slot classifier để 'unknown' -> nhờ LLM slot.classify gán nhãn (+regex). Regex LLM trả về
        PHẢI qua safe_user_regex (chặn ReDoS, phải khớp mẫu) mới nhận nhãn. LLM tắt -> giữ unknown."""
        default = {"action": "slot.classify", "why": "không phân loại thêm (offline)",
                   "expected": {}, "args": {"labels": []}}
        state = {"unknown_slots": [{"locator": s.locator, "endpoint": s.endpoint, "position": s.position,
                                    "sample": s.sample[:60]} for s in unknown][:60],
                 "value_types": list(VALUE_TYPES)}
        used = self._decide("planner", "slot_classify", ["slot.classify"], state, default)
        by_loc = {}
        for s in unknown:
            by_loc.setdefault(s.locator, []).append(s)
        labels = {}
        for item in used["args"].get("labels", []):
            if item.get("type") not in VALUE_TYPES:
                continue
            regex = item.get("regex")
            for slot in by_loc.get(item.get("locator"), []):
                if isinstance(regex, str) and regex and \
                        safe_user_regex(regex, [slot.sample] if slot.sample else ()) is None:
                    continue   # regex không an toàn / không khớp mẫu -> bỏ nhãn này
                labels[slot.key] = item["type"]
        return labels

    def _value_assignments(self, slots, resolved):
        """-> [(slot, type)]: LLM chọn loại payload cho từng slot qua fuzz.position; mặc định tất định
        = loại đã phân loại (resolved). LLM tắt/từ chối -> mặc định (offline vẫn chạy)."""
        by_key = {s.key: s for s in slots if resolved.get(s.key) in VALUE_TYPES}
        default_list = [{"endpoint": s.endpoint, "position": s.position, "locator": s.locator,
                         "type": resolved[s.key]} for s in by_key.values()]
        if not default_list:
            return []
        default = {"action": "fuzz.position", "why": "mỗi slot dùng loại đã phân loại (tất định)",
                   "expected": {}, "args": {"assignments": default_list}}
        state = {"slots": default_list[:60], "value_types": list(VALUE_TYPES),
                 "affordable_requests": self.affordable(),
                 "note": "chỉ chọn loại payload cho vị trí đã có; code chỉ GET, tôn trọng unsafe-path/param"}
        used = self._decide("planner", "value_fuzz", ["fuzz.position"], state, default)
        out = []
        for item in used["args"].get("assignments", []):
            slot = by_key.get((item["endpoint"], item["position"], item["locator"]))
            if slot is not None and item["type"] in VALUE_TYPES:
                out.append((slot, item["type"]))
        return out

    def _value_fuzz(self):
        """P2.4: fuzz GIÁ TRỊ theo vị trí (id-slot trong path + tham số query). Opt-in (--value-fuzz).
        Chỉ GET; path qua _send, query qua ParameterProber.probe_values — đều qua engine nên giữ nguyên
        budget/rate/scope/stop/verify. LLM gán loại qua slot.classify/fuzz.position; offline tất định."""
        self.value_fuzz_done = True
        if self.grounding is None or self.budget.stop_reason or self.remaining() <= 10:
            return
        slots = extract_slots(self.grounding)
        if not slots:
            return
        self.phase.value = "value_fuzz"
        resolved = {s.key: s.type for s in slots}
        unknown = [s for s in slots if s.type == "unknown"]
        if unknown:
            resolved.update(self._classify_unknown(unknown))
        assignments = self._value_assignments(slots, resolved)
        # suất riêng, chừa control_reserve cho auth/params/vòng fuzz về sau (chạy trước _plan)
        reserve = int(self.budget.max_requests * self.params.control_reserve)
        cap = min(self.params.value_fuzz_max, self.remaining() - reserve)
        if not assignments or cap <= 0:
            self.log.info("value_fuzz", "skipped", slots=len(slots), cap=cap)
            return
        start = self.budget.requests
        pool, query_jobs, seen = [], [], set()
        for slot, kind in assignments:
            if slot.position == "path":
                for value in fuzz_values(kind):
                    path = self._value_path(slot.endpoint, int(slot.locator), value)
                    if path is None or path in seen or _UNSAFE_PATH.search(path) or path_hash(path) in self.tried:
                        continue
                    seen.add(path)
                    pool.append(Candidate(path, "value_fuzz", "_value", tuple(split_words(value)),
                                          parents=(slot.endpoint,), sources={"value_fuzz"}))
            else:
                query_jobs.append((slot, kind))
        sent = hits = 0
        if pool:
            batch = self.ranker.select(pool, cap, rng=self.rng)
            sent, hits, _ = self._send(batch, None, None)
        findings = []
        remaining_cap = cap - (self.budget.requests - start)
        if query_jobs and remaining_cap > 2 and not self.budget.stop_reason:
            prober = ParameterProber(self.http, self.target.origin,
                                     max_requests=max(0, remaining_cap), max_endpoints=0)
            for slot, kind in query_jobs:
                if prober.requests >= prober.max_requests or self.budget.stop_reason:
                    break
                findings += prober.probe_values(slot.endpoint, slot.locator, fuzz_values(kind), value_type=kind)
        for item in findings:
            self.value_findings.append(item)
            self.journal.append("value_finding", item)
            self.log.info("finding", "value_reachable", **{k: item[k] for k in
                          ("endpoint", "name", "value", "value_type", "status")})
        self.journal.append("value_fuzz", {"slots": len(slots), "assignments": len(assignments),
                                            "path_candidates": len(pool), "query_jobs": len(query_jobs),
                                            "sent": sent, "hits": hits, "value_findings": len(findings)})
        self.log.info("value_fuzz", "done", slots=len(slots), path_candidates=len(pool),
                      query_jobs=len(query_jobs), sent=sent, hits=hits, value_findings=len(findings),
                      requests=self.budget.requests - start)

    def _parameters(self, early=False):
        """S5. Lượt sớm (trước vòng fuzz) chỉ dùng phần ngân sách CHƯA giao cho nhánh nào, giữ một nửa
        control_reserve cho auth/control về sau; không đủ thì hoãn hẳn sang lượt muộn. Live elise.vn
        2026-12-08: lượt sớm lấy min(param_max_requests, remaining) + crawl_check hiệu chuẩn MỌI trang
        crawl (108 req) -> tiêu sạch 258 request planner vừa chia cho nhánh, vòng fuzz spent 0.
        crawl_check giờ lười: chỉ hiệu chuẩn tới khi đủ `param_endpoints` endpoint sẽ dò. Hai lượt dùng
        chung trần param_max_requests; lượt muộn bỏ endpoint lượt sớm đã dò."""
        if self.grounding is None or self.parameters_done:
            return
        if self.budget.stop_reason or self.remaining() <= 6 or self.engine.host_state(self.target.host) \
                not in (None, "scanning"):
            self.log.warning("params", "skipped", remaining=self.remaining())
            return
        cap = min(self.params.param_max_requests - self._param_spent, self.remaining() - 2)
        if early:
            reserve = int(self.budget.max_requests * self.params.control_reserve / 2)
            cap = min(cap, self.remaining() - self._committed() - reserve)
            if cap < _PARAM_EARLY_MIN:
                self.log.info("params", "deferred", cap=cap, committed=self._committed())
                return
        if cap <= 0:
            return
        start = self.budget.requests
        self.phase.value = "crawl_check"
        verified = [p for p, f in sorted(self.findings.items(), key=lambda kv: -kv[1].get("score", 0))
                    if f["verdict"] == "verified" and f["status_code"] == 200]
        signatures = self.grounding.signatures
        ranked = plan_parameter_endpoints([p for p in self.crawled_ok if p in signatures], verified,
                                          self.grounding.endpoint_parameters)
        wanted = self.params.param_endpoints or len(ranked)
        crawled, endpoints = set(self.crawled_ok), []
        for path in ranked:
            if len(endpoints) >= wanted or path in self._param_endpoints_done:
                continue
            if path in crawled and path not in verified:
                if self.budget.requests - start >= cap // 2:
                    break   # hiệu chuẩn không được ăn quá nửa phần của lượt này
                if self.verifier.matches_fallback(path, signatures[path]):
                    continue
            endpoints.append(path)
        if not early:
            self.parameters_done = True
        self.phase.value = "parameter"
        names = sorted(self.grounding.parameters) + lexicon()["parameter_seeds"]
        prober = ParameterProber(self.http, self.target.origin,
                                 max_requests=max(0, cap - (self.budget.requests - start)),
                                 max_endpoints=self.params.param_endpoints)
        found = prober.probe(endpoints, self.grounding.endpoint_parameters, names)
        self._param_endpoints_done.update(prober.done)
        self._param_spent += self.budget.requests - start
        for item in found:
            self.journal.append("parameter", item)
            self.log.info("finding", "parameter", **item)
        self.parameters.extend(found)
        if self.parameter_coverage is None:
            self.parameter_coverage = dict(prober.coverage)
        else:
            self.parameter_coverage = {k: self.parameter_coverage.get(k, 0) + v for k, v in prober.coverage.items()}
        self.log.info("params", "done", early=early, cap=cap, endpoints=len(endpoints), found=len(found),
                      requests=self.budget.requests - start, **prober.coverage)

    # ------------------------------------------------------------ S6 lessons ---------
    def _lessons(self):
        if not self.brain.enabled or self.graph is None or not self.branches:
            return
        default = {"action": "lessons.write", "why": "không dùng LLM", "expected": {}, "args": {"lessons": []}}
        state = {"technologies": self._techs(), "context": self.context, "confirmed": self.confirmed[-80:],
                 "branches": [{"prefix": b["prefix"], "closed": b["closed"], "history": b["history"]}
                              for b in self.branches]}
        args = self._decide("planner", "lessons", ["lessons.write"], state, default)["args"]
        self.lessons = args["lessons"]   # được kiểm bằng truy vấn sau khi graph đã đồng bộ

    def _sync_graph(self):
        if self.graph is None or not (self.output / "report.json").is_file():
            return
        try:
            report = json.loads((self.output / "report.json").read_text(encoding="utf-8"))
            proposed = report.pop("lessons_proposed", [])
            self._write_report(dict(report, lessons=[]))
            sync_run(self.graph, self.output)
            proven = []
            for lesson in proposed:
                if self.graph.proves(lesson, self.target.host, self.target.port):
                    proven.append(lesson)
                else:
                    self.log.warning("graph", "lesson_rejected", reason="query_returned_no_row", lesson=lesson)
            self._write_report(dict(report, lessons=proven, lessons_proposed=proposed))
            nodes, edges = sync_run(self.graph, self.output)
            self.log.info("graph", "synced", nodes=nodes, edges=edges, lessons=len(proven))
        except Exception:
            self.log.exception("graph", "sync_failed", hint="chạy lại lệnh `graph sync`")

    # ------------------------------------------------------------ checkpoint ---------
    _SAVED = ("observed", "crawled_ok", "confirmed", "branches", "y_base", "turn", "planned", "context",
              "global_words", "skip_stages", "rewinds", "auth_done", "auth_probed", "auth_results", "priors")

    def _checkpoint(self, name):
        with self._verify, self._state:
            state = {key: getattr(self, key) for key in self._SAVED}
            state.update(requests_total=self.spent(), grounding=self.grounding.export_state(),
                         aux_words=sorted(self.aux_words), grounded_words=sorted(self.grounded_words),
                         tried_paths=self.tried_paths,
                         findings=[f for _, f in sorted(self.findings.items())],
                         ranker=self.ranker.export_state(), kg_prior=sorted(
                             [w, h, t] for w, (h, t) in self.ranker.kg_prior.items()),
                         llm_scores=sorted([p, s] for p, s in self.ranker.llm_scores.items()),
                         verifier=self.verifier.export_state())
            try:
                self.journal.checkpoint(name, state)
            except ValueError as exc:
                self.journal.append("checkpoint_refused", {"name": name, "reason": str(exc.args[0])})
                self.log.warning("journal", "checkpoint_refused", name=name, reason=str(exc.args[0]))

    def _restore(self, records, start):
        first = records[0]
        if first["kind"] != "session_start":
            raise JournalCorrupt("chain_broken")
        if first["payload"].get("target_digest") != start["target_digest"]:
            raise SessionRefused("target_changed_on_resume")
        if first["payload"].get("budget") != start["budget"]:
            raise SessionRefused("budget_changed_on_resume")
        if any(r["kind"] == "session_end" for r in records):
            self.log.info("session", "already_finished")
            return json.loads((self.output / "report.json").read_text(encoding="utf-8"))
        self.epoch = 2 + sum(r["kind"] == "session_resume" for r in records)
        last = max((i for i, r in enumerate(records) if r["kind"] == "checkpoint"), default=None)
        if last is not None:
            state = load_checkpoint(self.output, records[last])
            self.requests_offset = state["requests_total"]
            self.grounding = GroundingResult.import_state(state["grounding"])
            for key in self._SAVED:
                setattr(self, key, state[key])
            self.aux_words, self.grounded_words = set(state["aux_words"]), set(state["grounded_words"])
            for path in state["tried_paths"]:
                self._mark(path)
            self.findings = {f["path"]: f for f in state["findings"]}
            self._rebuild()
            self.ranker.import_state(state["ranker"])
            self.ranker.kg_prior = {w: (h, t) for w, h, t in state["kg_prior"]}
            self.ranker.llm_scores = dict(state["llm_scores"])
            self.verifier_state = state["verifier"]
        pending, spent = {}, self.requests_offset
        unusable, revealed = set(), set()
        for index, record in enumerate(records):
            kind, payload = record["kind"], record["payload"]
            after = last is None or index > last
            if kind == "auth_unusable":
                unusable.add(payload.get("profile"))
            elif kind == "auth_probe":
                revealed.add(payload.get("profile"))
            if kind == "reserved":
                pending[payload["id"]] = payload
                if payload["kind"] in ("grounding", "browser"):
                    self.skip_grounding.add(payload["path"])
                if payload["kind"] == "candidate":
                    self._mark(payload["path"])
                if payload["kind"] == "feedback_crawl":   # trần crawl theo hit tính cho cả run
                    self._mark(payload["path"])
                    self._feedback_spent += 1
                if payload["kind"] == "parameter":
                    self.parameters_done = True   # pha parameter không chạy lại
            elif kind in ("measured", "released"):
                pending.pop(payload["id"], None)
                spent = max(spent, payload.get("requests_total", 0))
            elif kind == "parameter":
                self.parameters.append(payload)
            elif kind == "tuning":
                self.tuning = dict(payload["applied"])
            elif kind == "verdict" and after and self.ranker is not None:
                path, origin, group, words = payload["candidate"]
                self._record(Candidate(path, origin, group, tuple(words)), payload["verdict"], payload["branch"])
        # profile không dùng được ở lần trước (chưa reveal gì): cho thử lại sau khi operator sửa env
        self.auth_probed = [p for p in self.auth_probed if p not in unusable - revealed]
        self.interrupted = [{k: p[k] for k in ("id", "kind", "path")} for p in pending.values()]
        self.requests_offset = spent + len(pending)   # reserve chưa đo được tính là đã gửi
        return None

    # ------------------------------------------------------------ report -------------
    def _write_report(self, report):
        (self.output / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str),
                                                 encoding="utf-8")
        (self.output / "report.md").write_text(render_markdown(report), encoding="utf-8")

    def _finish(self):
        verified = [f for _, f in sorted(self.findings.items()) if f["verdict"] == "verified"]
        auth = [f for _, f in sorted(self.findings.items()) if f["verdict"] == "auth_required"]
        blocked = [f for _, f in sorted(self.findings.items()) if f["verdict"] == "blocked"]
        unlocked = [f for _, f in sorted(self.findings.items()) if f.get("source") == "auth_probe"]
        login_endpoints = (self.login_endpoints if self.login_endpoints is not None
                           else (find_login_endpoints(self.grounding.observations) if self.grounding else []))
        confirmed = crawl_confirmed(self.verifier, self.crawled_ok,
                                    self.grounding.signatures) if self.grounding else []
        records_path = self.output / "journal.jsonl"
        records = [json.loads(line) for line in records_path.read_text(encoding="utf-8").splitlines()]
        metrics = host_metrics(records, total_requests=self.spent(), grounded_words=self.grounded_words,
                               ground_truth=self.ground_truth, crawled=self.crawled_ok)
        endpoint_params = self.grounding.endpoint_parameters if self.grounding else {}
        crawled_endpoints = [{"path": p, "params": sorted(endpoint_params.get(p, ()))}
                             for p in self.crawled_ok if _is_dynamic(p)]
        foreign = [{"host": h, "sources": sorted(r["sources"]), "evidence": list(r["evidence"]),
                    "count": r["count"]}
                   for h, r in sorted(self.grounding.foreign_origins.items())] if self.grounding else []
        report = {"host": f"{self.target.host}", "port": self.target.port, "target": self.target.url,
                  "mode": self.authorization.kind, "rollout": self.params.rollout,
                  "stop_reason": self.stop_reason, "requests": self.spent(), "turns": self.turn,
                  "epoch": self.epoch, "y_base": self.y_base,
                  "tech": self._techs() if self.grounding else [], "context": self.context,
                  "verified": verified, "auth_required": auth, "blocked": blocked,
                  "unlocked_by_auth": unlocked, "login_endpoints": login_endpoints,
                  "crawl_confirmed": confirmed, "parameter_coverage": self.parameter_coverage,
                  "auth_differential": self.auth_results,
                  "crawled": self.crawled_ok, "crawled_endpoints": crawled_endpoints,
                  "host_proposals": foreign, "value_findings": self.value_findings,
                  "parameters": self.parameters, "interrupted": self.interrupted,
                  "metrics": metrics, "skipped_stages": self.skip_stages,
                  "branches": [{k: b[k] for k in ("prefix", "budget", "spent", "closed", "history", "words")}
                               for b in self.branches],
                  "llm": {"calls": self.brain.calls, "failures": self.brain.failures},
                  "proxy_switches": dict(self.router.switches) if self.router else {},
                  "engine": self.engine.snapshot(), "tuning": self.tuning,
                  "incidents_handled": self.incident_calls,
                  "auth_sessions": self.auth_events, "auth_dropped": self.auth_dropped,
                  "lessons": [], "lessons_proposed": []}
        # L2 tất định: chạy cả khi LLM tắt và --no-graph; lesson LLM (nếu có) chỉ bổ sung tên gọi
        report["lessons_proposed"] = reflect.merge(self.lessons, reflect.distill(report, records))
        self._write_report(report)
        self.journal.append("session_end", {"stop_reason": self.stop_reason, "requests": self.spent(),
                                            "metrics": metrics})
        self.log.info("session", "end", stop_reason=self.stop_reason, requests=self.spent(),
                      verified=len(verified), hit_rate=metrics["hit_rate"])
        return report


def render_markdown(report):
    lines = ["# Báo cáo Sentinel", "", f"- Target: `{report['target']}` (mode `{report['mode']}`)",
             f"- Lý do dừng: `{report['stop_reason']}`; request: {report['requests']}; lượt: {report['turns']}",
             f"- LLM: {report['llm']['calls']} lời gọi, {report['llm']['failures']} lỗi",
             f"- Công nghệ: {', '.join(report['tech']) or '-'}; domain nghiệp vụ: "
             f"{report['context'].get('domain') or '-'}", ""]
    for title, key in (("Endpoint đã xác minh", "verified"), ("Endpoint cần quyền (401/403)", "auth_required"),
                       ("Trang chặn 403 (chưa kết luận endpoint tồn tại)", "blocked"),
                       ("Endpoint chỉ mở được bằng token", "unlocked_by_auth")):
        lines += [f"## {title}", ""]
        lines += [f"- `{f['path']}` ({f['status_code']}, nhánh `{f['branch'] or 'baseline'}`)"
                  for f in report.get(key, [])] or ["- (không có)"]
        lines.append("")
    if report.get("login_endpoints"):
        lines += ["## Điểm đăng nhập khả nghi (ứng viên cấu hình profile `login`)", ""]
        lines += [f"- `{e['path']}` (score {e['score']}, {', '.join(e['methods']) or 'GET?'}; "
                  f"nguồn {', '.join(e['sources'])})" for e in report["login_endpoints"]]
        lines.append("")
    if report["auth_differential"]:
        lines += ["## So sánh theo credential", "", "| Profile | Path | Ẩn danh | Có auth |", "|---|---|---|---|"]
        lines += [f"| {r['profile']} | `{r['path']}` | {r['anonymous'] or '-'} | {r['authenticated']} |"
                  for r in report["auth_differential"]]
        lines.append("")
    lines += ["## Parameter", ""]
    lines += [f"- `{p['endpoint']}?{p['name']}=`" for p in report["parameters"]] or ["- (không có)"]
    if report.get("parameter_coverage"):
        lines += ["", "Độ phủ dò tham số: " + ", ".join(f"{k}={v}" for k, v in report["parameter_coverage"].items())]
    lines += ["", f"- Trang crawl khác hẳn đối chứng: {len(report.get('crawl_confirmed', []))}"]
    lines += ["", "## Đường dẫn động crawl được", ""]
    lines += [f"- `{e['path']}`" + (f" — tham số: {', '.join(e['params'])}" if e["params"] else "")
              for e in report.get("crawled_endpoints", [])] or ["- (không có)"]
    if report.get("host_proposals"):
        lines += ["", "## Host khác origin (đề xuất để duyệt, CHƯA quét)", "",
                  "| Host | Nguồn | Số lần |", "|---|---|---|"]
        lines += [f"| `{h['host']}` | {', '.join(h['sources'])} | {h['count']} |"
                  for h in report["host_proposals"]]
    if report.get("value_findings"):
        lines += ["", "## Giá trị theo vị trí (fuzz value, dạng IDOR)", "",
                  "| Endpoint | Tham số | Giá trị | Loại | Status |", "|---|---|---|---|---|"]
        lines += [f"| `{v['endpoint']}` | `{v['name']}` | `{v['value']}` | {v.get('value_type') or '-'} | {v['status']} |"
                  for v in report["value_findings"]]
    lines += ["", "## Nhánh", "", "| Prefix | Ngân sách | Đã dùng | Lượt | Đóng vì |", "|---|---|---|---|---|"]
    lines += [f"| `{b['prefix']}` | {b['budget']} | {b['spent']} | {len(b['history'])} | {b['closed'] or '-'} |"
              for b in report["branches"]]
    if report["lessons"]:
        lines += ["", "## Bài học (đã chứng minh bằng truy vấn)", ""]
        lines += [f"- ({x['kind']}) {x['text']}" for x in report["lessons"]]
    lines += ["", "## Chỉ số", "", "| Chỉ số | Giá trị |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in report["metrics"].items() if isinstance(v, (int, float))]
    lines.append("")
    return "\n".join(lines)
