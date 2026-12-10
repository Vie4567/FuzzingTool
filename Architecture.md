# Architecture.md — Tái thiết FuzzingTool: Discovery Endpoint & Parameter do LLM điều phối qua MCP

> Phiên bản **v1.0** (26/11/2026), thay cho bản nháp v0.1. Tài liệu thiết kế cho tiểu luận chuyên ngành.
>
> ⚠️ **CẬP NHẬT (đã gỡ V1).** Pipeline LangGraph coordinator V1 và runner multi-origin (B1–B6) đã bị gỡ khỏi mã nguồn; `src/coordinator/` giờ chỉ còn hạ tầng dùng chung. Engine đang chạy là **V2** (`src/sentinel`, `src/discovery`, `src/engine`) với vòng lặp thích nghi tự viết, không dùng LangGraph. Các mục mô tả coordinator/StateGraph/multi-origin bên dưới là **lịch sử thiết kế** — xem `CLAUDE.md` cho kiến trúc hiện tại.
>
> **Quy ước.** Mỗi nhóm chức năng là một `F-x`, gồm các task `T-x.y`. Mỗi tham số có **giá trị khởi tạo** và **cơ sở**, thuộc một trong ba loại:
>
> | Nhãn | Ý nghĩa |
> |---|---|
> | **[GT]** Giải tích | Có chứng minh hoặc tính toán ở chỗ định nghĩa hoặc ở Phụ lục A. Không cần hiệu chỉnh thêm. |
> | **[CS]** Chính sách | Giá trị do yêu cầu an toàn hoặc vận hành đặt ra. Có lập luận chi phí–lợi ích nhưng không tối ưu hóa. |
> | **[TN]** Thực nghiệm | Chưa chứng minh được. Giá trị khởi tạo là phỏng đoán có cơ sở. Giá trị cuối cùng được tìm bằng **giao thức thử–sai ở §17**, kết quả ghi vào Phụ lục B. |
>
> Ký hiệu chung: $n$ là cỡ mẫu, $p$ là tỉ lệ, $\alpha$ là xác suất báo động giả (sai lầm loại I), $\beta$ là xác suất bỏ sót (sai lầm loại II), $\mathrm{rps}$ là số request mỗi giây.

---

## Mục lục

0. [Phạm vi và lý do lựa chọn](#0-phạm-vi-và-lý-do-lựa-chọn)
1. [Hiện trạng codebase và chiến lược tái thiết](#1-hiện-trạng-codebase-và-chiến-lược-tái-thiết)
2. [Kiến trúc tổng thể](#2-kiến-trúc-tổng-thể)
3. [F-0 Scope file và rào chắn cứng](#3-f-0-scope-file-và-rào-chắn-cứng)
4. [F-1 Recon và cổng duyệt host](#4-f-1-recon-và-cổng-duyệt-host)
5. [F-2 Grounding](#5-f-2-grounding-thu-thập-dữ-liệu-thật)
6. [F-3 Fragmentation và suy luận context](#6-f-3-fragmentation-và-suy-luận-context)
7. [F-4 Sinh candidate](#7-f-4-sinh-candidate)
8. [F-5 Xếp hạng](#8-f-5-xếp-hạng-candidate)
9. [F-6 Fuzzing và xác minh](#9-f-6-fuzzing-thật-và-xác-minh)
10. [F-7 Feedback loop và điều kiện dừng](#10-f-7-feedback-loop-và-điều-kiện-dừng)
11. [F-8 Request Engine](#11-f-8-request-engine)
12. [F-9 Xác thực](#12-f-9-tích-hợp-xác-thực)
13. [F-10 WAF, rate limit và proxy](#13-f-10-phát-hiện-chặn-và-route-proxy)
14. [F-11 Journal và Resume](#14-f-11-journal-và-resume)
15. [F-12 LLM Orchestrator qua MCP](#15-f-12-llm-orchestrator-qua-mcp)
16. [F-13 Đánh giá wordlist](#16-f-13-đánh-giá-wordlist)
17. [Giao thức hiệu chỉnh tham số (thử–sai)](#17-giao-thức-hiệu-chỉnh-tham-số-thửsai)
18. [F-14 Knowledge Graph](#18-f-14-knowledge-graph-neo4j)
19. [Bảng tổng hợp tham số](#19-bảng-tổng-hợp-tham-số)
20. [Lộ trình hiện thực](#20-lộ-trình-hiện-thực)
21. [Rủi ro và quyết định cần người điều hành duyệt](#21-rủi-ro-và-quyết-định-cần-duyệt)
- [Phụ lục A: Chứng minh](#phụ-lục-a-chứng-minh)
- [Phụ lục B: Bảng kết quả hiệu chỉnh](#phụ-lục-b-bảng-kết-quả-hiệu-chỉnh)
- [Phụ lục C: Thay đổi so với v0.1](#phụ-lục-c-thay-đổi-so-với-v01)
- [Phụ lục D: Tài liệu tham khảo](#phụ-lục-d-tài-liệu-tham-khảo)

---

## 0. Phạm vi và lý do lựa chọn

### 0.1 Phạm vi

| Hạng mục | Trong phạm vi | Ngoài phạm vi |
|---|---|---|
| Loại target | Web/API **đã deploy thật trên Internet** của khách hàng đã đồng ý kiểm thử, hoặc thuộc scope của một chương trình bug bounty | Hệ thống không có ủy quyền; host do recon tìm ra nhưng chưa được duyệt |
| Góc nhìn | **Blackbox**: chỉ dùng thứ quan sát được từ bên ngoài (DNS, HTTP, JS, HAR, spec bị lộ). Auth token chỉ dùng khi khách hàng cung cấp (F-9) | Đọc source code, truy cập hạ tầng nội bộ |
| Bề mặt | Domain gốc và mọi subdomain tìm được, **sau khi người điều hành duyệt** (T-1.4) và khớp scope file (F-0) | Host CNAME sang SaaS của bên thứ ba khi không có trong allow-list |
| Mục tiêu | **Discovery**: endpoint, parameter, công nghệ, naming convention, context nghiệp vụ | Khai thác lỗ hổng, payload phá hoại, DoS, thay đổi dữ liệu |
| Phương thức HTTP | GET/HEAD/OPTIONS. POST chỉ với body rỗng hoặc body đã quan sát được, và chỉ khi bật rõ cho từng rule | PUT/PATCH/DELETE |
| Đánh giá | Precision, hit rate, coverage ước lượng (capture–recapture) **đo trên target thật**. Tham số được hiệu chỉnh trên lab có ground truth (§17) | — |

Mỗi phiên bắt buộc có **scope file** (F-0). Tool không yêu cầu đính kèm văn bản ủy quyền, nhưng scope file phải ghi mã tham chiếu ủy quyền (số hợp đồng hoặc URL chương trình bug bounty) cùng lời xác nhận của người điều hành, và hai trường này được ghi vào journal. Scope được kiểm tra **ở tầng code của MCP tool server**, nên LLM không thể quyết định vượt ra ngoài. Khi recon tìm thấy domain mới, tool **tạo yêu cầu duyệt** gửi người điều hành chứ không tự mở rộng scope.

### 0.2 Lý do chọn phạm vi

1. **Đúng nhu cầu khách hàng.** Khách hàng cần biết bề mặt tấn công *thực tế* của hệ thống đang chạy, tức những gì kẻ tấn công bên ngoài nhìn thấy. Chỉ dữ liệu blackbox lấy từ bản deploy thật trả lời được câu hỏi này. Lab và staging thường khác production ở cấu hình, WAF, CDN, version và các endpoint bị bỏ quên.
2. **Dữ liệu thật thì wordlist mới sát context.** Các tiêu chí Evidence-based, Freshness và Context-awareness (§16) chỉ đo được khi candidate sinh từ dữ liệu thật của target. Môi trường mô phỏng có naming convention và nghiệp vụ được thiết kế sẵn, dễ làm chỉ số đẹp một cách giả tạo.
3. **Các nguồn FP chỉ có ở môi trường thật.** Fallback 200, wildcard routing, SPA, reverse proxy, WAF và rate limit theo IP là đặc trưng của production. Nếu chỉ thử trên lab thì F-6 (verify), F-8 (AIMD, breaker) và F-10 (WAF, proxy) không được kiểm chứng.
4. **Blackbox thay vì whitebox.** Câu hỏi nghiên cứu là LLM *suy luận* được bao nhiêu từ dữ liệu quan sát. Có source code thì bài toán thành đọc route, không còn là discovery. Auth token vẫn được hỗ trợ vì nhiều endpoint chỉ lộ sau đăng nhập, và người dùng thật cũng nhìn thấy chúng.
5. **Discovery, không khai thác.** Giới hạn ở việc tìm endpoint và parameter để tool chạy trên production mà không đổi dữ liệu hay làm gián đoạn dịch vụ. Đây là điều kiện để khách hàng cho quét hệ thống thật. Kết quả discovery là đầu vào cho các bước kiểm thử sau, nằm ngoài phạm vi tool.
6. **Quét mọi subdomain nhưng có cổng duyệt.** Recon rộng tăng coverage, vì subdomain bị bỏ quên thường là nơi lộ API cũ. Nhưng recon thụ động có thể trả về host không thuộc khách hàng (CNAME sang SaaS, domain hết hạn bị người khác chiếm). Cổng duyệt cùng scope file loại các host này trước khi quét sâu.
7. **Lab chỉ dùng để hiệu chỉnh, không dùng để kết luận.** Tham số [TN] cần ground truth, mà target thật không có ground truth đầy đủ. Vì vậy tham số được hiệu chỉnh trên lab có ground truth (§17.1). Kết luận về chất lượng thì đo trên target thật bằng lấy mẫu kiểm thủ công (§16.3) và capture–recapture (§16.2).

### 0.3 Nguyên tắc vận hành

- **Cân bằng an toàn và hiệu quả.** An toàn trên production đến từ *cơ chế thích ứng* (AIMD, circuit breaker, backoff, tôn trọng `Retry-After`), không đến từ giới hạn cứng quá thấp. Một giới hạn chỉ hợp lệ khi có lập luận chi phí–lợi ích.
- **Dừng khi target từ chối.** Bị chặn sau số lần chuyển route tối đa (§13) thì tool dừng host đó và báo người điều hành, không cố vượt qua.
- **Fail closed.** Config sai, scope mơ hồ hay journal hỏng đều dẫn tới dừng với `stop_reason` rõ ràng, không fallback âm thầm. Đây là quy ước sẵn có của repo.
- **Truy vết.** Mọi request, quyết định của LLM và lần chuyển route đều vào journal (F-11), để có thể đối chiếu với khách hàng khi cần.
- **LLM suy luận, code đo đạc.** LLM chỉ suy luận ngữ nghĩa, lập kế hoạch và xếp hạng. Code tổ hợp, gửi request, đo và xác minh. LLM không bao giờ tự sinh hàng nghìn chuỗi đầy đủ, và không bao giờ thấy secret.

---

## 1. Hiện trạng codebase và chiến lược tái thiết

### 1.1 Hiện trạng (commit `10113c6`)

Repo đang có một pipeline LangGraph tuần tự gồm 5 agent cho một target (`src/coordinator/graph.py`), cộng với nhánh multi-origin đã nghiệm thu cục bộ B1→B6 (`docs/multi_origin_b6.md`). **Production gate của multi-origin vẫn đóng.** Những phần đã có và đã được kiểm chứng:

| Thành phần hiện có | File | Dùng lại trong kiến trúc mới |
|---|---|---|
| `RuntimeBudget`: budget HTTP, rate, deadline, quota theo origin, stop khi gặp 401/403/407/429 | `src/coordinator/runtime.py` | Lõi của F-8. Bổ sung AIMD, chế độ *cooldown thay vì stop* (§13) |
| Telemetry của HTTP/LLM | `src/coordinator/telemetry.py` | Giữ nguyên, là nguồn số liệu cho F-13 |
| `OriginScopePolicy`, `OriginScopedTransport`, `OriginCredentialContext` | `src/tools/origin_scope.py` | Lõi của F-0 và F-9 |
| `ScopedReconTransport`, recon CH-1…CH-7 | `src/tools/recon_http.py`, `src/agents/tech_recon.py` | Một phần F-1 và F-2 |
| Bộ engine pattern `endpoint_`, `param_`, `sensitive_assembler` | `src/agents/*_assembler.py` | Thành bộ tổ hợp của F-4 (T-4.2) |
| Soft-404 dựa trên control đo được | `src/tools/soft404.py`, `origin_soft404.py` | Lõi của T-6.1. Hiện đang dùng `baseline_samples=3` và ngưỡng 0.97/0.80, sẽ hiệu chỉnh lại |
| Xác minh parameter | `src/tools/parameter_verification.py`, `origin_parameters.py` | Lõi của T-6.2 phần parameter |
| `RecoveryJournal`: hash-chain, fsync, at-most-once | `src/coordinator/origin_recovery.py` | Lõi của F-11, thay cho phương án SQLite của v0.1 |
| `CircuitBreaker` (ngưỡng 0.5), `TarpitDetector` (10s, trend 1.5), `LLMCallLimiter` | `src/coordinator/guards.py` | Thay bằng các detector thống kê ở §11–§13 |
| `KnowledgeStore` (JSON) | `src/coordinator/knowledge_store.py` | Chuyển sang Neo4j (F-14), giữ lại làm fallback offline |
| Export có xác minh | `src/coordinator/origin_export.py` | Định dạng báo cáo cuối |

### 1.2 Chiến lược: thay dần (strangler), không viết lại từ đầu

**Quyết định:** tái thiết theo kiểu *strangler fig*. Thêm từng lớp mới (MCP server, các bộ sinh/xếp hạng/feedback, KG) **bọc quanh** transport, runtime và journal hiện có. Không viết lại chúng.

**Lập luận:**
1. Transport, runtime và journal đã có bằng chứng loopback cho các bất biến an toàn: scope, budget, at-most-once, redaction. Viết lại sẽ mất các bằng chứng này và phải chứng minh lại từ đầu.
2. Rào chắn cứng phải nằm *dưới* LLM. MCP server chỉ là một lớp gọi khác ở phía trên, nên mọi tool MCP vẫn đi qua `before_http()` / `observe_response()`.
3. Hành vi single-target (`FuzzingAgent.execute()`, `WordlistGenAgent.execute()`) được giữ nguyên trong suốt quá trình chuyển đổi, theo quy ước của repo. Pipeline mới chạy song song, gắn cờ `pipeline_version=2`.

**Những phần phải viết mới:** MCP tool server (F-12), lớp fragmentation và convention (F-3), sinh theo trục và ranking (F-4, F-5), feedback loop (F-7), AIMD và các detector thống kê (F-8, F-10), canary mạng, KG Neo4j (F-14), bộ đánh giá (F-13).

### 1.3 Phụ thuộc mới (cần người điều hành duyệt trước khi cài, §21)

| Phụ thuộc | Dùng cho | Thay thế khi không được duyệt |
|---|---|---|
| `mcp` (Python SDK) | F-12 tool server / client | Giữ LangGraph, gọi tool qua `ToolRegistry` hiện có. Giao diện tool vẫn giữ schema MCP |
| `neo4j` driver + Neo4j server | F-14 | `KnowledgeStore` JSON hiện có, cùng lược đồ logic |
| `playwright` | T-2.3 HAR | Bỏ T-2.3, chỉ dùng HAR do người điều hành cung cấp |
| Binary subfinder, dnsx, alterx, httpx, katana, ffuf, arjun, x8 | F-1, F-2, F-6 | Wrapper hiện có đã có fallback native. Fallback cho subfinder là truy vấn crt.sh |

Repo pin dependency trong `requirements.lock.txt`. Mọi thay đổi phải được duyệt riêng và không được sửa `.venv` khi chưa được yêu cầu.

---

## 2. Kiến trúc tổng thể

### 2.1 Các tầng

```
┌──────────────────────────────────────────────────────────────────────┐
│  Tầng 4 — LLM Orchestrator (MCP client)                              │
│  Planner → Executor → Critic/Reflector   (F-12)                       │
│  chỉ thấy: tên tool, schema, kết quả đã redact, tên credential profile│
└───────────────────────────────┬──────────────────────────────────────┘
                                │ MCP (JSON-RPC, tools/call)
┌───────────────────────────────┴──────────────────────────────────────┐
│  Tầng 3 — MCP Tool Server                                             │
│  scope.* recon.* crawl.* js.* spec.* context.* wordlist.* fuzz.*      │
│  verify.* kg.* journal.* eval.*                                       │
│  Action Executor — chuỗi guardrail G0…G5 (T-12.5):                    │
│  G0 production gate → G1 schema → G2 scope → G3 budget → G4 host → G5 │
└───────┬──────────┬──────────┬───────────┬──────────┬─────────────────┘
        │          │          │           │          │
┌───────┴──────────┴──────────┴───────────┴──────────┴─────────────────┐
│  Tầng 2 — Năng lực (code thuần, không gọi LLM trừ khi được truyền vào)│
│  Recon │ Grounding │ Fragment/Convention │ Combiner │ Ranker │        │
│  Verifier(soft-404, multi-signal) │ Evaluator │ KG adapter            │
└───────────────────────────────┬──────────────────────────────────────┘
                                │ mọi request target đều qua đây
┌───────────────────────────────┴──────────────────────────────────────┐
│  Tầng 1 — Request Engine (rào chắn cứng)                              │
│  ScopePolicy → RuntimeBudget(before_http) → AIMD limiter → Breaker    │
│  → Auth injector → Proxy router → Transport → observe_response        │
│  Canary mạng (độc lập) │ Block detector (sentinel + SPRT)             │
└───────────────────────────────┬──────────────────────────────────────┘
                                │
              Journal (hash-chain JSONL, fsync) ←→ Resume  (F-11)
```

**Bất biến:** chỉ Tầng 1 mở được socket tới target. Tầng 2–4 không có transport riêng. Đây là quy ước sẵn có: một runtime mỗi run, các agent và origin không tự tạo runtime.

### 2.2 Luồng cho mỗi host đã duyệt

```
F-0 scope ─► F-1 recon ─► [cổng duyệt] ─► F-2 grounding ─► F-3 fragment + convention + context
   ─► F-4 seed theo trục (LLM) + tổ hợp (code) ─► F-5 rank ─► F-6 calibrate → fuzz → verify
   ─► F-7 feedback (TP mới → seed mới) ─┬─► lặp lại F-4 nếu điều kiện dừng chưa đạt
                                        └─► F-13 đánh giá ─► F-14 ghi KG ─► báo cáo
```

### 2.3 Mô hình dữ liệu cốt lõi

Mọi đối tượng đều có `evidence[]` và `journal_seq` để truy vết.

| Đối tượng | Trường chính |
|---|---|
| `Host` | `fqdn, ips[], cdn, waf, state ∈ {discovered, pending_approval, approved, rejected, scanning, done, unreachable, stopped_blocked}` |
| `Observation` | `kind ∈ {path, param, json_key, header, tech, spec}`, `value`, `source`, `url`, `ts`, `confidence` |
| `Fragment` | `norm, role ∈ {prefix, version, resource, action, modifier, id_slot, extension}, cluster_id` |
| `Candidate` | `template, host, method, origin ∈ {grounding, llm_axis, combiner, seclists, feedback}`, `features{P_llm, E, K, F}`, `score`, `parent_ids[]` |
| `Finding` | `candidate_id, verdict ∈ {TP, FP, auth_required, inconclusive, interrupted}`, `signals[]`, `baseline_id` |
| `DecisionRecord` | `action, args, why, expected, risk, critic_result` |

---

## 3. F-0 Scope file và rào chắn cứng

### Mục tiêu
Định nghĩa **cái gì được phép**. Mọi kiểm tra chạy ở tầng code, trước mọi request và trước mọi DNS lookup chủ động.

### Task

| Task | Mô tả | Hiện thực |
|---|---|---|
| T-0.1 | Định dạng scope file (YAML/JSON) có `authorization_ref`, `operator_attestation`, `allow[]`, `deny[]`, `methods`, `rate_ceiling`, `time_window`, `budget` | Thêm vào `src/coordinator/validation.py`. Sai một trường là `InputValidationError` |
| T-0.2 | So khớp wildcard: `deny` thắng `allow`. `*.example.com` **không** khớp `example.com` | Hàm thuần. Chuẩn hóa IDNA, bỏ dấu chấm cuối, hạ chữ thường |
| T-0.3 | Kiểm tra theo IP: phân giải rồi đối chiếu `deny_cidrs` (mặc định chặn RFC1918, loopback, link-local, metadata `169.254.169.254`). **Ghim IP** cho cả phiên để chống DNS rebinding | Mở rộng `OriginScopePolicy` |
| T-0.4 | Kiểm tra lần hai sau khi người điều hành duyệt (T-1.4). Host bị bỏ chọn sẽ không bao giờ vào hàng đợi quét | Trạng thái `rejected` là trạng thái cuối |
| T-0.5 | Ghi `scope_hash = sha256(canonical scope file)` vào journal. Resume với scope khác thì fail closed (`scope_changed_on_resume`) | Dùng `RecoveryJournal` |

### Tham số

| Tham số | Giá trị | Cơ sở |
|---|---|---|
| `deny_cidrs` mặc định | private, loopback, link-local, metadata | **[CS]** Chống SSRF ngược về hạ tầng nội bộ của người vận hành tool. Lab loopback chỉ mở bằng ngữ cảnh Python riêng (`LocalOriginTest`), không mở bằng config |
| Ghim IP | bật | **[CS]** Nếu không ghim, một domain trong scope có thể bị trỏ sang IP ngoài scope giữa hai request |
| `methods` mặc định | `GET, HEAD, OPTIONS` | **[CS]** Ba phương thức này là *safe* theo RFC 9110 §9.2.1, không được làm đổi trạng thái server |

### Nghiệm thu
Unit test với các ca biên: wildcard, IDNA, `deny` đè `allow`, IP rebinding, scope bị đổi khi resume. Test loopback chứng minh 0 request ra ngoài scope bằng access log độc lập của server.

---

## 4. F-1 Recon và cổng duyệt host

| Task | Mô tả | Công cụ | Đầu ra |
|---|---|---|---|
| T-1.1 | Liệt kê subdomain thụ động (CT log, passive DNS) | subfinder, crt.sh | `Host{discovered}` + evidence nguồn |
| T-1.2 | Liệt kê chủ động có kiểm soát: brute-force DNS bằng wordlist ngắn, cộng permutation sinh từ tên đã thấy | dnsx, alterx | như trên |
| T-1.3 | Resolve, gom theo IP/CDN, probe HTTP(S), lấy title/tech/status | dnsx, httpx (`httpx_helper.py`) | metadata của host |
| T-1.4 | **Cổng duyệt**: xuất danh sách host kèm metadata và điểm ưu tiên. Người điều hành chọn hoặc bỏ chọn | CLI (nay), UI (sau) | `approved` / `rejected` |
| T-1.5 | Lọc theo scope file trước và sau T-1.4 (F-0) | nội bộ | — |

**Recon không phải là discovery của target.** T-1.1 không gửi gì tới target. T-1.2 chỉ hỏi DNS resolver. T-1.3 là request HTTP đầu tiên và chỉ dành cho host đã khớp `allow`.

### Tham số và lập luận

**`dns_wildcard_probe = 3` nhãn ngẫu nhiên, mỗi nhãn 16 ký tự [a-z0-9]** **[GT]**
- *Báo động giả* (zone không có wildcard nhưng bị kết luận là có) đòi hỏi cả 3 nhãn ngẫu nhiên đều tồn tại thật. Không gian nhãn có $36^{16} \approx 8\cdot10^{24}$ phần tử, nên xác suất này bằng 0 về mặt thực hành.
- *Bỏ sót* xảy ra khi wildcard chỉ trả lời một phần, ví dụ DNS round-robin trả các tập IP khác nhau. Vì vậy so sánh **giao của tập IP** thay vì đòi bằng nhau: zone có wildcard nếu $\ge 2/3$ nhãn resolve và tập IP của chúng giao nhau khác rỗng. Mọi kết quả brute-force có IP nằm trong hợp các tập IP wildcard đều bị loại.
- Chọn 3 thay vì 1 vì một nhãn có thể bị resolver cache âm hoặc timeout. Với 3 nhãn và quy tắc đa số, chỉ cần một lần lỗi đơn lẻ là đủ để chịu được.

**`active_bruteforce_list` = top 5.000 của SecLists `subdomains-top1million-5000`** **[TN]**
- Lập luận ban đầu: tần suất tên subdomain theo luật lũy thừa (Zipf), nên phần đầu danh sách bao phủ phần lớn khối lượng xuất hiện.
- **Quy tắc thích ứng thay cho con số cố định:** chạy theo khối 1.000 tên. Sau mỗi khối tính yield $y_b = \text{hit}_b / 1000$. Dừng khi $y_b < y_{\min}$. Chỉ mở rộng lên 20k khi recon thụ động trả về $< 5$ host, tức đang thiếu dữ liệu.
- Hiệu chỉnh `y_min ∈ {0.0005, 0.001, 0.002}` và kích thước khối ở §17. Chi phí DNS thấp nhưng không bằng 0, vì resolver công cộng cũng có rate limit.

**Điểm ưu tiên của host** **[TN]**

$$\text{prio}(h) = 0.4\cdot \mathbb{1}[\text{có dấu hiệu API}] + 0.3\cdot \text{rarity}_{KG}(\text{tech}) + 0.3\cdot \mathbb{1}[\text{không parked, không redirect ra ngoài}]$$

Điểm này **chỉ là gợi ý thứ tự**, người điều hành mới là người quyết định. Vì vậy trọng số chỉ cần hợp lý chứ không cần tối ưu. Nếu sau §17 tương quan hạng Spearman giữa `prio` và số TP thực tế của host nhỏ hơn 0.3 thì bỏ điểm này và sắp theo tên.

**Máy trạng thái của host:** `discovered → pending_approval → approved | rejected → scanning → done | unreachable | stopped_blocked`. Chỉ người điều hành mới chuyển được sang `approved`. LLM không có tool nào làm được việc này.

---

## 5. F-2 Grounding: thu thập dữ liệu thật

| Task | Nguồn | Trích xuất | Module |
|---|---|---|---|
| T-2.1 | Crawl HTML (katana hoặc spider native, giới hạn độ sâu) | link, form, `name`/`id` của input/select/textarea | `katana_helper.py`, `recon_discovery.py` |
| T-2.2 | JS bundle và source map | chuỗi giống path, `fetch(`/`axios.`, route của React/Vue/Angular, khóa object | `knowledge/js_extraction_patterns.json` |
| T-2.3 | Trình duyệt tự động (Playwright) xuất HAR | mọi request app thực sự gửi, header, body JSON | mới, tùy chọn (§1.3) |
| T-2.4 | Spec bị lộ: `/openapi.json`, `/swagger*`, `/v2/api-docs`, GraphQL introspection | toàn bộ path và parameter chính xác | `knowledge/discovery_lexicon.json` (`spec_paths`) |
| T-2.5 | Response JSON | khóa (kể cả lồng nhau) làm ứng viên parameter | mới |
| T-2.6 | Nguồn phụ: `robots.txt`, `sitemap.xml`, `security.txt`, URL trên Wayback/CommonCrawl | path lịch sử, freshness thấp hơn | mới (Wayback không gửi request tới target) |

Mỗi quan sát lưu `evidence = {source, url, ts, sha256(snippet)}`, phục vụ tiêu chí Evidence-based (§16).

### Tham số

**`crawl_max_depth = 3`** **[TN]**. Lập luận ban đầu: phần lớn route của SPA/REST nằm trong JS bundle tải ở trang đầu. Ở độ sâu lớn hơn 3, trang chủ yếu là nội dung (bài viết, sản phẩm) lặp lại template. Hiệu chỉnh bằng đường cong *số token mới theo độ sâu* ở §17.

**`crawl_max_pages_per_host = 500`** **[CS]**. Là trần ngân sách, không phải mục tiêu. Điểm dừng thật do quy tắc Good–Turing dưới đây quyết định.

**Thu gọn template bằng ước lượng Good–Turing.** v0.1 dùng $k=5$ cố định. Bản này thay bằng một quy tắc có cơ sở thống kê **[GT]** cùng hai cận được hiệu chỉnh **[TN]**:

URL được chuẩn hóa thành template (`/product/123` → `/product/{int}`, UUID → `{uuid}`, slug → `{slug}`). Với mỗi template, sau $n$ instance đã crawl, gọi $f_1$ là số token chỉ xuất hiện đúng 1 lần trong các instance đó. Theo Good–Turing, **xác suất instance tiếp theo chứa token chưa từng thấy** được ước lượng bởi

$$\hat M_0 = \frac{f_1}{n_{\text{tok}}}$$

với $n_{\text{tok}}$ là tổng số lần xuất hiện token. Ngừng crawl template khi $n \ge k_{\min}$ và $\hat M_0 < \tau_{GT}$, hoặc khi $n = k_{\max}$.

- $k_{\min} = 5$ **[TN]**. Ước lượng Good–Turing kém tin cậy khi mẫu quá nhỏ.
- $\tau_{GT} = 0.05$ **[TN]**: ngừng khi ước lượng còn dưới 5% khả năng có token mới.
- $k_{\max} = 20$ **[CS]**.
- Cơ sở: $\hat M_0$ là ước lượng của *missing mass* (Good 1953), sai số kỳ vọng $O(1/\sqrt{n})$ (McAllester & Schapire 2000). Quy tắc này tự cho thêm instance cho template giàu thông tin và ngừng sớm với template nghèo, điều $k$ cố định không làm được.

**`js_max_bundle_mb = 15`** **[CS]**. Bundle lớn hơn chỉ quét bằng regex, không parse AST. Lý do: thời gian parse AST tăng tuyến tính theo kích thước, và bundle trên 15 MB thường là vendor bundle ít route của ứng dụng.

**Freshness của nguồn phụ.** URL lấy từ Wayback/CommonCrawl mang trọng số $E = 0.5$ (§8) thay vì 1, vì chúng có thể đã bị gỡ.

---

## 6. F-3 Fragmentation và suy luận context

### T-3.1 Tách fragment
Mỗi path hoặc parameter được tách theo:
1. dấu phân cách `/ _ - .`;
2. ranh giới camelCase/PascalCase (`getUserById` → `get|User|By|Id`), có xử lý chuỗi chữ hoa liền nhau (`HTMLParser` → `HTML|Parser`);
3. chuyển tiếp chữ–số chỉ khi khớp mẫu version hoặc protocol (`v2`, `oauth2` giữ nguyên; `item123` → `item|{int}`).

**Gán vai trò** `prefix · version · resource · action · modifier · id_slot · extension` theo ba lớp, theo thứ tự ưu tiên:
1. luật vị trí (`v\d+` → version; segment đầu trong {api, rest, internal, …} → prefix);
2. từ điển: CRUD/REST verbs, danh sách POS tiếng Anh, lưu ở `knowledge/`, không hard-code;
3. trường hợp còn mơ hồ gửi LLM theo batch 100 fragment, đầu ra JSON có `confidence`.

Mức độ đồng thuận giữa lớp 1–2 và LLM được đo bằng Cohen's κ trên mẫu gán nhãn tay. Nếu $\kappa < 0.6$ thì lớp 3 bị coi là không đáng tin, và fragment mơ hồ được gán `role=unknown` (vẫn tham gia tổ hợp ở mọi trục).

### T-3.2 Nhận diện naming convention (nhiều dev)
Đặc trưng của mỗi identifier: kiểu chữ (`snake_case`, `camelCase`, `kebab-case`, `PascalCase`, `lowercase`), resource số ít hay số nhiều, thứ tự `action+resource` hay `resource+action`, dạng viết tắt (`usr`, `uid`), prefix version.

Không giả định chỉ có một convention. **Phân cụm theo nhóm prefix**: cụm là cây con của trie path có ít nhất `cluster_min = 20` identifier. Ví dụ `/api/v1/*` có thể là kebab-case còn `/admin/*` là snake_case. Mỗi cụm mang một phân phối tỉ lệ convention.

**`naming_sample_n = 128` identifier mỗi cụm** **[GT]**. *Sửa so với v0.1 (96).*

v0.1 dùng công thức cỡ mẫu cho **một** tỉ lệ:
$$n = \frac{z^2 p(1-p)}{E^2} = \frac{1.96^2\cdot 0.25}{0.1^2}\approx 96.$$
Nhưng ta cần ước lượng **đồng thời** $k = 5$ tỉ lệ kiểu chữ, tức một phân phối đa thức. Ước lượng đồng thời cần cỡ mẫu lớn hơn. Theo Thompson (1987), với $\alpha = 0.05$ thì cỡ mẫu xấu nhất thỏa $d^2 n = 1.27359$ với mọi $k$, nên

$$n = \frac{1.27359}{0.10^2} \approx 128.$$

Với cụm chỉ có $N < 128$ identifier thì dùng toàn bộ (điều tra toàn bộ, không còn sai số lấy mẫu) nhưng gắn cờ `low_confidence` khi $N < 30$. Khi `low_confidence`, bước mutation sinh **mọi** kiểu chữ thay vì chỉ kiểu chiếm ưu thế.

**`cluster_min = 20`** **[TN]**: cụm nhỏ hơn được gộp vào cụm cha để tránh phân mảnh quá mức. Khi một cụm vẫn `low_confidence`, mutation dùng **phân phối toàn cục** `*` trên mọi identifier của host. Chỉ khi cả phân phối toàn cục cũng thiếu dữ liệu mới sinh đủ mọi kiểu chữ *(v1.1)*.

### T-3.3 Suy luận context nghiệp vụ
Đầu vào cho LLM: title, meta description, top-30 resource fragment theo tần suất, tech stack. Đầu ra theo schema bắt buộc:

```json
{"domain": "ecommerce", "sub_domains": ["payment","logistics"],
 "tech": ["nodejs","express"], "api_style": "REST",
 "confidence": 0.8, "evidence": ["/api/v1/cart", "title: ... Shop"]}
```

**Ràng buộc evidence (kiểm tra ở tool server, không tin vào lời LLM):** mỗi phần tử của `evidence` phải khớp chính xác một `Observation` của host. Phần tử không khớp bị xóa. Kết luận không còn evidence nào thì `confidence ≤ 0.3`. Lập luận: chặn ảo giác ngay tại biên, vì context sai làm lệch toàn bộ F-4.

---

## 7. F-4 Sinh candidate

### T-4.1 LLM sinh theo trục (constrained expansion)
LLM chỉ sinh các **danh sách nhỏ theo trục**: `resources, actions, modifiers, versions, prefixes, param_names`. Prompt few-shot gồm endpoint đã quan sát, convention đã đo, context và các TP đã xác nhận (F-7), kèm ràng buộc *"chỉ sinh khái niệm hợp lý về nghiệp vụ, mỗi mục kèm lý do ngắn"*. Đầu ra được kiểm schema, chuẩn hóa và khử trùng với các quan sát đã có.

**`seed_per_axis ≤ 30`** **[GT, theo ngân sách]**. Lập luận: kích thước tổ hợp tăng theo tích các trục. Với 5 prefix × 3 version × 30 resource × 30 action, tích đã là **13.500**, cùng bậc với $N_{\max}$ của một phiên 30 phút (28.800, xem T-4.3). Tăng lên 50 mỗi trục thì tích lên 37.500, vượt ngân sách trước khi ranking kịp lọc. Chi phí token: 6 trục × 30 mục × khoảng 15 token ≈ 2.700 token đầu ra mỗi lần gọi, chấp nhận được.

### T-4.2 Code tổ hợp
```
candidates = prefixes × versions × resources
           ∪ prefixes × versions × resources × actions
           ∪ observed_paths × actions               (mở rộng từ path thật)
           ∪ observed_paths ⊕ sibling(resource)     (đổi resource cùng cụm)
```
Sau đó áp **mutation theo convention** của cụm đích (T-3.2): chỉ sinh các kiểu chữ có tỉ lệ $\ge$ `style_min_share` trong cụm, trừ khi cụm `low_confidence`.

**`style_min_share = 0.15`** **[TN]**. Lập luận ban đầu: kiểu chữ chiếm dưới 15% thường là ngoại lệ đến từ thư viện bên thứ ba. Lưới hiệu chỉnh: $\{0.05, 0.10, 0.15, 0.25\}$ (§17).

Hiện thực bằng cách mở rộng `endpoint_assembler.py` / `param_assembler.py`, nhận trục từ LLM thay vì chỉ từ từ điển tĩnh. Đường gọi single-target cũ giữ nguyên.

### T-4.3 Chống nổ tổ hợp
Kích thước tổ hợp bị chặn bởi **ngân sách request**, không bởi một con số tùy ý:

$$N_{\max} = \mathrm{rps}_{\text{eff}} \times T_{\text{budget}} \times (1 - \rho_{\text{explore}} - \rho_{\text{ctl}})$$

- $\mathrm{rps}_{\text{eff}}$: tốc độ hiệu dụng *đo được* sau 2 phút đầu của AIMD (§11), không phải trần.
- $\rho_{\text{ctl}}$: phần ngân sách cho request kiểm soát gồm calibration, sentinel và lặp xác minh, ước lượng trước bằng công thức ở §9.4. Thường khoảng 0.05–0.10.
- $\rho_{\text{explore}} = 0.20$ **[TN]**: phần cho exploration (§8) và feedback.

Ví dụ: 20 rps × 1.800 s × (1 − 0.2 − 0.07) ≈ 26.300 candidate xếp hạng cao nhất. Bộ tổ hợp sinh lazily theo thứ tự ước lượng điểm, không bao giờ cụ thể hóa hết tích Descartes.

### T-4.4 Bổ sung SecLists khi thiếu dữ liệu
Kích hoạt khi KG chưa có tri thức cho loại ứng dụng/tech này, **hoặc** grounding cho $< 20$ path (**[TN]**, lưới $\{10, 20, 50\}$):
1. Sparse checkout `Discovery/Web-Content` và `Discovery/Web-Content/api`, cache cục bộ kèm commit hash (phục vụ Freshness).
2. Chuẩn hóa, tách fragment (T-3.1), đếm tần suất token trên toàn bộ list → `seclists_freq(token)`.
3. Ánh xạ list theo tech (`spring-boot.txt`, `graphql.txt`, …) với tech đã phát hiện, qua `src/discovery/lexicon.py` (`TECH_WORDLIST_ALIASES` → `knowledge/wordlists/<tech>.txt`).
4. **Chắt lọc:** chỉ giữ token có (a) tần suất thuộc top-q **[TN]**, hoặc (b) được LLM đánh giá là liên quan ngữ nghĩa với context (theo batch). Loại token trùng sau chuẩn hóa.

SecLists là **prior** (đặc trưng $F$ trong F-5), không phải wordlist cuối cùng. Nó còn là **đường cơ sở** $y_{\text{base}}$ của F-7.

---

## 8. F-5 Xếp hạng candidate

### 8.1 Hàm điểm

$$S(c) = \sigma\big(w_0 + w_1 P_{LLM}(c) + w_2 E(c) + w_3 K(c) + w_4 F(c)\big)$$

với $\sigma$ là hàm logistic. *Khác v0.1:* đây là hồi quy logistic thay cho tổng tuyến tính, nên $S(c)$ **là xác suất đã hiệu chỉnh** rằng $c$ tồn tại. Nhờ vậy $S$ có thể đưa trực tiếp vào điều kiện dừng (F-7) và tính kỳ vọng số TP.

| Đặc trưng | Định nghĩa |
|---|---|
| $P_{LLM}$ | Điểm 1–10 do LLM chấm theo batch 50–100 candidate, chia 10. Chấm theo batch giảm chi phí và cho phép LLM so sánh các candidate với nhau |
| $E$ | 1 nếu mọi fragment xuất hiện trong grounding của host này; 0.5 nếu xuất hiện ở host khác cùng target hoặc ở nguồn lịch sử; 0 nếu không có |
| $K$ | Prior lấy từ KG (8.2) |
| $F$ | $\log(1+\text{freq}_{SecLists}) / \log(1+\max \text{freq})$ |

**Trọng số khởi tạo** $w = (w_0..w_4) = (-2.2, 1.2, 1.0, 0.7, 0.5)$ **[TN]**. Thứ tự ưu tiên giữ như v0.1 (LLM ≈ evidence > KG > SecLists). $w_0 = -2.2$ cho $\sigma(w_0) \approx 0.10$, tức xác suất nền 10% khi mọi đặc trưng bằng 0, khớp với prior Beta(1,9). Giá trị cuối được fit bằng hồi quy logistic có regularization L2 trên dữ liệu lab đã gán nhãn (§17.3), đánh giá bằng log-loss và Brier score.

### 8.2 Prior từ KG: Beta–Bernoulli **[GT]**

$$K(f) = \frac{\text{hits}_f + \alpha}{\text{trials}_f + \alpha + \beta},\qquad \alpha = 1,\ \beta = 9$$

- Beta(1, 9) có kỳ vọng $1/10 = 10\%$ và *cỡ mẫu tương đương* $\alpha+\beta = 10$. Nghĩa là prior có sức nặng bằng 10 lần thử đã quan sát. Sau khoảng 10 lần thử thật, dữ liệu đã nặng ngang prior, sau 30 lần thì chiếm 75% trọng số. Prior này đủ yếu để dữ liệu thật ghi đè nhanh.
- Chọn kỳ vọng 10% vì nó cùng bậc với yield điển hình của wordlist có context (vài %–vài chục %). Nếu §17 đo được yield trung vị trên lab là $\bar y$ thì đặt lại $\alpha = 10\bar y$, $\beta = 10(1-\bar y)$, giữ cỡ mẫu tương đương 10.
- Candidate gồm nhiều fragment: $K(c) = \min_{f\in c,\ role=resource\lor action} K(f)$. Lập luận: một endpoint chỉ tồn tại khi mọi thành phần chính của nó đúng, nên lấy mắt xích yếu nhất. Phương án dùng tích bị loại vì nó phạt quá nặng candidate dài.

### 8.3 Exploration: Thompson sampling theo nhóm resource **[GT]**
Ngân sách được chia: $1-\rho_{\text{explore}}$ đi theo thứ tự $S(c)$ (exploit); $\rho_{\text{explore}}$ đi theo Thompson sampling. Mỗi *resource group* $g$ có hậu nghiệm $\text{Beta}(\alpha_g + h_g,\ \beta_g + m_g)$, với $(\alpha_g, \beta_g)$ lấy từ KG và $h_g, m_g$ là số trúng/trượt trong phiên. Mỗi bước rút $\theta_g \sim \text{Beta}(\cdot)$, chọn nhóm có $\theta_g$ lớn nhất, rồi lấy candidate cao điểm nhất chưa thử của nhóm đó.

Cơ sở: Thompson sampling đạt regret tiệm cận tối ưu $O(\log T)$ cho bandit Bernoulli (Agrawal & Goyal 2012; Kaufmann et al. 2012). Nhờ vậy các nhóm điểm thấp nhưng chưa được thử vẫn có cơ hội, và cơ hội đó giảm dần đúng theo bằng chứng thu được.

**$\rho_{\text{explore}} = 0.20$** là **[TN]** (lưới $\{0.05, 0.10, 0.20, 0.30\}$), vì phần chia cố định chỉ là cách thực dụng để bảo đảm có exploration khi khởi động lạnh. Về lý thuyết, Thompson sampling thuần đã tự cân bằng giữa exploit và explore.

---

## 9. F-6 Fuzzing thật và xác minh

### T-6.1 Hiệu chỉnh baseline (soft-404, wildcard, SPA)
Trước khi fuzz mỗi **lớp baseline** $b = (\text{host}, \text{thư mục cha}, \text{lớp extension}, \text{method})$, gửi `calib_n` path ngẫu nhiên không tồn tại có dạng `__sentinel_missing_<32 hex>`, theo đúng quy ước control của `origin_soft404.py`. Ghi chữ ký: status, độ dài, số từ, số dòng, simhash 64-bit của nội dung *đã bỏ phần động* (CSRF, nonce, timestamp, trace-id, dùng đúng bộ regex của `soft404.py`), header `Location` đã chuẩn hóa, `Content-Type`.

**`calib_n = 8`, thêm 8 khi CV > 10%** **[GT]**. *Sửa lập luận so với v0.1.*

v0.1 dùng **khoảng tin cậy của trung bình** ($\mu \pm t\,\sigma$). Nhưng câu hỏi thật là *"một phản hồi mới có thuộc cùng phân phối fallback không?"*. Đó là bài toán **khoảng dự đoán (prediction interval)** cho một quan sát mới:

$$\text{PI} = \bar x \pm t_{0.975,\,n-1}\, s\,\sqrt{1 + \tfrac{1}{n}}.$$

| $n$ | $t_{0.975,n-1}$ | Hệ số $t\sqrt{1+1/n}$ |
|---|---|---|
| 3 (giá trị hiện tại của repo) | 4.303 | **4.969** |
| 4 | 3.182 | 3.558 |
| **8** | 2.365 | **2.508** |
| 16 | 2.131 | 2.197 |

Chuyển từ $n = 3$ lên $n = 8$ làm hệ số rộng giảm gần một nửa (4.97 → 2.51), nên khả năng phân biệt endpoint thật với fallback tăng rõ. Chuyển từ 8 lên 16 chỉ giảm thêm 12% với chi phí gấp đôi. Vì vậy $n = 8$ là điểm gãy của đường chi phí–lợi ích.

**Quy tắc chuyển sang similarity:** nếu hệ số biến thiên của độ dài $CV = s/\bar x > 0.10$ thì độ dài không còn là đặc trưng tốt (trang có nội dung động). Khi đó gửi thêm 8 mẫu và dùng simhash làm tiêu chí chính.

**Quy tắc phân loại fallback (FP).** Phản hồi $r$ của candidate bị coi là **fallback** nếu cùng status với baseline **và** thỏa một trong hai điều kiện:

$$|len(r) - \bar x| \le \max\big(2.508\, s,\ 0.02\,\bar x,\ 20\ \text{byte}\big)$$

$$\min_{j} \text{Hamming}(\text{simhash}(r), \text{simhash}(b_j)) \le 3$$

- Sàn $0.02\bar x$ và 20 byte dùng cho trường hợp $s \approx 0$ (fallback tĩnh), khi chỉ một khác biệt nhỏ như phản chiếu tên path trong body cũng làm lệch độ dài. **[TN]**, lưới $\{0.01, 0.02, 0.05\}$ × $\{0, 20, 64\}$.
- Ngưỡng Hamming $k = 3$ trên 64 bit **[GT]** lấy theo Manku, Jain & Das Sarma (2007). Họ kiểm chứng trên 8 tỉ trang web và chọn đúng cặp (64 bit, $k = 3$) làm điểm cân bằng precision–recall cho phát hiện gần trùng.
- Hai ngưỡng similarity hiện có của repo (`similarity_threshold=0.97`, `distinct_threshold=0.80`) được giữ làm tín hiệu bổ sung và đưa vào lưới hiệu chỉnh.

Các nguồn FP đã nêu (fallback 200, wildcard route, SPA trả cùng một HTML, reverse proxy, trang chặn của WAF, redirect đồng nhất) đều bị bắt vì baseline được lấy **theo từng thư mục cha**, không phải chung cho cả host.

**Số lớp baseline và chi phí.** Gọi $G$ là số lớp baseline. Chi phí calibration là $8G$ request (cộng $8G'$ với $G'$ là số lớp có CV cao). Để chi phí này không chiếm hết ngân sách, chỉ calibrate các thư mục cha có ít nhất `calib_min_children = 10` candidate. Các thư mục nhỏ hơn dùng baseline của thư mục tổ tiên gần nhất. **[TN]**

**Tinh chỉnh sau khi đo trên lab ground truth (v1.1, `src/discovery/verifier.py`):**
1. **Calibrate lại khi baseline kế thừa cho ra TP.** Lần chạy đầu trên lab có precision **3%**. Nguyên nhân: cây con `/api/` trả 404 JSON, trong khi gốc `/` là soft-404 trả 200 HTML. Candidate `/api/v1/static` (404 JSON) so với baseline của `/` thỏa S1 + S3 nên bị nhận là TP, rồi FP lại được feedback vào model, sinh ra `/api/v3` … `/api/v7`. Quy tắc mới: nếu một ứng viên TP đang được so với baseline **kế thừa** thì phải calibrate chính thư mục cha của nó rồi đánh giá lại.
2. **Calibrate tuần tự.** Khi đã có baseline của tổ tiên, gửi trước `calib_probe = 2` control **[TN]**. Nếu cả 2 đều khớp fallback của tổ tiên thì kế thừa baseline đó; nếu không thì gửi tiếp cho đủ 8. Trên lab, số request control giảm từ 336 xuống 138 (−59%) mà kết quả không đổi.
3. **Chọn đặc trưng ổn định trên chính các control.** Nếu simhash của các control gần nhau từng đôi một (Hamming ≤ 3) thì quyết định bằng simhash; nếu không, và CV ≤ 10%, thì bằng độ dài; nếu cả hai đều không ổn định thì dùng "hoặc". Lý do: fallback có độ dài cố định (sd = 0) khiến sàn 20 byte nuốt luôn các trang thật cùng khung HTML (`/about` từng bị xếp nhầm là fallback).
4. Thân response được chuẩn hóa trước khi đo: bỏ phần phản chiếu path, query, tên và giá trị parameter của chính request, cùng các token động (timestamp, UUID, hex ≥ 16, CSRF/nonce).

### T-6.2 Fuzz endpoint (ffuf hoặc python_http) và parameter (Arjun, x8, native)
- **Endpoint:** engine nhận wordlist đã xếp hạng, chạy theo **batch**. Batch đầu `batch_size_0 = 50` để đo yield sớm và phát hiện chặn sớm, sau đó `batch_size = 500`. **[TN]**, lưới $\{25, 50, 100\} \times \{250, 500, 1000\}$. Lập luận ban đầu: 50 request ở 10 rps mất khoảng 5 giây, đủ ngắn để kịp đổi kế hoạch nếu baseline sai.
- **Parameter:** seed từ form, khóa JSON và spec, rồi mutation (snake/camel/kebab, viết tắt `user_id`/`userId`/`uid`), rồi xác minh differential qua `verify_parameters` sẵn có (status, độ dài, phản chiếu giá trị, header). Tên parameter khớp regex nguy hiểm `_UNSAFE_NAME` của `parameter_verification.py` (token, password, delete, redirect, …) **không bao giờ được probe**.
- ffuf chỉ dùng được khi nó tôn trọng runtime. Mỗi batch là một lần chạy ffuf với `-rate` lấy từ AIMD và danh sách đã reserve trong journal. Đường mặc định là `python_http`.

### T-6.3 Verifier đa tín hiệu
Các tín hiệu:

| # | Tín hiệu | Loại |
|---|---|---|
| S1 | Lệch baseline (không thỏa quy tắc fallback ở T-6.1) | **phân biệt** |
| S2 | Status thuộc {200, 201, 204, 301, 302, 401, 403, 405} **và** khác status của baseline | phân biệt |
| S3 | `Content-Type` khác baseline (ví dụ JSON trong khi fallback là HTML) | phân biệt |
| S4 | Lặp lại lần 2 cho kết quả ổn định (cùng status, simhash cách ≤ 3) | ổn định |
| S5 | `OPTIONS` trả header `Allow` khác baseline, hoặc phương thức khác cho kết quả khác | phân biệt |

**Quy tắc TP:** ít nhất **2 tín hiệu phân biệt** (S1, S2, S3, S5) **và** S4, với **điều kiện cần** là status thuộc lớp "tồn tại": 2xx, 301/302/303/307/308, 401, 403, 405. Response 404/410 không bao giờ là TP, vì server đã nói rõ là không tồn tại; 5xx cũng vậy. *(v1.1: thiếu điều kiện này là một trong hai nguyên nhân khiến lần đo đầu chỉ có precision 3%.)*

*Sửa so với v0.1 ("2 trong 5"):* với quy tắc cũ, một trang chặn của WAF trả 403 ổn định sẽ thỏa S2 + S4 và bị nhận nhầm là TP. Quy tắc mới đòi hai tín hiệu *độc lập về nguồn gốc* với baseline. S4 là điều kiện bắt buộc vì nó loại được các phản hồi nhất thời (lỗi 502 thoáng qua, cache miss).

Chi phí của S4 là một request lặp cho mỗi ứng viên đã qua S1–S3. Với yield $y$, chi phí phụ chỉ khoảng $y \cdot N$, nhỏ vì $y$ thường dưới 10%.

401/403 qua được quy tắc TP được ghi `verdict = auth_required` và chuyển sang F-9 (differential theo profile).

### 9.4 Ước lượng ngân sách kiểm soát

$$\rho_{\text{ctl}} \approx \frac{8G(1 + \pi_{CV}) + yN + N/M}{N}$$

trong đó $\pi_{CV}$ là tỉ lệ lớp có CV cao và $M$ là chu kỳ sentinel (§13). Ví dụ $G = 40$, $\pi_{CV} = 0.3$, $y = 0.03$, $M = 50$, $N = 26.000$ cho $\rho_{\text{ctl}} \approx (416 + 780 + 520)/26.000 \approx 6.6\%$.

### Nghiệm thu
Test loopback với các lab soft-404 mẫu: fallback tĩnh, fallback phản chiếu path, SPA, wildcard route, trang WAF 403 giả. Mỗi lab có ground truth để đo precision/recall của verifier. Kết quả là đầu vào cho §17.

---

## 10. F-7 Feedback loop và điều kiện dừng

```
vòng r:
  batch_r ← top-K chưa thử (exploit) ∪ Thompson(ρ_explore)
  results_r ← fuzz + verify (F-6)
  confirmed_r ← TP mới
  LLM: "các endpoint sau đã được xác nhận …, hãy sinh thêm theo cùng pattern" → trục mới (F-4)
  cập nhật hits/trials trong KG, cập nhật S(c), cập nhật Beta của nhóm
  kiểm tra điều kiện dừng
```

### Điều kiện dừng (dừng khi gặp bất kỳ điều kiện nào)

**D1. Lợi ích biên không còn hơn wordlist chung** **[GT + TN]**.
Gọi yield của vòng $r$ là $y_r = |\text{confirmed}_r| / |\text{requests}_r|$, và $y_{\text{base}}$ là yield của một batch SecLists chung chạy trên chính target ở vòng 0 (cùng cỡ batch). Dừng khi $y_r \le y_{\text{base}}$ trong `patience` vòng liên tiếp.

**`patience = 2`** **[GT]**. Coi số TP mỗi vòng xấp xỉ Poisson. Tính đúng (Phụ lục A.5):

| Tình huống thật | $P(\text{1 vòng có } y_r \le y_{base})$ | $P(\text{2 vòng liên tiếp})$ |
|---|---|---|
| Context **gấp đôi** baseline ($\lambda = 10$ so với $5$) | 0.120 | **0.014** |
| Context gấp 3 ($15$ so với $5$) | 0.014 | 0.0002 |
| Context **bằng** baseline ($5$ so với $5$) | 0.564 | 0.318 |

Như vậy với `patience = 2`, xác suất *dừng nhầm* khi context thực sự tốt gấp đôi chỉ khoảng 1.4%. Khi context không tốt hơn, tool dừng với xác suất 32% mỗi cặp vòng, và đó là hành vi mong muốn vì tiếp tục chỉ tốn chi phí LLM. `patience = 1` cho xác suất dừng nhầm 12%, quá cao. `patience = 3` giảm xuống 0.2% nhưng tốn thêm một vòng cho mỗi lần dừng đúng.

Khi $\lambda_{\text{base}}$ quá nhỏ (dưới 3 TP mỗi batch) thì so sánh Poisson mất ý nghĩa. Khi đó dùng ngưỡng kinh tế thay cho $y_{\text{base}}$:
$$y_{\min} = \frac{c_{req}\cdot n_r + c_{LLM}}{v_{TP}\cdot n_r}$$
với $c_{req}$ là chi phí một request (thời gian, quy về đơn vị chung), $c_{LLM}$ là chi phí LLM của một vòng, và $v_{TP}$ là giá trị gán cho một TP. Tỉ lệ $v_{TP}/c_{req}$ là tham số **[CS]** do người điều hành chọn, mặc định 200 (một TP đáng giá 200 request).

**D2. `max_rounds = 8`** **[CS]**. Lập luận: mỗi vòng mở rộng một bậc quan hệ (resource → sub-resource → action → modifier …). Cấu trúc REST thực tế hiếm khi lồng quá 4–5 cấp, nên 8 vòng là biên an toàn gấp khoảng đôi. Đây là trần chống vòng lặp, điều kiện D1 sẽ dừng trước trong đa số trường hợp.

**D3. Hết ngân sách** request, thời gian hoặc token (runtime và `LLMCallLimiter`).

**D4. Phát hiện lặp** **[CS]**.
- Tầng dữ liệu: tập candidate đã thử lưu theo $h = \text{sha256}(\text{normalize}(c))$. Nếu vòng mới có hơn 90% candidate trùng tập đã thử sau khi lọc thì dừng. Lập luận: khi đó LLM không còn sinh được ý mới, và 10% còn lại không đáng một vòng LLM.
  *v1.1:* phần candidate mới còn lại **đã được sinh xong** mà không tốn lời gọi LLM nào, nên chúng được gửi làm **vòng cuối**; thứ được tiết kiệm là lời gọi advisor và vòng tiếp theo. Trên lab, nếu dừng ngay thì mất `/api/v1/orders/export`, một trong 38 candidate mới cuối cùng.
- Observation cũng được **thu gọn theo template** trước khi vào model và hàng đợi candidate (tối đa $k_{\min}$ instance mỗi template). Nếu không, các instance mà crawl đã bỏ qua theo Good–Turing vẫn bị gửi lại và bị tổ hợp `path × action` cho từng instance.
- Tầng agent: cùng một tool call với cùng tham số (so bằng hash) lặp lại 3 lần mà không có kết quả mới thì buộc Critic re-plan. Lặp lại lần thứ 4 thì dừng phase với `stop_reason = agent_loop_detected`.

---

## 11. F-8 Request Engine

Mọi request tới target đi theo một đường duy nhất:

```
scope.check → runtime.before_http (budget/deadline/quota) → AIMD.acquire → breaker.allow(host)
→ auth.inject(profile) → proxy.route(host) → transport.send(cap_http_timeout) → runtime.observe_response
→ AIMD.feedback, breaker.record, blockdetector.record, journal.append
```

### T-8.1 Điều khiển tốc độ bằng AIMD **[GT về hội tụ, TN về hằng số]**
- Khởi đầu `rps = 10`, `concurrency = 10`.
- **Tăng cộng:** sau mỗi cửa sổ 100 request không có tín hiệu quá tải thì `rps += 2`.
- **Giảm nhân:** khi gặp 429/503, khi tỉ lệ lỗi của cửa sổ vượt ngưỡng breaker/2, hoặc khi RTT p50 của cửa sổ tăng hơn 2 lần baseline: `rps = max(rps_min, rps/2)`. Tối đa một lần giảm mỗi cửa sổ, để tránh giảm dây chuyền vì nhiều phản hồi trễ cùng một sự kiện.
- `rps_max = 50` (mỗi host, có thể ghi đè trong scope file), `rps_min = 1`.
- `concurrency = ceil(rps × RTT_p50)` theo định luật Little ($L = \lambda W$), chặn trên bởi 32. Lập luận: số request đang bay cần thiết bằng tốc độ nhân thời gian phục vụ; đặt concurrency cao hơn chỉ dồn request vào hàng đợi phía server.

Cơ sở: Chiu & Jain (1989) chứng minh rằng trong lớp điều khiển tuyến tính, chỉ AIMD hội tụ đồng thời về hiệu quả và công bằng. Đây là cơ chế TCP dùng. Thời gian leo từ 10 lên 50 rps là 20 cửa sổ × 100 = 2.000 request, khoảng 1 phút ở tốc độ trung bình 30 rps.

Hằng số $(+2, \times 0.5, \text{cửa sổ } 100)$ là **[TN]**. Lưới: bước tăng $\{1, 2, 5\}$, cửa sổ $\{50, 100, 200\}$, đo trên lab có rate limiter token-bucket. Tiêu chí: thông lượng trung bình lớn nhất với số lần gặp 429 nhỏ hơn 1 trên 1.000 request.

`RuntimeBudget.rate_limit` vẫn là **trần cứng** do scope file đặt. AIMD chỉ điều chỉnh *bên dưới* trần đó.

### T-8.2 Timeout thích ứng **[GT]**. *Sửa so với v0.1.*
v0.1 lấy p95 từ 20 request đầu. Với 20 mẫu, p95 thực nghiệm chỉ là quan sát lớn thứ 19, rất dao động. Bản này dùng **cận trên phi tham số của Wilks**: giá trị lớn nhất của $n$ mẫu độc lập vượt phân vị $q_{0.95}$ với xác suất $1 - 0.95^n$. Muốn xác suất này $\ge 0.95$ thì
$$n \ge \frac{\ln 0.05}{\ln 0.95} = 58.4 \Rightarrow n = 59 \quad (1 - 0.95^{59} = 0.9515).$$

Quy tắc:
- Trong 59 request đầu tiên: `connect = 10s`, `read = 30s` (mặc định thận trọng, chặn bởi `cap_http_timeout`).
- Sau 59 mẫu: `connect_timeout = max(3s, 4·max₅₉(connect))`, `read_timeout = max(10s, 3·max₅₉(ttfb))`, tính lại sau mỗi 500 request trên cửa sổ trượt.
- Hệ số 3–4 lần **[TN]**: bao phần đuôi nặng của phân phối độ trễ (thường xấp xỉ log-normal) mà không chờ quá lâu với request treo. Lưới $\{2, 3, 4, 6\}$. Tiêu chí: tỉ lệ timeout dưới 0.5% trên host khỏe.

### T-8.3 Phát hiện mất mạng phía tool (khác với target chết) **[GT]**. *Sửa lập luận so với v0.1.*
Dùng 3 canary độc lập: một DNS resolver công cộng và 2 endpoint HTTPS lớn của các nhà cung cấp khác nhau. Canary **không bao giờ là target** và không mang dữ liệu target. Probe canary chỉ khi có dấu hiệu: hơn 3 lỗi kết nối liên tiếp trên bất kỳ host nào, hoặc định kỳ 60 giây khi rảnh.

**Quy tắc:** mạng bị coi là mất khi **cả 3 canary đều thất bại trong 3 vòng probe liên tiếp cách nhau 5 giây** (khoảng 15 giây).

**Lập luận đã sửa.** v0.1 tính $(0.01^3)^3 \approx 10^{-18}$, tức giả định các lần probe *độc lập theo thời gian*. Giả định đó sai: một sự cố của nhà cung cấp kéo dài nhiều phút làm các vòng liên tiếp tương quan gần như hoàn toàn. Lập luận đúng chỉ dựa vào **độc lập giữa các nhà cung cấp**. Gọi $u_i$ là xác suất canary $i$ đang trong sự cố tại một thời điểm. Với $u_i \le 10^{-3}$ (tương ứng uptime 99.9%), báo động giả cần 3 nhà cung cấp *đồng thời* gặp sự cố:
$$P_{FA} \le \prod_i u_i \approx 10^{-9}.$$
Ba vòng probe không dùng để giảm $P_{FA}$ thêm. Chúng dùng để loại **lỗi nhất thời phía tool** (Wi-Fi rớt vài giây, GC pause), vốn tương quan giữa các canary nhưng ngắn hơn 15 giây.

**Khi mất mạng:** tạm dừng toàn cục, ghi journal `network_lost`, probe lại với backoff 5s → 10s → 20s → … → 60s, tự resume khi có ít nhất một canary hồi phục (đối xứng với điều kiện "cả 3 cùng hỏng" mới là mất mạng; đòi cả 3 sẽ treo phiên khi một nhà cung cấp gặp sự cố dài). Lỗi phát sinh trong thời gian mất mạng **không được tính** vào thống kê của target (breaker, block detector, yield). Request đã reserve trong lúc mất mạng được đánh dấu `outcome_unknown` và không gửi lại (at-most-once, F-11).

### T-8.4 Circuit breaker theo host **[GT]**
Khi mạng tool vẫn ổn mà host lỗi (lỗi kết nối, reset, timeout, 5xx trừ 501):
- **Mở breaker** khi có **5 lỗi liên tiếp** *hoặc* **ít nhất 15 lỗi trong cửa sổ trượt 50 request (30%)**.

Lập luận bằng phân phối nhị thức, với $e$ là tỉ lệ lỗi nền của một host khỏe (Phụ lục A.2):

| $e$ nền | $P(X \ge 15 \mid n=50, e)$ | Số lần mở nhầm kỳ vọng do quy tắc "5 liên tiếp" trên 36.000 request |
|---|---|---|
| 2% | $3.8\cdot10^{-14}$ | $1.1\cdot10^{-4}$ |
| 5% | $1.3\cdot10^{-8}$ | $1.1\cdot10^{-2}$ |
| 10% | $7.4\cdot10^{-5}$ | 0.32 |

Độ nhạy (power) của quy tắc 15/50: host lỗi 40% bị phát hiện với xác suất 0.946, host lỗi 50% với xác suất 0.999. Host chết hẳn bị phát hiện sau đúng 5 request.

Ở $e = 10\%$ (host chập chờn sẵn), quy tắc "5 liên tiếp" mở nhầm khoảng 0.3 lần mỗi phiên. Mức này **chấp nhận được** vì một lần mở nhầm chỉ tốn 30 giây backoff rồi half-open thành công. Cái giá đó nhỏ so với rủi ro tiếp tục bắn vào một host đang sập.

*Thay thế* `CircuitBreaker(failure_threshold=0.5)` hiện có: ngưỡng 0.5 chỉ mở khi host đã lỗi một nửa, quá muộn đối với production của khách hàng.

- **Half-open** sau backoff mũ $30\text{s}\cdot 2^k$, jitter ±20%, trần 300 giây. Jitter tránh hiện tượng *thundering herd* khi nhiều worker cùng thử lại. Một request thử thành công thì đóng breaker và quay về `rps/2`.
- Sau **$k = 5$ lần mở liên tiếp** (tổng backoff khoảng 30+60+120+240+300 = 750 giây, hơn 12 phút), host chuyển `unreachable` và tool báo người điều hành. **[CS]**

---

## 12. F-9 Tích hợp xác thực

| Task | Mô tả | Hiện thực |
|---|---|---|
| T-9.1 | **Credential profile** theo host: `bearer`, `cookie`, `basic`, header tùy ý, OAuth2 (client credentials, refresh token) | `OriginCredentialContext` + `auth_manager.py` |
| T-9.2 | Lưu trong secret store cục bộ (file mã hóa hoặc biến môi trường). **Không bao giờ đưa giá trị secret vào prompt, config, `SharedState`, artifact hay log.** LLM chỉ thấy tên profile và quyền | Đúng quy ước của repo; serialize qua `artifacts.py` / `sanitize_for_log` |
| T-9.3 | Thu thập: người điều hành cung cấp, hoặc import từ HAR của một phiên đăng nhập thủ công (chỉ lấy header auth, bỏ phần còn lại) | mới |
| T-9.4 | **Phát hiện hết hạn**: request *sentinel có auth* vốn trả 200 nay trả 401, hoặc JWT `exp − now < 60s`, thì refresh tự động. Refresh thất bại thì tạm dừng phần cần auth và báo người điều hành | mới |
| T-9.5 | **Discovery differential**: chạy tập endpoint `auth_required` với từng profile (ẩn danh, user, admin) để biết endpoint nào chỉ lộ sau khi xác thực. Endpoint mới tìm được có auth sẽ quay lại feedback loop | mới |

**Không dùng 401 của fuzz response để kết luận token hết hạn.** 401 trên candidate thường chỉ có nghĩa endpoint cần quyền khác. Chỉ sentinel có auth (một endpoint đã biết trả 200 với profile này) mới là tín hiệu đúng.

**`rps_auth = rps/2`** **[CS]**. Request có auth có thể gây tác dụng phụ lên tài khoản thật (log hoạt động, khóa tài khoản do bất thường). Giảm một nửa là mức thận trọng trong khi vẫn dùng chung cơ chế AIMD. Chỉ GET/HEAD/OPTIONS trừ khi bật rõ.

**Ngoại lệ với quy tắc stop-on-401/403 hiện có:** runtime hiện tại dừng khi gặp 401/403. Pipeline v2 đổi thành *ghi `auth_required` cho candidate* và chỉ dừng khi **block detector** (§13) hoặc sentinel auth báo hiệu. Thay đổi này chỉ áp dụng khi `pipeline_version=2`; hành vi single-target cũ giữ nguyên.

---

## 13. F-10 Phát hiện chặn và route proxy

### T-10.1 Tín hiệu bị chặn

| Tình huống | Tín hiệu | Quan sát trên |
|---|---|---|
| Rate limit rõ ràng | 429, header `Retry-After`, `X-RateLimit-Remaining: 0` | mọi response |
| Chặn tạm thời | 503 đột ngột, trang captcha/challenge (chữ ký body trong `knowledge/waf_signatures.json`) | mọi response |
| **Chặn IP âm thầm** | 403 hoặc challenge trên **sentinel** | **chỉ sentinel** |
| Tarpit | RTT p50 của cửa sổ tăng hơn 3 lần baseline | mọi response |
| Reset | TCP reset hoặc lỗi TLS tăng trong khi canary bình thường | mọi response |

**Sentinel (sửa lỗi thiết kế của v0.1).** v0.1 so tỉ lệ 403 của *các fuzz response* với baseline + 3σ. Cách này sai về bản chất: trong discovery, **403 là kết quả hợp lệ** (endpoint tồn tại nhưng bị cấm), nên một thư mục `/admin/*` giàu endpoint sẽ bị nhận nhầm là bị chặn. Bản này dùng **request sentinel**: cứ mỗi `M` request lại gửi lại một path đã biết trả 200 ổn định (thường là trang gốc hoặc một tài nguyên tĩnh nhỏ). Sentinel đột ngột trả 403/challenge/reset thì đó là chặn theo IP hoặc phiên, không phải nội dung của candidate.

### T-10.2 Kiểm định chặn bằng SPRT của Wald **[GT]**
Với mỗi host, chạy kiểm định tỉ số hợp lý tuần tự (SPRT) trên chuỗi kết quả sentinel. Giả thuyết $H_0$: tỉ lệ sentinel hỏng $p_0 = 0.01$ (nhiễu nền). Giả thuyết $H_1$: $p_1 = 0.5$ (bị chặn một phần trở lên). Chọn $\alpha = 10^{-3}$, $\beta = 10^{-2}$.

$$\Lambda_n = \sum_{i=1}^{n} \Big[x_i \ln\frac{p_1}{p_0} + (1-x_i)\ln\frac{1-p_1}{1-p_0}\Big],\quad A = \ln\frac{1-\beta}{\alpha} = 6.90,\quad B = \ln\frac{\beta}{1-\alpha} = -4.60$$

- Mỗi sentinel hỏng cộng $\ln 50 = +3.91$, mỗi sentinel tốt cộng $\ln(0.5/0.99) = -0.68$.
- **Kết luận bị chặn** khi $\Lambda_n \ge A$, tức **2 sentinel hỏng cách nhau tối đa 1 lần tốt** ($7.82 > 6.90$ khi liền nhau, $7.14 > 6.90$ khi xen 1 lần tốt; xen 2 lần tốt thì $6.46 < 6.90$, chưa kết luận).
- **Reset** $\Lambda$ về 0 khi $\Lambda_n \le B$ (khoảng 7 sentinel tốt liên tiếp).
- Wald chứng minh xác suất báo động giả không vượt $\alpha/(1-\beta) \approx 10^{-3}$ mỗi lần kiểm định, và SPRT tối thiểu hóa số mẫu kỳ vọng trong các kiểm định có cùng $(\alpha, \beta)$ (Wald & Wolfowitz 1948).

**So sánh với 3σ của v0.1** (Phụ lục A.3): xấp xỉ chuẩn với $n = 50$ và $p$ nhỏ cho $\alpha$ thực tế từ $3\cdot10^{-3}$ đến $1.8\cdot10^{-2}$ mỗi cửa sổ, cao hơn danh nghĩa $1.35\cdot10^{-3}$ tới 13 lần. Lý do là phân phối nhị thức lệch mạnh khi $p$ nhỏ. Trên 720 cửa sổ mỗi phiên, cách cũ gây ra từ 2 đến 13 báo động giả.

**Chu kỳ sentinel `M = 50`** **[TN]**. Overhead là $1/M = 2\%$, và độ trễ phát hiện tệ nhất là $2M = 100$ request sau khi bị chặn. Lưới $\{25, 50, 100\}$. Tiêu chí: số request bị lãng phí sau khi bị chặn nhân chi phí, so với overhead.

### T-10.3 Chính sách phản ứng (theo thứ tự)
1. Tôn trọng `Retry-After` (cận trên 600 giây; vượt mức này thì coi như bị chặn dài và chuyển sang bước 4). Nếu không có header thì cooldown 60 giây **[CS]**, đồng thời AIMD giảm `rps` một nửa.
2. Sau **2 lần cooldown liên tiếp** vẫn bị chặn thì chuyển route qua proxy kế tiếp trong **pool do người điều hành cấu hình** (`proxy_profiles.py`). Không dùng proxy công cộng không rõ nguồn. **[CS]** Lý do chọn 2: một lần cooldown có thể chỉ trùng với một đỉnh tải của target, hai lần liên tiếp cho thấy chặn có hệ thống.
3. Proxy được health-check (latency, đã bị chặn sẵn với host này chưa) và gắn **sticky theo host**, để phiên làm việc nhất quán và baseline soft-404 vẫn còn giá trị. Đổi proxy thì **calibrate lại** các lớp baseline đang dùng, vì CDN/WAF có thể trả nội dung khác theo IP.
4. `max_proxy_switch_per_host = 3` **[CS]**. Vượt quá thì dừng host với `stopped_blocked` và báo người điều hành. Lý do: target đang chủ động từ chối, tiếp tục vừa lãng phí vừa trái tinh thần của ủy quyền.
5. Mọi lần chuyển route đều được ghi journal kèm lý do và thống kê SPRT tại thời điểm đó.

**Phạm vi đạo đức:** proxy dùng để *duy trì kết nối hợp lệ khi bị rate limit theo IP chia sẻ*, **không** dùng để né một WAF mà khách hàng cố ý đặt ra. Nếu khách hàng yêu cầu thì `max_proxy_switch_per_host = 0` và chỉ áp cooldown. Proxy cho multi-origin hiện vẫn bị cấm theo stage doc, và chỉ mở khi có stage doc mới (§21).

---

## 14. F-11 Journal và Resume

**Quyết định:** dùng `RecoveryJournal` sẵn có (hash-chain JSONL, `head.json`, khóa `session.lock`, fsync mỗi record trước khi thay head) thay cho phương án JSONL + SQLite của v0.1. Có thể sinh thêm một snapshot SQLite *chỉ để đọc nhanh*, nhưng nó không phải nguồn sự thật.

| Task | Mô tả |
|---|---|
| T-11.1 | Event log append-only, hash-chain. `task_id = sha256(type, host, canonical(params))` giúp task idempotent ở tầng *kế hoạch* |
| T-11.2 | Trạng thái task: `PENDING → RUNNING → DONE \| FAILED \| PAUSED \| INTERRUPTED` |
| T-11.3 | Reservation theo candidate: `reserved → dispatch_started → response_headers → measured \| attempt_unknown \| outcome_unknown` (đúng chuỗi trạng thái của B5) |
| T-11.4 | Lưu **quyết định của LLM** (DecisionRecord: plan, why, expected, kết quả Critic) để khi resume LLM đọc lại bối cảnh mà không phải lập kế hoạch lại từ đầu |
| T-11.5 | Resume: kiểm tra chain và `scope_hash`, replay event, task `RUNNING` dở dang về `PENDING`, **nhưng candidate đã `reserved` thì không bao giờ gửi lại** mà chuyển `interrupted` |

**Sửa so với v0.1:** v0.1 đưa task `RUNNING` về `PENDING` rồi chạy lại toàn bộ, nghĩa là có thể gửi lại request tới production. Với target thật, việc gửi lại không vô hại: nó tốn ngân sách đã cam kết với khách hàng, và với POST có thể gây tác dụng phụ. Vì vậy ngữ nghĩa là **at-most-once theo candidate** (đã chứng minh ở B3.2B/B4.2A), còn idempotent chỉ áp dụng cho tầng kế hoạch.

**Checkpoint: mỗi 30 giây hoặc 200 request, cái nào đến trước** **[GT]**. Mỗi *request* đã được journal riêng ở bước reservation, nên checkpoint không quyết định độ an toàn của at-most-once. Nó chỉ quyết định **lượng công việc phải dựng lại** khi crash, gồm cập nhật thống kê, ranking và Beta. Mất tối đa 200 kết quả chưa gộp, nhỏ hơn 1% một phiên 26.000 request. Chi phí một checkpoint (serialize khoảng vài trăm KB và fsync) mất dưới 50 ms, tức dưới 0.2% của chu kỳ 30 giây.

---

## 15. F-12 LLM Orchestrator qua MCP

### T-12.1 MCP Tool Server
Mỗi năng lực ở Tầng 2 là một MCP tool có JSON Schema chặt. Tool server chạy **cùng tiến trình với Request Engine**. LLM client chỉ có kênh JSON-RPC và không cầm transport nào.

| Nhóm | Tool | Gửi HTTP tới target? |
|---|---|---|
| scope | `scope.load`, `scope.request_approval`, `scope.status` | không |
| recon | `recon.enumerate_subdomains`, `recon.probe` | có (`probe`) |
| crawl/js/spec | `crawl.run`, `js.extract`, `spec.detect` | có |
| context | `context.fragment`, `context.convention`, `context.infer` | không |
| wordlist | `wordlist.generate_axes`, `wordlist.combine`, `wordlist.rank`, `seclists.fetch` | không (`seclists.fetch` chỉ tải từ GitHub) |
| fuzz/verify | `verify.calibrate`, `fuzz.endpoints`, `fuzz.params`, `verify.findings` | có |
| kg | `kg.query` (chỉ các Cypher mẫu được phép), `kg.write_run` | không |
| journal/eval | `journal.checkpoint`, `journal.status`, `eval.wordlist` | không |

**Không có tool nào cho phép LLM:** sửa scope, duyệt host, đọc secret, đổi trần rps hay ngân sách, hoặc chạy Cypher tùy ý. Tool server áp các rào chắn cứng (scope, AIMD, breaker, budget) **ở tầng code**. Dù LLM quyết định sai, nó cũng không thể vượt scope hay làm quá tải target.

Tham số `rps` trong `args` của LLM chỉ là **đề xuất trần**. Giá trị thực dùng là $\min(\text{đề xuất}, \text{AIMD hiện tại}, \text{trần scope})$.

### T-12.2 Kế hoạch có lập luận
Mỗi bước LLM đưa ra là một JSON hợp lệ theo schema:

```json
{"action": "fuzz.endpoints", "args": {"host": "...", "wordlist": "wl_r2", "rps": 20},
 "why": "vòng 1 có yield 4.2% ở nhóm /api/v1/orders, cao gấp 5 lần baseline",
 "expected": {"requests": 1200, "new_tp": ">=10"},
 "risk": "thấp: host chưa có 429, breaker đóng"}
```

Thiếu `why` hoặc `expected`, hoặc `expected.requests` vượt ngân sách còn lại, thì tool server từ chối thực thi (`plan_rejected_schema`). `why` phải trích ít nhất một số liệu có trong kết quả tool trước đó. Kiểm tra bằng khớp chuỗi số, tương tự ràng buộc evidence ở T-3.3.

### T-12.3 Critic / tự đánh giá lại
Sau mỗi phase, Critic so `expected` với thực tế. **Re-plan bắt buộc** khi có ít nhất một điều kiện:

| Điều kiện | Ngưỡng | Cơ sở |
|---|---|---|
| Yield thực thấp hơn nhiều so với kỳ vọng | $y_{\text{thực}} < 0.5\, y_{\text{kỳ vọng}}$ | **[TN]**, lưới $\{0.3, 0.5, 0.7\}$ |
| Tỉ lệ FP bị verifier loại cao | $> 30\%$ của các phản hồi qua S1 | **[TN]**. FP cao là dấu hiệu baseline sai (SPA chẳng hạn), nên calibrate lại |
| Bị chặn | SPRT ở §13 kết luận $H_1$ | [GT] |
| Phát hiện lặp | §10 D4 | [CS] |

Re-plan phải nêu **nguyên nhân giả định** (ví dụ "sai naming convention", "baseline sai do SPA") và **thay đổi cụ thể** (ví dụ "đổi `style_min_share` của cụm `/api` từ 0.15 sang 0.05", "calibrate lại thư mục `/app`"). Re-plan không có thay đổi cụ thể bị từ chối.

### T-12.4 Giới hạn LLM **[CS]**
`LLMCallLimiter` giữ nguyên: mỗi phiên có trần số lần gọi và token. Mọi phản hồi được log qua `sanitize_for_log`. Khi LLM không khả dụng, pipeline chuyển sang **chế độ xác định**: tổ hợp chỉ dùng trục từ grounding và SecLists, ranking dùng $S$ với $w_1 = 0$. Chế độ này cũng là **đối chứng** để đo đóng góp của LLM (§16.4).

### T-12.5 Action Executor và chuỗi guardrail (production gate được tích hợp)

**Production gate không phải một module riêng.** Nó là guardrail **G0** trong Action Executor, tức điểm duy nhất biến một plan của LLM thành lời gọi tool. Mỗi action đi qua một chuỗi kiểm tra. Mỗi bước là một hàm thuần trả `allow` hoặc `deny(stop_reason)`. Bước đầu tiên từ chối sẽ dừng action và ghi journal `action_denied{guardrail, stop_reason}`.

| # | Guardrail | Kiểm tra | Mã từ chối |
|---|---|---|---|
| G0 | **Production gate** | Action có gửi HTTP tới host không phải loopback thì phiên phải ở chế độ `production` và có `ExecutionAuthorization` hợp lệ. Chế độ `lab` chỉ cho phép loopback | `production_gate_closed` |
| G1 | Plan schema | Có `why`/`expected`; `why` trích số liệu có thật (T-12.2) | `plan_rejected_schema` |
| G2 | Scope | Host ở trạng thái `approved`, khớp scope file, method được phép (F-0) | `scope_denied` |
| G3 | Ngân sách | `expected.requests` ≤ ngân sách còn lại; còn quota LLM | `budget_exceeded` |
| G4 | Trạng thái host | Breaker đóng, SPRT chưa kết luận chặn, host không `unreachable` (§11, §13) | `host_unavailable` |
| G5 | Lặp | §10 D4 | `agent_loop_detected` |

Thứ tự: các kiểm tra theo phiên và không phụ thuộc nội dung plan (G0) chạy trước, các kiểm tra theo nội dung chạy sau. Một phiên có gate đóng vì thế bị từ chối ngay, trước khi phải phân tích bất kỳ plan nào.

**`ExecutionAuthorization`.** Là object bất biến, tạo **một lần** khi khởi động phiên, chỉ khi thỏa đủ:
1. người điều hành truyền cờ CLI `--production` (không đến từ JSON config, `SharedState` hay bất kỳ tool MCP nào, nên LLM không thể tự mở);
2. scope file hợp lệ, có `authorization_ref` và `operator_attestation` (F-0);
3. object gắn với `scope_hash` và `session_id`, được ghi journal `gate_opened`;
4. có ít nhất một host `approved`.

Khi resume, object được tạo lại từ CLI và `scope_hash` phải khớp, nếu không thì phiên dừng với `scope_changed_on_resume`.

**Vì sao đặt trong Executor thay vì làm module riêng:**
- Executor đã là cổng bắt buộc cho mọi action của LLM. Thêm một kiểm tra vào chuỗi sẵn có không thêm thành phần, giao diện hay vòng đời mới.
- Gate là **chính sách theo phiên**, cùng bản chất với các guardrail theo action khác, nên đặt chung tầng là đúng.
- Một module riêng phải có API, cấu hình và test riêng mà không chặn được thêm trường hợp nào ngoài những gì G0 đã chặn.

**Phần giữ lại ở Request Engine (defense in depth, không phải module):** `transport.send` từ chối nếu runtime không mang `ExecutionAuthorization` hoặc ngữ cảnh lab loopback (`local_origin_test`). Đây chỉ là **một assertion**, không đánh giá lại chính sách. Lý do giữ nó: có những đường gọi không đi qua Executor (script chạy tay, test, worker của supervisor, code thêm sau này). Không có assertion này, an toàn phụ thuộc vào việc mọi đường gọi đều nhớ đi qua Executor, trái nguyên tắc fail closed.

**Quan hệ với code hiện tại:** gate đang là kiểm tra trong `graph.py`/`origins.py` (`stop_reason=multi_origin_execution_not_enabled_b1`), chạy trước mọi agent và LLM. Ở P2, kiểm tra này chuyển vào G0 và **giữ nguyên mã stop reason** để các test và verifier hiện có vẫn đúng. G0 mặc định đóng. Điều kiện để cấp `ExecutionAuthorization` cho target thật vẫn là danh sách ở §21.

---

## 16. F-13 Đánh giá wordlist

### 16.1 Chỉ số
Gọi $W$ là wordlist (tập candidate đã gửi), $TP$ là số candidate được xác nhận tồn tại, $FP$ là số bị nhận nhầm là tồn tại, $R$ là số request đã gửi (kể cả kiểm soát), $\hat N$ là ước lượng tổng số endpoint thật (16.2).

| Tiêu chí | Công thức |
|---|---|
| Precision | $P = \dfrac{TP}{TP + FP}$, với FP xác định bằng lấy mẫu kiểm thủ công (16.3) |
| Hit rate | $H = \dfrac{TP}{\lvert W\rvert}$ |
| Hiệu quả request | $\eta = \dfrac{TP}{R}\times 1000$ (TP trên 1.000 request) |
| Coverage | $C = \dfrac{TP}{\hat N}$ |
| Context-awareness | $\dfrac{\lvert\{TP : \text{có fragment thuộc context đã suy luận}\}\rvert}{TP}$ |
| Freshness | Tỉ lệ candidate từ nguồn mới (grounding hiện tại, hoặc SecLists có commit trong vòng 12 tháng) |
| Uniqueness | $1 - \dfrac{\text{dup}}{\lvert W\rvert}$ sau chuẩn hóa |
| Normalization | Tỉ lệ candidate lỗi định dạng (ký tự thừa, `//`, khoảng trắng, sai encode), mục tiêu bằng 0 |
| Size optimization | Đường TP tích lũy theo số request; $AUC_{norm} = \frac{1}{R\cdot TP_{final}}\int_0^R TP(r)\,dr$ |
| Evidence-based | Tỉ lệ candidate có ít nhất một evidence |

Ví dụ: wordlist A có 10.000 từ và 500 có ích (5%), wordlist B có 2.000 từ và 800 có ích (40%). B tốt hơn theo cả hit rate lẫn AUC dù nhỏ hơn.

### 16.2 Ước lượng coverage bằng capture–recapture **[GT]**
Trên target thật không có ground truth, nên $\hat N$ được ước lượng từ **hai nguồn phát hiện tương đối độc lập**: nguồn 1 là các TP của pipeline context; nguồn 2 là các TP của một batch SecLists chung chạy độc lập. Gọi $n_1, n_2$ là số TP của từng nguồn và $m$ là số TP chung.

*v1.1 (khi hiện thực):* mỗi path chỉ được gửi một lần, nên không thể tách nguồn theo "ai đã gửi" (khi đó luôn có $m = 0$ và $\hat N$ bị thổi phồng). Một TP được tính là **"bị bắt" bởi một nguồn khi bộ sinh của nguồn đó đã sinh ra path này** (`Candidate.sources`): nhánh context gồm grounding, combiner, llm_axis, feedback; nhánh generic gồm SecLists và danh sách theo tech. Ước lượng chỉ đáng tin khi $m \ge 3$.

- **Ước lượng Chapman** (Lincoln–Petersen hiệu chỉnh độ lệch):
$$\hat N_C = \frac{(n_1+1)(n_2+1)}{m+1} - 1,\qquad \widehat{\mathrm{Var}} = \frac{(n_1+1)(n_2+1)(n_1-m)(n_2-m)}{(m+1)^2(m+2)}$$
- **Giới hạn:** hai nguồn không thật sự độc lập. Endpoint "dễ đoán" dễ bị cả hai tìm thấy (dị biệt về khả năng bị bắt), nên $\hat N_C$ **thường thấp hơn thực tế**. Vì vậy báo cáo thêm ước lượng **Chao2** (dạng incidence của Chao1), là cận dưới bền hơn với dị biệt:
$$\hat N_{Chao2} = S_{obs} + \frac{m-1}{m}\cdot\frac{Q_1^2}{2 Q_2}\quad (m = \text{số nguồn})$$
với $S_{obs}$ là tổng số endpoint phân biệt đã thấy, $Q_1$ là số endpoint chỉ một nguồn thấy và $Q_2$ là số endpoint đúng hai nguồn thấy. Nên dùng $m \ge 3$ nguồn (ví dụ thêm nguồn thứ ba là exploration Thompson hoặc Wayback); với $m = 2$ hệ số là 1/2. Báo cáo cả hai ước lượng; coverage được trình bày là khoảng $[TP/\max(\hat N), TP/\min(\hat N)]$.

### 16.3 Precision trên target thật: lấy mẫu kiểm thủ công **[GT]**
Kiểm thủ công toàn bộ TP là không khả thi, nên lấy mẫu ngẫu nhiên đơn giản. Để ước lượng precision với sai số ±5% ở độ tin cậy 95% thì $n_0 = 1.96^2\cdot 0.25/0.05^2 = 385$, hiệu chỉnh quần thể hữu hạn $n = n_0/(1 + (n_0-1)/N)$:

| Số TP $N$ | 100 | 300 | 1.000 |
|---|---|---|---|
| Cỡ mẫu kiểm tay | 80 | 169 | 279 |

Báo cáo precision bằng **khoảng Wilson** (không dùng khoảng Wald, vốn sai khi $p$ gần 1).

### 16.4 Điểm tổng hợp và đối chứng
$$Q = 0.6\cdot F_{0.5}(P, C) + 0.4\cdot AUC_{norm},\qquad F_{\beta} = \frac{(1+\beta^2)\,P\,C}{\beta^2 P + C},\ \beta = 0.5$$
- $\beta = 0.5$ **[CS]**: precision nặng gấp đôi coverage, vì mỗi FP tốn request thật và thời gian kiểm tay của người dùng kết quả.
- Trọng số 0.6/0.4 **[CS]**: Q dùng để **so sánh cấu hình trong §17**, không phải thước đo tuyệt đối. Kết quả hiệu chỉnh cũng được báo cáo cho từng thành phần riêng, nên lựa chọn này không che khuất thông tin.

**Ablation bắt buộc** (trả lời câu hỏi nghiên cứu): so sánh trên cùng target và cùng ngân sách các cấu hình (a) SecLists thuần, (b) xác định, không LLM (§15 T-12.4), (c) đầy đủ, (d) đầy đủ nhưng không có feedback loop, (e) đầy đủ nhưng không có KG prior. Kiểm định khác biệt bằng **Wilcoxon signed-rank** ghép cặp theo target, vì phân phối Q giữa các target không chuẩn.

---

## 17. Giao thức hiệu chỉnh tham số (thử–sai)

### 17.1 Bộ lab có ground truth
- Juice Shop, crAPI, VAmPI, DVWA, cùng 2 ứng dụng tự viết với **naming convention hỗn hợp** (nhóm kebab, nhóm snake, có endpoint bị bỏ quên, có SPA fallback 200, có trang WAF 403 giả, có rate limiter token-bucket).
- Mọi lab chạy trên **loopback** (`127.0.0.1` / `[::1]`), đúng ràng buộc an toàn của repo. Ground truth lấy từ route table của source (chỉ dùng để chấm điểm, tool không đọc).
- Lab F-8/F-10 dùng thêm bộ giả lập độ trễ, lỗi và chặn có tham số (log-normal RTT, tỉ lệ lỗi $e$, chặn sau $k$ request) để quét nhiều kịch bản mà không cần target thật.

### 17.2 Quy trình chung
1. **Đơn vị thử:** một cặp (cấu hình, lab), chạy **5 lần** với seed khác nhau. v0.1 dùng 3 lần; tăng lên 5 vì với 3 lần thì độ lệch chuẩn giữa các lần quá kém tin cậy để làm tiêu chí chọn (tỉ số hai cận của khoảng tin cậy 95% cho $\sigma$ là khoảng 12 với $n = 3$, và khoảng 4.8 với $n = 5$; xem A.8).
2. **Tìm kiếm:** grid search khi lưới có ít hơn hoặc bằng 4 × 4 điểm. Lưới lớn hơn thì dùng tìm kiếm ngẫu nhiên 30 điểm (Bergstra & Bengio 2012), sau đó tinh chỉnh quanh điểm tốt nhất.
3. **Tối ưu từng khối, không tối ưu toàn cục:** tham số được chia theo các khối ít tương tác, mỗi khối tối ưu theo chỉ số riêng rồi mới tối ưu Q:

| Khối | Tham số | Chỉ số tối ưu |
|---|---|---|
| K1 Crawl | `crawl_max_depth`, $k_{\min}$, $\tau_{GT}$ | số token mới / request |
| K2 Verifier | sàn độ dài, ngưỡng similarity, `calib_min_children` | F1 của verifier so với ground truth |
| K3 Sinh | `style_min_share`, `cluster_min`, ngưỡng SecLists | recall@N_max |
| K4 Rank | $w$, $\rho_{\text{explore}}$ | log-loss, rồi AUC_norm |
| K5 Engine | bước AIMD, cửa sổ, hệ số timeout, `M` | thông lượng với ràng buộc 429 < 1‰, timeout < 0.5% |
| K6 Loop | `batch_size_0`, `batch_size`, ngưỡng Critic | Q |

4. **Chọn giá trị:** lấy cấu hình có trung bình chỉ số tốt nhất. Nếu cấu hình đơn giản hơn (ít request hơn hoặc giá trị tròn hơn) chênh dưới **1 sai số chuẩn** thì chọn nó (quy tắc "one-standard-error", Hastie et al. 2009).
5. **Kiểm tra chéo leave-one-lab-out:** hiệu chỉnh trên 5 lab, đánh giá trên lab còn lại, xoay vòng. Một tham số được coi là **ổn định** nếu giá trị tối ưu của nó không đổi quá một nấc lưới giữa các lần xoay. Tham số không ổn định thì phải được biến thành tham số thích ứng theo target, hoặc được ghi rõ là phụ thuộc target.
6. **Xác thực trên target thật được ủy quyền:** chạy cấu hình đã chọn và cấu hình mặc định v0.1 trên ít nhất 3 target thật, so sánh bằng §16.2–16.4. Bước này chỉ thực hiện khi production gate đã được mở theo quy trình ở §21.
7. **Ghi kết quả** vào Phụ lục B: lưới, trung bình ± độ lệch chuẩn, giá trị chọn, lý do.

### 17.3 Fit trọng số ranking (K4)
- Dữ liệu: mỗi candidate đã gửi trên lab là một mẫu $(P_{LLM}, E, K, F) \to y \in \{0, 1\}$.
- Hồi quy logistic có L2, chọn $\lambda$ bằng 5-fold CV **theo nhóm lab** (không xáo trộn mẫu giữa các lab, tránh rò rỉ).
- Kiểm tra hiệu chỉnh xác suất bằng reliability diagram và Brier score. Nếu lệch (ECE > 0.05) thì thêm Platt scaling.
- Đóng góp của từng đặc trưng được báo cáo bằng ablation (bỏ từng đặc trưng một), không dùng độ lớn hệ số, vì các đặc trưng tương quan.

---

## 18. F-14 Knowledge Graph (Neo4j)

### Lược đồ
```
(:Run {id, started, config_hash, scope_hash, pipeline_version})-[:SCANNED]->(:Target {apex})
(:Target)-[:HAS_HOST]->(:Host {fqdn, ip, cdn, waf})
(:Host)-[:USES_TECH]->(:Tech {name, version})
(:Host)-[:IN_CONTEXT {confidence}]->(:BusinessDomain {name})
(:Host)-[:EXPOSES {status, auth_required, first_seen, last_seen, run_id}]->(:Endpoint {template})
(:Endpoint)-[:HAS_PARAM {location}]->(:Parameter {name})
(:Endpoint)-[:COMPOSED_OF {role, position}]->(:Fragment {norm})
(:Fragment)-[:CO_OCCURS {count, pmi}]->(:Fragment)
(:Fragment)-[:STATS {hits, trials}]->(:Tech|:BusinessDomain)
(:Wordlist {id})-[:EVALUATED_IN {precision, hit_rate, coverage, Q}]->(:Run)
(:Run)-[:LEARNED]->(:Lesson {text, evidence_query, support, confidence})
```

### Đúc kết tri thức
- **Prior cho ranking:** `hits/trials` của fragment theo tech và business domain, đưa vào $K(f)$ ở §8.2.
- **Gợi ý đồng xuất hiện** **[GT]** bằng PMI có làm mượt:
$$\text{PMI}(a,b) = \log\frac{c(a,b)\cdot T}{c(a)\,c(b)},$$
với $T$ là số endpoint. Chỉ dùng cặp có $c(a,b) \ge 5$, vì PMI bị thổi phồng với sự kiện hiếm (Church & Hanks 1990). Thấy `orders` thì gợi ý các fragment có PMI cao nhất đi cùng nó.
- **Lesson:** sau mỗi run, LLM viết bài học **kèm một truy vấn Cypher chứng minh**, ví dụ "trên Spring Boot, `/actuator/*` trúng 7/9 target". Tool server **tự chạy truy vấn** và so kết quả với lời của LLM. Lesson không có truy vấn, truy vấn lỗi, hoặc `support < 3` target đều bị loại. Confidence được tính bằng cận dưới Wilson của tỉ lệ, không lấy theo lời LLM.
- **Không lưu dữ liệu nhạy cảm:** KG chỉ lưu template đã chuẩn hóa và thống kê, không lưu body, secret, giá trị parameter hay PII. Endpoint của khách hàng chỉ được dùng làm *prior chung* cho target khác ở dạng thống kê fragment, không bao giờ ở dạng host + path. Khách hàng có thể yêu cầu loại toàn bộ run của mình (`kg.purge_target`).
- Dữ liệu đã có cấu trúc sẵn để vẽ graph trên giao diện sau này. Trước mắt có script Python xuất ảnh graph để minh họa.

---

## 19. Bảng tổng hợp tham số

| Tham số | Giá trị khởi tạo | Cơ sở | Mục |
|---|---|---|---|
| `dns_wildcard_probe` | 3 nhãn × 16 ký tự, so giao tập IP | [GT] xác suất | §4 |
| `active_bruteforce_list` | khối 1.000, dừng khi $y_b < y_{\min}$; 20k nếu passive cho < 5 host | [TN] | §4 |
| `crawl_max_depth` / `pages` | 3 / 500 | [TN] / [CS] | §5 |
| Thu gọn template | $k_{\min}=5$, $\tau_{GT}=0.05$, $k_{\max}=20$ | [GT] Good–Turing + [TN] | §5 |
| `js_max_bundle_mb` | 15 | [CS] | §5 |
| `naming_sample_n` | **128** | [GT] Thompson 1987 | §6 |
| `cluster_min` | 20 | [TN] | §6 |
| `seed_per_axis` | ≤ 30 | [GT] ngân sách | §7 |
| `style_min_share` | 0.15 | [TN] | §7 |
| $N_{\max}$ | $\mathrm{rps}_{eff}\cdot T\cdot(1-\rho_{explore}-\rho_{ctl})$ | [GT] ngân sách | §7 |
| Ngưỡng kích hoạt SecLists | < 20 path | [TN] | §7 |
| Trọng số ranking $w$ | (−2.2, 1.2, 1.0, 0.7, 0.5), logistic | [TN] hồi quy | §8 |
| Beta prior | (1, 9) | [GT] ESS = 10 | §8 |
| $\rho_{\text{explore}}$ | 0.20 | [TN] | §8 |
| `calib_n` | 8 (+8 nếu CV > 10%) | [GT] khoảng dự đoán | §9 |
| Hệ số khoảng dự đoán | 2.508 | [GT] | §9 |
| Sàn độ dài | max(0.02μ, 20 B) | [TN] | §9 |
| simhash Hamming | ≤ 3 / 64 bit | [GT] Manku 2007 | §9 |
| `calib_min_children` | 10 | [TN] | §9 |
| Quy tắc TP | ≥ 2 tín hiệu phân biệt + S4 | [GT] logic | §9 |
| `batch_size` | 50, rồi 500 | [TN] | §9 |
| `patience` / `max_rounds` | 2 / 8 | [GT] Poisson / [CS] | §10 |
| $v_{TP}/c_{req}$ | 200 | [CS] | §10 |
| Dừng do trùng lặp | > 90% trùng; 3 tool call lặp | [CS] | §10 |
| AIMD | start 10, +2/100 req, ×0.5, max 50, min 1 | [GT] Chiu & Jain + [TN] | §11 |
| concurrency | ceil(rps·RTT_p50), ≤ 32 | [GT] định luật Little | §11 |
| Timeout | max(3s, 4·max₅₉) / max(10s, 3·max₅₉) | [GT] Wilks + [TN] hệ số | §11 |
| Mất mạng | 3 canary × 3 vòng × 5s | [GT] độc lập giữa nhà cung cấp | §11 |
| Circuit breaker | 5 liên tiếp hoặc ≥ 15/50 | [GT] nhị thức | §11 |
| Half-open | 30s·2^k ± 20%, trần 300s, k = 5 thì unreachable | [CS] | §11 |
| `rps_auth` | rps/2 | [CS] | §12 |
| Sentinel `M` | 50 | [TN] | §13 |
| SPRT chặn | $p_0=0.01$, $p_1=0.5$, $\alpha=10^{-3}$, $\beta=10^{-2}$ | [GT] Wald | §13 |
| Cooldown | Retry-After (≤ 600s) hoặc 60s | [CS] | §13 |
| Proxy | sau 2 cooldown, tối đa 3 lần/host | [CS] | §13 |
| Checkpoint | 30 s hoặc 200 request | [GT] chi phí–lợi ích | §14 |
| Critic | yield < 0.5× kỳ vọng; FP > 30% | [TN] | §15 |
| Cỡ mẫu kiểm tay precision | 385 với hiệu chỉnh quần thể hữu hạn | [GT] | §16 |
| $Q$ | $0.6F_{0.5} + 0.4AUC_{norm}$ | [CS] | §16 |
| PMI | $c(a,b) \ge 5$ | [GT] Church & Hanks | §18 |
| Lesson | support ≥ 3 target, confidence = cận dưới Wilson | [CS] | §18 |

---

## 20. Lộ trình hiện thực

Mỗi giai đoạn có **Definition of Done** theo `CLAUDE.md`: test mục tiêu pass, toàn bộ suite offline pass (`unittest discover -s tests`), test HTTP loopback có evidence, không có secret trong artifact, hành vi single-target không đổi. Commit do người dùng thực hiện.

| GĐ | Nội dung | Task | Nghiệm thu chính |
|---|---|---|---|
| **P0** | Scope file + Request Engine v2 | T-0.1…0.5, T-8.1…8.4, `pipeline_version` | Test loopback: 0 request ngoài scope (access log độc lập); AIMD hội tụ trên lab token-bucket; breaker và canary đúng như bảng §11; ghim IP chặn được rebinding |
| **P1** | Journal mở rộng | T-11.1…11.5 | Kill worker giữa batch thì resume không gửi lại candidate đã reserve (giống B3.2B); `scope_changed_on_resume` |
| **P2** | MCP tool server + Action Executor, bọc F-1, F-2, F-6 | T-12.1, T-12.2, T-12.5 (G0–G5, G0 mặc định đóng); bọc recon/crawl/fuzz/verify hiện có | Mọi tool đi qua `before_http`; plan thiếu `why` bị từ chối; LLM giả (fixture) không vượt được scope |
| **P3** | Fragmentation, convention, context | T-3.1…3.3 | κ ≥ 0.6 trên mẫu gán nhãn; cụm convention đúng trên lab hỗn hợp; evidence ảo bị xóa |
| **P4** | Sinh theo trục, tổ hợp, ranking, SecLists | T-4.1…4.4, §8 | recall@N_max ≥ SecLists thuần trên ≥ 4/6 lab; sinh lazily, bộ nhớ bị chặn trên |
| **P5** | Verifier v2 + feedback loop + Critic | T-6.1…6.3, §10, T-12.3 | F1 của verifier ≥ 0.95 trên các lab soft-404; dừng đúng trong các kịch bản D1–D4 |
| **P6** | KG + đánh giá + hiệu chỉnh | §16, §17, §18 | Phụ lục B có đủ khối K1–K6; ablation (a)–(e) có kiểm định Wilcoxon |
| **P7** | Auth profile, proxy router, block detector | F-9, F-10 | Differential theo 3 profile trên lab; SPRT phát hiện chặn sau ≤ 2M request; không secret nào vào log hay prompt |
| **P8** | Script trực quan (thay UI) | xuất ảnh Neo4j, đường TP tích lũy | Ảnh tái tạo được từ journal + KG |
| **P9** | Cho phép G0 cấp `ExecutionAuthorization` cho target thật (không thêm module; G0 đã có từ P2 và mặc định đóng) | Stage doc mới, quy trình duyệt theo origin, giải quyết danh sách ở §21 | Chỉ làm khi người điều hành yêu cầu rõ, kèm target được ủy quyền thật |

Thứ tự P0 → P1 → P2 là bắt buộc, vì mọi tầng trên dựa vào rào chắn ở tầng dưới. P3 → P5 có thể chồng lấp một phần. P6 cần dữ liệu từ P5.

### 20.1 Trạng thái hiện thực (26/11/2026)

**P0, lát cắt đầu: đã có code và test.** Package `src/engine/`:

| Module | Nội dung | Mục |
|---|---|---|
| `scope_file.py` | Parse scope file JSON/YAML chặt; wildcard, `deny` thắng `allow`; IDNA; chặn mọi IP không global + `deny_cidrs`; `scope_hash` | §3 |
| `authorization.py` | `ExecutionAuthorization` (lab loopback / production, bất biến), `issue_production_authorization` (G0, **luôn từ chối** vì `PRODUCTION_GATE_ENABLED = False`), assertion `require_dispatch_authorization`, `engine_session` | T-12.5 |
| `pinned_transport.py` | `EngineTransport`: assertion trước khi reserve budget, ghim IP (Host/SNI/cert vẫn theo hostname), không body/cookie/credential | T-0.3 |
| `aimd.py`, `breaker.py`, `timeouts.py`, `sprt.py`, `canary.py` | AIMD, circuit breaker 5/15-trên-50, timeout Wilks 59, SPRT sentinel, canary mạng (probe do người điều hành cung cấp) | §11, §13 |
| `request_engine.py` | `RequestEngine` ghép các phần trên | §11 |

Test: `tests/test_engine_controls.py` (unit, chặn socket) và `tests/test_engine_http.py` (loopback thật, đếm theo access log của server).

**Điểm lệch so với thiết kế, đã ghi nhận:**
1. urllib chỉ có một timeout cho cả connect và mỗi lần đọc, nên T-8.2 dùng một giá trị `max(10s, 3·max₅₉)` thay vì tách connect/read.
2. Slot AIMD tính từ **thời điểm gửi thực tế** (`commit`), không theo lịch, và đồng hồ là `perf_counter`. Trên Windows `monotonic` có độ phân giải 15.6 ms, đủ để làm co slot 0.1 s.
3. **Chính sách dừng v2 đã đổi** (§21 #3 được duyệt 26/11/2026, stage doc `docs/pipeline_v2_p0_stop_policy.md`): 401/403 là `access_denied`; 429 (và 503 có `Retry-After`) chỉ cooldown host đó; host dừng sau tín hiệu cooldown thứ 3 liên tiếp, khi `Retry-After` > 600 s, hoặc khi SPRT sentinel kết luận bị chặn; chỉ 407, budget và deadline dừng cả run. Single-target và B1–B6 giữ quy tắc cũ (`response_policy = None`).
4. **Đầu vào là một URL target**: `scripts/run_engine_probe.py --target <URL> [--paths file]` (`src/engine/target.py`, `src/engine/probe.py`). Host loopback literal thì chạy lab; host khác cần `--production --scope` và bị G0 từ chối trước khi phân giải DNS.
5. Chưa có: đổi proxy (T-10.3 bước 2, P7; hiện thay bằng dừng host), credential F-9, phân giải DNS thật cho production (P9), concurrency nhiều luồng (P0).

**Pipeline discovery v2 chạy được từ đầu đến cuối** (một phần P3–P5, P6 và F-11), package `src/discovery/`, CLI `scripts/run_discovery_v2.py --target <URL> [--llm]`. Chi tiết ở `docs/pipeline_v2_discovery.md`.

| Module | Nội dung | Mục |
|---|---|---|
| `grounding.py` | Crawl BFS (độ sâu 3, thu gọn template Good–Turing), JS (`fetch`/`axios`/literal), robots.txt, sitemap, spec OpenAPI/Swagger, khóa JSON; chỉ đánh dấu "hợp lệ" khi nội dung parse được đúng loại | F-2 |
| `fragments.py` | Tách từ, gán vai trò, template, convention theo cụm (128 mẫu, `low_confidence` dưới 30, gộp cụm nhỏ hơn 20, phân phối toàn cục `*`) | F-3 |
| `candidates.py` | Trục (chain/version lân cận/resource/action), tổ hợp, thay resource anh em, mutation kiểu chữ, prior generic + theo tech, khử trùng bằng hash | F-4 |
| `ranking.py` | Logistic $S(c)$, Beta(1,9), Thompson trên nhóm resource ($\rho = 0.2$) | F-5 |
| `verifier.py` | Calibrate theo thư mục (8 control, khoảng dự đoán, simhash, tuần tự 2 mẫu, calibrate lại khi baseline kế thừa cho ra TP), S1–S4, điều kiện cần về status | F-6 |
| `params.py` | Parameter trên query: control ổn định, khác biệt hoặc phản chiếu giá trị, lặp xác nhận, bỏ qua tên và endpoint nguy hiểm | T-6.2 |
| `pipeline.py` | Vòng 0 generic (đo $y_{base}$), các vòng 1–8 có feedback, dừng theo D1–D4, dừng host, báo cáo JSON/Markdown | F-7 |
| `journal.py` | Journal kiểm toán hash-chain, có fsync, có hàm kiểm tra | F-11 (phần append) |
| `metrics.py` | Hit rate, TP/1000 request, AUC_norm, uniqueness, evidence/freshness, Chapman/Chao2; precision/recall/Q khi có ground truth | F-13 |
| `advisor.py` | LLM tùy chọn (`--llm`): context + trục; evidence và định dạng được kiểm bằng code; lỗi thì quay về chế độ xác định | T-3.3, T-4.1 |

Test: `tests/test_discovery_v2.py` (unit, engine giả) và `tests/test_discovery_v2_http.py` (lab loopback có ground truth, `tests/discovery_lab.py`).

**Đợt 2 (26/11/2026): P1, P2, T-12.3, F-14.** Pipeline được tách thành `DiscoverySession` (`src/discovery/session.py`): mỗi năng lực là một bước, và driver xác định cùng LLM orchestrator đều gọi chung các bước đó.

| Phần | Hiện thực | Mục |
|---|---|---|
| Journal + resume | Ghi `reserved` trước mỗi request và `measured`/`released` sau; checkpoint là file riêng có digest trong chuỗi hash; `session.lock`; resume kiểm chuỗi, digest, target, quyền, tham số và budget; request đã reserve nhưng chưa có measurement được chuyển `interrupted` và không gửi lại; `already_finished` không gửi request nào | T-11.1, 11.3, 11.5 |
| Action Executor | `src/orchestrator/executor.py`: G0–G5 là các hàm thuần; ghi `action` (DecisionRecord), `action_denied`, `action_refused` | T-12.5, T-11.4 |
| Tool registry + MCP | `tools.py` có 11 tool với schema chặt; `mcp_server.py` dùng `MCPServer` của mcp 2.x; `scripts/run_mcp_server.py` chạy stdio | T-12.1 |
| Plan có lập luận | `why` của tool có gửi HTTP phải trích một con số đã đo; `expected.requests` không vượt budget | T-12.2 |
| LLM orchestrator | `planner.py`: mỗi bước một plan JSON qua `call_tool`; quay về driver xác định khi model lỗi | T-12.4 |
| Critic | `critic.py`: C1 yield < 0.5× kỳ vọng (kỳ vọng tính trước vòng từ posterior nhóm), C2 FP > 30% qua S1; chỉ cho các thay đổi có giới hạn; `validate_replan` cho cả LLM | T-12.3 |
| KG | `kg.py`: file JSON (mặc định) hoặc Neo4j (chỉ Cypher mẫu); chỉ thống kê từ; prior ESS ≤ 20 cho $K(f)$; PMI $c \ge 5$; lesson do code đo, support ≥ 3, cận dưới Wilson; `purge_target` | F-14, §8.2 |

**Lệch so với thiết kế ở đợt 2:**
1. `sanitize_for_log` che IP trong URL và mọi khóa có tên kiểu `authorization`/`token`. Vì vậy: (a) resume so sánh bằng digest của giá trị gốc; (b) checkpoint chỉ dùng list, không dùng dict có khóa là từ hay path; (c) evidence trong checkpoint được lưu dưới dạng path; (d) checkpoint nào bị redaction làm đổi nội dung thì bị từ chối, và chỗ đó được ghi `checkpoint_refused`.
2. Checkpoint được tạo theo **mốc của luồng** (sau grounding, sau mỗi vòng, khi kết thúc), không theo "30 s / 200 request". Lý do: mọi request đã được ghi riêng, và các `verdict` sau checkpoint được replay, nên phần phải làm lại chỉ là một batch đang dở.
3. KG prior còn khớp theo cùng `target_id` (trường hợp quét lại cùng target), không chỉ theo công nghệ hoặc domain.
4. Sau D4, G5 chỉ chặn `wordlist.plan`, `fuzz.endpoints` và `fuzz.baseline`; `fuzz.params` và `verify.crawled` vẫn chạy được.

Test: `tests/test_discovery_v2_p1p2.py` (unit, chặn socket) và `tests/test_discovery_v2_orchestrator_http.py`. Bộ HTTP gồm:
- resume sau crash giả lập và sau khi **kill tiến trình thật**, chứng minh at-most-once từ access log của lab;
- các trường hợp resume bị từ chối;
- LLM giả qua MCP: G1 và G3 chặn mà không gửi request nào;
- quay về driver xác định;
- KG qua 2 run;
- JSON-RPC thật qua stdio.

**Đợt 3 (27/11/2026): P9, production trên Internet, và concurrency.** Người điều hành yêu cầu mở để dùng với website thật. Stage doc: `docs/pipeline_v2_p9_production.md`.

| Phần | Hiện thực | Mục |
|---|---|---|
| G0 mở có điều kiện | `PRODUCTION_GATE_ENABLED = True` (chỉ pipeline v2). Để cấp quyền cần đủ: cờ `--production`; scope file có `authorization_ref`, attestation và **`time_window` bắt buộc** chứa thời điểm hiện tại; host được `allow`, port nằm trong `ports`; mọi IP phân giải được đều global. Gate multi-origin B1 vẫn đóng | T-12.5, §21 #2 |
| DNS + ghim IP | Phân giải đúng một lần, **sau** mọi kiểm tra scope; ghim IP (ưu tiên IPv4) cho cả phiên; Host, SNI và chứng chỉ theo hostname | T-0.3 |
| Scope file | Thêm `ports` và `user_agent`; CLI không được vượt `budget` và `rate_ceiling` (kiểm trước DNS) | F-0 |
| TLS | Luôn verify; `--ca-file` chỉ thêm CA | §11 |
| Concurrency | Chunk song song `ceil(rps·RTT_p50)` ≤ 32 (`--max-concurrency`); engine có khóa trạng thái và khóa slot theo host; journal thread-safe; verify tuần tự | §11 T-8.1 |
| Redirect root | Không theo redirect; báo `root_redirect` và `hint` khi root trỏ sang origin khác | F-2 |

**Lệch so với thiết kế ở đợt 3:**
1. `time_window` là **bắt buộc** cho production; thiết kế ban đầu để tùy chọn. Lý do: mọi hợp đồng pentest đều có thời hạn, và một scope không có hạn sẽ cho phép chạy vô thời hạn.
2. Một host mỗi phiên. Trong một phiên, IP được ghim không đổi, kể cả khi CDN xoay IP.
3. Concurrency chỉ áp cho candidate. Grounding, control và parameter vẫn gửi tuần tự, để thứ tự calibrate và journal không đổi.

Chưa có trong pipeline v2:
- POST/body parameter và S5 (OPTIONS);
- Playwright/HAR, Wayback, GraphQL;
- auth profile, differential theo profile và proxy router (P7);
- lesson do LLM viết, ảnh graph (P8). Neo4j server đã chạy thật từ 27/11/2026 (`--kg-backend neo4j`, container `fuzz-neo4j`, xem `docs/pipeline_v2_discovery.md` §2.5);
- hiệu chỉnh [TN] theo §17 (Phụ lục B vẫn trống: cần ≥ 2 lab để leave-one-lab-out).

---

## 21. Rủi ro và quyết định cần duyệt

| # | Quyết định / rủi ro | Mặc định trong tài liệu | Ai quyết |
|---|---|---|---|
| 1 | Thêm dependency `mcp`, `neo4j`, `playwright` vào bản lock | **Đã cài 26/11/2026** (`mcp==2.3.0`, `neo4j==6.4.1`, `playwright==1.65.2`, đã ghi vào lock). Neo4j server: **đã chạy 27/11/2026** (Docker `neo4j:5-community` 5.26, chỉ bind 127.0.0.1, mật khẩu trong `.env`). Chưa có: trình duyệt Playwright | Người điều hành |
| 2 | **Mở production gate** cho target thật (guardrail G0 trong Action Executor, T-12.5; `multi_origin_execution_not_enabled_b1` đang đóng) | **Đã mở cho pipeline v2 ngày 27/11/2026** theo yêu cầu của người điều hành (`docs/pipeline_v2_p9_production.md`): DNS một lần, ghim IP, chặn IP non-global, bắt buộc `time_window`, trần rate và budget theo scope. Gate multi-origin B1 vẫn đóng. Còn thiếu: kho credential (F-9), proxy router (P7) | Người điều hành, theo từng target được ủy quyền (scope file + attestation) |
| 3 | Đổi stop-on-401/403/429 thành cooldown + SPRT (§12, §13) | **Đã duyệt 26/11/2026** cho pipeline v2 (`docs/pipeline_v2_p0_stop_policy.md`); single-target giữ nguyên | Người điều hành |
| 4 | Proxy cho multi-origin | Cấm cho đến khi có stage doc | Người điều hành |
| 5 | Dùng tri thức từ target của khách hàng A làm prior cho khách hàng B | Chỉ thống kê fragment, không host/path; có `kg.purge_target` | Người điều hành + điều khoản hợp đồng |
| 6 | LLM bên thứ ba thấy path và tên tham số của target | Không gửi secret, body hay PII; có chế độ xác định không cần LLM | Người điều hành + khách hàng |
| 7 | Lab không đại diện cho production, khiến tham số [TN] bị overfit | Leave-one-lab-out + bước 6 của §17.2 trên target thật | — |

---

## Phụ lục A: Chứng minh

**A.1 Cỡ mẫu đa thức (§6).** Thompson (1987) chỉ ra rằng để mọi tỉ lệ của một phân phối đa thức $k$ loại nằm trong $\pm d$ đồng thời với xác suất $1-\alpha$, cỡ mẫu xấu nhất là $n = \max_m z^2_{\alpha/(2m)}\,(1/m)(1-1/m)/d^2$. Với $\alpha = 0.05$, giá trị lớn nhất đạt tại $m = 3$ và cho $d^2 n = 1.27359$. Với $d = 0.10$ ta được $n = 127.4 \Rightarrow 128$; với $d = 0.05$ thì $n = 510$.

**A.2 Circuit breaker (§11).** $P(X \ge 15)$ với $X \sim \text{Bin}(50, e)$ được tính chính xác bằng $\sum_{i=15}^{50}\binom{50}{i}e^i(1-e)^{50-i}$, kết quả ở bảng §11. Với quy tắc "5 liên tiếp": xác suất một vị trí $t$ bắt đầu một chuỗi 5 lỗi mới là $(1-e)e^5$, nên số chuỗi kỳ vọng trên $R$ request là $\approx R(1-e)e^5$. Với $R = 36.000$: $e = 0.02 \to 1.1\cdot10^{-4}$; $e = 0.05 \to 1.1\cdot10^{-2}$; $e = 0.10 \to 0.32$.

**A.3 Vì sao bỏ 3σ (§13).** Với $n = 50$, ngưỡng $np_0 + 3\sqrt{np_0(1-p_0)}$ và $\alpha$ chính xác của nó:

| $p_0$ | Ngưỡng 3σ (số 403) | $\alpha$ thực | Ngưỡng nhị thức chính xác cho $\alpha \le 10^{-3}$ |
|---|---|---|---|
| 0.01 | > 2.6 | $1.4\cdot10^{-2}$ | ≥ 5 |
| 0.02 | > 4.0 | $1.8\cdot10^{-2}$ | ≥ 6 |
| 0.05 | > 7.1 | $3.2\cdot10^{-3}$ | ≥ 9 |
| 0.10 | > 11.4 | $3.2\cdot10^{-3}$ | ≥ 14 |

$\alpha$ danh nghĩa của 3σ là $1.35\cdot10^{-3}$, nhưng $\alpha$ thực cao hơn tới 13 lần vì phân phối nhị thức lệch phải khi $p$ nhỏ. Lý do chính để bỏ hẳn cách này là tính chất ở §13: 403 trên candidate là tín hiệu discovery, không phải tín hiệu chặn.

**A.4 Khoảng dự đoán (§9).** Với $X_1..X_n \sim \mathcal N(\mu, \sigma^2)$ và quan sát mới $X_{n+1}$ độc lập, $\dfrac{X_{n+1} - \bar X}{S\sqrt{1+1/n}} \sim t_{n-1}$. Từ đó suy ra khoảng dự đoán 95%. Giả định chuẩn chỉ xấp xỉ đúng với độ dài fallback; khi CV > 10% (dấu hiệu nội dung động, phân phối không còn hẹp) thì chuyển sang simhash, nên giả định này chỉ được dùng trong miền nó hợp lý.

**A.5 Điều kiện dừng Poisson (§10).** Với $X \sim \text{Pois}(\lambda_{ctx})$ và $Y \sim \text{Pois}(\lambda_{base})$ độc lập, $P(X \le Y) = \sum_k P(X = k)\,P(Y \ge k)$, tính số đến $k = 80$. Hai vòng được coi là độc lập (batch khác nhau, candidate khác nhau), nên xác suất của 2 vòng liên tiếp bằng bình phương. Kết quả ở bảng §10.

**A.6 SPRT (§13).** Với $\alpha = 10^{-3}$, $\beta = 10^{-2}$: $A = \ln(0.99/0.001) = 6.898$, $B = \ln(0.01/0.999) = -4.604$. Mức tăng khi sentinel hỏng là $\ln(0.5/0.01) = 3.912$, khi tốt là $\ln(0.5/0.99) = -0.683$. Hai lần hỏng cho $7.824 \ge A$.

**A.7 Wilks (§11).** $P(\max_{i\le n} X_i \ge q_{0.95}) = 1 - P(\text{mọi } X_i < q_{0.95}) = 1 - 0.95^n$. Đặt $\ge 0.95$ thì $n \ge 58.4$.

**A.8 Hệ số dao động của $\hat\sigma$ (§17.2).** Với $n$ lần chạy, $(n-1)S^2/\sigma^2 \sim \chi^2_{n-1}$. Khoảng tin cậy 95% của $\sigma$ với $n = 3$ là $[0.52\sigma, 6.28\sigma]$ theo $S$ (tỉ số cận khoảng 12); với $n = 5$ là $[0.60\sigma, 2.87\sigma]$ (tỉ số khoảng 4.8). Vì vậy 5 lần chạy là mức tối thiểu để quy tắc one-standard-error có ý nghĩa.

---

## Phụ lục B: Bảng kết quả hiệu chỉnh

*(Điền sau P6. Mỗi dòng: lưới thử, trung bình ± độ lệch chuẩn trên 5 lần × 6 lab, giá trị chọn, có ổn định qua leave-one-lab-out hay không.)*

| Khối | Tham số | Lưới | Kết quả (TB ± SD) | Chọn | Ổn định LOLO | Ghi chú |
|---|---|---|---|---|---|---|
| K1 | `crawl_max_depth` | {2, 3, 4, 5} | | | | |
| K1 | $\tau_{GT}$ | {0.02, 0.05, 0.10} | | | | |
| K2 | sàn độ dài | {0.01, 0.02, 0.05} × {0, 20, 64 B} | | | | |
| K2 | similarity / distinct | {0.95, 0.97, 0.99} × {0.70, 0.80} | | | | |
| K3 | `style_min_share` | {0.05, 0.10, 0.15, 0.25} | | | | |
| K3 | `cluster_min` | {10, 20, 40} | | | | |
| K4 | $w$ | logistic L2 | | | | |
| K4 | $\rho_{\text{explore}}$ | {0.05, 0.10, 0.20, 0.30} | | | | |
| K5 | AIMD bước / cửa sổ | {1, 2, 5} × {50, 100, 200} | | | | |
| K5 | hệ số timeout | {2, 3, 4, 6} | | | | |
| K5 | sentinel `M` | {25, 50, 100} | | | | |
| K6 | `batch_size_0` / `batch_size` | {25, 50, 100} × {250, 500, 1000} | | | | |
| K6 | ngưỡng Critic | {0.3, 0.5, 0.7} | | | | |

---

## Phụ lục C: Thay đổi so với v0.1

| # | v0.1 | v1.0 | Lý do |
|---|---|---|---|
| 1 | `naming_sample_n = 96` (một tỉ lệ) | 128 (đa thức, đồng thời) | Cần ước lượng đồng thời 5 tỉ lệ (A.1) |
| 2 | Calibrate dùng khoảng tin cậy, $2.36\sigma$ | Khoảng dự đoán, $2.508\,s$ | Phân loại một quan sát mới là bài toán dự đoán (A.4) |
| 3 | Chặn IP: tỉ lệ 403 của fuzz > baseline + 3σ | Sentinel + SPRT | 403 là tín hiệu discovery; 3σ có α thực cao gấp tới 13 lần (A.3) |
| 4 | Mất mạng: $P_{FA} = 10^{-18}$ | $P_{FA} \le \prod u_i \approx 10^{-9}$ | Các vòng probe tương quan theo thời gian; chỉ độc lập giữa nhà cung cấp |
| 5 | Timeout theo p95 của 20 mẫu | Cận Wilks từ 59 mẫu | 20 mẫu không ước lượng tin cậy được p95 (A.7) |
| 6 | Verifier: 2 trong 5 tín hiệu | ≥ 2 tín hiệu phân biệt + ổn định | Trang WAF 403 ổn định thỏa quy tắc cũ |
| 7 | Resume: RUNNING → PENDING, chạy lại | At-most-once theo candidate | Gửi lại request tới production không vô hại |
| 8 | Journal JSONL + SQLite | `RecoveryJournal` hash-chain hiện có | Đã có bằng chứng B3.2B/B4.2A |
| 9 | $S(c)$ tổng tuyến tính | Hồi quy logistic, ra xác suất đã hiệu chỉnh | Dùng được trong điều kiện dừng và tính kỳ vọng TP |
| 10 | $k = 5$ cố định khi thu gọn template | Good–Turing với $k_{\min}, k_{\max}$ | Thích ứng theo lượng thông tin của template |
| 11 | `patience = 2` không có lập luận | Có xác suất dừng nhầm (A.5) | — |
| 12 | Coverage chưa có công thức | Chapman + Chao2, báo cáo khoảng | Hai nguồn không độc lập nên cần cận dưới bền |
| 13 | 3 lần chạy mỗi cấu hình | 5 lần | Ước lượng $\sigma$ với $n = 3$ quá kém tin cậy (A.8) |
| 14 | Viết mới toàn bộ | Strangler trên transport, runtime, journal hiện có | Giữ các bằng chứng an toàn đã nghiệm thu |
| 15 | Scope file không có trường ủy quyền | `authorization_ref` + `operator_attestation` vào journal | Truy vết với khách hàng |
| 16 | Production gate là bước quyết định riêng | Guardrail G0 trong Action Executor, cộng một assertion ở transport | Không thêm thành phần; vẫn fail closed với các đường gọi không qua Executor |

---

## Phụ lục D: Tài liệu tham khảo

- Agrawal, S., & Goyal, N. (2012). *Analysis of Thompson Sampling for the Multi-armed Bandit Problem*. COLT.
- Bergstra, J., & Bengio, Y. (2012). *Random Search for Hyper-Parameter Optimization*. JMLR 13.
- Chao, A. (1984). *Nonparametric Estimation of the Number of Classes in a Population*. Scandinavian Journal of Statistics 11.
- Chapman, D. G. (1951). *Some Properties of the Hypergeometric Distribution with Applications to Zoological Sample Censuses*. Univ. of California Publications in Statistics.
- Chiu, D.-M., & Jain, R. (1989). *Analysis of the Increase and Decrease Algorithms for Congestion Avoidance in Computer Networks*. Computer Networks and ISDN Systems 17.
- Church, K. W., & Hanks, P. (1990). *Word Association Norms, Mutual Information, and Lexicography*. Computational Linguistics 16(1).
- Good, I. J. (1953). *The Population Frequencies of Species and the Estimation of Population Parameters*. Biometrika 40.
- Hastie, T., Tibshirani, R., & Friedman, J. (2009). *The Elements of Statistical Learning*, 2nd ed., §7.10 (one-standard-error rule).
- Kaufmann, E., Korda, N., & Munos, R. (2012). *Thompson Sampling: An Asymptotically Optimal Finite-Time Analysis*. ALT.
- Manku, G. S., Jain, A., & Das Sarma, A. (2007). *Detecting Near-Duplicates for Web Crawling*. WWW.
- McAllester, D., & Schapire, R. E. (2000). *On the Convergence Rate of Good-Turing Estimators*. COLT.
- RFC 9110 (2022). *HTTP Semantics*, §9.2.1 Safe Methods.
- Thompson, S. K. (1987). *Sample Size for Estimating Multinomial Proportions*. The American Statistician 41(1).
- Wald, A. (1945). *Sequential Tests of Statistical Hypotheses*. Annals of Mathematical Statistics 16.
- Wald, A., & Wolfowitz, J. (1948). *Optimum Character of the Sequential Probability Ratio Test*. Annals of Mathematical Statistics 19.
- Wilks, S. S. (1941). *Determination of Sample Sizes for Setting Tolerance Limits*. Annals of Mathematical Statistics 12.
- Wilson, E. B. (1927). *Probable Inference, the Law of Succession, and Statistical Inference*. JASA 22.
