# Pipeline v2 — Discovery từ một URL target

> Tài liệu vận hành cho `src/discovery/`, `src/orchestrator/`, `scripts/run_discovery_v2.py` và `scripts/run_mcp_server.py`. Thiết kế gốc: `Architecture.md` (F-2 → F-7, F-11, F-12, F-13, F-14). Chính sách dừng: `docs/pipeline_v2_p0_stop_policy.md`.

## 1. Cách chạy

```powershell
# Lab loopback (chỉ 127.0.0.1 / [::1]); chế độ xác định, không LLM
.\.venv\Scripts\python.exe scripts\run_discovery_v2.py --target http://127.0.0.1:8080/

# Bật LLM advisor (opt-in): gửi title, path đã quan sát, công nghệ tới provider trong .env
.\.venv\Scripts\python.exe scripts\run_discovery_v2.py --target http://127.0.0.1:8080/ --llm

# LLM tự chọn bước qua MCP tool server + guardrail G0–G5 (lỗi thì quay về driver xác định)
.\.venv\Scripts\python.exe scripts\run_discovery_v2.py --target http://127.0.0.1:8080/ --orchestrator llm

# Tiếp tục một run bị kill (cùng target, cùng giới hạn); không gửi lại gì đã reserve
.\.venv\Scripts\python.exe scripts\run_discovery_v2.py --target http://127.0.0.1:8080/ --resume output_samples\discovery_v2\<run>

# Dùng và cập nhật knowledge graph cục bộ (mặc định knowledge_store/kg_v2.json)
.\.venv\Scripts\python.exe scripts\run_discovery_v2.py --target http://127.0.0.1:8080/ --kg

# MCP server (stdio) cho một MCP client bên ngoài
.\.venv\Scripts\python.exe scripts\run_mcp_server.py --target http://127.0.0.1:8080/ --max-requests 2000

# Chỉ kiểm tra đầu vào, không gửi request
.\.venv\Scripts\python.exe scripts\run_discovery_v2.py --target http://127.0.0.1:8080/ --check
```

| Tham số | Mặc định | Ý nghĩa |
|---|---|---|
| `--target` | (bắt buộc) | URL target; path của URL là thư mục gốc cho danh sách generic |
| `--max-requests` | 2000 | Budget HTTP của cả run (mọi request: grounding, candidate, control, lặp, parameter, sentinel) |
| `--rate` | 10 | Trần request/giây (≤ 50); AIMD điều chỉnh bên dưới trần này |
| `--duration` | 1800 | Deadline của run (giây) |
| `--max-rounds` | 8 | Trần số vòng feedback (D2) |
| `--seclists-dir` | — | Thư mục SecLists đã clone sẵn trên máy, dùng làm prior generic (tool không tự tải) |
| `--ground-truth` | — | Chỉ cho lab: mỗi dòng một path thật, để tính precision/recall/Q |
| `--output-dir` | `output_samples/discovery_v2/<UTC>_<id>/` | Thư mục mới; tool không bao giờ ghi đè |
| `--orchestrator` | `deterministic` | `llm`: model lập plan, mọi plan qua Action Executor (G0–G5) |
| `--resume DIR` | — | Tiếp tục phiên trong `DIR`; target, giới hạn và tham số phải giống hệt |
| `--kg [PATH]` | tắt | Prior từ các run trước (chỉ thống kê từ, không host/path) và ghi run này vào KG |
| `--kg-backend` | `file` | `neo4j`: dùng Neo4j server (`NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD` từ môi trường hoặc `.env`; tùy chọn `NEO4J_KG_NAMESPACE`) |

Host không phải loopback là target production. Nó cần `--production --scope <file>` và phải thỏa các điều kiện ở `docs/pipeline_v2_p9_production.md`: có `time_window`, host được `allow`, port nằm trong danh sách, mọi IP phân giải được đều public và được ghim. Các tùy chọn `--ca-file` và `--max-concurrency` cũng được mô tả ở đó.

## 2. Luồng

```
grounding (crawl, JS, robots, sitemap, spec, khóa JSON)
  → PathModel (fragment, vai trò, template, convention)
  → [advisor: context + trục]            (chỉ khi có --llm)
  → vòng 0: batch generic 50 → y_base
  → vòng 1..8: sinh → xếp hạng + Thompson → gửi → xác minh (S1–S4) → feedback
       dừng: D1 yield ≤ y_base 2 vòng | D2 hết số vòng | D3 hết budget/deadline | D4 hết ý mới
  → trang crawl so với control của chính thư mục đó
  → parameter trên các endpoint đã xác minh
  → metrics → report.json, report.md, journal.jsonl
```

Mọi request tới target đều đi qua **một** `RequestEngine` trong **một** `engine_session`, tức là chịu đủ assertion ủy quyền, budget, AIMD, breaker, cooldown và sentinel SPRT. Path đã gửi thì không bao giờ gửi lại, kể cả path đã fetch ở bước grounding.

### 2.1 Các bước là một `DiscoverySession`

`src/discovery/session.py` tách luồng trên thành các bước: `ground`, `build_context`, `baseline_round`, `plan_round`, `fuzz_round`, `apply_replan`, `check_crawled`, `probe_parameters` và `finish`. Driver xác định (`pipeline.drive`) và LLM orchestrator gọi **cùng** các bước này, nên cả hai cùng dùng một engine và một bộ rào chắn.

### 2.2 Journal, checkpoint và resume (F-11, P1)

- Mọi request được ghi `reserved{id, kind, path, query_names}` **trước khi gửi**, rồi `measured{id, status, requests_total}` sau khi gửi (hoặc `released` nếu engine từ chối trước khi gửi). Mỗi candidate có thêm bản ghi `verdict`.
- Checkpoint được tạo sau grounding, sau mỗi vòng và khi kết thúc. Mỗi checkpoint là một file JSON riêng trong `checkpoints/`, và digest của nó nằm trong chuỗi hash. Nếu redaction làm thay đổi nội dung thì checkpoint bị từ chối (`checkpoint_refused`), và điểm resume là checkpoint trước đó. Vì `sanitize_for_log` che cả IP trong URL và khóa tên `authorization`, việc so sánh khi resume dùng digest tính trên giá trị gốc (`target_digest`, `grant_digest`).
- Khi `--resume`, tool kiểm tra:
  - toàn bộ chuỗi hash và digest của từng checkpoint (`JournalCorrupt`);
  - `session.lock`: chỉ một tiến trình được ghi;
  - target và quyền (`scope_changed_on_resume`), tham số (`params_changed_on_resume`) và budget (`budget_changed_on_resume`).

  Sau đó trạng thái được dựng lại từ checkpoint cuối và các `verdict` ghi sau nó. Reservation không có measurement được chuyển thành `interrupted` và **không bao giờ gửi lại**; request đó được tính là đã gửi, cộng thêm 1 cho một sentinel có thể đã đi theo nó. Pha parameter đã bắt đầu thì không chạy lại. Phiên đã có `session_end` trả `already_finished` mà không gửi request nào.
- Giới hạn: chưa ghi lại được những gì đã quan sát trong một vòng bị cắt ngang, nên vòng đó được làm lại bằng candidate mới. Grounding bị cắt ngang được chạy lại nhưng bỏ qua mọi path đã reserve.

### 2.3 Critic (T-12.3)

Sau mỗi vòng, `critic.review` so kỳ vọng với kết quả. Kỳ vọng là trung bình posterior Beta của từng nhóm trong batch, tính **trước** vòng.

| Điều kiện | Ngưỡng | Thay đổi |
|---|---|---|
| C1 yield thấp | $y < 0.5\,y_{kỳ vọng}$, chỉ xét khi số trúng kỳ vọng ≥ 3 | `rho_explore` +0.2 (≤ 0.5), `style_min_share` xuống nấc dưới trong {0.05, 0.15, 0.3} |
| C2 FP cao | > 30% response qua S1 không được xác nhận, cần ≥ 10 mẫu | calibrate lại các thư mục đó bằng control riêng |

Mọi re-plan, dù do code hay LLM đề xuất (`critic.replan`), đều phải qua `validate_replan`: phải có nguyên nhân và ít nhất một thay đổi nằm trong giới hạn trên, nếu không sẽ bị từ chối.

### 2.4 Action Executor và MCP (P2)

`src/orchestrator/` gồm ba phần:
- `tools.py`: 11 tool, mỗi tool có schema chặt. Không tool nào cho sửa scope, budget hay rate, đọc secret, hoặc chạy Cypher.
- `executor.py`: chuỗi G0 production gate → G1 schema → G2 scope → G3 budget → G4 trạng thái host → G5 lặp. Với tool có gửi HTTP, `why` phải trích một con số có trong kết quả trước đó. Sau D4, G5 chỉ chặn các bước sinh hoặc gửi candidate; các bước parameter và crawl vẫn được chạy.
- `mcp_server.py`: `MCPServer` của mcp 2.x, chạy stdio qua `scripts/run_mcp_server.py`.

`planner.py` là vòng lặp LLM: mỗi bước một plan JSON, gửi qua `call_tool`. Planner quay về driver xác định khi có 2 câu trả lời liên tiếp không hợp lệ, 5 lần bị từ chối liên tiếp, hết quota gọi LLM hoặc hết số bước. Journal ghi `action`, `action_denied{guardrail, stop_reason}` và `action_refused`.

### 2.5 Knowledge graph (F-14)

`src/discovery/kg.py` chỉ lưu thống kê `[từ, trúng, thử]`, đồng xuất hiện và metrics, gắn với `target_id = sha256("kg:" + host)[:16]`. KG không lưu host, path, body hay secret.
- **Prior cho ranking:** lấy từ các run có chung công nghệ, domain hoặc cùng target, giới hạn ở ESS ≤ 20.
- **Gợi ý:** PMI, chỉ dùng cặp có $c(a,b) \ge 5$.
- **Lesson:** là truy vấn mẫu do code tự đo; bị loại nếu support < 3. Confidence lấy theo cận dưới Wilson.
- **Xóa:** `purge_target` loại mọi run của một target.
- **Backend:** mặc định là file JSON (`LocalKnowledgeGraph`). `--kg-backend neo4j` dùng `Neo4jKnowledgeGraph`, có cùng interface.

#### Neo4j (container `fuzz-neo4j`)

```powershell
# Đã tạo ngày 27/11/2026: Neo4j 5.26 Community, chỉ bind 127.0.0.1, dữ liệu trong volume fuzz-neo4j-data,
# mật khẩu ngẫu nhiên nằm trong .env (NEO4J_PASSWORD), không xuất hiện trong lệnh hay log.
docker start fuzz-neo4j        # nếu container đang dừng
.\.venv\Scripts\python.exe scripts\run_discovery_v2.py --target http://127.0.0.1:8080/ --kg-backend neo4j
# Browser: http://127.0.0.1:7474 (user neo4j, mật khẩu trong .env)
```

Lược đồ được lưu thành node và cạnh thật (§18), nhưng **không có node Host hay Endpoint** vì host và path không được lưu:

```
(:Run {id, started, config_hash, scope_hash, endpoints, metrics})-[:SCANNED]->(:Target {target_id})
(:Target)-[:USES_TECH]->(:Tech {name})          (:Run)-[:USED_TECH]->(:Tech)
(:Target)-[:IN_CONTEXT]->(:BusinessDomain)      (:Run)-[:IN_DOMAIN]->(:BusinessDomain)
(:Run)-[:FRAGMENT_STATS {hits, trials}]->(:Fragment {norm})
(:Run)-[:ENDPOINT_WORD {n}]->(:Fragment)
(:Fragment)-[:CO_OCCURS {run_id, count}]->(:Fragment)
(:Run)-[:LEARNED]->(:Lesson {text, claim, support, hits, confidence})
```

- Prior, đầu vào PMI và support của lesson đều do các Cypher mẫu trong `CYPHER` tính. Không có Cypher nào đến từ LLM hay từ target.
- Có constraint uniqueness trên `Run.id` và trên `key` (dạng `namespace:tên`) của `Target`, `Tech`, `BusinessDomain`, `Fragment`.
- Mọi node đều mang `ns`, để nhiều graph độc lập dùng chung một database (bản Community chỉ có một database người dùng).
- Kiểm thử:
  - `tests/test_kg_neo4j_integration.py` chạy với server thật và tự bỏ qua khi thiếu biến `NEO4J_*`, nên bộ offline không phụ thuộc Neo4j;
  - test này so kết quả với backend file trên cùng dữ liệu, kiểm tra không có host hay path trong bất kỳ thuộc tính nào, và chạy pipeline 2 lần trên lab để lần sau nhận prior từ lần trước.

## 3. Đọc kết quả

| Mục trong báo cáo | Nghĩa |
|---|---|
| `endpoints.verified` | Thỏa ≥ 2 tín hiệu phân biệt (S1 lệch fallback, S2 status tồn tại khác control, S3 khác Content-Type) **và** S4 (lặp lại ổn định), với status thuộc lớp tồn tại |
| `endpoints.auth_required` | Như trên nhưng status 401/403: endpoint tồn tại, cần quyền |
| `endpoints.crawled` | Trang lấy được khi crawl và **khác** control của thư mục đó (`observed_response`) |
| `endpoints.crawled_fallback_like` | Trang crawl không phân biệt được với soft-404, nên không được tính |
| `inconclusive_count` | Chỉ có 1 tín hiệu (thường là trang HTML thật nằm dưới một gốc soft-404 trả 200): cần người xem lại |
| `parameters` | Tên parameter trên query làm response khác control hoặc phản chiếu giá trị, đã lặp lại để xác nhận |
| `requests` | Phân bổ budget: grounding / candidate / control / lặp / parameter / sentinel |
| `metrics` | F-13; khi có `--ground-truth` thì thêm `precision`, `recall`, `Q`, `false_positives` |
| `journal` | Số bản ghi và head của chuỗi hash; kiểm bằng `src.discovery.journal.verify_journal` |
| `epoch`, `interrupted` | Số tiến trình đã chạy phiên này; các request bị cắt ngang khi crash (không gửi lại) |
| `replans` | Re-plan của Critic: nguyên nhân, thay đổi, nguồn (`critic` hoặc `llm`) |
| `rounds[].expected_yield` | Kỳ vọng tính trước vòng, dùng cho Critic |

Báo cáo và journal **không** chứa header, body hay giá trị credential.

## 4. Kết quả trên lab ground truth (`tests/discovery_lab.py`)

Lab có 48 path thật. Trong đó có 4 endpoint ẩn chỉ suy ra được bằng tổ hợp, 1 endpoint chỉ suy ra được từ trục của advisor, một soft-404 trả 200 và phản chiếu path, API trả 404 JSON, 2 trang 403, và 30 trang sản phẩm cùng một template.

| Lần đo | Precision | Request | Ghi chú |
|---|---|---|---|
| Bản đầu tiên | 0.03 | 1502 | Baseline kế thừa từ `/` (soft-404) bị áp cho cây con `/api/` (404 JSON); FP dây chuyền sang `/api/v3`…`/api/v7` |
| + điều kiện status và calibrate lại thư mục | 1.00 | 1048 | 0 FP; `/about` bị xếp nhầm là fallback |
| + chọn đặc trưng ổn định | 1.00 | 1048 | `/about` được nhận đúng |
| + calibrate tuần tự | 1.00 | 846 | Control giảm từ 336 xuống 138 |
| + thu gọn theo template, D4 thành vòng cuối | 1.00 | 821 | Recall 0.4375, Q 0.775; không gửi lại instance đã bị thu gọn; tìm lại được `orders/export` |
| + session, Critic, journal reservation | 1.00 | 821 | Critic re-plan ở vòng 2 (y = 0.0067, kỳ vọng 0.090 → ρ = 0.4, style 0.05); Q 0.774 |

Ở chế độ xác định, tool tìm đủ 4 endpoint ẩn, `/health`, 2 endpoint 403 và parameter `page`. Với advisor (giả lập trong test) thì có thêm `/api/v1/invoices` (`origin = llm_axis`). Recall thấp hơn 1 vì 25 trang sản phẩm bị thu gọn template **có chủ đích**, và `/contact` (HTML thật dưới gốc soft-404) chỉ có 1 tín hiệu nên bị xếp `inconclusive`.

## 5. Giới hạn hiện tại

- Chỉ GET; chưa có POST/body parameter, header hay cookie parameter, S5 (OPTIONS).
- Chưa có Playwright/HAR, Wayback, GraphQL introspection.
- Chưa có lesson do LLM viết và chưa có ảnh graph (P8). Neo4j đã chạy thật (§2.5).
- Gợi ý PMI từ KG chưa được đưa vào bộ sinh candidate; mới dùng prior.
- Gửi tuần tự (một request mỗi lúc), nên tốc độ thực bị chặn bởi độ trễ.
- Tham số [TN] vẫn là giá trị khởi tạo; chưa chạy giao thức hiệu chỉnh §17.
