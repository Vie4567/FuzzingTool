# Sentinel: hiện thực plan v0.2

Code ở `src/sentinel/`, chạy bằng `scripts/run_sentinel.py`. Dùng lại request engine, grounding, ranker, verifier và prober của pipeline v2 (`src/engine`, `src/discovery`). Chỉ chạy trên target bạn được phép kiểm thử.

## 1. Luồng chính

```
recon (DNS, tuỳ chọn probe) -> người điều hành duyệt host (hosts.json)
  -> mỗi host: grounding (HTTP + JS + security.txt + GraphQL + tuỳ chọn HAR/Wayback/trình duyệt)
     -> context (LLM hoặc tất định) -> baseline -> lập nhánh theo prefix
     -> agent nhánh chạy song song qua hàng đợi (LLM chọn batch/từ vựng/chấm điểm; critic bằng code)
     -> differential theo credential (nếu có --auth) -> parameter -> lesson (chứng minh bằng graph)
  -> graph (Neo4j hoặc file JSON), journal, log debug
```

Grounding ghi nhận mọi **host khác origin** thấy trong link/script HTML, header `Content-Security-Policy`/`Access-Control-Allow-Origin`, redirect và lời gọi API trong JS (`api.beta.cab.vn`…) vào `report.host_proposals`; phiên nhiều host thêm chúng vào `hosts.json` với `approved:false` (`proposed:true`). **Không tự quét** — người điều hành duyệt rồi mới `scan`. Vá chỗ hụt crawl chỉ-same-origin của v2.

## 2. Lệnh

```powershell
# Nhiều host
.\.venv\Scripts\python.exe scripts/run_sentinel.py recon --domain example.com --probe
.\.venv\Scripts\python.exe scripts/run_sentinel.py approve --session <DIR> --host api.example.com
.\.venv\Scripts\python.exe scripts/run_sentinel.py scan --session <DIR> --llm

# Một URL (host bạn gõ được coi là đã duyệt)
.\.venv\Scripts\python.exe scripts/run_sentinel.py scan --target https://app.example.com/ --check
.\.venv\Scripts\python.exe scripts/run_sentinel.py scan --target http://127.0.0.1:8080/ --lab 127.0.0.1:8080

# Khác
.\.venv\Scripts\python.exe scripts/run_sentinel.py logs --session <DIR> --component decision
.\.venv\Scripts\python.exe scripts/run_sentinel.py evaluate --session <DIR1> --session <DIR2>
.\.venv\Scripts\python.exe scripts/run_sentinel.py graph prior --tech nodejs --domain ecommerce
.\.venv\Scripts\python.exe scripts/run_sentinel.py seclists --dest knowledge_store/SecLists
.\.venv\Scripts\python.exe scripts/run_sentinel.py mcp --session <DIR>
```

| Cờ (scan) | Ý nghĩa | Mặc định |
|---|---|---|
| `--lab HOST:PORT` | cho phép host phân giải ra địa chỉ không public (lab) | không |
| `--max-requests`, `--duration`, `--rate` | ngân sách, deadline, trần rps **mỗi host** | 2000, 1800s, 10 |
| `--llm`, `--llm-calls` | bật LLM planner/agent, trần số lời gọi cả phiên | tắt, 60 |
| `--agents` | số agent nhánh song song (0 = tự tính theo T-12.4, tối đa 6) | 0 |
| `--rollout shadow` | hỏi LLM nhưng dùng quyết định của code; ghi cả hai | `act` |
| `--auth FILE` | credential profile theo host (xem §5) | không |
| `--proxy-file FILE` | pool proxy CONNECT, chỉ dùng khi bị chặn | không |
| `--canary URL` (≥ 3 lần) | phát hiện mất mạng phía tool | tắt |
| `--graph PATH\|neo4j`, `--no-graph` | nơi lưu knowledge graph | `knowledge_store/sentinel_graph.json` |
| `--har FILE`, `--browser`, `--wayback` | nguồn grounding bổ sung | tắt |
| `--passive` | nguồn URL thụ động: Wayback + URLScan + OTX + CommonCrawl (gửi tên host cho bên thứ ba) | tắt |
| `--value-fuzz` | fuzz GIÁ TRỊ vào id-slot của path (IDOR/kiểu tham số); chỉ GET, qua engine; LLM chọn loại payload cho vị trí qua `fuzz.position`, offline dùng loại classifier gán | tắt |
| `recon --amass` | thêm `amass enum -passive` nếu có trên PATH (song song `--subfinder`) | tắt |
| `--check` | kiểm guard, không gửi HTTP | |

Resume: chạy lại `scan --session <DIR>` cùng giới hạn. Request đã `reserved` không bao giờ gửi lại.

Với `--llm`, `--rate`, `--timeout`, `--inflight`, `--agents` là **trần**: planner gọi `run.tune` (sau `plan.write` và ở mỗi lần `budget.allocate`) để chọn rate/timeout/inflight/agents hợp với tình hình; `HostRun._apply_tuning` kẹp dưới trần, `RequestEngine.tune` hạ trần AIMD (không vượt `limit` lúc khởi tạo) và timeout. AIMD/breaker/cooldown vẫn chạy bên dưới. Journal ghi `tuning` (requested/applied/limits); resume áp lại; `shadow` không áp dụng.

Sự cố (WAF `waf_403_burst`/`waf_challenge`/`tarpit` từ `_Journaled`, và `engine.cooldown`/`breaker_open`/`rerouted`) được xếp hàng qua `_incident` (không gọi LLM trong callback đang giữ khoá engine). `_gate()` chạy trước và sau mỗi fetch: luồng gặp sự cố gọi `_react()` → planner `incident.respond` (tune + `pause` ≤ 300s và ≤ 1/4 thời gian còn lại + `close` nhánh); luồng khác chờ quyết định. `_gate` bỏ qua khi luồng đang giữ `_state`/`_verify` để tránh deadlock. Trần `Params.max_incidents` (mặc định 8). Tune/pause áp cho mọi engine của host, kể cả engine có auth (rate × `rate_factor`).

## 3. Debug

| File trong session | Dùng để |
|---|---|
| `debug.jsonl` | mọi sự kiện: http, engine, verifier, grounding, decision, llm, tools, critic, branch, finding, waf, proxy, auth, params, graph, session, guard |
| `hosts/<host_port>/journal.jsonl` | chuỗi hash: resume, quyết định (cả lựa chọn LLM và code), kết quả |
| `hosts/<host_port>/checkpoints/` | trạng thái sau grounding, baseline, mỗi lượt, mỗi credential |
| `hosts/<host_port>/report.json`, `report.md` | kết quả, kèm `auth_differential`, `lessons`, `proxy_switches` |
| `summary.json` | trạng thái từng host |

```powershell
... logs --session <DIR> --level error --full      # lỗi kèm traceback
... logs --session <DIR> --component decision       # ai quyết gì, vì sao, LLM hay code
... logs --session <DIR> --component waf            # tín hiệu chặn
... logs --session <DIR> --component llm --full     # prompt và câu trả lời
```

## 4. Khác với plan v0.2 (xem lại khi sửa)

| Plan | Bản này | Lý do |
|---|---|---|
| Chặn IP nội bộ, không ngoại lệ | thêm `--lab host:port` | không có thì không test được trên lab |
| Critic: chỉ cận trên Wilson | thêm `zero_hits` (0 hit sau ≥150 request) | cận trên không xuống dưới 2,5% với 150 mẫu |
| `RUNNING` → `PENDING` khi resume | reserved thì không gửi lại | tránh gửi trùng |
| ffuf/Arjun/x8 qua proxy MITM cho mọi request | engine Python; `--proxy-file` chỉ là CONNECT tunnel khi engine tự quyết định đổi route | một đường gửi, một chỗ áp rate/guard |
| LLM lỗi → tạm dừng phiên | breaker 60s, chạy tiếp bằng quyết định tất định | tránh dừng cả phiên vì một lỗi JSON |
| Neo4j không lưu Host/Endpoint | FileGraph/Neo4jGraph CÓ lưu host và path | plan v0.2 §15 yêu cầu dấu vết host/endpoint; đặt file ở nơi bạn kiểm soát |
| `n_max` agent dùng L đo "thời gian nghĩ" cố định | đo trung bình 10 lần gọi LLM gần nhất, mặc định 1 agent khi không có LLM | không có số để tính thì thêm agent chỉ xếp hàng |

## 5. Credential, proxy, canary (F-9, F-10, T-8.3)

- `--auth`: file JSON không chứa secret, chỉ tên profile + biến môi trường/HAR (xem docstring `src/sentinel/auth.py`). Giá trị chỉ ở trong bộ nhớ của host đó; journal/log/graph chỉ thấy tên profile.
- Đăng nhập kiểu storefront (Magento…): profile `login` có `prefetch` (GET trang login lấy input ẩn chống CSRF như `form_key` qua field `{"hidden": "form_key"}` + cookie phiên) và `result: "cookie"` (giữ cookie phiên làm credential, thay vì đọc token JSON). Profile `auto` chỉ cần `login_page` + `user_env`/`password_env`: tool GET trang login, gửi planner bản tóm tắt form (tên + kiểu field, input ẩn có giá trị hay không; không giá trị, không cookie), planner chọn công thức qua `auth.recipe`; `Profile.set_recipe` kiểm lại theo form thật (POST đúng form action cùng host, chỉ field có trong form, đúng ô password). LLM tắt hoặc công thức bị từ chối: heuristic tất định `default_recipe`.
- Mất phiên: request có credential bị 401 hoặc 302 về trang login → `_authed_fetch` (lẻ sau 2xx coi là do path; liên tiếp thì kiểm chéo bằng path đã 2xx) → sự cố `auth_lost`, planner chọn `incident.respond` với `auth: relogin|drop` (mặc định code: re-login nếu còn lượt). Re-login bị giới hạn bởi `max_relogins` (mặc định 3, 0..5) và `relogin_gap` (mặc định 10s) trong profile, chống khoá tài khoản. Report: `auth_sessions`, `auth_dropped`.
- `--proxy-file`: mỗi dòng `http://[user:pass@]host:port`. Chỉ chuyển route khi engine phát hiện bị chặn (cooldown hết, SPRT, 403 bất thường, challenge, tarpit); sticky theo host; tối đa `--max-proxy-switches` (mặc định 3).
- `--canary`: cần ≥ 3 URL mới bật phát hiện mất mạng; thiếu thì không bật (không có canary giả).

## 6. Chưa làm

- MCP server (`mcp_server.py`) chưa có tool duyệt host (đúng ý: duyệt chỉ qua lệnh `approve`); client ngoài chỉ thấy tool đọc.
- `kg.decision_history`/`similar_targets` dùng được nhưng chưa có giao diện xem graph.
- Recon: subfinder/CT-logs là tuỳ chọn, chưa có dnsx; `--probe` chỉ lấy status/title/tech, chưa đoán CDN/WAF.
- Hiệu chỉnh tham số (`calibrate`) cần lab có ground truth do bạn chuẩn bị; chưa có bộ lab mẫu (Juice Shop, crAPI...) đi kèm.
- Trình duyệt tự động (`--browser`) cần `playwright install chromium`; nếu thiếu, bỏ qua và ghi log, không dừng phiên.

## 7. Kiểm thử

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p "test_sentinel*.py" -v
```
22 test (10 trong tests/test_sentinel.py, 12 trong tests/test_sentinel_extras.py), tất cả loopback 127.0.0.1, LLM giả.
