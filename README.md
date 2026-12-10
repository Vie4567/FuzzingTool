<div align="center">

# Sentinel Pentest

**Công cụ khám phá endpoint và tham số web thích ứng, có kiểm định, dùng cho kiểm thử xâm nhập được cấp phép**

![Python](https://img.shields.io/badge/python-3.12.10-3776AB?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Windows%20x64-0078D6?logo=windows&logoColor=white)
![Tests](https://img.shields.io/badge/tests-unittest%20%C2%B7%20offline-2EA44F)
![LLM](https://img.shields.io/badge/LLM-tu%E1%BB%B3%20ch%E1%BB%8Dn-8A2BE2)

</div>

> [!WARNING]
> Chỉ dùng công cụ trên hệ thống bạn **sở hữu hoặc được cấp phép bằng văn bản** để kiểm thử. Quét, fuzz hay dò tham số trên mục tiêu không được phép có thể vi phạm pháp luật. Mọi lần chạy tự động trong repo chỉ nhắm tới lab loopback (`127.0.0.1` / `[::1]`).

---

## Mục lục

- [Giới thiệu](#giới-thiệu)
- [Tính năng chính](#tính-năng-chính)
- [Kiến trúc](#kiến-trúc)
- [Cài đặt](#cài-đặt)
- [Bắt đầu nhanh](#bắt-đầu-nhanh)
- [Tham chiếu dòng lệnh](#tham-chiếu-dòng-lệnh)
- [Xác thực](#xác-thực)
- [Kết quả đầu ra](#kết-quả-đầu-ra)
- [Kiểm thử](#kiểm-thử)
- [Cấu trúc thư mục](#cấu-trúc-thư-mục)
- [Bảo mật và an toàn](#bảo-mật-và-an-toàn)
- [Tài liệu liên quan](#tài-liệu-liên-quan)

---

## Giới thiệu

Các công cụ dò thư mục truyền thống như ffuf, gobuster hay dirb fuzz một vị trí với một wordlist cố định. Chúng mạnh ở các tên phổ biến (`admin`, `.git`, `swagger.json`) nhưng gần như không tìm được **endpoint nghiệp vụ mang tên riêng, nhiều tầng** của API hiện đại, ví dụ `/v1/payment-service/cab-plus/status`.

**Sentinel** tiếp cận theo hướng khác:

1. **Bám vào mục tiêu (grounding):** crawl HTML, trích path và bảng route từ JS bundle, đọc `robots.txt`/`sitemap.xml`, file HAR, nhận diện công nghệ.
2. **Sinh và xếp hạng ứng viên:** ráp `chain × resource × action`, biến đổi kiểu đặt tên, thay thế anh em, bổ sung wordlist theo framework phát hiện được. Mỗi ứng viên được chấm điểm theo bằng chứng.
3. **Fuzz thích ứng trong ngân sách HTTP chặt:** vòng lặp multi-armed bandit theo nhánh prefix, có critic tất định đóng hoặc hiệu chỉnh nhánh vô ích.
4. **Kiểm định đa tín hiệu:** chỉ xác nhận một path bằng so sánh vi sai nhiều tín hiệu (không bao giờ chỉ dựa trên status hay size), lọc soft-404, phân biệt `verified` và `auth_required`.
5. **Dò tham số và báo cáo:** dò tham số trên endpoint đã xác minh, rồi ghi báo cáo JSON và Markdown.

Engine chạy **hoàn toàn tất định khi tắt LLM**. LLM (OpenAI-compatible, mặc định DeepSeek) chỉ là cố vấn tùy chọn cho việc lập kế hoạch, xếp hạng và đề xuất nhánh.

### Kết quả đối chứng

Trên một API gateway thật được chủ sở hữu cấp phép, so với ffuf v2.3.0 kèm SecLists ([chi tiết](docs/benchmark_ffuf_vs_sentinel.md)):

| | ffuf + SecLists | Sentinel |
|---|---|---|
| Endpoint nghiệp vụ tìm được | 0 / 17 | **17 / 17** |
| Tài nguyên tài liệu (`swagger*`) | Có | Có |
| False positive | — | **0** |
| Số request | ~17.600 (tổng 8 lượt wordlist) | **196** |

---

## Tính năng chính

| Nhóm | Mô tả |
|---|---|
| **Grounding** | Crawl BFS có giới hạn ngân sách, trích path/route từ JS, `robots.txt`, `sitemap.xml`, `security.txt`, GraphQL, HAR. Tùy chọn Wayback và trình duyệt Chromium (Playwright). Gộp template theo Good-Turing để không crawl lặp. |
| **Nhận diện công nghệ** | Fingerprint qua header, cookie, DOM theo [`knowledge/tech_fingerprints.json`](knowledge/tech_fingerprints.json); nhận diện WAF theo [`knowledge/waf_signatures.json`](knowledge/waf_signatures.json). |
| **Sinh ứng viên** | Nguồn theo thứ tự ưu tiên `grounding > feedback > llm_axis > combiner > tech_list > seclists`. |
| **Xếp hạng** | `S(c) = sigmoid(w0 + w1·P_llm + w2·E + w3·K + w4·F)`; khai thác top `1−ρ`, khám phá `ρ = 0.2` bằng Thompson sampling theo nhóm tài nguyên. |
| **Điều phối thích ứng** | Bandit theo nhánh prefix, critic tất định phát hiện phản hồi đồng nhất hoặc lặp, tự mở nhánh từ phản hồi. Khi bật LLM: chạy song song tối đa 6 agent. |
| **Kiểm định** | Vi sai đa tín hiệu, lọc soft-404, xác minh có nhận biết xác thực (`verified` / `auth_required`), vi sai theo credential. |
| **Dò tham số** | Thăm dò tham số trên endpoint đã crawl hoặc đã xác minh, trong ngân sách riêng. |
| **LLM tinh chỉnh chỉ số chạy** | Khi bật LLM, planner dùng tool `run.tune` chọn `rate`, `inflight`, `agents`, `timeout` theo tình hình (sau khi lập kế hoạch và ở mỗi lần review). Code kẹp mọi giá trị dưới trần người điều hành; AIMD vẫn tự lùi khi target quá tải. |
| **Kiểm soát HTTP** | Ngân sách toàn cục, trần rate, AIMD, circuit breaker, SPRT, canary phát hiện mất mạng, kiểm tra scope, DNS pinning, tự dừng khi gặp 401/403/407/429 hoặc `Retry-After`. |
| **Knowledge graph** | Lưu bài học giữa các lần chạy vào file JSON hoặc Neo4j (tùy chọn, tắt bằng `--no-graph`). |
| **Truy vết** | `debug.jsonl` theo component, journal dạng chuỗi hash cho phép resume, checkpoint sau từng pha. |
| **MCP server** | Cung cấp kết quả phiên qua Model Context Protocol (stdio), chỉ gồm các tool đọc. |

---

## Kiến trúc

Mỗi host đi qua pipeline `HostRun._pipeline()` trong [`src/sentinel/hostrun.py`](src/sentinel/hostrun.py):

```mermaid
flowchart LR
    A[_ground<br/>crawl · JS · sitemap · HAR] --> B[_infer_context<br/>tech · domain]
    B --> C[_auth_early<br/>profile đăng nhập]
    C --> D[_baseline<br/>soft-404 · phản hồi chuẩn]
    D --> E[_plan<br/>mở nhánh prefix]
    E --> F{{Vòng fuzz<br/>_loop / _turn}}
    F -->|critic · bandit| F
    F --> G[_differential<br/>vi sai credential]
    G --> H[_lessons<br/>knowledge graph]
    H --> R[(report.json<br/>report.md)]
```

Toàn bộ request tới mục tiêu đi qua **một đường gửi duy nhất**:

```mermaid
flowchart LR
    P[Pipeline] --> RT[RuntimeBudget<br/>before_http / observe_response]
    RT --> EN[Request engine<br/>AIMD · breaker · canary · SPRT]
    EN --> SC[Scope + pinned transport]
    SC --> T((Target))
```

| Package | Vai trò |
|---|---|
| [`src/sentinel/`](src/sentinel/) | Pipeline từng host, vòng lặp thích ứng, xác thực, LLM brain, knowledge graph, recon, MCP server |
| [`src/discovery/`](src/discovery/) | Grounding, sinh ứng viên, lexicon, xếp hạng, kiểm định, dò tham số, metrics |
| [`src/engine/`](src/engine/) | HTTP engine native và các cơ chế kiểm soát: rate, breaker, canary, scope, authorization |
| [`src/coordinator/`](src/coordinator/) | Hạ tầng dùng chung: runtime budget, validation, telemetry, LLM logging |
| [`src/tools/`](src/tools/) | Recon, fuzzing native, soft-404, xác minh tham số, proxy, wrapper CLI (ffuf, gobuster, katana, httpx, nmap, arjun) |
| [`knowledge/`](knowledge/) | Fingerprint, chữ ký WAF, lexicon, wordlist (dữ liệu, không nằm trong code) |

Thiết kế chi tiết: [`Sentinel_Pentest_Design.md`](Sentinel_Pentest_Design.md), [`Architecture.md`](Architecture.md), [`docs/sentinel.md`](docs/sentinel.md).

---

## Cài đặt

### Yêu cầu

- **CPython 3.12.10**, Windows x64 (môi trường đã kiểm thử)
- Tùy chọn: `ffuf`, `gobuster`, `katana`, `httpx`, `nmap`, `arjun` trong `PATH`. Mỗi wrapper tự chuyển sang code native khi không có binary.
- Tùy chọn: Neo4j nếu dùng knowledge graph dạng Neo4j; Chromium nếu dùng `--browser`.

### Các bước

```powershell
git clone <repo-url> sentinel-pentest
cd sentinel-pentest

python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt   # đã ràng buộc bởi requirements.lock.txt
.\.venv\Scripts\python.exe -m pip check

# Tùy chọn: trình duyệt cho --browser
.\.venv\Scripts\python.exe -m playwright install chromium
```

### Cấu hình

Sao chép [`.env.example`](.env.example) thành `.env` và điền giá trị. Chỉ cần khi bật LLM hoặc Neo4j; chế độ tất định không cần file này.

| Biến | Dùng cho |
|---|---|
| `DEEPSEEK_API_KEY`, `DEEPSEEK_BASE_URL` | Endpoint LLM OpenAI-compatible |
| `OPENAI_API_KEY` | Phương án dự phòng |
| `LLM_MODEL`, `LLM_TEMPERATURE` | Model và nhiệt độ |
| `LLM_RESPONSE_LOG_FILE` | Ghi phản hồi LLM đã làm sạch (JSONL) |
| `FUZZ_PROXY_PROFILES` | Proxy profile thủ công (tạo bằng `scripts/configure_proxy_profiles.py`) |
| `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD`, `NEO4J_KG_NAMESPACE` | Knowledge graph Neo4j |

> [!IMPORTANT]
> Không commit `.env`, `auth.json`, `logs/`, `output_samples/`, `knowledge_store/` hay thông tin proxy. Chúng đã có trong `.gitignore`.

---

## Bắt đầu nhanh

### 1. Thử trên lab loopback

Repo có sẵn một lab mô phỏng website thương mại điện tử thực tế: WAF kiểu Cloudflare, chặn burst, rate limit 429, soft-404, `.git/config` bị lộ, endpoint ẩn chỉ đoán được qua tổ hợp, và ground truth để chấm precision/recall.

```powershell
# Cửa sổ 1: khởi động lab
.\.venv\Scripts\python.exe labs\realistic_lab.py --port 8899

# Cửa sổ 2: quét lab
.\.venv\Scripts\python.exe -B scripts\run_sentinel.py scan `
    --target http://127.0.0.1:8899/ --lab 127.0.0.1:8899 `
    --max-requests 2000 --rate 10 --no-graph `
    --ground-truth labs\ground_truth.txt
```

### 2. Quét một mục tiêu được cấp phép

```powershell
# Kiểm tra guard trước, không gửi HTTP
.\.venv\Scripts\python.exe -B scripts\run_sentinel.py scan --target https://app.example.com/ --check

# Quét thật, tất định, ngân sách nhỏ
.\.venv\Scripts\python.exe -B scripts\run_sentinel.py scan --target https://app.example.com/ `
    --max-requests 1000 --rate 3 --timeout 12 --no-graph

# Bật LLM, có xác thực và HAR từ phiên duyệt thủ công
.\.venv\Scripts\python.exe -B scripts\run_sentinel.py scan --target https://app.example.com/ `
    --llm --auth auth.json --har phien.har
```

### 3. Quy trình nhiều host

```powershell
.\.venv\Scripts\python.exe scripts\run_sentinel.py recon   --domain example.com --probe
.\.venv\Scripts\python.exe scripts\run_sentinel.py approve --session <DIR> --host api.example.com
.\.venv\Scripts\python.exe scripts\run_sentinel.py scan    --session <DIR> --llm   # chạy lại = resume
```

---

## Tham chiếu dòng lệnh

`scripts/run_sentinel.py <lệnh>`:

| Lệnh | Mục đích |
|---|---|
| `recon` | Liệt kê subdomain (`--probe`, `--ct-logs`, `--subfinder`) |
| `approve` | Duyệt hoặc loại host trong phiên |
| `scan` | Quét host đã duyệt, hoặc một URL qua `--target` |
| `logs` | Lọc `debug.jsonl` theo `--level` / `--component` |
| `evaluate` | Chỉ số wordlist; so sánh nhiều phiên hoặc `act` với `shadow` |
| `calibrate` | Grid search tham số trên lab có ground truth |
| `graph` | `sync`, `prior`, `cooccur`, `lessons`, `similar`, `history` |
| `seclists` | Tải hoặc cập nhật SecLists (sparse checkout) |
| `mcp` | MCP server qua stdio |

Các cờ quan trọng của `scan`:

| Cờ | Ý nghĩa | Mặc định |
|---|---|---|
| `--max-requests` | Ngân sách HTTP mỗi host | `2000` |
| `--rate` | Trần request/giây (≤ 50) | `10` |
| `--timeout` | Timeout mỗi request (giây) | `10` |
| `--duration` | Deadline mỗi host (giây) | `1800` |
| `--lab HOST:PORT` | Cho phép host phân giải ra địa chỉ không public | — |
| `--llm`, `--llm-calls` | Bật LLM; trần số lời gọi cả phiên | tắt, `60` |
| `--rollout {act,shadow}` | `shadow`: hỏi LLM nhưng dùng quyết định của code, ghi cả hai | `act` |
| `--agents` | Số agent nhánh song song (0 = tự tính, tối đa 6) | `0` |
| `--auth FILE` | Credential profile (không chứa secret) | — |
| `--login-url`, `--login-field`, `--login-token-path` | Tự dựng profile đăng nhập kiểu Burp macro | — |
| `--har`, `--browser`, `--wayback` | Nguồn grounding bổ sung | tắt |
| `--proxy-file` | Pool proxy CONNECT, chỉ dùng khi bị chặn | — |
| `--canary URL` | Phát hiện mất mạng phía tool (cần ≥ 3 URL) | tắt |
| `--graph PATH\|neo4j`, `--no-graph` | Nơi lưu knowledge graph | `knowledge_store/sentinel_graph.json` |
| `--check` | Chỉ kiểm guard, không gửi HTTP | — |

Xem đầy đủ: `scripts\run_sentinel.py scan --help`.

### LLM tinh chỉnh chỉ số trong lúc chạy

Khi chạy với `--llm`, các giá trị `--rate`, `--timeout`, `--inflight` và `--agents` trở thành **mức tối đa**. Planner có thể chọn giá trị thấp hơn hoặc bằng, tùy tình hình hiện tại: độ trễ, số request lỗi, cooldown, breaker, tỉ lệ hit của từng nhánh. Batch của mỗi lượt do agent nhánh chọn qua `fuzz.endpoints`.

| Chỉ số | Miền planner được chọn | Trần thực tế |
|---|---|---|
| `rate` | 0.1–50 rps | `--rate` và mức rate được cấp phép |
| `timeout` | 0.5–120 giây | `--timeout` (sàn 1 giây) |
| `inflight` | 1–16 | `--inflight` nếu đặt, nếu không thì 16 |
| `agents` | 1–6 | `--agents` nếu đặt, nếu không thì 6 |

- Hạ `rate` có hiệu lực ngay. Nâng `rate` chỉ kéo tốc độ lên ngay nếu target chưa báo quá tải kể từ lần chỉnh trước; nếu đã từng quá tải, AIMD tự leo dần.
- Mỗi lần chỉnh được ghi vào journal (`tuning`: giá trị LLM yêu cầu, giá trị áp dụng, trần) và vào `report.json` (`tuning`). Resume sẽ áp lại các giá trị này.
- `--rollout shadow` vẫn hỏi LLM nhưng không áp dụng. Khi tắt LLM, công cụ chạy như cũ, hoàn toàn tất định.

### LLM xử lý sự cố ngay khi bị chặn

Khi target phản kháng (WAF chặn hoặc challenge, tarpit, 429 kèm cooldown, breaker mở, đổi route proxy), planner được hỏi **ngay**, ở bất kỳ pha nào: grounding, auth, baseline, tham số hay vòng fuzz. Mọi luồng gửi request dừng ở một "cổng" cho tới khi planner quyết xong. Planner dùng tool `incident.respond` để:

- chỉnh `rate`, `inflight`, `agents`, `timeout` (vẫn kẹp dưới trần người điều hành);
- `pause`: ngưng gửi tối đa 300 giây và không quá 1/4 thời gian còn lại của phiên;
- `close`: đóng các nhánh có request gây ra việc bị chặn.

Planner nhận được: danh sách sự kiện (loại, status, path, pha), trạng thái engine, trần người điều hành, thời gian và ngân sách còn lại, phân bố status gần đây của từng nhánh. Mặc định mỗi host xử lý tối đa 8 sự cố (`Params.max_incidents`). Nếu không có LLM, LLM lỗi hoặc chạy chế độ `shadow`, engine tự lùi như cũ (AIMD, cooldown, breaker). Journal ghi các bản ghi `decision` (type `incident`), `tuning` và `pause`.

---

## Xác thực

File `--auth` **không chứa secret**. Mỗi profile chỉ trỏ tới biến môi trường hoặc file HAR. Giá trị chỉ nằm trong bộ nhớ của transport đúng origin; LLM, journal, log và graph chỉ thấy tên profile.

```json
{
  "profiles": {
    "user":  { "type": "bearer", "env": "TOKEN_USER" },
    "admin": { "type": "cookie", "env": "COOKIE_ADMIN" },
    "basic": { "type": "basic",  "user_env": "U", "password_env": "P" },
    "key":   { "type": "header", "name": "X-Api-Key", "env": "KEY" },
    "me":    { "type": "har",    "file": "login.har" }
  },
  "hosts": { "api.example.com": ["user", "admin"] }
}
```

Các kiểu hỗ trợ: `bearer`, `cookie`, `basic`, `header`, `oauth2`, `login`, `har`. Khi có nhiều profile, pha `_differential` so sánh quyền truy cập giữa các credential.

Đăng nhập tự động không cần file:

```powershell
$env:APP_USER = "..."; $env:APP_PASS = "..."
.\.venv\Scripts\python.exe scripts\run_sentinel.py scan --target https://api.example.com/ `
    --login-url https://api.example.com/v1/accounts/login `
    --login-field email=APP_USER --login-field password=APP_PASS `
    --login-token-path data.accessToken
```

---

## Kết quả đầu ra

Mỗi phiên tạo một thư mục:

| File | Nội dung |
|---|---|
| `summary.json` | Trạng thái từng host |
| `debug.jsonl` | Toàn bộ sự kiện: http, engine, verifier, grounding, decision, llm, critic, waf, auth, params, graph… |
| `hosts/<host_port>/report.json`, `report.md` | Endpoint đã xác minh, tham số, `auth_differential`, `lessons`, `proxy_switches` |
| `hosts/<host_port>/journal.jsonl` | Chuỗi hash quyết định và kết quả, dùng để resume |
| `hosts/<host_port>/checkpoints/` | Trạng thái sau grounding, baseline, từng lượt, từng credential |

```powershell
.\.venv\Scripts\python.exe scripts\run_sentinel.py logs --session <DIR> --component decision   # ai quyết gì, vì sao
.\.venv\Scripts\python.exe scripts\run_sentinel.py logs --session <DIR> --level error --full    # lỗi kèm traceback
.\.venv\Scripts\python.exe scripts\run_sentinel.py evaluate --session <DIR1> --session <DIR2>   # so sánh phiên
```

---

## Kiểm thử

Toàn bộ test dùng `unittest` của thư viện chuẩn, **chạy offline**. Test HTTP tự dựng `ThreadingHTTPServer` trên `127.0.0.1` cổng 0; LLM và agent được giả lập.

```powershell
$env:PYTHON_DOTENV_DISABLED = "1"; $env:PYTHONIOENCODING = "utf-8"
$env:LANGSMITH_TRACING = "false"; $env:LANGCHAIN_TRACING_V2 = "false"

# Toàn bộ
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -v

# Nhóm engine V2
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p "test_sentinel*.py" -v
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p "test_discovery_v2*.py" -v
```

Các test kiểm tra cả ngân sách, quota, từ chối ngoài scope, lý do dừng và đường chạy tất định, không chỉ happy path. Test tích hợp localhost có hậu tố `*_http.py`.

---

## Cấu trúc thư mục

```text
.
├── scripts/              # run_sentinel.py (CLI chính), run_discovery_v2.py, run_engine_probe.py, run_mcp_server.py…
├── src/
│   ├── sentinel/         # pipeline từng host, vòng lặp thích ứng, auth, brain (LLM), graph, recon, MCP
│   ├── discovery/        # grounding, candidates, ranking, lexicon, verifier, params, metrics
│   ├── engine/           # request engine, AIMD, breaker, canary, SPRT, scope, pinned transport
│   ├── coordinator/      # runtime budget, validation, telemetry, LLM logging (hạ tầng dùng chung)
│   ├── tools/            # recon, fuzzing native, soft-404, proxy, wrapper CLI
│   └── agents/           # agent cũ, còn được wrapper CLI dùng
├── knowledge/            # fingerprint, chữ ký WAF, lexicon, wordlist
├── labs/                 # realistic_lab.py + ground_truth.txt
├── tests/                # unittest offline, lab loopback
└── docs/                 # tài liệu thiết kế, benchmark, tiến độ
```

---

## Bảo mật và an toàn

Công cụ được thiết kế **fail-closed**:

- **Scope:** `--target` chỉ duyệt đúng host được nhập. Host phân giải ra địa chỉ nội bộ bị chặn, trừ khi khai báo rõ `--lab HOST:PORT`. DNS được pin để tránh DNS rebinding.
- **Ngân sách:** mọi request tới mục tiêu đều qua `before_http()` / `observe_response()`, với ngân sách toàn cục, trần rate và deadline. Request đã `reserved` không bao giờ được gửi lại khi resume.
- **Tôn trọng mục tiêu:** điều tốc bằng AIMD, tự dừng khi gặp 401/403/407/429 hoặc `Retry-After`, phát hiện WAF, challenge và tarpit.
- **Secret:** không bao giờ nằm trong config, state, artifact hay log. Log LLM chỉ ghi sau khi qua `sanitize_for_log`.
- **Bên thứ ba:** `--wayback` và `--ct-logs` gửi tên miền ra ngoài, nên mặc định tắt.

---

## Tài liệu liên quan

| Tài liệu | Nội dung |
|---|---|
| [`Sentinel_Pentest_Design.md`](Sentinel_Pentest_Design.md) | Thiết kế tổng thể |
| [`SENTINEL_PENTEST_CHI_TIET_LUONG_HOAT_DONG.md`](SENTINEL_PENTEST_CHI_TIET_LUONG_HOAT_DONG.md) | Luồng hoạt động chi tiết |
| [`docs/sentinel.md`](docs/sentinel.md) | Hướng dẫn vận hành Sentinel |
| [`docs/pipeline_v2_discovery.md`](docs/pipeline_v2_discovery.md) | Pipeline discovery V2 |
| [`docs/benchmark_ffuf_vs_sentinel.md`](docs/benchmark_ffuf_vs_sentinel.md) | Benchmark so với ffuf |
| [`docs/soft404_verification.md`](docs/soft404_verification.md) | Kiểm định soft-404 |
| [`docs/parameter_verification.md`](docs/parameter_verification.md) | Kiểm định tham số |
| [`docs/proxy_http_authorized_testing.md`](docs/proxy_http_authorized_testing.md) | Proxy cho kiểm thử được cấp phép |
| [`knowledge/README.md`](knowledge/README.md) | Cấu trúc kho tri thức |

---

<div align="center">
<sub>Tiểu luận chuyên ngành · Chỉ dùng cho mục đích kiểm thử được cấp phép và nghiên cứu</sub>
</div>
