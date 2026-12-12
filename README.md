<div align="center">

# Sentinel Pentest

**Công cụ khám phá endpoint và tham số web thích ứng, có kiểm định, dành cho kiểm thử xâm nhập được cấp phép**

![Python](https://img.shields.io/badge/python-3.12.10-3776AB?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Windows%20x64-0078D6?logo=windows&logoColor=white)
![LLM](https://img.shields.io/badge/LLM-t%C3%B9y%20ch%E1%BB%8Dn-8A2BE2)
![Mode](https://img.shields.io/badge/m%E1%BA%B7c%20%C4%91%E1%BB%8Bnh-t%E1%BA%A5t%20%C4%91%E1%BB%8Bnh-555555)

[Giới thiệu](#giới-thiệu) ·
[Kết quả](#kết-quả-đối-chứng) ·
[Cài đặt](#cài-đặt) ·
[Bắt đầu nhanh](#bắt-đầu-nhanh) ·
[CLI](#tham-chiếu-dòng-lệnh) ·
[Kiến trúc](#kiến-trúc)

</div>

> [!WARNING]
> Chỉ dùng công cụ trên hệ thống bạn **sở hữu hoặc được cấp phép bằng văn bản** để kiểm thử. Quét, fuzz hay dò tham số trên mục tiêu không được phép có thể vi phạm pháp luật. Mọi lần chạy tự động trong repo chỉ nhắm tới lab loopback (`127.0.0.1` / `[::1]`).

---

## Mục lục

- [Giới thiệu](#giới-thiệu)
- [Kết quả đối chứng](#kết-quả-đối-chứng)
- [Tính năng chính](#tính-năng-chính)
- [Kiến trúc](#kiến-trúc)
- [Cài đặt](#cài-đặt)
- [Bắt đầu nhanh](#bắt-đầu-nhanh)
- [Tham chiếu dòng lệnh](#tham-chiếu-dòng-lệnh)
- [Xác thực](#xác-thực)
- [Học chéo lần chạy (lessons)](#học-chéo-lần-chạy-lessons)
- [Kết quả đầu ra](#kết-quả-đầu-ra)
- [Cấu trúc thư mục](#cấu-trúc-thư-mục)
- [Bảo mật và an toàn](#bảo-mật-và-an-toàn)
- [Hạn chế đã biết](#hạn-chế-đã-biết)

---

## Giới thiệu

Các công cụ dò thư mục truyền thống như ffuf, gobuster hay dirb fuzz một vị trí bằng một wordlist cố định. Chúng mạnh ở các tên phổ biến (`admin`, `.git`, `swagger.json`) nhưng gần như không tìm được **endpoint nghiệp vụ mang tên riêng, nhiều tầng** của API hiện đại, ví dụ `/v1/payment-service/cab-plus/status`.

**Sentinel** tiếp cận theo hướng khác:

1. **Bám vào mục tiêu (grounding):** crawl HTML, trích path và bảng route từ JS bundle, đọc `robots.txt`/`sitemap.xml`, file HAR, nhận diện công nghệ.
2. **Sinh và xếp hạng ứng viên:** ráp `chain × resource × action`, biến đổi kiểu đặt tên, thay thế anh em, bổ sung wordlist theo framework phát hiện được. Mỗi ứng viên được chấm điểm theo bằng chứng.
3. **Fuzz thích ứng trong ngân sách HTTP chặt:** vòng lặp multi-armed bandit theo nhánh prefix, có critic tất định hiệu chỉnh hoặc đóng nhánh vô ích.
4. **Kiểm định đa tín hiệu:** chỉ xác nhận một path bằng so sánh vi sai nhiều tín hiệu (không bao giờ chỉ dựa trên status hay size), lọc soft-404, phân biệt `verified` với `auth_required`.
5. **Dò tham số và báo cáo:** dò tham số trên endpoint đã xác minh, rồi ghi báo cáo JSON và Markdown.

Engine chạy **hoàn toàn tất định khi tắt LLM**. LLM (OpenAI-compatible, mặc định DeepSeek) chỉ là cố vấn tùy chọn cho việc lập kế hoạch, xếp hạng, đề xuất nhánh và xử lý sự cố.

> [!NOTE]
> Phạm vi của công cụ là **discovery**: tìm path, tham số và file bị lộ. Công cụ không khai thác lỗ hổng và không săn IDOR.

---

## Kết quả đối chứng

### Lab Docker cục bộ (VAmPI, OWASP Juice Shop, crAPI)

Đo ngày 10–11/12/2026. Mỗi lab chạy trong container Docker trên `127.0.0.1`, mỗi lần chỉ bật một lab.

| | Sentinel | ffuf 2.1.0 |
|---|---|---|
| Ngân sách | `--max-requests 20000`, tự dừng khi mọi nhánh đóng | ≥ 20 000 request theo plan từng lab |
| Tốc độ | `--rate 50` | `-rate 50 -t 20` |
| Xác thực | Login profile, token tự lấy | `Authorization: Bearer` lấy tay trước khi chạy |
| Wordlist | Lexicon nội bộ + SecLists + grounding từ JS và crawl | SecLists chọn **thủ công theo context** từng lab |
| Khác | `--llm --agents 6`, knowledge graph bật | `-ac -fc 404`, đệ quy ≤ 8 thư mục |

Ground truth lấy từ mã nguồn và OpenAPI spec của từng lab, cộng các path cả hai tool tìm được và đã kiểm chứng tay. Một path được tính khi khớp template của ground truth.

| Lab | Tool | Ground truth tìm được | Request | GT / 1000 request |
|---|---|---|---|---|
| VAmPI | **Sentinel** | **12 / 16** | 3 568 | **3,36** |
| VAmPI | ffuf | 7 / 16 | 33 939 | 0,21 |
| Juice Shop | **Sentinel** | **31 / 121** | 8 808 | **3,52** |
| Juice Shop | ffuf | 17 / 121 | 56 126 | 0,30 |
| crAPI | **Sentinel** | **19 / 45** | 13 483 | **1,41** |
| crAPI | ffuf | 1 / 45 | 35 721 | 0,03 |

Sentinel cũng tìm được hai phát hiện giá trị cao nằm ngoài spec: Werkzeug debug console `/console` (VAmPI) và `/.env` lộ credential DB (crAPI).

### API gateway thật, được chủ sở hữu cấp phép

So với ffuf v2.3.0 kèm SecLists:

| | ffuf + SecLists | Sentinel |
|---|---|---|
| Endpoint nghiệp vụ tìm được | 0 / 17 | **17 / 17** |
| Tài nguyên tài liệu (`swagger*`) | Có | Có |
| False positive | — | **0** |
| Số request | ~17 600 (tổng 8 lượt wordlist) | **196** |

Endpoint nghiệp vụ ở đây là các path nhiều tầng mang tên riêng như `/v1/payment-service/cab-plus/status`, loại mà wordlist chung không đoán được.

---

## Tính năng chính

| Nhóm | Mô tả |
|---|---|
| **Grounding** | Crawl BFS có giới hạn ngân sách, trích path/route từ JS (kể cả re-root literal API), `robots.txt`, `sitemap.xml`, `security.txt`, GraphQL, HAR. Tùy chọn: trình duyệt Chromium (Playwright) và nguồn URL thụ động (Wayback, URLScan, OTX, CommonCrawl). Gộp template theo Good-Turing để không crawl lặp. |
| **Nhận diện công nghệ** | Fingerprint qua header, cookie, DOM theo [`knowledge/tech_fingerprints.json`](knowledge/tech_fingerprints.json); nhận diện WAF theo [`knowledge/waf_signatures.json`](knowledge/waf_signatures.json). |
| **Sinh ứng viên** | Nguồn theo thứ tự ưu tiên `grounding > feedback > llm_axis > combiner > tech_list > seclists`. Wordlist chung leo bậc khi các nguồn khác cạn: bộ có sẵn → SecLists `common` → `raft-small`. |
| **Xếp hạng** | `S(c) = sigmoid(w0 + w1·P_llm + w2·E + w3·K + w4·F)`, trong đó E là tầng bằng chứng, K là posterior Beta(1,9) của tỉ lệ hit, F là tần suất token. Khai thác top `1−ρ`, khám phá `ρ = 0.2` bằng Thompson sampling theo nhóm tài nguyên. |
| **Điều phối thích ứng** | Bandit theo nhánh prefix. Critic tất định phát hiện phản hồi đồng nhất hoặc lặp, với ngưỡng co giãn theo ngân sách còn lại. Tự mở nhánh từ phản hồi và hồi sinh nhánh khi còn budget. Khi bật LLM: tối đa 6 agent chạy song song. |
| **Kiểm định** | Vi sai đa tín hiệu, lọc soft-404, xác minh có nhận biết xác thực (`verified` / `auth_required`), vi sai quyền truy cập giữa các credential. |
| **Dò tham số** | Thăm dò tham số trên endpoint đã crawl hoặc đã xác minh, với ngân sách riêng. |
| **LLM tinh chỉnh và xử lý sự cố** | Planner dùng `run.tune` chọn `rate`, `inflight`, `agents`, `timeout`, và dùng `incident.respond` khi bị WAF, 429 hoặc tarpit chặn. Code luôn kẹp giá trị dưới trần người điều hành. |
| **Kiểm soát HTTP** | Ngân sách toàn cục, trần rate, AIMD, circuit breaker phân biệt lỗi ứng dụng với quá tải, SPRT, canary phát hiện mất mạng, kiểm tra scope, DNS pinning, chính sách dừng theo từng host. |
| **Học chéo lần chạy** | Đúc kết lesson tất định, kiểm chứng qua nhiều run rồi mới lưu, và dùng để lệch phần chia budget ban đầu. Lưu vào file JSON hoặc Neo4j. |
| **Truy vết** | `debug.jsonl` theo component, journal dạng chuỗi hash cho phép resume, checkpoint sau từng pha. |
| **MCP server** | Cung cấp kết quả phiên qua Model Context Protocol (stdio), chỉ gồm tool đọc. |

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
    F -->|critic · bandit · hồi sinh| F
    F --> G[_differential<br/>vi sai credential]
    G --> H[_lessons<br/>đúc kết · kiểm chứng]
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
| [`src/sentinel/`](src/sentinel/) | Pipeline từng host, vòng lặp thích ứng, critic, xác thực, LLM brain, knowledge graph, recon, MCP server |
| [`src/discovery/`](src/discovery/) | Grounding, sinh ứng viên, lexicon, xếp hạng, kiểm định, dò tham số, phản tỉnh (`reflect.py`), metrics |
| [`src/engine/`](src/engine/) | HTTP engine native và các cơ chế kiểm soát: rate, breaker, canary, scope, authorization |
| [`src/coordinator/`](src/coordinator/) | Hạ tầng dùng chung: runtime budget, validation, telemetry, LLM logging |
| [`src/tools/`](src/tools/) | Recon, fuzzing native, soft-404, xác minh tham số, proxy, wrapper CLI (ffuf, gobuster, katana, httpx, nmap, arjun) |
| [`knowledge/`](knowledge/) | Fingerprint, chữ ký WAF, lexicon, wordlist (dữ liệu, không nằm trong code) |

---

## Cài đặt

### Yêu cầu

- **CPython 3.12.10**, Windows x64 (môi trường đã kiểm thử).
- Tùy chọn: `ffuf`, `gobuster`, `katana`, `httpx`, `nmap`, `arjun` trong `PATH`. Khi thiếu binary, mỗi wrapper tự chuyển sang code native.
- Tùy chọn: Neo4j nếu lưu knowledge graph bằng Neo4j; Chromium nếu dùng `--browser`.

### Các bước

```powershell
git clone https://github.com/Vie4567/FuzzingTool.git sentinel-pentest
cd sentinel-pentest

python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt   # đã ràng buộc bởi requirements.lock.txt
.\.venv\Scripts\python.exe -m pip check

# Tùy chọn: trình duyệt cho --browser
.\.venv\Scripts\python.exe -m playwright install chromium

# Tùy chọn: SecLists cục bộ cho các bậc wordlist chung
.\.venv\Scripts\python.exe scripts\run_sentinel.py seclists
```

### Cấu hình

Sao chép [`.env.example`](.env.example) thành `.env` và điền giá trị. File này chỉ cần khi bật LLM hoặc Neo4j; chế độ tất định không dùng tới nó.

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

Cách an toàn nhất để thử là quét một ứng dụng cố ý có lỗ hổng chạy trên máy của bạn, ví dụ VAmPI:

```powershell
# Cửa sổ 1: khởi động lab
docker run --rm -p 127.0.0.1:5000:5000 erev0s/vampi

# Cửa sổ 2: quét lab
.\.venv\Scripts\python.exe -B scripts\run_sentinel.py scan `
    --target http://127.0.0.1:5000/ --lab 127.0.0.1:5000 `
    --max-requests 2000 --rate 10 --no-graph
```

Nếu có file ground truth (mỗi dòng một path thật), thêm `--ground-truth <file>` để chấm precision/recall.

### 2. Quét một mục tiêu được cấp phép

```powershell
# Kiểm tra guard trước, không gửi HTTP
.\.venv\Scripts\python.exe -B scripts\run_sentinel.py scan --target https://app.example.com/ --check

# Quét thật, tất định, ngân sách nhỏ
.\.venv\Scripts\python.exe -B scripts\run_sentinel.py scan --target https://app.example.com/ `
    --max-requests 1000 --rate 3 --timeout 12 --no-graph

# Bật LLM, có xác thực và HAR từ phiên duyệt thủ công
.\.venv\Scripts\python.exe -B scripts\run_sentinel.py scan --target https://app.example.com/ `
    --llm --auth auth.json --har session.har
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
| `recon` | Liệt kê subdomain (`--probe`, `--ct-logs`, `--subfinder`, `--amass`) |
| `approve` | Duyệt hoặc loại host trong phiên |
| `scan` | Quét host đã duyệt, hoặc một URL qua `--target` |
| `logs` | Lọc `debug.jsonl` theo `--level`, `--component`, `--event`, `--host`, `--grep` |
| `evaluate` | Chỉ số wordlist; so sánh nhiều phiên hoặc `act` với `shadow` |
| `calibrate` | Grid search tham số trên lab có ground truth |
| `graph` | `sync`, `prior`, `cooccur`, `lessons`, `similar`, `history` |
| `seclists` | Tải hoặc cập nhật SecLists (sparse checkout) |
| `mcp` | MCP server qua stdio |

### Các cờ quan trọng của `scan`

**Giới hạn**

| Cờ | Ý nghĩa | Mặc định |
|---|---|---|
| `--max-requests` | Ngân sách HTTP mỗi host | `2000` |
| `--rate` | Trần request/giây (≤ 50) | `10` |
| `--timeout` | Timeout mỗi request (giây) | `10` |
| `--duration` | Deadline mỗi host (giây) | `1800` |
| `--max-turns` | Trần số lượt fuzz (0 = tự tính theo budget) | `0` |
| `--inflight` | Số fetch gối nhau trong một lượt nhánh (0 = tự tính theo RTT, tối đa 16) | `0` |
| `--lab HOST:PORT` | Cho phép host phân giải ra địa chỉ không public | — |
| `--check` | Chỉ kiểm guard, không gửi HTTP | — |

**LLM**

| Cờ | Ý nghĩa | Mặc định |
|---|---|---|
| `--llm`, `--llm-calls` | Bật LLM; trần số lời gọi cả phiên | tắt, `60` |
| `--rollout {act,shadow}` | `shadow`: hỏi LLM nhưng dùng quyết định của code, ghi cả hai | `act` |
| `--agents` | Số agent nhánh song song (0 = tự tính, tối đa 6) | `0` |

**Nguồn dữ liệu và xác thực**

| Cờ | Ý nghĩa | Mặc định |
|---|---|---|
| `--har`, `--browser` | Grounding từ HAR, hoặc chạy JS bằng Chromium (mọi request vẫn qua engine) | tắt |
| `--wayback`, `--passive` | Nguồn URL bên thứ ba (gửi tên host ra ngoài) | tắt |
| `--seclists-dir` | Thư mục SecLists cho các bậc wordlist chung | `knowledge_store/SecLists` nếu có |
| `--auth FILE` | Credential profile (không chứa secret) | — |
| `--login-url`, `--login-field`, `--login-token-path` | Tự dựng profile đăng nhập kiểu Burp macro | — |
| `--param-endpoints`, `--param-requests` | Số endpoint dò tham số (0 = tất cả) và ngân sách riêng | `10`, `200` |

**Mạng, lưu trữ và đầu ra**

| Cờ | Ý nghĩa | Mặc định |
|---|---|---|
| `--proxy-file`, `--max-proxy-switches` | Pool proxy CONNECT, chỉ dùng khi bị chặn | —, `3` |
| `--canary URL` | Phát hiện mất mạng phía tool (cần ≥ 3 URL) | tắt |
| `--ca-file` | CA bundle riêng | — |
| `--graph PATH\|neo4j`, `--no-graph` | Nơi lưu knowledge graph | `knowledge_store/sentinel_graph.json` |
| `--output-base`, `--log-level` | Thư mục phiên và mức log | — , `info` |
| `--ground-truth` | Chỉ dùng cho lab: file path thật để chấm điểm | — |

Xem đầy đủ: `scripts\run_sentinel.py scan --help`.

> [!CAUTION]
> `--value-fuzz` fuzz **giá trị** vào slot id trong path. Cờ này xâm nhập hơn, nằm ngoài phạm vi discovery chính, nên mặc định tắt và chỉ dùng khi phạm vi cấp phép cho phép rõ ràng.

### LLM tinh chỉnh chỉ số trong lúc chạy

Khi chạy với `--llm`, các giá trị `--rate`, `--timeout`, `--inflight` và `--agents` trở thành **mức tối đa**. Planner có thể chọn giá trị thấp hơn hoặc bằng, dựa trên độ trễ, số request lỗi, cooldown, breaker và tỉ lệ hit của từng nhánh.

| Chỉ số | Miền planner được chọn | Trần thực tế |
|---|---|---|
| `rate` | 0.1–50 rps | `--rate` và mức rate được cấp phép |
| `timeout` | 0.5–120 giây | `--timeout` (sàn 1 giây) |
| `inflight` | 1–16 | `--inflight` nếu đặt, nếu không thì 16 |
| `agents` | 1–6 | `--agents` nếu đặt, nếu không thì 6 |

- Hạ `rate` có hiệu lực ngay. Nâng `rate` chỉ có hiệu lực ngay nếu target chưa báo quá tải kể từ lần chỉnh trước; nếu đã từng quá tải, AIMD tự leo dần.
- Mỗi lần chỉnh được ghi vào journal (`tuning`) và `report.json`. Resume sẽ áp lại các giá trị này.
- `--rollout shadow` vẫn hỏi LLM nhưng không áp dụng.

### LLM xử lý sự cố ngay khi bị chặn

Khi target phản kháng (WAF chặn hoặc challenge, tarpit, 429 kèm cooldown, breaker mở, đổi route proxy), planner được hỏi **ngay**, ở bất kỳ pha nào. Mọi luồng gửi request dừng ở một "cổng" cho tới khi planner quyết xong. Planner dùng tool `incident.respond` để:

- chỉnh `rate`, `inflight`, `agents`, `timeout` (vẫn kẹp dưới trần người điều hành);
- `pause`: ngưng gửi tối đa 300 giây, không quá 1/4 thời gian còn lại của phiên;
- `close`: đóng các nhánh có request gây ra việc bị chặn.

Kèm theo mỗi sự cố là phần `evidence` tất định của engine (outcome gần đây, latency 5xx, sức khỏe sentinel và chẩn đoán `no_5xx | app_errors | host_strain | unclear`), để planner không hạ rate khi lỗi chỉ là trang 500 nhanh, đồng dạng của ứng dụng. Breaker mở do lỗi ứng dụng mà sentinel đã chứng minh host vẫn khỏe sẽ bị rút khỏi hàng đợi sự cố. Mặc định mỗi host xử lý tối đa 8 sự cố. Không có LLM thì engine tự lùi bằng AIMD, cooldown và breaker.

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

Các tùy chọn bổ sung: `--login-format {json,form}` và `--login-refresh-token-path`.

---

## Học chéo lần chạy (lessons)

Sau mỗi host, `reflect.distill` đúc kết lesson **tất định** từ chính lần chạy đó:

| Lesson | Điều kiện |
|---|---|
| `failure / prefix_zero_hits` | Nhánh khác `/`, ≥ 30 candidate, 0 hit |
| `success / prefix_productive` | Nhánh khác `/`, ≥ 30 candidate, ≥ 3 hit |
| `success / fragment_hit_rate` | Fragment ≥ 3 hit và ≥ 5 lần thử |

- **Cổng kiểm chứng:** lesson prefix chỉ được lưu khi ≥ 2 lần chạy lành mạnh của **đúng host:port** đồng thuận. Lần chạy bị chặn (429, 403, WAF, mất host) không được dùng để học, vì 0 hit lúc đó là do bị chặn chứ không phải nhánh chết.
- **Steer budget:** trong `_plan`, prefix được đồng thuận 0 hit nhận trọng số 0.5, prefix hiệu quả nhận 1.5. Steer chỉ lệch **phần chia ban đầu**, không loại nhánh và không chạm phần thăm dò Thompson. Một lần chạy mới trái chiều là đủ gỡ steer.
- Muốn tích lũy giữa các lần chạy thì bỏ `--no-graph`.

---

## Kết quả đầu ra

Mỗi phiên tạo một thư mục:

| File | Nội dung |
|---|---|
| `summary.json` | Trạng thái từng host |
| `debug.jsonl` | Toàn bộ sự kiện: http, engine, verifier, grounding, decision, llm, critic, waf, auth, params, graph… |
| `hosts/<host_port>/report.json`, `report.md` | Endpoint đã xác minh, tham số, `auth_differential`, `lessons`, `tuning`, `proxy_switches` |
| `hosts/<host_port>/journal.jsonl` | Chuỗi hash quyết định và kết quả, dùng để resume |
| `hosts/<host_port>/checkpoints/` | Trạng thái sau grounding, baseline, từng lượt, từng credential |

```powershell
.\.venv\Scripts\python.exe scripts\run_sentinel.py logs --session <DIR> --component decision   # ai quyết gì, vì sao
.\.venv\Scripts\python.exe scripts\run_sentinel.py logs --session <DIR> --level error --full    # lỗi kèm traceback
.\.venv\Scripts\python.exe scripts\run_sentinel.py evaluate --session <DIR1> --session <DIR2>   # so sánh phiên
```

---

## Cấu trúc thư mục

```text
.
├── scripts/              # run_sentinel.py (CLI chính), run_discovery_v2.py, run_engine_probe.py, run_mcp_server.py…
├── src/
│   ├── sentinel/         # pipeline từng host, vòng lặp thích ứng, critic, auth, brain (LLM), graph, recon, MCP
│   ├── discovery/        # grounding, candidates, ranking, lexicon, verifier, params, reflect, metrics
│   ├── engine/           # request engine, AIMD, breaker, canary, SPRT, scope, pinned transport
│   ├── coordinator/      # runtime budget, validation, telemetry, LLM logging (hạ tầng dùng chung)
│   ├── tools/            # recon, fuzzing native, soft-404, proxy, wrapper CLI
│   └── agents/           # agent cũ, còn được wrapper CLI dùng
└── knowledge/            # fingerprint, chữ ký WAF, lexicon, wordlist
```

Tài liệu thiết kế nội bộ, bộ test, các lab benchmark, danh sách proxy và cấu hình Claude Code chỉ lưu local, không có trong repository.

---

## Bảo mật và an toàn

Công cụ được thiết kế **fail-closed**:

- **Scope:** `--target` chỉ duyệt đúng host được nhập. Host phân giải ra địa chỉ nội bộ bị chặn, trừ khi khai báo rõ `--lab HOST:PORT`. DNS được pin để tránh DNS rebinding.
- **Ngân sách:** mọi request tới mục tiêu đều qua `before_http()` / `observe_response()`, với ngân sách toàn cục, trần rate và deadline. Request đã `reserved` không bao giờ được gửi lại khi resume.
- **Chính sách dừng theo host:**

  | Tín hiệu | Phản ứng |
  |---|---|
  | 401 / 403 trên candidate | Ghi nhận là kết quả discovery (`access_denied`), fuzz tiếp |
  | 429, hoặc 503 kèm `Retry-After` | Cooldown theo `Retry-After` (mặc định 60 s), AIMD giảm một nửa |
  | `Retry-After` > 600 s, 3 lần cooldown liên tiếp, hoặc SPRT kết luận bị chặn | Host chuyển `stopped_blocked` |
  | 407 | Dừng **toàn run** (lỗi cấu hình proxy) |
  | Hết budget hoặc deadline | Dừng |

- **Tôn trọng mục tiêu:** điều tốc bằng AIMD, phát hiện WAF, challenge và tarpit; không gửi lại request bị 429.
- **Secret:** không bao giờ nằm trong config, state, artifact hay log. Log LLM chỉ được ghi sau khi qua `sanitize_for_log`.
- **Bên thứ ba:** `--wayback`, `--passive` và `--ct-logs` gửi tên miền ra ngoài, nên mặc định tắt.

---

## Hạn chế đã biết

- **Route chỉ nhận POST** (ví dụ `/users/v1/login` của VAmPI) trả 404 với GET, nên chưa phân biệt được bằng discovery dạng GET.
- **Auth chưa mở khóa thêm endpoint** trên crAPI: đăng nhập thành công nhưng nhiều route cần auth dưới `/identity/api/v2/user` và `/community/api/v2` vẫn bị bỏ sót. Đây là nút thắt chính của recall trên lab này.
- **Lessons chỉ giúp rõ khi budget chật.** Khi budget dư, bandit và critic trong một lần chạy đã tự bớt nhánh chết, nên steer chéo-run ít tác dụng.
- **Kết quả có LLM dao động** giữa các lần chạy (ví dụ Juice Shop 29–31/121). Muốn tái lập chính xác thì chạy chế độ tất định.

---

<div align="center">
<sub>Tiểu luận chuyên ngành · Chỉ dùng cho mục đích kiểm thử được cấp phép và nghiên cứu</sub>
</div>
