# Benchmark: Sentinel vs ffuf thủ công trên 3 lab local (VAmPI, Juice Shop, crAPI)

Ngày đo: 10–11/12/2026. Tất cả target là container Docker trên `127.0.0.1`; mỗi lần chỉ
bật container của lab đang đo.

## 1. Cấu hình

| | Sentinel | ffuf 2.1.0 (thủ công có context) |
|---|---|---|
| Budget | `--max-requests 20000` (tool tự dừng khi mọi nhánh đóng) | ≥ 20k request theo plan từng lab |
| Tốc độ | `--rate 50` | `-rate 50 -t 20` |
| Auth | login profile (`labs/bench/auth_<lab>.json`), token tự lấy | `Authorization: Bearer <token>` lấy tay trước khi chạy |
| Wordlist | lexicon nội bộ + SecLists (`--seclists-dir`) + JS/crawl grounding | SecLists chọn theo context (xem `labs/bench/ffuf_plan_<lab>.json`) |
| Khác | `--llm --llm-calls 120 --agents 6 --max-turns 200 --param-endpoints 0`, graph bật | `-ac` (auto-calibrate), `-fc 404`, đệ quy ≤ 8 thư mục tìm được |

Context dùng để chọn wordlist cho ffuf:
- **VAmPI**: Flask/connexion, JSON, path có version `/<resource>/v1` → `common`+`api-endpoints`+`objects` ở `/`, `objects` ở `/FUZZ/v1`, đệ quy bằng `common`+`actions`.
- **Juice Shop**: Express + Angular SPA (soft-404 = `index.html` 200), `/rest/` và `/api/<Model>s` → `objects` viết hoa + số nhiều ở `/api/`, `common`+`actions` ở `/rest/`.
- **crAPI**: gateway + React; 3 service `/identity/api/`, `/workshop/api/`, `/community/api/v2/` → `common`+`actions` dưới từng service.

Ground truth (`labs/bench/gt_<lab>.txt`) lấy từ mã nguồn: OpenAPI spec của VAmPI và crAPI,
route trong `server.ts` + `autoModels` của Juice Shop, cộng các path cả hai tool tìm được
và đã **kiểm chứng tay** (ghi chú trong file). Chấm bằng `labs/bench/compare.py`: một path
tìm được khớp template GT (`{x}` = một segment).

## 2. Kết quả

| Lab | Tool | GT tìm được | Request | GT / 1000 req | Hit ngoài GT | Ghi chú |
|---|---|---|---|---|---|---|
| VAmPI | **Sentinel** | **12 / 16** | 3 568 | **3.36** | 0 | `all_branches_closed`, 51 lời gọi LLM |
| VAmPI | ffuf | 7 / 16 | 33 939 | 0.21 | 1 | |
| Juice Shop | Sentinel (lần 1, trước khi sửa) | 22 / 121 | 1 575 | 13.97 | 8 (JS bundle thật) | dừng sớm `unreachable` — xem 3.1 |
| Juice Shop | **Sentinel (sau khi sửa, 3.1)** | **31 / 121** | 8 808 | 3.52 | 8 | `all_branches_closed` sau 14,4 phút |
| Juice Shop | ffuf | 17 / 121 | 56 126 | 0.30 | 715 (đa số nhiễu) | |
| crAPI | **Sentinel** | **19 / 45** | 13 483 | **1.41** | 6 | `all_branches_closed`, 75 lời gọi LLM |
| crAPI | ffuf | 1 / 45 | 35 721 | 0.03 | 19 | `-ac` lọc mất response 405/401 |

Chỉ một tool tìm được:
- **VAmPI** — chỉ Sentinel: `/createdb`, `/openapi.yaml`, `/users/v1/_debug`, `/users/v1/{u}/email|password`. Chỉ ffuf: `/ui`.
- **Juice Shop** — chỉ Sentinel: 10 model `/api/*` (đọc từ JS bundle), `/rest/user/whoami`, `/rest/user/authentication-details`, `/rest/products/search`… Chỉ ffuf: `/ftp`, `/api-docs`, `/promotion`, `/video`, `/redirect`, `/profile`, `/rest/languages`, `/rest/tags`, `/rest/order-history`.
- **crAPI** — chỉ Sentinel: 18 template (auth, mechanic, shop, `/.env`…). ffuf không có template nào mà Sentinel bỏ sót; ffuf thấy thêm `/.well-known/jwks.json`, `/health*` (thật, ngoài GT).

Phát hiện giá trị cao ngoài spec: Werkzeug debug console `/console` (VAmPI), `/.env` lộ
credential DB (crAPI) — Sentinel tìm được cả hai.

## 3. Điểm yếu lộ ra

1. **Breaker coi 500 tất định là quá tải (Juice Shop) — ĐÃ SỬA.** Juice Shop trả `500 Unexpected path`
   (~5 ms) thay cho 404 với mọi path lạ dưới `/api/`, `/rest/`. Lần 1: 466/1501 response là 500,
   breaker mở 54 lần, run dừng `unreachable` ở 1 575/20 000 request. Nguyên nhân thật có hai tầng:
   - Engine riêng của profile auth **không có sentinel**, nên cơ chế "5xx trên path đoán → hỏi
     sentinel → dismiss" không bao giờ chạy cho nó; 5 lần mở → `unreachable`.
   - Mỗi lần breaker mở được xếp thành sự cố cho planner LLM, kể cả khi đã bị dismiss ngay sau đó;
     planner pause và hạ rate dần 16 → 0,5 rps.

   Sửa (`src/engine/request_engine.py`, `src/sentinel/hostrun.py`):
   - Engine profile auth giờ có sentinel (1 request, qua engine, tính budget).
   - Khi sentinel chứng minh host khỏe sau một lần mở do 5xx, các trang 500 lặp lại ≥3 lần (fingerprint
     body đã bỏ path) được nhớ là câu trả lời của ứng dụng. 500 sau đó cùng fingerprint **và nhanh**
     (≤ max(1 s, 3× latency sentinel)) thành outcome `app_error`: không tính lỗi cho breaker/AIMD.
     500 chậm, mã 5xx khác, trang lỗi mới, lỗi kết nối vẫn tính; SPRT sentinel vẫn chạy.
     Không có sentinel hoặc sentinel hỏng thì không học gì.
   - Sự cố `breaker_open` đã được dismiss bị rút khỏi hàng đợi planner.

   | Juice Shop | Lần 1 | Chỉ sửa engine + sentinel | + rút sự cố đã dismiss |
   |---|---|---|---|
   | GT | 22/121 | 29/121 | **31/121** |
   | Request | 1 575 | 5 166 | 8 808 |
   | Breaker mở | 54 | 6 | 5 (đều dismiss) |
   | Outcome `app_error` | — | 2 327 | 4245 |
   | rps phổ biến | ≤10 | 4–8 (planner hạ dần tới 0,5) | 10–50 |
   | Kết thúc | `unreachable` (41 phút) | hết deadline 30 phút | `all_branches_closed` (14,4 phút) |

   Tìm thêm (không mất path nào): `/rest/order-history`, `/rest/memories`, `/rest/wallet/balance`,
   `/rest/deluxe-membership`, `/rest/saveLoginIp`, `/rest/repeat-notification`,
   `/rest/continue-code-findIt`, `/rest/2fa/status`, `/rest/basket`. Hợp Sentinel + ffuf: 42/121.
   Lưu ý: graph bật nên lần 2–3 có lesson từ lần trước, chênh lệch không thuần do bản sửa.

   **Planner LLM không còn bị dẫn tới việc hạ rate vì 5xx.** Trước đây planner chỉ thấy tên sự cố
   `breaker_open`, và mô tả `incident.respond` xếp nó chung nhóm "target đang chặn" với WAF/429,
   nên luôn pause và hạ rate. Giờ:
   - State sự cố có `evidence` cho từng engine (`RequestEngine.evidence`): outcome gần đây, p50
     latency của 5xx so với phần còn lại, số trang 500 khác nhau, sức khỏe sentinel, và chẩn đoán
     tất định `no_5xx | app_errors | host_strain | unclear`. Không chứa body, header hay URL.
   - Mô tả `incident.respond` nói rõ: hạ rate/pause chỉ giúp với 429/503/WAF/`host_strain`;
     500 nhanh, đồng dạng với sentinel khỏe (`app_errors`) thì giữ rate, chỉ đóng nhánh nếu nhánh đó
     chỉ toàn lỗi như vậy.

   Lần 4 (sau thay đổi này): 29/121, 7 373 request, `all_branches_closed` sau 10,9 phút, rate
   25–50 rps, không pause. Cả 5 lần breaker mở đều được dismiss và rút khỏi hàng đợi, nên **không
   sự cố nào tới planner**: phần `evidence` chưa được kiểm chứng trên lab thật, chỉ qua test. So với
   lần 3 (31/121) thiếu `/rest/2fa/status`, `/rest/basket`; đây là dao động giữa các lần chạy có LLM.
2. **Không dùng hết budget.** Sentinel tự dừng ở 3.6k (VAmPI) và 13.5k (crAPI) vì critic đóng
   mọi nhánh. Hiệu quả theo request cao, nhưng recall có thể còn tăng nếu cho đào tiếp.
3. **Auth không mở khóa thêm endpoint (crAPI).** Profile đăng nhập được, crawl có auth chạy
   nhưng `unlocked=0`; `/identity/api/v2/user/dashboard` bị bỏ sót dù nhánh `/identity/api/v2/user`
   đã mở (280 request).
4. **Route chỉ-POST**: `/users/v1/login|register` (VAmPI) trả 404 khi GET → không tool nào
   phân biệt được bằng GET.

Điểm yếu của ffuf thủ công: `-ac` trên gateway đồng dạng (crAPI) lọc mất cả hit thật; đệ quy
vào thư mục kiểu `/api/Cards/` sinh hàng trăm hit nhiễu (`/api/Cards/.git/HEAD`…) cần lọc tay.

## 4. Tái lập

```powershell
# credential lab nạp vào env (không nằm trong repo), rồi:
.\.venv\Scripts\python.exe -B scripts/run_sentinel.py scan --target http://127.0.0.1:<port>/ --lab 127.0.0.1:<port> `
  --max-requests 20000 --rate 50 --llm --llm-calls 120 --agents 6 --max-turns 200 `
  --seclists-dir knowledge_store/SecLists --auth labs/bench/auth_<lab>.json --param-endpoints 0 `
  --param-requests 2000 --output-base output_samples/bench/<lab>
$env:BENCH_TOKEN = "<token>"; .\.venv\Scripts\python.exe -B labs/bench/ffuf_run.py `
  --plan labs/bench/ffuf_plan_<lab>.json --out output_samples/bench/<lab>/ffuf --rate 50
.\.venv\Scripts\python.exe -B labs/bench/compare.py --gt labs/bench/gt_<lab>.txt `
  --sentinel <report.json> --ffuf output_samples/bench/<lab>/ffuf
```

Kết quả thô: `output_samples/bench/<lab>/` (gitignored), gồm `compare.json`.
Wordlist ghép cho ffuf nằm ở `labs/bench/wl/` (ghép từ SecLists
theo Mục 1; plan dùng đường dẫn tương đối từ gốc repo).
