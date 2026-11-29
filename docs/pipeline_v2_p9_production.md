# Pipeline v2 — P9: chạy trên target thật ngoài Internet

> Stage doc cho việc mở guardrail G0 (production gate) của **pipeline v2** (`src/engine/`, `src/discovery/`, `src/orchestrator/`). Người điều hành yêu cầu ngày 27/11/2026, với mục tiêu cuối là dùng tool trên website ngoài Internet. Gate multi-origin B1 (`multi_origin_execution_not_enabled_b1`, `docs/multi_origin_b*.md`) là một hệ thống con khác và **vẫn đóng**.

## 1. Điều kiện cấp quyền production

`ExecutionAuthorization(kind="production")` chỉ được tạo trong `authorize_target` / `issue_production_authorization`, và phải thỏa **toàn bộ** các điều kiện sau. Các bước được kiểm theo đúng thứ tự trong bảng, và DNS chỉ được phân giải ở bước 6:

| # | Điều kiện | Mã từ chối |
|---|---|---|
| 1 | Cờ CLI `--production` do người điều hành truyền (không đến từ JSON config, `SharedState`, LLM hay MCP tool) | `InputValidationError` / `production_requires_operator_cli_flag` |
| 2 | Scope file hợp lệ: `authorization_ref`, `operator_attestation{operator, statement, date}`, `allow` | `InputValidationError` |
| 3 | Target là hostname (không phải IP), được `allow` và không bị `deny` | `InputValidationError` |
| 4 | Port của target có trong `ports` của scope (mặc định 80/443) | `InputValidationError` |
| 5 | `time_window` **bắt buộc** và chứa thời điểm hiện tại | `production_requires_time_window`, `production_outside_time_window` (exit 3) |
| 6 | Phân giải DNS **một lần**; **mọi** địa chỉ A/AAAA phải là global, không nằm trong `deny_cidrs` (một địa chỉ nội bộ là đủ để từ chối host) | `scope_denied_ip`; NXDOMAIN → `InputValidationError` |
| 7 | `--max-requests`, `--duration`, `--rate` không vượt `budget` và `rate_ceiling` của scope | `InputValidationError` (exit 2, kiểm trước DNS) |

Sau khi cấp quyền:
- **Ghim IP:** một địa chỉ (ưu tiên IPv4) được ghim cho cả phiên. Mọi kết nối đi tới IP này, còn Host, SNI và kiểm tra chứng chỉ vẫn theo hostname. Trong phiên không có lần phân giải DNS nào nữa, nên DNS rebinding không có tác dụng.
- **Mỗi request** đi qua `require_dispatch_authorization`, nơi kiểm host, port, method (chỉ GET/HEAD/OPTIONS) và `time_window` (`dispatch_outside_time_window`). Hết cửa sổ thời gian thì request kế tiếp bị chặn.
- **Không theo redirect.** Nếu root redirect sang origin khác (apex → www, http → https), báo cáo có `root_redirect` và `hint`. Người điều hành tự quyết có chạy lại với origin đó hay không, và origin đó phải có trong scope.
- **User-Agent:** dùng `user_agent` của scope (để SOC của khách hàng nhận ra đợt đánh giá); nếu không khai thì là `FuzzingTool-Discovery/2.0 (authorized security assessment; read-only)`.
- **TLS:** luôn verify. `--ca-file` chỉ thêm CA riêng (ví dụ cho staging), không bao giờ tắt việc kiểm tra.
- **Ghi journal:** `session_start` ghi `grant` (kind, scope_hash, methods, rate_ceiling) và `scope` (authorization_ref, attestation). Quyền được dựng lại khi resume, và `grant_digest` phải khớp.
- **Đóng lại:** đặt `PRODUCTION_GATE_ENABLED = False` trong `src/engine/authorization.py` thì mọi lần cấp quyền production đều bị từ chối với `production_gate_closed`.

## 2. Chạy

```powershell
# 1. Soạn scope file từ docs/examples/scope.example.json (time_window theo hợp đồng)
# 2. Kiểm tra: phân giải DNS + in ra IP được ghim, KHÔNG gửi HTTP
.\.venv\Scripts\python.exe scripts\run_discovery_v2.py --target https://app.acme.example/ --production --scope scope.json --rate 5 --max-requests 3000 --check
# 3. Chạy thật
.\.venv\Scripts\python.exe scripts\run_discovery_v2.py --target https://app.acme.example/ --production --scope scope.json --rate 5 --max-requests 3000
# Bị ngắt giữa chừng → tiếp tục (không gửi lại request đã reserve)
.\.venv\Scripts\python.exe scripts\run_discovery_v2.py --target https://app.acme.example/ --production --scope scope.json --rate 5 --max-requests 3000 --resume output_samples\discovery_v2\<run>
```

Trước khi gửi request đầu tiên, stderr in `Production authorization issued: {authorization_ref, host, pinned_ip, ports, time_window, rate_ceiling, scope_hash}`.

## 3. Gửi song song (§11, định luật Little)

Batch candidate được gửi theo từng chunk gồm `concurrency = ceil(rps · RTT_p50)` request song song (≤ 32, giới hạn thêm bằng `--max-concurrency`). Trên Internet, với RTT 150 ms và 10 rps, con số này là 2; với 50 rps là 8.
- Pacing không đổi: mỗi request vẫn lấy slot AIMD của host (có khóa slot, nên các slot không bao giờ chồng nhau) và slot của runtime toàn cục.
- Verification (control, S4) chạy tuần tự theo thứ tự batch, nên kết quả vẫn xác định.
- Grounding, control và parameter vẫn gửi tuần tự.

## 4. Bằng chứng (loopback, `tests/test_discovery_v2_production_http.py`)

- **HTTPS production thật:**
  - chứng chỉ do một CA tạo trong test cấp cho `app.fuzz-lab.test`; resolver của test trả 127.0.0.1;
  - trong lúc chạy, **mọi truy vấn DNS cho hostname đều bị cấm**, và phiên vẫn chạy xong, tức là IP đã được ghim;
  - Host header bằng hostname, User-Agent theo scope, precision 1.0, tìm đủ 4 endpoint ẩn, `http_dispatches` bằng access log.
- **TLS lỗi** (CA không tin cậy, hoặc chứng chỉ cấp cho hostname khác): **0** request HTTP tới server.
- **Scope bị từ chối** (port, host, cửa sổ thời gian đã qua): resolver **không** được gọi.
- **CLI** vượt budget hoặc `rate_ceiling` của scope: exit 2, không có DNS.
- **Song song** (RTT giả lập 80 ms):
  - số request đồng thời > 1 và ≤ 32;
  - không cửa sổ 1 giây nào vượt 50 request;
  - mọi `reserved` đều có đúng một `measured`/`released`;
  - precision 1.0.

Chỉ có hai chỗ thay thế trong test: resolver, và quy tắc IP public, được nới riêng cho 127.0.0.1. Không test nào gửi traffic ra Internet.

## 5. Chưa có (rủi ro còn lại)

- **Credential (F-9):** chưa có. Endpoint sau đăng nhập chỉ được báo là `auth_required`.
- **Proxy router (T-10.3 bước 2):** chưa có. Khi bị chặn, host dừng (`stopped_blocked`).
- **WAF/CDN:** trang challenge trả 200 được coi như soft-404 nhờ control; trang challenge trả 403 trên sentinel thì làm SPRT dừng host. Chưa có chữ ký WAF riêng.
- **Một host mỗi phiên.** Subdomain khác phải chạy phiên riêng.
- **Phạm vi request:** chỉ GET/HEAD/OPTIONS; chưa có POST/body.
- **Hiệu chỉnh:** các tham số [TN] mới hiệu chỉnh trên lab (§17).

## 6. Chế độ direct (không cần scope file)

Người điều hành yêu cầu ngày 27/11/2026: pipeline v2 xử lý việc ủy quyền giống pipeline single-target cũ. Mục này thay cho yêu cầu bắt buộc `--production` ở §1; các điều kiện ở §1 chỉ áp dụng khi truyền `--production`.

- **Khi nào:** target không phải loopback, không có `--production` và không có `--scope`.
- **Trách nhiệm:** việc được phép kiểm thử là thủ tục ngoài công cụ. Journal **không** có `authorization_ref` hay attestation, nên không dùng làm bằng chứng ủy quyền được.
- **Không còn kiểm:** scope file, allow/deny, `time_window`, quy tắc IP public (target nội bộ và IP literal đều chạy được), budget và rate ceiling của scope (còn trần CLI: 50 rps).
- **Vẫn giữ:** khóa đúng một host + một port; DNS phân giải một lần và ghim IP; chỉ GET/HEAD/OPTIONS; không theo redirect; verify TLS; budget, rate, deadline; chính sách dừng theo host (P0).
- Có `--scope` mà thiếu `--production` thì bị từ chối (exit 2); scope file không bao giờ bị âm thầm bỏ qua.
- `--check` không gửi HTTP, nhưng hostname vẫn được phân giải DNS một lần.
- `PRODUCTION_GATE_ENABLED = False` đóng cả chế độ direct.
- Multi-origin (`multi_origin_execution_not_enabled_b1`) không đổi.
