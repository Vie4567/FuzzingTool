# Pipeline v2 — P0: chính sách dừng theo host và đầu vào một URL target

> Stage doc cho thay đổi §21 #3 của `Architecture.md`. Người điều hành duyệt ngày 26/11/2026.
> Phạm vi: **chỉ pipeline v2** (`src/engine/`). Pipeline single-target và multi-origin B1–B6 giữ nguyên quy tắc cũ.

## 1. Vấn đề

`RuntimeBudget.response()` dừng **cả run** khi gặp 401/403/407/429 hoặc header `Retry-After`, trên mọi request và mọi host. Với discovery thì quy tắc này quá thô:

- 403/401 trên candidate là **kết quả discovery** (endpoint tồn tại nhưng cấm hoặc cần xác thực), không phải tín hiệu bị chặn. Ví dụ `/.git/` trả 403 ở candidate thứ 37 làm phần còn lại của phiên không bao giờ chạy.
- 429 trên một host làm dừng mọi host.
- Sentinel bị 403 một lần là run dừng trước khi SPRT (§13) có quan sát thứ hai.

## 2. Quy tắc mới (pipeline v2)

Runtime v2 mang một `response_policy` riêng (thuộc tính private của `RuntimeBudget`, gán bởi `engine_session`, không bao giờ đọc từ JSON config hay `SharedState`). Khi không có policy, `response()` giữ nguyên hành vi cũ.

| Tín hiệu | Phạm vi | Phản ứng |
|---|---|---|
| 401, 403 trên candidate | candidate | Outcome `access_denied`, ghi nhận và fuzz tiếp. Không tính là lỗi host (breaker) |
| 429 | host | Cooldown theo `Retry-After` (giây hoặc HTTP-date); nếu thiếu hoặc không hợp lệ thì 60 s. AIMD giảm một nửa |
| 503 kèm `Retry-After` | host | Như 429, đồng thời tính là lỗi host cho breaker |
| 503 không kèm `Retry-After` | host | Lỗi host (breaker) + AIMD giảm một nửa, không cooldown |
| `Retry-After` > 600 s | host | Coi là bị chặn dài: host `stopped_blocked` |
| 3 tín hiệu cooldown liên tiếp (tức "sau 2 lần cooldown vẫn bị chặn") | host | Đúng ra là đổi proxy (T-10.3 bước 2). Proxy chưa có trong v2 nên host chuyển `stopped_blocked` |
| Cooldown dài hơn thời gian còn lại của run | host | `host_cooldown_exceeds_deadline`, không chờ vô ích |
| SPRT trên sentinel kết luận bị chặn | host | `stopped_blocked` |
| **407** | **toàn run** | Dừng: proxy đòi xác thực là lỗi cấu hình, không phải tín hiệu của target |
| Hết budget, hết deadline | toàn run | Dừng (không đổi) |

Một response "bình thường" (không phải 429 hay 503 có `Retry-After`) reset bộ đếm cooldown liên tiếp.

Bất biến không đổi: mọi request vẫn đi qua `before_http` (budget, rate trần, deadline), assertion `ExecutionAuthorization`, transport không theo redirect, at-most-once (request bị 429 **không gửi lại**).

## 3. Đầu vào: một URL target

`scripts/run_engine_probe.py --target <URL>`, API là `src/engine/target.py`:

- URL phải là `http`/`https` tuyệt đối, không userinfo, không fragment. Path của URL là **thư mục gốc**: candidate trong `--paths` được ghép tương đối vào đó và không thể thoát khỏi origin (dòng có `://`, bắt đầu bằng `//` hoặc chứa `..` bị loại).
- Host là IP loopback literal (`127.0.0.1`, `[::1]`) thì chạy **chế độ lab**: authorization lab chỉ cho đúng port của URL.
- Host khác thì cần `--production --scope <file>`. G0 sẽ từ chối với `production_gate_closed` **trước khi phân giải DNS**, vì gate vẫn đóng.
- `--check` kiểm tra đầu vào và cấu hình, không gửi request nào.
- Request đầu tiên là chính URL target. Nếu nó trả 2xx/3xx thì được dùng làm sentinel với status đó.
- Kết quả chỉ là `observed_response`, `verification_status: not_verified`. Chưa có xác minh soft-404 (F-6).

## 4. Bằng chứng

- `tests/test_engine_controls.py`: policy runtime (có và không có policy), parse `Retry-After`, máy trạng thái cooldown, đầu vào URL.
- `tests/test_engine_http.py`: server loopback thật, đếm theo access log. Chứng minh 403 không dừng run; 429 + `Retry-After` làm request kế tiếp tới server muộn ít nhất bằng thời gian chờ; 3 lần 429 liên tiếp làm dừng host; 429 ở host A không chặn host B; 407 dừng run; SPRT chặn được host khi sentinel bị 403; runner CLI chỉ gửi đúng các request đã tính.
- Suite cũ pass không sửa test nào: chứng minh single-target và multi-origin không đổi.
