# Thiết kế — Gửi song song trong nhánh (Hướng B)

Trạng thái: **chờ duyệt** (chưa code). Phạm vi: chỉ pipeline Sentinel (`src/sentinel`,
`src/engine`). Không đụng pipeline đơn-mục-tiêu của coordinator.

## 1. Vấn đề & mục tiêu

Trong vòng fuzz S4, mỗi branch-agent gửi batch **tuần tự** (`_send`:
`for candidate: http.fetch`). Trên target RTT cao (internet ~200–300ms), nếu chỉ vài
nhánh đang mở thì throughput = `nhánh_mở / RTT` ≈ 3–6 rps, **chưa chạm trần `--rate`**:
phiên bị **RTT chặn, không phải rate chặn**. Mục tiêu: giữ cho số request in-flight đủ để
**bão hòa `R`** bất kể số nhánh đang mở, qua đó rút ngắn thời gian phiên — mà **không**
phá bất kỳ bất biến HTTP nào.

Không nhắm tới: vượt `--rate` (trần tốc độ là cố ý); tăng throughput bằng cách thêm luồng
agent (đã gần tối ưu cho việc giấu độ trễ LLM).

## 2. Nguyên lý: tái dùng, không viết lại

Mọi request Sentinel đã đi qua `RequestEngine.fetch` → `ScopedReconTransport`, nơi thực thi
**toàn bộ** chuỗi bất biến (đặt chỗ budget trước socket, cap timeout, stop-on
401/403/407/429 + Retry-After, scope, TLS, no-redirect, ghi đo). Engine đã an toàn luồng
(`_lock` RLock + `slot_lock` theo host) và **đã được gọi song song** bởi pool nhánh hiện
tại; `AuditJournal.append` đã khóa và được thiết kế cho "concurrent candidate fetches".

⇒ Thiết kế chỉ cần: **cho các `http.fetch` trong MỘT lượt gối lên nhau**, giữ nguyên mọi
đường còn lại. Không có bộ điều phối toàn cục mới, không có runtime/transport thứ hai.

## 3. Cơ chế

Sửa đúng một hàm: `_send` ([hostrun.py](../src/sentinel/hostrun.py)).

1. Một **dispatch pool dùng chung cho host-run**, tạo một lần (lazy), `max_workers = W`,
   đóng ở cuối phiên. `W = inflight` nếu cấu hình, else auto = `clamp(engine.concurrency(host), 1, 16)`
   (Little's law `ceil(R·RTT)`, hàm engine đã có).
2. Trong `_send`, duyệt batch **theo thứ tự**:
   - trước mỗi submit, nếu `self.budget.stop_reason` → ngừng submit;
   - submit `contextvars.copy_context().run(http.fetch, url)` vào pool, giữ `(candidate, future)`
     **đúng thứ tự batch**.
3. Thu kết quả **theo thứ tự submit**: `result = future.result()`; nếu `attempted` False → bỏ qua
   (và nếu đã có stop_reason thì thôi, nhưng vẫn drain các future đã submit); ngược lại
   **verify + record y như hiện tại** (verify dưới `self._verify`, record dưới `self._state`).

Chỉ các `http.fetch` chạy trên worker; verify/record vẫn tuần tự dưới khóa. Thứ tự ghi
`verdict` = thứ tự batch (tất định). `reserved`/`measured` xen theo `rid` — đã là hiện trạng.

Over-submit là **an toàn**: nếu vượt budget/deadline, engine từ chối tại `before_http`
(`attempted=False`, không gửi, không đếm). Engine là nơi phán quyết cuối.

## 4. Giữ bất biến (đối chiếu checklist `http-dispatch-invariants`)

| # | Mục | Vì sao vẫn đúng |
|---|---|---|
| 1 | Đặt chỗ trước socket | Không đổi: mọi fetch vẫn qua engine→transport→`before_http`. Over-submit fail-closed. |
| 2 | Timeout/deadline | Không đổi: `cap_http_timeout` nằm trong transport; `check_deadline` trong engine. |
| 3 | Stop rules | `observe_response` trong transport; `_send` ngừng **submit** khi `stop_reason` xuất hiện. |
| 4 | **Context propagation** | **Điểm mấu chốt**: worker chạy qua `copy_context().run(...)` như `_loop`. Thiếu nó → `current_runtime()` None → mọi giới hạn biến mất. Có test riêng. |
| 5 | Scope/TLS/redirect/cred | Không đổi: cùng một transport. |
| 6 | Recovery | `AuditJournal` khóa + `reserved` ghi trước khi gửi; resume bỏ request đã reserve. Concurrent reserve đã được hỗ trợ. |
| 7 | Ghi đo | Không đổi. |

## 5. An toàn luồng
Không thêm trạng thái chia sẻ mới. Dùng lại: journal (khóa), `_seq` (khóa), engine
(khóa+slot), `waf` (khóa), `brain` (khóa), verify dưới `self._verify`, record dưới
`self._state`. Đồng thời mới phát sinh = cùng loại đồng thời pool nhánh đã tạo.

## 6. Cấu hình & tương thích ngược
- `Params.inflight: int = 0` (0 = auto). CLI `--inflight N`, hợp lệ `[0, 16]`.
- **`inflight=1` tái lập đúng hành vi tuần tự hiện tại** → mặc định an toàn, rollback tức thì.

## 7. Phạm vi KHÔNG làm
Không bộ điều phối toàn cục; grounding/parameter/verify vẫn tuần tự; không đổi
rate/budget/stop/scope; không đụng coordinator đơn-mục-tiêu.

## 8. Kế hoạch test (loopback, `tests/`)
- **T1 — Gối I/O (cái lợi):** lab có `delay` (RTT giả), một nhánh, `inflight>1` ⇒
  `server.max_in_flight > 1` (request gối nhau).
- **T2 — Budget/rate giữ nguyên:** `len(server.rows) ≤ http_max_requests`; không request nào
  sau stop; nhịp arrivals không vượt `--rate`.
- **T3 — Context propagation (an toàn):** budget rất nhỏ ⇒ dừng **đúng** mốc budget. Nếu
  worker mất context, budget bị bỏ qua và vượt mốc ⇒ test đỏ. Đây là chốt an toàn.
- **T4 — Không gửi trùng:** không path nào reserve hai lần (rid theo path duy nhất).
- Chạy lại toàn bộ nhóm `test_sentinel*.py` + `test_discovery_v2.py`.

## 9. Rủi ro & rollback
Rủi ro chính: worker thiếu `copy_context` (T3 chặn). Churn luồng: pool dùng chung, đóng cuối
phiên. Rollback: `inflight=1`.
