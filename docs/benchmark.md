# Bộ đo đối chứng: Sentinel vs fuzzer mù (chương thực nghiệm)

Tài liệu này định nghĩa cách **chứng minh giá trị** của Sentinel so với một fuzzer theo
status/size (ffuf) — không đo tốc độ, mà đo *chất lượng phát hiện trên mỗi request*. Dùng cho
chương thực nghiệm TLCN. Script: [`scripts/benchmark_vs_baseline.py`](../scripts/benchmark_vs_baseline.py).

## 1. Vì sao không so trên storefront (elise.vn)

Magento/WordPress storefront không có endpoint nghiệp vụ riêng: mọi path giá trị đều nằm sẵn
trong wordlist Magento tĩnh, nên recon + LLM-context **không thể** vượt một wordlist tốt. Đó là
giới hạn của *target*, không phải của tool. Muốn thấy giá trị, phải đo trên app **API-rich** có
endpoint nghiệp vụ không đoán được từ wordlist chung:

- **crAPI** (OWASP) — `/identity/api/v2/...`, `/workshop/api/...`, BOLA trên `/community/...`.
- **OWASP Juice Shop** — `/rest/...`, `/api/...`.

Cả hai dựng loopback (`127.0.0.1`) nên chạy tự động được, và `src/sentinel/auth.py` cho phép
credential HTTP trên loopback (ngoài loopback bắt buộc HTTPS).

## 2. Định nghĩa "endpoint giá trị"

Một path được tính là **endpoint giá trị** khi thoả *cả hai*:

1. **Động/nghiệp vụ** — không phải asset tĩnh (`.js/.css/ảnh/font`, hay nằm dưới
   `js/css/static/assets/...`), không phải trang soft-404 (cùng chữ ký với baseline 404).
2. **Được khẳng định** — một trong:
   - verdict `verified` hoặc `auth_required` (xác minh differential đa tín hiệu), **hoặc**
   - có tham số phát hiện được (`report.parameters`), **hoặc**
   - có giá trị IDOR phát hiện được (`report.value_findings`).

Định nghĩa này cố ý **loại** cái mà fuzzer mù hay đếm nhầm: 200-shell của SPA, redirect
canonical, thư mục asset. Đó chính là nơi tool hơn baseline về *độ chính xác*.

## 3. Bảng chỉ số

| Chỉ số | Tool (Sentinel) | Baseline (ffuf) | Ý nghĩa |
|---|---|---|---|
| Endpoint giá trị | `value_endpoints` | `value_hits` | phát hiện thật |
| Request đã gửi | `requests` | ~ số dòng wordlist | chi phí |
| **Hiệu suất giá trị** | `value_per_1k_requests` | — | giá trị / 1000 req |
| Hit thô giữ lại | — | `raw_hits_kept` | ffuf báo (gồm nhiễu) |
| Nhiễu asset | — | `noise_hits_asset` | ffuf báo nhầm |
| Nhiễu soft-404 (ước lượng) | — | `noise_hits_soft404_est` | ffuf báo nhầm |
| **Độ chính xác** | ~1.0 (0 FP đã chứng minh) | `precision_value_over_raw` | giá trị / hit thô |
| **Bù phủ** | `value_endpoints_tool_found_baseline_missed` | nghịch lại | tool thấy, baseline sót |

Hai con số "kể chuyện" cho báo cáo:

- **Hiệu suất giá trị (giá trị/1k req)** — recon làm tool gửi ít mà trúng nhiều hơn.
- **Độ chính xác** — baseline trả nhiều "hit" là soft-404/asset mà người dùng phải tự lọc tay;
  tool trả thẳng endpoint đã xác minh (trên elise/crAPI/phukiendientu đã đo **0 false positive**).

## 4. Vòng expected-vs-actual (đã có sẵn trong tool)

Phê bình đòi "so kỳ vọng với thực tế" — tool **đã** làm, ở
[`src/sentinel/critic.py`](../src/sentinel/critic.py) hàm `signals()`:

- Mỗi lượt planner ghi `expected_new_tp` (số true-positive kỳ vọng) cho mỗi nhánh.
- `below_claim` so `hits / expected_new_tp < CLAIM_RATIO` trên 2 lượt gần nhất → nâng cờ
  `critic.yellow/orange` → kích `plan.revise` / recalibrate / đóng nhánh.
- `zero_hits` đóng dứt khoát nhánh gửi nhiều mà 0 reward ngay lượt đầu.

Để trích vòng này cho báo cáo, lọc `journal.jsonl` của phiên:

```powershell
.\.venv\Scripts\python.exe -B scripts/run_sentinel.py logs --session <dir> --event critic --full
```

Mỗi dòng có `expected`, `actual`, `signal`, `tier` — chính là bảng expected-vs-actual.

## 5. Cách chạy (crAPI loopback)

```powershell
# 1) Dựng crAPI loopback (một lần), ví dụ:
#    docker compose -f docker-compose.yml up -d   # từ repo crAPI; mặc định cổng 8888

# 2) Lấy token (crАPI cho phép HTTP vì loopback) vào auth profile type "login" hoặc "bearer".

# 3) Chạy đối chứng:
.\.venv\Scripts\python.exe -B scripts/benchmark_vs_baseline.py `
    --target http://127.0.0.1:8888 `
    --max-requests 1500 --rate 4 --timeout 10 `
    --auth auth_crapi.json
```

Script sẽ: chạy FULL pipeline của tool (`--value-fuzz`) → đọc `report.json`; chạy ffuf baseline
trên **cùng wordlist** (mặc định xuất chính generic prior của tool, để chênh lệch chỉ do recon +
xác minh); in bảng so sánh và ghi `benchmark_summary.json`.

Mặc định **chỉ cho loopback**. Target thật đã uỷ quyền: thêm `--authorized-nonloopback`.

## 6. Giới hạn trung thực

- "soft-404 của baseline" chỉ **ước lượng** theo kích thước gần `y_base` (±8 byte) — ffuf không
  chạy differential nên không thể biết chắc; con số này là *cận dưới* của nhiễu, báo cáo nên nói rõ.
- crAPI có cơ chế chống lạm dụng; chạy gentle (rate thấp) và loopback để tránh `stopped_blocked`.
- ffuf là fuzzer ngoài (tuỳ chọn); không có ffuf thì script dừng và yêu cầu cài — không có
  fallback "tự dựng fuzzer mù" để tránh đường gửi HTTP song song ngoài engine.
