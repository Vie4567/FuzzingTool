# Vòng phản tỉnh & lesson tất định — trạng thái triển khai

Bản sửa của kế hoạch "Vòng phản tỉnh & Knowledge Store" sau khi đối chiếu với code.
Tài liệu này ghi **đã làm gì, đo được gì, và cái gì cố ý để lại** làm hướng mở rộng.

## 1. Điều chỉnh so với kế hoạch gốc

| Kế hoạch gốc | Điều chỉnh | Lý do |
|---|---|---|
| P0: đo có/không lesson bằng cách "chạy lại" log trong `output_samples/` | Harness A/B trên **lab loopback có đáp án**, seed cố định, N lần mỗi nhánh | Log không cho chạy lại phản thực tế; một lần chạy mỗi bên chỉ là nhiễu |
| P3: "bớt budget nhánh chết, dồn cho nhánh productive" | Chỉ làm lệch **phần chia budget ban đầu** trong `_plan` cho **chính host đó** | Trong một run, bandit + critic (`_review`/`_close`) đã tự bớt nhánh chết; phần mới thật sự là khởi tạo chéo-run |
| Lesson prefix nâng lên tầng công nghệ khi đúng trên ≥ m host | Lesson prefix **luôn gắn host:port**; tầng công nghệ chỉ dành cho fragment (đã chảy qua `kg_prior`) | Prefix gần như luôn đặc thù host: `/images/` chết ở host A không nói gì về host B |
| (thiếu) | Không học từ run bị chặn/dừng bất thường | 0 hit do 429/403/WAF/mất host là bị chặn, không phải nhánh chết — học vào sẽ đầu độc run sau |
| (thiếu) | Suy giảm theo run: chỉ xét `RETAIN_RUNS` run lành mạnh gần nhất | Một run mới trái chiều là đủ gỡ steer, nhánh bị hạ vẫn hồi sinh được |
| P1 "chạy cả khi không có đồ thị" | `distill` chạy mọi lúc và ghi `lessons_proposed` vào report; **tích lũy chéo-run vẫn cần graph** (FileGraph JSON, offline) | Không có store thì không có gì để đọc lại ở run sau. Demo muốn tích lũy: bỏ `--no-graph` |

## 2. Đã triển khai

**Sửa lỗi cắt prompt** — `src/sentinel/brain.py::fit_state`. Trước đây state bị cắt mù
`json.dumps(state)[:12000]`, có thể đưa JSON hỏng cho LLM. Giờ luôn ra JSON hợp lệ ≤ trần;
cắt `knowledge` (lesson/prior chéo-run) trước, rồi mới giảm nửa list dài nhất của trạng
thái task; khóa bị cắt ghi vào `_truncated`. `graph.lessons()` trả top-k theo **mức ủng hộ**
(số run LEARNED), rồi run gần nhất — thay vì k lesson mới nhất.

**L2 đúc kết tất định** — `src/discovery/reflect.py::distill`, gọi trong `HostRun._finish`:

| Lesson | Điều kiện (một run lành mạnh) |
|---|---|
| `failure / prefix_zero_hits` | nhánh ≠ `/`, ≥ `MIN_TRIALS`=30 candidate, 0 hit |
| `success / prefix_productive` | nhánh ≠ `/`, ≥ 30 candidate, ≥ `SUCCESS_HITS`=3 hit |
| `success / fragment_hit_rate` | fragment ≥ 3 hit và ≥ 5 lần thử trong run |

Prefix chuẩn hóa qua `template` (id/uuid → `{int}`/`{uuid}`), không lưu giá trị cụ thể.
Lesson của LLM (nếu bật) được gộp theo `(kind, query, prefix, fragment)`, chỉ thêm tên gọi.

**L3 cổng kiểm chứng + giữ lại** — `graph.proves(lesson, host, port)`:
- `prefix_*`: số run lành mạnh của **đúng host:port** có nhánh ≥ 30 request và kết quả khớp;
  phải ≥ `RETAIN_RUNS`=2, không thì 0 (không lưu).
- `fragment_hit_rate`: tổng trial gộp ≥ 5.
- Lesson có danh tính ổn định `(kind, query, prefix, fragment, phạm vi)`: cùng kết luận ở
  run sau gộp vào một node, mỗi run thêm một cạnh LEARNED (= một lần ủng hộ).
- Lesson prefix không còn được `extract()` ghi thẳng vào store mà bỏ qua kiểm chứng.

**L4 steer budget theo prefix (P3 thu hẹp)** — `HostRun._prefix_weights` + `reflect.prefix_weights`:
2 run lành mạnh gần nhất đồng thuận 0 hit → trọng số 0.5; đồng thuận ≥ 3 hit → 1.5; còn lại 1.0.
`split_budget` chia `affordable()` theo trọng số (mỗi nhánh ≥ 1, tổng không vượt). Chỉ thay
**phương án mặc định** của `plan.write`; LLM (nếu bật) vẫn có thể đổi. Không loại nhánh,
không chạm `control_reserve`, không chạm thăm dò Thompson. Ghi bản ghi `steer` vào journal.
Tắt bằng `Params(prefix_steer=False)`.

## 3. Thước đo

`scripts/run_lessons_ab.py` — chỉ chạy trên lab loopback tự dựng (`tests/discovery_lab.py`,
GROUND_TRUTH đã biết), LLM tắt, seed cố định. Nhánh: `cold` (graph rỗng), `warm` (graph đã
làm nóng W run), `warm_nosteer` (graph nóng, tắt steer — tách riêng tác dụng P3).

```powershell
$env:PYTHON_DOTENV_DISABLED = "1"
.\.venv\Scripts\python.exe -B scripts/run_lessons_ab.py --reps 3 --warmup 2 --budget 600
```

Kết quả: xem Mục 5.

## 4. Để lại làm hướng mở rộng (chưa làm)

- **P4 top-k + trần ký tự riêng cho `priors`**: phần cắt an toàn đã có (`fit_state`), chưa có
  trần riêng theo điểm `f(ủng hộ, tác động, độ mới)`.
- **P5 nâng lesson fragment lên tầng công nghệ khi đúng trên ≥ m host**, nén định kỳ, hết hạn
  theo dấu hiệu phiên bản target. Cần nhiều host cùng công nghệ hơn số đang có.
- **P6 calibration** (Brier theo loại quyết định, act↔shadow) và **P7 playbook chiến lược**:
  cần LLM bật; không kiểm chứng được khi không có credit LLM.
- Mục 9 của kế hoạch gốc (gộp `min` theo từ trong ranker, suy giảm thời gian của `kg_prior`,
  học lại trọng số) — chưa đổi; cần dữ liệu gán nhãn.

## 5. Kết quả đo

Lab `discovery_lab`, budget 600, 8 lượt, warmup 2, 3 lần mỗi nhánh, LLM tắt (10/12/2026):

| nhánh | TP | recall | TP/1000 req | req tới hit đầu | tỉ lệ budget vào nhánh chết |
|---|---|---|---|---|---|
| cold | 10 ± 0 | 0.208 | 16.78 ± 0.00 | 1 | 0.356 ± 0.001 |
| warm | 10 ± 0 | 0.208 | 16.72 ± 0.05 | 1 | **0.255 ± 0.004** |
| warm_nosteer | 10 ± 0 | 0.208 | 16.78 ± 0.00 | 1 | 0.356 ± 0.001 |

Steer áp dụng ở mọi run `warm`: `{"/api/v1": 1.5, "/products": 0.5}`.

Đọc kết quả:
- Steer chuyển được ~10 điểm % budget khỏi nhánh 0-hit, ổn định giữa các lần chạy, và
  **không làm mất TP** (tiêu chí "chênh lệch ≥ 0" của P3 đạt).
- **TP không tăng**: ở budget này lab đã cạn những gì fuzz tìm được, nên budget dồn sang
  `/api/v1` không gặp endpoint mới. Muốn thấy lợi ích về TP cần target lớn hơn (crAPI) hoặc
  budget chặt hơn — chưa đo.
- `warm_nosteer` = `cold`: `kg_prior` không có tác dụng trên lab này vì lab không lộ công nghệ
  và LLM tắt nên không có domain → không có cạnh STATS để gộp. Đây là giới hạn đã biết của
  `kg_prior` khi chạy offline trên target không fingerprint được.
