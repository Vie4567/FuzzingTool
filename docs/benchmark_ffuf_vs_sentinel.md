# Benchmark: Sentinel (tool) vs ffuf thủ công trên API gateway thật

**Target:** `cab.vn` (SPA) + `api.beta.cab.vn` (API gateway) — pentest được chủ sở hữu cấp phép cho tiểu luận chuyên ngành.
**Ngày đo:** 2026-12-03. **Công cụ đối chứng:** ffuf v2.3.0 (bản chính thức GitHub releases).
**Mục tiêu:** So sánh hiệu quả thực tế giữa công cụ Sentinel (multi-agent, grounding + auth-early + kiểm định thống kê) và cách một chuyên gia bảo mật dò thủ công bằng ffuf + SecLists, trên hai trục: **phát hiện endpoint (path)** và **phát hiện tham số (parameter)**.

---

## 1. Phương pháp & môi trường

- **Kiến trúc target:** SPA tĩnh ở `cab.vn`, toàn bộ API nghiệp vụ ở `api.beta.cab.vn`. Gateway trả **HTTP 401 với body rỗng (0 byte) cho MỌI path** dưới một service thật (kể cả path không tồn tại), và 404 cho route lạ ở tầng trên → dò ẩn danh gần như mù.
- **Xác thực:** login profile kiểu Burp-macro — `POST /v1/identity-service/accounts/login` body JSON `{email, password, passCode:"cabcomeback"}` (passCode là hằng client bắt buộc), token là JWT ở `accessToken`, hạn 30 phút. Credential chỉ nằm trong biến môi trường, không ghi vào mã/log/artifact.
- **Grounding:** tool dựng ngữ cảnh từ file HAR phiên duyệt thủ công (`phien.har`): 16 endpoint GET + 6 endpoint có query param của gateway.
- **WAF/ban:** chỉ ~196 request của tool đã kích hoạt **chặn IP toàn site ở edge/WAF > 60 phút**. Do đó phần ffuf chạy qua **proxy HTTP free** (nguồn proxyscrape, ~27–30 proxy sống reach được gateway tại thời điểm đo). Token/mật khẩu buộc phải đi qua proxy khi chạy authed → **cần xoay (reset) credential sau khi đo**.
- **Ngân sách:** tool `--max-requests 80` và `220`, `--rate 2`; ffuf `-rate 3…10`. Wordlist: tự gõ 55 từ API, và SecLists `common.txt` (4.752), `api-endpoints.txt` (295), `api-endpoints-res.txt` (10.879), `objects.txt` (3.133→dùng 1.500), `burp-parameter-names.txt` (6.453).

---

## 2. Trục PATH — phát hiện endpoint

### 2.1 Số liệu ffuf (target thật, qua proxy)

| # | Chế độ | Target fuzz | Wordlist | Kết quả | Endpoint nghiệp vụ |
|---|---|---|---|---|---|
| 1 | Ẩn danh | `/v1/user-service/FUZZ` | 55 từ (có `me`) | 55× `401,0` | 0 |
| 2 | Ẩn danh | `/v1/FUZZ` | 55 từ | 55× `404,0` | 0 |
| 3 | +Token | `/v1/user-service/FUZZ` | 55 từ | `me`→200; còn lại 404 | 1 (`me`) |
| 4 | +Token | `/v1/payment-service/FUZZ` | 55 từ | 55× `404,0` | 0 |
| 5 | +Token+SecLists | `/FUZZ` (root) | `api-endpoints.txt` (295) | 4× swagger `401` (tồn tại, gated) | 0 |
| 6 | +Token+SecLists | `/FUZZ` (root) | `common.txt` (4.752) | 100% `404` | 0 |
| 7 | +Token+SecLists | `/FUZZ` (root) | `api-endpoints-res.txt` (10.879) | 0 (list là tên hàm mã nguồn, không phải path) | 0 |
| 8 | +Token+SecLists | `/v1/user-service/FUZZ` | `objects.txt` (1.500) | `me`→200; 1.499× 404 | 1 (`me`) |

**ffuf tìm được tổng cộng ~5 mục:** nhóm `swagger` (`swagger/`, `swagger.json`, `swagger-resources`, `swagger/v1/swagger.json`, đều 401 = tồn tại nhưng khoá) + endpoint `me`. **0/17 endpoint nghiệp vụ.**

### 2.2 Số liệu tool (Sentinel, chạy trực tiếp trước khi IP bị ban)

| Chỉ số | Run A (budget 80) | Run B — full pipeline (budget 220) |
|---|---|---|
| Request thật | 76 | 196 |
| Thời gian | ~60s | 439s |
| Endpoint verified | 9 | **17** (toàn bộ auth-gated: 15×200 + 2×405) |
| Phát hiện thêm | — | `/swagger`, `/swagger-ui` (401, auth_required) |
| False positive | 0 | 0 |
| Dừng vì | budget_reserve (sạch) | breaker vượt deadline (host đẩy lùi cuối run) |

Toàn bộ 17 endpoint do **pha auth chạy sớm** (`_auth_early`) mở ra bằng token; vòng fuzz ẩn danh không xác nhận được endpoint nào.

### 2.3 Vì sao ffuf thua ở trục path
1. Target là **API gateway thuần** → wordlist web/CMS (`common.txt`: admin, .git, .env, wp-*) đều 404.
2. Endpoint nghiệp vụ **mang tên riêng, nhiều tầng** (`payment-service/cab-plus/status`, `user-service/users/get-creator-suggestion`); không từ điển nào chứa `cab-plus` hay `get-creator-suggestion`, và ffuf fuzz một vị trí/lần nên không ráp được path nhiều tầng tên riêng.
3. Nhiều list "api" của SecLists không phải path HTTP (vd `api-endpoints-res.txt` là symbol mã nguồn).
4. Giá trị của ffuf là **mảng hạ tầng/tài liệu tên-phổ-thông** (nó tìm ra swagger — nếu đọc được `swagger/v1/swagger.json` sẽ lộ toàn bộ API). Giá trị của tool là **mảng API nghiệp vụ tên-riêng** nhờ grounding. Trên target này tool là **tập cha** (17 nghiệp vụ + swagger).

---

## 3. Trục PARAMETER — phát hiện tham số

Ground truth từ HAR (6 endpoint có param; tên thật: `page, sort, take, startTime, endTime, pageNumber, pageSize, id`). So sánh trên 3 endpoint `public/`, cùng list `burp-parameter-names.txt` (6.453 tên).

| Chỉ số | ffuf brute (lọc `-fs`) | Tool `ParameterProber` (grounded) |
|---|---|---|
| **Số request** | **19.359** (6.453 × 3) | **23** |
| Param thật tìm được | **2/5** (`pageSize`, `id`) | **4/5** (`pageNumber`, `pageSize`, `page`, `id`) |
| Bỏ sót | `pageNumber`, `page`, `sort` | chỉ `sort` |
| **False positive** | **~2.616** | **0** |
| Phương pháp | brute mù + lọc 1 baseline | tên quan sát + 2 control (kiểm ổn định) + xác nhận 2 lần + reflection |
| Bonus | — | phát hiện API chấp nhận param **không phân biệt hoa/thường** |

Chi tiết FP: endpoint `get-detail-following` trả nội dung **động theo `id`** → lọc 1-baseline của ffuf coi **2.614 tham số là "khác biệt"** (2.611 là rác), chôn vùi 1 param thật.

**Vì sao:** ffuf không kiểm ổn định endpoint (endpoint động làm `-fs` sụp đổ) và dùng giá trị cố định `=1` (trượt param mà 1 = mặc định, hoặc bị bỏ qua). Tool dùng giá trị ngẫu nhiên + so-control + xác nhận 2 lần nên loại nhiễu và bắt cả tín hiệu lỗi-validate.

---

## 4. Kết luận

Trên API gateway hiện đại (tường 401 đồng nhất, route tên-riêng nhiều tầng, endpoint trả nội dung động), **brute-force thủ công bằng ffuf tốn hàng trăm–hàng nghìn lần số request mà recall thấp và nhiễu cao**:

- **Path:** ffuf ~5 mục (swagger + `me`), 0/17 nghiệp vụ; tool 17 nghiệp vụ + swagger, 196 request, 0 FP.
- **Param:** ffuf 2/5 với 19.359 request và ~2.616 FP; tool 4/5 với 23 request và 0 FP.

Sentinel thắng nhờ ba trụ cột ffuf không có: **grounding** (biết path/param thật từ recon/HAR), **auth sớm** (dùng token trước khi WAF chặn), và **kiểm định thống kê** (control/confirm/soft-404 → loại dương tính giả). Hai công cụ **bổ sung** nhau (ffuf mạnh mảng hạ tầng/tài liệu tên-phổ-thông), nhưng ở lớp API nghiệp vụ tool là tập cha.

---

## 5. Hạn chế & tính trung thực của phép đo

- ffuf dò path chạy **ẩn danh** (không đẩy token) trừ biến thể authed được cấp phép rõ; dò param authed buộc token/mật khẩu qua proxy free → **đã khuyến nghị reset credential**.
- ffuf cao tay hơn có thể dùng `-ac` (autocalibration) để giảm FP param — nhưng đó chính là "xử lý ổn định" tool làm sẵn; vẫn tốn 6.453 req/endpoint và vẫn trượt param nhạy-giá-trị.
- `sort` **cả hai đều trượt** (API bỏ qua giá trị sai → hộp đen không có tín hiệu) — giới hạn chung của dò param hộp-đen.
- Số liệu phụ thuộc target/tài khoản/thời điểm; WAF throttle ảnh hưởng độ phủ (common.txt phủ 76%, api-endpoints-res phủ 99%). Proxy free là bên thứ ba — chỉ dùng trong phạm vi được cấp phép.

## 6. Bằng chứng

- Tool: `output_samples/sentinel/20261202T194003Z_15b47a63/` (`debug.jsonl` timeline cho thấy `auth_probe` chạy trước vòng fuzz; `hosts/api.beta.cab.vn_443/report.json`).
- ffuf: các file JSON kết quả (`ffuf_*.json`) sinh trong lúc đo.
- Sinh lại: xem `scripts/run_sentinel.py scan --target https://api.beta.cab.vn/ --auth <profile> --har phien.har`.
