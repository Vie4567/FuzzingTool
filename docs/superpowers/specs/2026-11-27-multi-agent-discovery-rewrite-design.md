# Thiết kế: viết lại tool discovery endpoint/parameter theo kiến trúc nhiều agent

Ngày: 27/11/2026. Trạng thái: **chờ người điều hành duyệt**. Chưa có code.

Mục đánh dấu **[Đề xuất]** là quyết định do người viết đưa ra, người điều hành chưa đồng ý.

## 1. Mục đích

Công cụ tìm endpoint và parameter trên các target đã triển khai trên Internet. Điểm khác với fuzzer dùng wordlist tĩnh: LLM suy luận context của từng domain và thói quen đặt tên của dev, tự lập chiến lược, đo hiệu quả rồi tự điều chỉnh.

## 2. Mục tiêu

1. Thu thập domain và subdomain; người điều hành chọn hoặc bỏ chọn host trước khi quét sâu.
2. Các agent LLM tự chủ lập chiến lược và dùng tool qua MCP. Mỗi hành động, tham số và ngưỡng có lập luận ghi vào journal.
3. Sinh wordlist theo context: lĩnh vực nghiệp vụ, fragment, nhiều kiểu đặt tên (action+ADJ, snake_case, camelCase, kebab-case, ...).
4. Đánh giá wordlist bằng số đo.
5. Resume không chạy lại từ đầu.
6. Tích lũy tri thức trong Neo4j, đúc kết kinh nghiệm có bằng chứng.
7. Thêm xác thực và đổi proxy có điều kiện.
8. Kiến trúc chạy tuần tự trước, chuyển sang đa luồng mà không đổi giao diện giữa các agent.

## 3. Không làm

- Giao diện đồ họa (giai đoạn sau). Hiện chỉ có CLI.
- Khai thác lỗ hổng, payload tấn công, request làm thay đổi dữ liệu. Chỉ GET, HEAD, OPTIONS.
- Tài liệu ủy quyền, scope file bắt buộc.
- Chạy phân tán trên nhiều máy.

**Thất bại nếu:** wordlist theo context không hơn SecLists cùng ngân sách; quyết định của LLM không truy vết được; resume gửi lại request đã gửi; request đi tới host chưa duyệt.

## 4. Ràng buộc

- CPython 3.12.10, `.venv` hiện có; phụ thuộc đã khóa. Thêm phụ thuộc mới phải hỏi trước.
- LLM qua endpoint tương thích OpenAI, cấu hình trong `.env`.
- Test bằng `unittest`, lab loopback; không test nào gửi traffic ra Internet.
- Code mới ở package riêng `src/sentinel/` **[Đề xuất]**. Không sửa code cũ; chỉ gỡ khi bản mới đạt ít nhất những gì pipeline v2 làm được.
- Không chép code cũ. Giữ các bài học đã kiểm chứng (mục 6).

## 5. Các phương án đã cân nhắc

| Phương án | Được | Mất | Kết quả |
|---|---|---|---|
| 1. Một LLM điều phối, nhiều tool | Đơn giản, ít token, resume dễ | Một ngữ cảnh phải bao quát mọi host; song song hóa khó | Không chọn |
| **2. Planner và nhiều agent chuyên trách** | Ngữ cảnh gọn theo host, hợp với đa luồng | Tốn token hơn, journal phức tạp hơn | **Người điều hành chọn**, vì sau này tích hợp đa luồng |
| 3. LLM viết chiến lược theo giai đoạn | Rẻ, dễ tái lập | Tự chủ yếu | Không chọn |

Về phạm vi, người điều hành chọn viết lại từ đầu, thay vì tiến hóa từ v2 hay giữ song song hai kiến trúc.

## 6. Kiến trúc

```
CLI ─ Scheduler ──┬─ Planner agent            (toàn phiên)
                  ├─ Recon agent              (toàn phiên)
                  ├─ Context agent            (mỗi host)
                  ├─ Wordlist agent           (mỗi host)
                  ├─ Fuzz agent               (mỗi host)
                  └─ Critic agent             (mỗi host, và đúc kết cuối phiên)
                         │ MCP tool call
                  Policy Gate ── host đã duyệt · method · budget · rate · journal
                         │
                  Tool: dns, http, crawl, js, spec, combine, rank, verify, kg
                         │
                  Blackboard (trạng thái chung) · Journal · Neo4j
```

### 6.1 Agent

| Agent | Quyết định | Tool được dùng |
|---|---|---|
| Planner | Thứ tự host, chia budget, giao việc, khi nào dừng | đọc blackboard, giao task |
| Recon | Nguồn và độ sâu tìm subdomain | dns, CT log, probe |
| Context | Nghiệp vụ, công nghệ, fragment, convention | crawl, js, spec, kg đọc |
| Wordlist | Trục sinh, tổ hợp, xếp hạng, cỡ batch | combine, rank, kg đọc |
| Fuzz | Gửi batch nào, hiệu chỉnh baseline, dò parameter | http, verify |
| Critic | Đánh giá kỳ vọng so với thực tế, yêu cầu đổi kế hoạch, rút bài học | metrics, kg ghi |

- Mỗi agent chỉ thấy tool của mình. **Agent không nói chuyện trực tiếp với nhau**: chúng đọc và ghi bản ghi có kiểu trên blackboard, Planner giao task. Nhờ đó đổi sang đa luồng không đổi giao diện.
- LLM suy luận và quyết định; code tổ hợp số lượng lớn, gửi request, đo và xác minh.
- Mỗi quyết định là một bản ghi `{agent, action, args, why, evidence, expected}`. `evidence` trỏ tới số đo có thật trong journal, code kiểm tra tham chiếu này.
- Critic được yêu cầu Planner lập lại kế hoạch; mỗi lần đổi phải nêu nguyên nhân giả định và thay đổi cụ thể.
- Mỗi agent có trần số bước và trần lời gọi LLM. Cùng action và args lặp 3 lần thì bị chặn.
- LLM lỗi: task chuyển `paused`, phiên resume được. **[Đề xuất]** Một chế độ không LLM chỉ dùng để làm đối chứng đo hiệu quả, không tự động thay thế.

### 6.2 Policy Gate (code, LLM không sửa được)

1. Request chỉ tới host đã duyệt. Host mới tìm thấy giữa phiên phải chờ duyệt.
2. DNS phân giải một lần mỗi host, ghim IP. Không theo redirect sang host chưa duyệt. Verify TLS.
3. Chỉ GET, HEAD, OPTIONS.
4. **Một** budget, rate và deadline cho cả phiên; trần rate theo host. Agent không tự tạo budget.
5. 429 hoặc `Retry-After`: cooldown host đó. Bị chặn liên tiếp: dừng host.
6. Ghi `reserved` vào journal trước khi gửi.

### 6.3 Duyệt host

Recon xuất `hosts.json`: host, nguồn phát hiện, IP, CNAME, cờ cảnh báo (IP nội bộ, CNAME sang bên thứ ba, wildcard DNS). Host có cờ mặc định **không** được chọn. Người điều hành chọn qua CLI, quyết định ghi vào journal. Sau này giao diện đọc cùng file.

Recon thụ động (CT log) gửi tên domain tới dịch vụ bên thứ ba; CLI phải thông báo và cho tắt.

### 6.4 Đa luồng

- Giai đoạn 1 đến 6: Scheduler chạy tuần tự, thứ tự xác định.
- Giai đoạn 8: mỗi luồng xử lý một host; Planner và Recon vẫn đơn.
- Yêu cầu có từ đầu: blackboard và journal an toàn luồng, journal một người ghi với số thứ tự tăng dần; rate slot theo host có khóa; agent không giữ trạng thái toàn cục.

### 6.5 Journal và resume

Journal JSONL nối chuỗi hash, fsync. Loại bản ghi: quyết định, lời gọi LLM (đã redact), request `reserved` / `measured` / `released`, task, checkpoint theo host. Khi resume: dùng lại câu trả lời LLM đã ghi, không gửi lại request đã reserve, phiên đã kết thúc thì không gửi gì. Journal hỏng thì dừng.

### 6.6 Pipeline theo host

1. **Grounding:** HTML, form, JS bundle, JSON key, robots, sitemap, OpenAPI. HAR và GraphQL để sau.
2. **Context:** tách fragment, đo convention theo cụm path (cho phép nhiều dev), suy luận nghiệp vụ kèm bằng chứng; chia sẻ fragment giữa các subdomain cùng domain.
3. **Sinh:** LLM sinh theo trục (resource, action, modifier, prefix, version); code tổ hợp và biến đổi kiểu chữ. SecLists là nguồn tham chiếu khi thiếu dữ liệu, tải một lần vào cache cục bộ, ghi commit.
4. **Rank:** điểm từ LLM, bằng chứng, Neo4j và tần suất SecLists; giữ một tỉ lệ khám phá.
5. **Fuzz và verify:** control theo thư mục để loại soft-404, wildcard, SPA; xác nhận bằng nhiều tín hiệu và lặp lại.
6. **Feedback:** endpoint xác nhận quay lại bước 2. Dừng khi lợi suất không hơn nền, hết ý mới hoặc hết budget.
7. **Parameter:** cùng vòng lặp, xác nhận bằng khác biệt response.

### 6.7 Đánh giá wordlist

Tính trên mỗi phiên: precision, TP trên 1000 request, coverage ước lượng, uniqueness, lỗi chuẩn hóa, tỉ lệ có bằng chứng, freshness, kích thước. Precision và recall chính xác chỉ có trên lab có đáp án. Đối chứng bắt buộc: SecLists thuần, không LLM, đầy đủ, cùng ngân sách.

### 6.8 Neo4j

Node: Target, Host, Tech, Domain nghiệp vụ, Fragment, Convention, Endpoint, Parameter, Run, Lesson. Mỗi Lesson trỏ tới số đo làm bằng chứng; code tính độ tin cậy, không lấy từ LLM. Chỉ chạy truy vấn mẫu cố định. **[Đề xuất]** Lưu đầy đủ host và path theo target (để sau này vẽ graph), tri thức dùng chéo giữa các target chỉ gồm thống kê fragment; có lệnh xóa dữ liệu một target.

### 6.9 Xác thực và proxy

- Credential profile theo host (bearer, cookie, header). Giá trị chỉ nằm trong bộ nhớ riêng của transport; LLM chỉ thấy tên profile; không vào journal, log, Neo4j.
- Proxy lấy từ pool người điều hành cấu hình. Đổi khi SPRT hoặc cooldown cho thấy IP bị giới hạn, gắn cố định theo host, hiệu chỉnh lại baseline sau khi đổi, tối đa 3 lần mỗi host rồi dừng.

## 7. Tham số và ngưỡng

Mọi ngưỡng nằm trong một registry: `giá trị, khoảng cho phép, công thức, lập luận, loại bằng chứng`. Loại: chứng minh, trích dẫn, lựa chọn có lý do, hoặc cần thử sai. Agent được chỉnh trong khoảng cho phép, kèm lập luận. Giá trị khởi đầu lấy từ [Architecture.md](../../../Architecture.md) mục 19; ngưỡng cần thử sai được hiệu chỉnh trên lab ở giai đoạn 7 và ghi báo cáo vào `Architecture.md`.

## 8. Giai đoạn và nghiệm thu

Mỗi giai đoạn có kế hoạch riêng, chạy được và có test loopback.

| # | Nội dung | Xong khi |
|---|---|---|
| 1 | Policy Gate, request engine, journal, blackboard, MCP, Scheduler, Planner | Access log lab khớp journal; kill tiến trình rồi resume không gửi lại; host chưa duyệt nhận 0 request |
| 2 | Recon và duyệt host | DNS giả: tìm đủ host, đúng cờ cảnh báo, chỉ host được chọn được quét |
| 3 | Context và Wordlist agent | Lab nhiều kiểu đặt tên: nhận đúng convention, candidate có nguồn bằng chứng |
| 4 | Fuzz và Critic agent, parameter, đánh giá | Đạt ít nhất precision và recall của v2 trên cùng lab, cùng ngân sách |
| 5 | Neo4j và bài học | Phiên thứ hai trên lab tìm TP sớm hơn; mọi bài học truy được bằng chứng |
| 6 | Xác thực, proxy | Endpoint sau đăng nhập được tìm thấy; không secret trong artifact; đổi proxy đúng giới hạn |
| 7 | Hiệu chỉnh tham số | Bảng kết quả cho mọi ngưỡng cần thử sai |
| 8 | Đa luồng theo host | Cùng kết quả như tuần tự trên lab; không vượt budget và rate |

## 9. Để người hiện thực quyết định

Tên module, định dạng bản ghi cụ thể, nội dung prompt, cách hiển thị trên CLI, lab test.
