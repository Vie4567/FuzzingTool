# Deploy lab lên public sau Cloudflare WAF

Hướng dẫn này để **bạn tự thực hiện trên tài khoản của bạn** (domain, VPS, Cloudflare). Mọi
thứ ở đây là code/cấu hình — không chứa credential. Mục tiêu: đưa `labs/realistic_lab.py`
ra Internet như một ứng dụng web thật, **đứng sau WAF Cloudflare thật**, để kiểm thử
blackbox và so sánh với dò thủ công trên chính mục tiêu bạn toàn quyền.

> App chạy với `--waf off` khi deploy thật: nó là **origin** bình thường, còn WAF / rate-limit /
> challenge là **do Cloudflare làm ở phía trước**. (`--waf on` chỉ là bản giả lập cho loopback.)

---

## Điều kiện cần

- Một domain (hoặc subdomain) **bạn sở hữu**.
- Một tài khoản **Cloudflare** (gói Free là đủ).
- Một nơi chạy app: VPS Linux có Python 3.12, **hoặc** chỉ cần một máy chạy `cloudflared`
  (kể cả máy bạn) nếu dùng cách Tunnel bên dưới.

---

## Cách A — Cloudflare Tunnel (khuyên dùng: dễ nhất, an toàn nhất)

Ưu điểm: **không mở cổng public**, không lộ IP origin, và origin **chỉ** vào được qua
Cloudflare → không ai đi vòng qua WAF được (đúng điều một bài test WAF cần).

1. Cài `cloudflared` trên máy sẽ chạy app (xem docs Cloudflare cho OS của bạn).
2. Đăng nhập và tạo tunnel:
   ```bash
   cloudflared tunnel login
   cloudflared tunnel create sentinel-lab
   ```
   Lệnh create in ra `<TUNNEL_ID>` và đường dẫn file credential JSON.
3. Chạy app làm origin cục bộ:
   ```bash
   python3 realistic_lab.py --host 127.0.0.1 --port 8899 --waf off \
       --access-log ./access_log.jsonl
   ```
4. Sửa `cloudflared-config.yml` (trong thư mục này): điền `<TUNNEL_ID>`, đường dẫn
   credential, và `hostname` là domain bạn muốn (vd `lab.yourdomain.com`). Rồi:
   ```bash
   cloudflared tunnel route dns sentinel-lab lab.yourdomain.com
   cloudflared tunnel --config ./cloudflared-config.yml run
   ```
5. Mở trình duyệt vào `https://lab.yourdomain.com/` — phải thấy trang Shoplab. Xong phần hạ tầng.

Sang mục **Bật WAF Cloudflare** bên dưới.

---

## Cách B — VPS có IP public + DNS proxied

Dùng khi bạn muốn một origin VPS truyền thống.

1. Đưa `realistic_lab.py` lên VPS (vd `/opt/sentinel-lab/`). Chạy bằng systemd:
   ```bash
   sudo cp realistic_lab.py /opt/sentinel-lab/
   sudo cp deploy/sentinel-lab.service /etc/systemd/system/
   sudo useradd -r -s /usr/sbin/nologin labuser || true
   sudo chown -R labuser /opt/sentinel-lab
   sudo systemctl daemon-reload && sudo systemctl enable --now sentinel-lab
   ```
   (Service chạy `--host 0.0.0.0 --port 8899 --waf off`. Sửa trong file nếu cần cổng khác.)
2. Trên Cloudflare: thêm domain, tạo bản ghi **A** trỏ về IP VPS, **bật proxy (đám mây cam)**.
   Nếu app nghe cổng 8899 chứ không 80/443, dùng **Cloudflare Origin Rules** để map cổng, hoặc
   đặt nginx trước app nghe 80 và proxy_pass sang 127.0.0.1:8899.
3. **Khóa origin chỉ nhận IP Cloudflare** — bắt buộc, nếu không ai cũng gọi thẳng IP VPS
   mà bỏ qua WAF:
   ```bash
   sudo bash deploy/cloudflare-origin-firewall.sh
   ```
   (Script giữ cổng SSH 22 mở, chỉ cho dải IP Cloudflare vào 80/443.)

---

## Bật WAF Cloudflare (cả hai cách)

Trên dashboard Cloudflare, chọn domain → **Security**:

- **WAF → Managed rules:** bật **Cloudflare Managed Ruleset** (và OWASP nếu có).
- **WAF → Rate limiting rules:** thêm một rule, vd *"nếu một IP > 100 request / 10 giây tới
  `/*` thì Block 1 phút"*. Đây là cơ chế rate-limit thật bạn sẽ dò.
- **Bots → Bot Fight Mode:** bật (sẽ challenge client tự động — đúng để test).
- **Settings → Security Level:** để Medium/High.

Ghi lại cấu hình này vào báo cáo — đây là "dịch vụ tường lửa" đang được kiểm thử.

---

## Quét (sau khi đã deploy)

Vì giờ là **target public bạn sở hữu**, không dùng `--lab` (cờ đó chỉ cho loopback). Nó được
phép như một engagement bình thường trên tài sản của bạn:

```powershell
.\.venv\Scripts\python.exe scripts\run_sentinel.py scan `
    --target https://lab.yourdomain.com/ `
    --max-requests 2000 --rate 10 --ground-truth labs\ground_truth.txt
```

Muốn **kiểm thử khả năng vượt WAF** của tool (xoay proxy, hạ nhịp…) thì ở đây **hợp lệ**, vì
bạn đang test WAF của **chính bạn**:

```powershell
... --proxy-file proxies_http.txt --max-proxy-switches 5 --rate 3
```

So sánh với dò thủ công trên cùng target (ví dụ):

```bash
ffuf -u https://lab.yourdomain.com/FUZZ -w /path/SecLists/Discovery/Web-Content/common.txt -mc all
```

Đặt hai kết quả cạnh nhau (số request, endpoint ẩn tìm được, precision/recall theo
`ground_truth.txt`, phản ứng của WAF) — đó là số liệu thuyết phục cho báo cáo.

---

## An toàn & dọn dẹp (đọc kỹ)

- Các "lỗ hổng" trong lab (`/.git/config`, `/.env.example`, `/backup.zip`…) trả **dữ liệu giả**,
  không có bí mật thật. Đừng thay bằng dữ liệu thật.
- Một site **trông có vẻ dễ tấn công** khi lên public sẽ hút bot/scanner của người lạ. Vì dữ liệu
  là giả nên không rủi ro mất mát, nhưng **chỉ để online trong thời gian làm thí nghiệm** rồi
  tắt (`systemctl stop sentinel-lab` hoặc dừng tunnel, xóa bản ghi DNS).
- `access_log.jsonl` là bằng chứng phía máy chủ: đối chiếu với log tool để chứng minh request
  nào thực sự tới nơi. Giữ lại cho báo cáo.
- Chỉ quét **domain của chính bạn**. Đừng trỏ tool sang bất kỳ host nào khác.

---

## File trong thư mục này

| File | Dùng cho |
|---|---|
| `cloudflared-config.yml` | Cấu hình Cloudflare Tunnel (Cách A) |
| `sentinel-lab.service` | systemd unit chạy app như origin (Cách B) |
| `Dockerfile` | Chạy app trong container (tùy chọn, cả hai cách) |
| `cloudflare-origin-firewall.sh` | Khóa origin chỉ nhận IP Cloudflare (Cách B) |
