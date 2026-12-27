# RedBlue-Lab — Red Team vs Blue Team Enterprise Simulation

Môi trường thực nghiệm khép kín (chạy 100% trên `127.0.0.1`, không phụ thuộc thư viện ngoài) mô phỏng chuỗi tấn công đa giai đoạn theo khung **Cyber Kill Chain / CEH** và đối chiếu hiệu quả phòng thủ nhiều lớp (**Defense-in-Depth**) trước và sau khi gia cố (Hardening).

## Kiến trúc & Luồng thực nghiệm

```
[Red Team Simulator]  --->  [DMZ Target Sandbox (127.0.0.1)]
  9 Stages (CEH/CKC)           Mode A: Vulnerable (Before)
                               Mode B: Hardened   (After)
                                       |
         +-----------------------------+-----------------------------+
         v                             v                             v
[HTTP Packet Inspector]       [SentinelLog (SIEM)]          [GuardFolder (FIM)]
Raw Req/Resp Comparison     Nginx + auth.log -> MITRE       SHA-256 Webroot Diff
```

## 9 kịch bản kiểm chứng (Before vs After)

| Giai đoạn | Chuẩn đối chiếu | Lỗ hổng mô phỏng (`vulnerable`) | Biện pháp phòng thủ (`hardened`) |
|---|---|---|---|
| **1. Recon & Scanning** | CEH Bài 2 · `T1595` | Lộ `Server` / `X-Powered-By`, fuzzing 9 đường dẫn | Ẩn banner dịch vụ, ghi nhận cảnh báo quét |
| **2A. Sensitive File** | CEH Bài 4 · `T1552.001` | Truy cập công khai `/.env` | Chặn toàn bộ dotfile với `403 Forbidden` |
| **2B. SQL Injection** | CEH Bài 4 · `T1190` | Trích xuất dữ liệu qua `' OR '1'='1` | Kiểm tra kiểu dữ liệu nghiêm ngặt / Parameterized Query |
| **2C. Path Traversal / LFI** | CEH Bài 4 · `T1083` | Đọc `../../../../etc/passwd` | Whitelist tên tệp hợp lệ, chặn `..` |
| **2D. Reflected XSS** | CEH Bài 4 · `T1189` | Phản chiếu raw `<script>`, thiếu CSP | Mã hóa HTML đầu ra + `Content-Security-Policy` |
| **2E. OS Command Injection** | CEH Bài 4 · `T1059` | RCE qua `/api/ping?host=127.0.0.1;whoami` | Whitelist ký tự hostname, tách khỏi shell |
| **3A. Brute-Force & Session** | CEH Bài 3–4 · `T1110` | Không khóa đăng nhập, cookie thiếu `HttpOnly` | Khóa IP sau 5 lần sai (`429`) + `HttpOnly; SameSite=Strict` |
| **3B. Security Headers** | CEH Bài 4 · `T1189` | Thiếu `X-Frame-Options` & `X-Content-Type-Options` | Bật `DENY`, `nosniff`, `Referrer-Policy: no-referrer` |
| **4. Persistence (Webshell)** | CEH Bài 3 · `T1505.003` | Cho upload `shell.php` vào webroot | Whitelist đuôi tệp + Giám sát toàn vẹn SHA-256 (FIM) |

## Giao diện Web 4 Tab & Dòng lệnh
- **Giao diện Web:** Nhấp đúp `Mo_RedBlueLab.cmd` (hoặc chạy `node server.js --open` tại `http://127.0.0.1:4104`) với 4 chế độ xem: *So sánh Before vs After* · *HTTP Packet Inspector* · *Cảnh báo SIEM* · *Raw Logs*.
- **CLI:**
  ```bash
  node cli.js
  node cli.js --html RedBlue-Report.html
  node cli.js --json
  ```
- **Kiểm thử tự động:** `node --test`
