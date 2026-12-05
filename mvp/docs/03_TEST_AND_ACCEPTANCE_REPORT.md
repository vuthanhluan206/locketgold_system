# BÁO CÁO KIỂM THỬ TỰ ĐỘNG & NGHIỆM THU 15 HẠNG MỤC (MỤC 11, 12 & 15)

- **Ngày cập nhật cuối cùng:** `2026-12-05`
- **Phạm vi kiểm thử thực tế:** Mã nguồn `mvp/` thuần Node.js (`v22.19.0`), **không** Admin UI, **không** database (`database: "none"`), **không** DoH riêng mặc định (`custom_doh: "disabled"`).

---

## 1. Bảng kết quả kiểm thử tự động chạy thực tế sau lần sửa cuối cùng

| Script | Lệnh chạy | Kết quả quan sát trực tiếp | Trạng thái |
| :--- | :--- | :--- | :---: |
| `scripts/check-cert.mjs` | `node mvp/scripts/check-cert.mjs` | Đọc `LocketGoldCA.cer` (781 B DER): `CN=LocketProxy CA, O=Local Research, C=VN`, Serial `01`, RSA 2048 (`e=65537`), `sha256WithRSAEncryption`, `CA:TRUE`, thiếu `KeyUsage`, SHA-256 `16:2C:34:B4...`, khớp 100% Base64 trong `LocketGold.mobileconfig` & `LocketGold_Unlocked_XML.mobileconfig`, `private_key_in_reference_package: false`. | **PASS** |
| `scripts/check-plist.mjs` | `node mvp/scripts/check-plist.mjs` | Xác minh cấu trúc XML Plist, `PayloadRemovalDisallowed = false` trên tất cả file tham chiếu & 3 chế độ MVP (`root_ca_only`, `dns_only`, `root_ca_and_dns`), UUID duy nhất, không chứa `PRIVATE KEY`, từ chối domain bên thứ ba (`api.revenuecat.com`, `dns.nodns.vn`). | **PASS** |
| `scripts/check-api.mjs` | `node mvp/scripts/check-api.mjs` | Xác minh `GET`/`HEAD` trên `/health`, `/api/cert/lab-ca.cer`, `/api/mobileconfig/root_ca_only` (`Content-Type: application/x-apple-aspen-config`), lỗi `400` malformed JSON & URL `%E0%A4%A`, `405` sai method + `Allow`, `413` body `> 64 KiB`, `422` chặn báo cáo giả Cấp độ 3, ẩn email/JWT/token/đường dẫn file, và đánh giá đúng **8 kịch bản** `/api/fixtures/:scenario`. | **PASS** |
| `scripts/health-check.mjs` | `mvp/src/server.js` + `node mvp/scripts/health-check.mjs` | Trả về `HEALTH CHECK PASS` với `status: "ok"`, `database: "none"`, `custom_doh: "disabled"`. | **PASS** |

---

## 2. Bảng nghiệm thu chi tiết 15 yêu cầu triển khai VPS & Kiểm thử

> **Quy tắc nghiệm thu:** Tuyệt đối chỉ ghi `PASS` cho các hạng mục đã được xác minh trực tiếp. Các bước phụ thuộc VPS thực tế hoặc iPhone + tài khoản Locket chính thức ghi rõ **`PENDING`** hoặc **`BLOCKED`**.

| STT | Hạng mục yêu cầu | Trạng thái | Bằng chứng & Ghi chú cụ thể |
| :---: | :--- | :---: | :--- |
| 1 | Đọc lại toàn bộ mã nguồn trong thư mục `mvp/` | **`PASS`** | Đã đọc toàn bộ `mvp/src/*`, `mvp/scripts/*`, `Dockerfile`, `docker-compose.yml`, `Caddyfile`, `.env.example`. |
| 2 | Kiểm tra tính nhất quán giữa mã nguồn và tài liệu gốc | **`PASS`** | Đối chiếu khớp cấu trúc RevenueCat JSON (`Gold`, `pro`, `subscriptions`), Plist (`PayloadRemovalDisallowed = false`, không ký CMS), và chỉ ra các điểm sai khác ở file mẫu ([01_DOCUMENT_AND_CODE_ANALYSIS.md](01_DOCUMENT_AND_CODE_ANALYSIS.md)). |
| 3 | Kiểm tra `Dockerfile`, `docker-compose.yml`, `Caddyfile`, `.env.example` | **`PASS` (Cấu hình)** / **`PENDING` (Build & Up trên VPS)** | Đã cấu hình non-root `uid 10001`, `read_only: true`, `no-new-privileges`, `depends_on: service_healthy`, `restart: unless-stopped`, chỉ 2 service (`lab-api` + `caddy`), không DB. Cần chạy `docker compose build && up -d` trên Ubuntu VPS. |
| 4 | Kiểm tra quá trình khởi tạo certificate và bảo vệ private key | **`PASS` (Script & `.gitignore`)** / **`PENDING` (Chạy trên VPS)** | Đã gia cố `scripts/generate-lab-ca.sh` (`chmod 0700 certs/private`, `chmod 0600 *.key`, `NameConstraints` theo `$LAB_DOMAIN`, serial lưu trong `certs/private/lab-root-ca.srl`, kiểm chứng `openssl verify`); `.gitignore` chặn `.env`, `certs/private/`, `*.key`, `*.pem`. |
| 5 | Kiểm tra khả năng tự khởi động lại sau khi VPS reboot | **`PENDING`** | `docker-compose.yml` đã đặt `restart: unless-stopped` cho cả `lab-api` và `caddy`; cần chạy `sudo systemctl enable --now docker` và kiểm chứng thực tế sau `sudo reboot` trên VPS. |
| 6 | Kiểm tra HTTPS, firewall và các cổng dịch vụ | **`PENDING`** | `Caddyfile` đã cấu hình TLS tự động cho `{$LAB_DOMAIN}` + security headers (`HSTS`, `nosniff`, `DENY`, `no-referrer`). Cần chạy trên VPS mở UFW `22/80/443` và xác minh bằng `verify-vps-lab.mjs`. |
| 7 | Kiểm tra endpoint tải mobileconfig và `Content-Type` | **`PASS` (Cục bộ)** / **`PENDING` (VPS)** | `check-api.mjs` xác minh `GET` & `HEAD /api/mobileconfig/root_ca_only` trả `200` kèm đúng `Content-Type: application/x-apple-aspen-config` và `Content-Disposition`. |
| 8 | Kiểm tra file mobileconfig có thể cài đặt và gỡ bỏ trên iPhone | **`PASS` (Plist `PayloadRemovalDisallowed=false`)** / **`PENDING` (Cài thực tế trên iPhone)** | `check-plist.mjs` xác nhận `PayloadRemovalDisallowed = false`. Thao tác cài đặt và bấm *Remove Profile* trên iPhone vật lý cần thực hiện cùng bước VPS. |
| 9 | Kiểm tra request lỗi, JSON không hợp lệ, request quá lớn (`> 64 KiB`) và xử lý ngoại lệ | **`PASS`** | `check-api.mjs` xác minh trực tiếp: malformed URL `%E0%A4%A` (`400`), malformed JSON (`400`), sai HTTP method (`405` + `Allow`), payload `> 64 KiB` (`413 Payload Too Large` không sập socket), thiếu CA (`400`), và bọc toàn bộ handler bằng `try/catch` (`500`). |
| 10 | Kiểm tra API không làm lộ thông tin nhạy cảm | **`PASS`** | `sanitizer.js` + `check-api.mjs` xác minh che giấu `Authorization`, `Cookie`, `X-RevenueCat-Api-Key`, `token`, JWT (`[REDACTED_JWT]`), email (`[REDACTED_EMAIL]`), PEM private key, và che đường dẫn file hệ thống khỏi `lab_ca_error`. |
| 11 | Kiểm tra toàn bộ 8 kịch bản thuê bao trên môi trường VPS Lab | **`PASS` (Cục bộ)** / **`PENDING` (VPS)** | Đã xác minh 8/8 kịch bản cục bộ bằng `check-api.mjs`; đã chuẩn bị `mvp/scripts/verify-vps-lab.mjs` để chạy kiểm chứng cả 8 kịch bản qua HTTPS trên VPS. |
| 12 | Chuẩn bị bộ test đối chứng Free và Gold hợp lệ trên app Locket chính thức | **`PASS` (Quy trình)** / **`BLOCKED` (Thiếu tài khoản & iPhone thực nghiệm)** | Đã lập quy trình 11 bước đối chứng tại [04_OFFICIAL_APP_TEST_PROTOCOL.md](04_OFFICIAL_APP_TEST_PROTOCOL.md); chưa có tài khoản StoreKit thật & thiết bị iPhone trong phiên này. |
| 13 | Kiểm tra sự nhất quán giữa giao diện và quyền lợi thực tế | **`PASS` (Lab Evaluation Engine)** / **`BLOCKED` (Trên app chính thức)** | `evaluateGoldPayload()` phân biệt rạch ròi `naive_ui_gold_displayed` vs `strict_server_gold_authorized` trên 8 fixture; kiểm chứng trên app chính thức bị chặn do thiếu tài khoản hợp lệ & thiết bị thật. |
| 14 | Cung cấp toàn bộ lệnh triển khai VPS theo đúng thứ tự | **`PASS`** | Đầy đủ lệnh copy/paste tuần tự từ A–Z trong [README.md](../README.md) và trong báo cáo bàn giao. |
| 15 | Cập nhật báo cáo nghiệm thu trung thực (`PASS`, `FAIL`, `PENDING`, `BLOCKED`) | **`PASS`** | Hoàn tất bảng phân loại 3 cấp độ & 15 hạng mục tại tài liệu này. |

---

## 3. Tóm tắt nghiệm thu theo 3 Cấp độ (Mục 12 gốc)

- **Cấp độ 1 (Hạ tầng mạng & chứng chỉ Lab):** **`PASS`** ở toàn bộ bài kiểm tra cấu hình, X.509, XML Plist và API cục bộ; **`PENDING`** đối với chạy trực tiếp Docker Compose + Caddy HTTPS + Reboot check trên Ubuntu VPS.
- **Cấp độ 2 (Hệ thống Lab xử lý 8 kịch bản thuê bao & bảo vệ dữ liệu):** **`PASS`** trên máy cục bộ (`check-api.mjs`); **`PENDING`** xác nhận qua HTTPS bằng `node scripts/verify-vps-lab.mjs https://$LAB_DOMAIN` sau khi lên VPS.
- **Cấp độ 3 (Ứng dụng Locket iOS chính thức):** **`BLOCKED`** — chưa đủ điều kiện thực nghiệm (cần iPhone vật lý + tài khoản Free/Gold được LocketLabs hoặc Apple StoreKit ủy quyền hợp lệ).
