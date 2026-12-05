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
| `scripts/verify-vps-lab.mjs` (cục bộ) | `mvp/src/server.js` + `node mvp/scripts/verify-vps-lab.mjs http://127.0.0.1:<port>` | Xác minh kịch bản chạy `verify-vps-lab.mjs`: `/health`, `/api/connection-check`, 8 fixtures, lỗi `400`/`405`/`413`/`422` và stability burst `10/10 HTTP 200` (chỉ kiểm chứng script cục bộ, không thay thế kiểm thử VPS). | **PASS** *(cục bộ)* |

---

## 1B. Bằng chứng kiểm tra trực tiếp VPS `103.118.29.159` (`2026-12-05`)

Kiểm tra trực tiếp từ máy nghiên cứu tới hạ tầng VPS hiện tại bằng DNS và TLS/HTTP probe:

| Kiểm tra thực tế | Lệnh / Đối tượng đo | Kết quả quan sát trực tiếp | Trạng thái |
| :--- | :--- | :--- | :---: |
| Phân giải DNS `locketgold.vuthanhluan.bond` | `Resolve-DnsName locketgold.vuthanhluan.bond -Type A` | Trả về bản ghi `A 103.118.29.159` (`TTL 300`). | **PASS** |
| Phân giải DNS `lab.vuthanhluan.bond` | `Resolve-DnsName lab.vuthanhluan.bond -Type A` | Không có bản ghi DNS (`ENOTFOUND`). | **FAIL** |
| Kiểm tra HTTP cổng `80` trên VPS | `GET http://103.118.29.159/health` (`Host: lab.vuthanhluan.bond` & `locketgold.vuthanhluan.bond`) | `Caddy` phản hồi `HTTP 308` chuyển hướng sang `https://...` (cổng `80` mở và Caddy đang chạy). | **PASS** |
| Bắt tay TLS cổng `443` trên VPS | TLS connect tới `103.118.29.159:443` với SNI `locketgold.vuthanhluan.bond`, `lab.vuthanhluan.bond`, `vuthanhluan.bond` | Cả 3 SNI đều trả về lỗi `ERR_SSL_TLSV1_ALERT_INTERNAL_ERROR` (Caddy từ chối bắt tay TLS / chưa cấp được chứng chỉ hợp lệ cho site tương ứng). | **FAIL** |
| End-to-end HTTPS MVP trên VPS | `node mvp/scripts/verify-vps-lab.mjs https://lab.vuthanhluan.bond` | Thất bại ở bước đầu tiên do `getaddrinfo ENOTFOUND lab.vuthanhluan.bond`. | **FAIL** |

> **Hành động cần làm trên VPS (`103.118.29.159`) để mở khóa HTTPS & hoàn tất `verify-vps-lab.mjs`:**
> 1. Trỏ bản ghi DNS `A` cho `lab.vuthanhluan.bond` về `103.118.29.159` (hoặc cấu hình `LAB_DOMAIN` bằng tên miền đã có DNS A trỏ về VPS).
> 2. Kiểm tra Docker/Caddy trên VPS (`docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"` và `docker logs --tail=60 locketgold_domain_caddy`) vì cổng `:443` hiện đang báo `ERR_SSL_TLSV1_ALERT_INTERNAL_ERROR`; bảo đảm Caddy nắm đúng site block & cấp được chứng chỉ TLS cho `lab.vuthanhluan.bond` tới upstream `127.0.0.1:18080`.
> 3. Chạy lại `node scripts/verify-vps-lab.mjs https://lab.vuthanhluan.bond` sau khi DNS & Caddy TLS ổn định.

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
| 6 | Kiểm tra HTTPS, firewall và các cổng dịch vụ | **`FAIL` (Đo từ ngoài ngày `2026-12-05`)** | Cổng `80` mở (Caddy trả `308`), nhưng `lab.vuthanhluan.bond` chưa có bản ghi DNS `A` (`ENOTFOUND`) và bắt tay TLS `:443` tại `103.118.29.159` trả `ERR_SSL_TLSV1_ALERT_INTERNAL_ERROR` cho cả `locketgold.vuthanhluan.bond` lẫn `lab.vuthanhluan.bond`. Cần sửa DNS & cấu hình Caddy trên VPS. |
| 7 | Kiểm tra endpoint tải mobileconfig và `Content-Type` | **`PASS` (Cục bộ)** / **`BLOCKED BY TLS/DNS` (VPS)** | `check-api.mjs` xác minh cục bộ `GET` & `HEAD /api/mobileconfig/root_ca_only` trả `200` + `application/x-apple-aspen-config`. Trên VPS bị chặn bởi lỗi DNS/TLS `:443` ở Mục #6. |
| 8 | Kiểm tra file mobileconfig có thể cài đặt và gỡ bỏ trên iPhone | **`PASS` (Cài đặt & Plist)** / **`PENDING` (Xác nhận Remove Profile)** | `check-plist.mjs` xác nhận `PayloadRemovalDisallowed = false`. Người dùng đã xác nhận cài `.mobileconfig` MVP + bật Root CA trust trên iPhone thật và quan sát không xuất hiện Gold trên app chính thức (khớp ranh giới cô lập của MVP). Cần xác nhận thêm thao tác bấm *Remove Profile* trên iPhone để đóng hạng mục gỡ bỏ. |
| 9 | Kiểm tra request lỗi, JSON không hợp lệ, request quá lớn (`> 64 KiB`) và xử lý ngoại lệ | **`PASS`** | `check-api.mjs` xác minh trực tiếp: malformed URL `%E0%A4%A` (`400`), malformed JSON (`400`), sai HTTP method (`405` + `Allow`), payload `> 64 KiB` (`413 Payload Too Large` không sập socket), thiếu CA (`400`), và bọc toàn bộ handler bằng `try/catch` (`500`). |
| 10 | Kiểm tra API không làm lộ thông tin nhạy cảm | **`PASS`** | `sanitizer.js` + `check-api.mjs` xác minh che giấu `Authorization`, `Cookie`, `X-RevenueCat-Api-Key`, `token`, JWT (`[REDACTED_JWT]`), email (`[REDACTED_EMAIL]`), PEM private key, và che đường dẫn file hệ thống khỏi `lab_ca_error`. |
| 11 | Kiểm tra toàn bộ 8 kịch bản thuê bao trên môi trường VPS Lab | **`PASS` (Cục bộ)** / **`BLOCKED BY TLS/DNS` (VPS)** | Đã xác minh 8/8 kịch bản cục bộ bằng `check-api.mjs`; khi chạy `verify-vps-lab.mjs https://lab.vuthanhluan.bond` ngày `2026-12-05` bị lỗi `ENOTFOUND` do DNS & TLS ở Mục #6 chưa hoàn tất. |
| 12 | Chuẩn bị bộ test đối chứng Free, Gold hợp lệ, hết hạn & bị thu hồi trên app được cấp phép | **`PASS` (Quy trình)** / **`BLOCKED` (Chờ cấp quyền & tài khoản Locket)** | Đã lập đầy đủ phương án StoreKit Sandbox, TestFlight, Staging & bộ test đối chứng 4 trạng thái tại [04_OFFICIAL_APP_TEST_PROTOCOL.md](04_OFFICIAL_APP_TEST_PROTOCOL.md) và [06_AUTHORIZED_APP_TESTING_PLAN.md](06_AUTHORIZED_APP_TESTING_PLAN.md). |
| 13 | Kiểm tra sự nhất quán giữa giao diện và quyền lợi thực tế | **`PASS` (Lab Evaluation Engine)** / **`BLOCKED` (Trên app chính thức)** | `evaluateGoldPayload()` phân biệt rạch ròi `naive_ui_gold_displayed` vs `strict_server_gold_authorized` trên 8 fixture; bộ test tách cột UI vs máy nhận `R` cho app chính thức xem [06_AUTHORIZED_APP_TESTING_PLAN.md](06_AUTHORIZED_APP_TESTING_PLAN.md). |
| 14 | Cung cấp toàn bộ lệnh triển khai VPS theo đúng thứ tự | **`PASS`** | Đầy đủ lệnh copy/paste tuần tự từ A–Z trong [README.md](../README.md) và trong báo cáo bàn giao. |
| 15 | Cập nhật báo cáo nghiệm thu trung thực (`PASS`, `FAIL`, `PENDING`, `BLOCKED`) | **`PASS`** | Hoàn tất bảng phân loại 3 cấp độ & 15 hạng mục tại tài liệu này. |

---

## 3. Tóm tắt nghiệm thu theo 3 Cấp độ (Mục 12 gốc)

- **Cấp độ 1 (Hạ tầng mạng & chứng chỉ Lab):** **`PASS`** ở toàn bộ bài kiểm tra cấu hình, X.509, XML Plist và API cục bộ; **`FAIL`** ở kiểm thử HTTPS ngoài trên VPS `103.118.29.159` (`lab.vuthanhluan.bond` chưa có DNS `A` và cổng `:443` báo `ERR_SSL_TLSV1_ALERT_INTERNAL_ERROR`).
- **Cấp độ 2 (Hệ thống Lab xử lý 8 kịch bản thuê bao & bảo vệ dữ liệu):** **`PASS`** trên máy cục bộ (`check-api.mjs` và `verify-vps-lab.mjs` chạy loopback); **`BLOCKED BY TLS/DNS`** khi chạy qua `https://lab.vuthanhluan.bond` trên VPS cho tới khi xử lý Mục #6.
- **Cấp độ 3 (Ứng dụng Locket iOS chính thức / được cấp phép):** **`BLOCKED`** — chưa đủ điều kiện thực nghiệm (cần iPhone vật lý đối chứng + tài khoản Free/Gold/Expired/Revoked hoặc TestFlight/StoreKit Sandbox được LocketLabs ủy quyền hợp lệ; kế hoạch chi tiết tại [06_AUTHORIZED_APP_TESTING_PLAN.md](06_AUTHORIZED_APP_TESTING_PLAN.md)). Ghi nhận thực tế: cài `.mobileconfig` MVP + bật Root CA trust + cài lại Locket App Store không kích hoạt Gold, đúng với thiết kế cô lập Lab ([05_CREDIBILITY_AND_RESEARCH_REPORT.md](05_CREDIBILITY_AND_RESEARCH_REPORT.md)).
