# BÁO CÁO PHÂN TÍCH TÀI LIỆU, CHỨNG CHỈ, MOBILECONFIG, NODE.JS & DỮ LIỆU GOLD

## 1. Đối chiếu danh sách tệp đã đọc trong kho lưu trữ

Toàn bộ các tệp thuộc gói `LocketGold-Installer` và tài liệu thiết kế liên quan trong `Tai_lieu_thiet_ke/` đã được đọc trực tiếp. Ghi nhận tên tệp gốc tương ứng với các bản tải về có hậu tố `(2)`, `(3)`, `(5)`:

| Tên nêu trong yêu cầu | Đường dẫn thực tế trong repository | Kích thước | Vai trò thực tế |
| :--- | :--- | :---: | :--- |
| `LocketGold-Installer(3).zip` | `Tai_lieu_thiet_ke/LocketGold-Installer.zip` & thư mục `Tai_lieu_thiet_ke/LocketGold-Installer/` | 12,959 B | Bộ cài mẫu hoàn chỉnh (8 tệp bên trong). |
| `LocketGoldCA(2).cer` / `LocketGoldCA.cer` | `Tai_lieu_thiet_ke/LocketGold-Installer/LocketGoldCA.cer` & `amlongtruc-source/LocketGoldCA.cer` | 781 B | Chứng chỉ X.509 công khai định dạng DER nhị phân (`CN=LocketProxy CA`). |
| `LocketGold.mobileconfig` | `Tai_lieu_thiet_ke/LocketGold-Installer/LocketGold.mobileconfig` | 3,986 B | Hồ sơ cấu hình iOS XML Plist gồm 2 payload (Root CA + Encrypted DNS). |
| `LocketGold_Unlocked_XML.mobileconfig` | `Tai_lieu_thiet_ke/LocketGold-Installer/LocketGold_Unlocked_XML.mobileconfig` | 3,986 B | Bản sao y hệt từng byte của `LocketGold.mobileconfig` (không ký CMS). |
| `locket_gold_mitm_server(5).js` | `Tai_lieu_thiet_ke/locket_gold_mitm_server.js` | 3,319 B | Máy chủ Node.js HTTP giả lập phản hồi `/v1/subscribers/*`, `/v1/receipts` & chặn `adsbynimbus.com`. |
| `server.js` | `Tai_lieu_thiet_ke/LocketGold-Installer/server.js` | 7,726 B | Máy chủ Node.js HTTP phát trang tải `.mobileconfig` + giả lập JSON mở rộng (`subscriber_attributes`). |
| `package.json` | `Tai_lieu_thiet_ke/LocketGold-Installer/package.json` | 149 B | Khai báo `"type": "module"`, không có dependency ngoài, script `"start": "node server.js"`. |
| `Chay_Server.bat` | `Tai_lieu_thiet_ke/LocketGold-Installer/Chay_Server.bat` | 154 B | Script batch Windows chạy `node server.js`. |
| `HUONG_DAN_CAI_DAT.md` / `.txt` | `Tai_lieu_thiet_ke/LocketGold-Installer/HUONG_DAN_CAI_DAT.md` & `.txt` | 4,682 B | Tài liệu hướng dẫn người dùng cài đặt trên iPhone và mô tả cơ chế phân luồng 7 domain. |
| Tài liệu bổ sung trong repo | `Tai_lieu_thiet_ke/cotloicualocketgold.txt`, `amlongtruc-source/`, `locket.gold.zip` | — | Giải thích cơ chế tổng thể và kiến trúc mở rộng. |

---

## 2. Phân tích Root CA (`LocketGoldCA.cer`) — Mục 4

Kết quả kiểm tra nhị phân X.509 trực tiếp bằng Node.js `crypto.X509Certificate` (xem script `mvp/scripts/check-cert.mjs`):

| Thuộc tính X.509 | Giá trị đo được trực tiếp | Nhận xét bảo mật |
| :--- | :--- | :--- |
| **Subject** | `CN=LocketProxy CA, O=Local Research, C=VN` | Phân biệt với tên hiển thị `LocketGold CA` trong `.mobileconfig`. |
| **Issuer** | `CN=LocketProxy CA, O=Local Research, C=VN` | Chứng chỉ tự ký (`Subject == Issuer`, `verify(publicKey) === true`). |
| **Serial Number** | `01` | Số sê-ri tuần tự đơn giản (`0x01`). |
| **Public Key** | `RSA 2048-bit`, số mũ công khai `e = 65537` | Khóa công khai chuẩn RSA-2048 (nằm ở `SubjectPublicKeyInfo`). |
| **Signature Algorithm** | `sha256WithRSAEncryption` (`1.2.840.113549.1.1.11`) | Thuật toán ký SHA-256 với RSA. |
| **Basic Constraints** | `CA: TRUE` (OID `2.5.29.19`) | Hợp lệ vai trò Root CA. |
| **Key Usage** | **Không có (`has_key_usage_extension: false`)** | Thiếu phần mở rộng `KeyUsage` (`keyCertSign`, `cRLSign`) và thiếu `NameConstraints` giới hạn tên miền. |
| **Thời hạn chứng chỉ** | `Sep 26 04:44:42 2026 GMT` → `Sep 26 04:44:42 2036 GMT` (10 năm) | Hợp lệ trong hiện tại (`2026-12-05`); dài 3.650 ngày. |
| **SHA-256 Fingerprint** | `16:2C:34:B4:EB:9C:15:42:4D:DE:28:4B:72:9F:A7:0D:35:0C:EB:91:E5:EC:ED:1A:AA:49:FD:E3:B5:85:AF:F1` | Trùng khớp giữa cả 2 bản `LocketGold-Installer/LocketGoldCA.cer` và `amlongtruc-source/LocketGoldCA.cer`. |
| **Định dạng DER / PEM / Base64** | File `.cer` là DER nhị phân dài **781 byte**; bên trong `.mobileconfig` là khối `<data>` Base64; có thể chuyển đổi tương đương sang PEM (`-----BEGIN CERTIFICATE-----`). | **Chỉ là chứng chỉ công khai.** |

### Đối chiếu với `.mobileconfig` & kiểm tra Private Key
1. Giải mã Base64 từ thẻ `<data>` trong cả `LocketGold.mobileconfig` và `LocketGold_Unlocked_XML.mobileconfig` đều thu được chuỗi **781 byte** trùng khớp **100%** với `LocketGoldCA.cer` (`Buffer.equals === true`).
2. **Không tồn tại bất kỳ Private Key nào** (`-----BEGIN ... PRIVATE KEY-----`) trong toàn bộ thư mục `LocketGold-Installer/`. Khối Base64 dài trong `.mobileconfig` chỉ là phần dữ liệu DER công khai của chứng chỉ Root CA.
3. **Giới hạn kỹ thuật:** Do không có private key tương ứng của `CN=LocketProxy CA`, không thể dùng `LocketGoldCA.cer` để ký chứng chỉ máy chủ mới. Trong MVP, script `mvp/scripts/generate-lab-ca.sh` tạo một **Lab Root CA mới (ECDSA P-256, 365 ngày)** có **`NameConstraints` gắn chặt vào tên miền Lab sở hữu** (`$LAB_DOMAIN`) và từ chối tuyệt đối tên miền production bên thứ ba.

---

## 3. Phân tích XML Plist của `.mobileconfig` — Mục 5

### Cấu trúc thực tế của `LocketGold.mobileconfig` & `LocketGold_Unlocked_XML.mobileconfig`
- Cả hai tệp đều có kích thước **3.986 byte**, mở đầu bằng `<?xml version="1.0" encoding="UTF-8"?>` — **là XML Plist thuần chưa được ký số CMS/PKCS#7**.
  - **Mâu thuẫn 1 (Tài liệu vs Thực tế):** `HUONG_DAN_CAI_DAT.md` (dòng 9) mô tả `LocketGold.mobileconfig` là *"Hồ sơ cấu hình iOS đã ký chuẩn"*, nhưng thực tế file hoàn toàn không được ký CMS.
  - **Mâu thuẫn 2 (Comment vs Thực tế):** Dòng 56 ghi chú thích `redirect 2 domains`, nhưng mảng `SupplementalMatchDomains` (dòng 74–83) thực tế chứa **7 tên miền**:
    1. `api.revenuecat.com`
    2. `revenuecat.com`
    3. `firebaseremoteconfig.googleapis.com`
    4. `firebaseremoteconfigrealtime.googleapis.com`
    5. `firebaselogging.googleapis.com`
    6. `adsbynimbus.com`
    7. `locketlabs-locketcamera.adsbynimbus.com`

### Tác dụng từng trường và payload
- **`Configuration` (Gốc):** `PayloadDisplayName = "Locket Gold"`, `PayloadIdentifier = "com.locketgold.config"`, `PayloadUUID = 7EFC14CA-B59F-4BAD-B487-0C4FC0C4D3F4`, `PayloadVersion = 1`, `PayloadRemovalDisallowed = false`.
- **Payload 1 (`com.apple.security.root`):** Cài chứng chỉ gốc công khai (`PayloadIdentifier = com.locketgold.ca`, `PayloadUUID = 80330486-E9C7-4EBB-83E8-1BCA82B6E780`). Chỉ khi người dùng vào *Cài đặt tin cậy chứng nhận (Certificate Trust Settings)* gạt bật tin cậy toàn phần, iOS mới chấp nhận chứng chỉ TLS được ký bởi CA này cho lưu lượng HTTPS.
- **Payload 2 (`com.apple.dnsSettings.managed`):** `PayloadIdentifier = com.locketgold.dns`, `PayloadUUID = 2D829C72-2E62-4CBE-9294-052385226BEA`, cấu hình `DNSSettings.DNSProtocol = "HTTPS"`, `ServerURL = "https://dns.nodns.vn/dns-query"`. Do dùng `SupplementalMatchDomains`, iOS chỉ chuyển hướng 7 tên miền trong danh sách tới máy chủ DoH, còn các tên miền khác đi qua DNS mặc định.

### So sánh 4 chế độ cấu hình mạng iOS

| Chế độ cấu hình | Payload có trong `.mobileconfig` | Ảnh hưởng thực tế trên iOS | Bài kiểm thử phù hợp trong MVP |
| :--- | :--- | :--- | :--- |
| **1. Root CA Only** | `com.apple.security.root` | Tin cậy kết nối HTTPS tới máy chủ Lab sử dụng chứng chỉ ký từ Lab CA; không đổi luồng phân giải DNS của hệ thống. | Kiểm tra bắt tay TLS / API Lab HTTPS khi trỏ trực tiếp tới tên miền Lab sở hữu (`/api/mobileconfig/root_ca_only`). |
| **2. DNS Only** | `com.apple.dnsSettings.managed` | Chuyển hướng truy vấn DNS cho các domain khai báo trong `SupplementalMatchDomains` mà không cài đặt chứng chỉ tin cậy mới (chỉ hoạt động với TLS hợp lệ công khai như Let's Encrypt). | Kiểm tra hành vi phân luồng DNS cho domain Lab (`/api/mobileconfig/dns_only`, yêu cầu `DNS_SERVER_URL`). |
| **3. Root CA + DNS** | Cả `com.apple.security.root` & `com.apple.dnsSettings.managed` | Kết hợp tin cậy CA riêng và chuyển hướng DNS. Nếu nhắm vào domain bên thứ ba như tài liệu gốc -> trở thành kỹ thuật MITM. Trong MVP chỉ áp dụng cho `ALLOWED_LAB_DOMAINS`. | Kiểm thử đồng thời DNS + CA riêng trong phạm vi domain Lab (`/api/mobileconfig/root_ca_and_dns`). |
| **4. Không cấu hình tùy chỉnh** | Không cài profile | iPhone dùng DNS nhà mạng và Trust Store mặc định của Apple (chỉ tin cậy CA thương mại/Let's Encrypt). | Thử nghiệm tiêu chuẩn với Caddy + Let's Encrypt HTTPS hoặc tài khoản App Store chính thống (không cần DoH riêng). |

---

## 4. Phân tích mã nguồn Node.js gốc (`server.js` & `locket_gold_mitm_server.js`) — Mục 6

| Tiêu chí | `Tai_lieu_thiet_ke/LocketGold-Installer/server.js` (181 dòng) | `Tai_lieu_thiet_ke/locket_gold_mitm_server.js` (98 dòng) |
| :--- | :--- | :--- |
| **Imports** | `node:http`, `node:fs`, `node:path`, `node:os`, `node:url` | `node:http`, `node:dns` *(lưu ý: `dns` được import ở dòng 6 nhưng **không hề được sử dụng** trong file)* |
| **Kiến trúc Server** | Thuần HTTP (`http.createServer`), nghe `0.0.0.0:8080` (**không phải HTTPS**). | Thuần HTTP (`http.createServer`), nghe `PORT \|\| 8080` (**không phải HTTPS**, bất chấp file comment ghi proxy HTTPS). |
| **Routes xử lý** | `GET /`, `/index.html`, `/LocketGold.mobileconfig`, `/dns`, `/v1/subscribers/*`, `/v1/receipts`. | `/v1/subscribers/*`, `/v1/receipts`, bắt host `adsbynimbus.com`, route mặc định trả JSON `{ status: 'ok', spoofIp }`. |
| **Request parsing** | Dùng `new URL(req.url, ...)`, `decodeURIComponent(parts[2] \|\| 'locket_user')` — **không có `try/catch`**, dễ bị crash `URIError` nếu nhận `%` sai định dạng. Không kiểm tra HTTP method trên `/v1/*`. | Giống `server.js`, hoàn toàn bỏ qua HTTP body khi nhận `POST /v1/receipts` (không đọc hay xác thực biên lai/JWS). |
| **Headers & Status Code** | `/` trả `200 text/html`; `.mobileconfig` trả `200 application/x-apple-aspen-config`; `/v1/*` trả `200 application/json`; `adsbynimbus.com` trả `204`; 404 JSON cho path khác. | `/v1/*` trả `200 application/json`, `X-RevenueCat-ETag: "locket_gold_spoof_v1"`, `Access-Control-Allow-Origin: *`; `adsbynimbus.com` trả `204`. |
| **Cấu trúc Subscriber** | `buildLocketGoldPayload()` trả tĩnh 4 khóa entitlement (`Gold`, `gold`, `locket_gold`, `profile_badge`), 2 subscriptions (`locket_1600_1y`, `locket_gold_annual`), `store_transaction_id: '490003094202846'`, hạn `2099-12-31T23:59:59Z`, và 6 trường `subscriber_attributes`. | `buildLocketGoldSubscriberResponse()` trả 2 khóa entitlement (`Gold`, `pro`), 1 subscription (`locket_1600_1y`), hạn `2099-12-31T23:59:59Z`, không có `subscriber_attributes`. |
| **Xử lý quảng cáo** | Kiểm tra `(req.headers.host \|\| '').includes('adsbynimbus.com')` -> trả HTTP `204 No Content`. | Kiểm tra tương tự -> trả HTTP `204 No Content`. |
| **Biến môi trường** | `PORT` (mặc định `8080`). | `MITM_PORT` (mặc định `8080`), `SPOOF_IP` (chỉ in vào JSON status, không dùng để phân giải DNS). |
| **Thiếu sót cốt lõi** | Không có TLS/HTTPS; không xác thực biên lai Apple StoreKit / JWS; không kiểm tra chữ ký hay nguồn tin cậy; không quản lý trạng thái hết hạn/thu hồi; trộn lẫn HTML installer với API thuê bao. | Không có TLS termination; không làm máy chủ DoH như chú thích; trả tĩnh `Gold` cho mọi UID kể cả người dùng Free hoặc chuỗi rỗng. |

---

## 5. Phân tích cấu trúc dữ liệu Gold & 8 kịch bản nghiên cứu — Mục 7

### Vai trò 15 trường dữ liệu thuê bao RevenueCat / StoreKit
- `subscriber`: Gốc chứa toàn bộ hồ sơ thuê bao của người dùng hiện tại.
- `entitlements`: Danh sách quyền logic mà ứng dụng đọc để mở khóa giao diện/tính năng (chỉ xuất hiện khi đang có hiệu lực).
- `Gold` / `pro`: Hai khóa entitlement mà ứng dụng Locket kiểm tra (`Gold` là khóa chính, `pro` xuất hiện trong cấu hình đối chiếu).
- `subscriptions`: Từ điển các giao dịch gói đăng ký gốc theo từng `product_identifier` — dùng để đối chiếu chéo trạng thái giao dịch thật với `entitlements`.
- `product_identifier`: Mã sản phẩm gói thuê bao trên App Store (ví dụ `locket_1600_1y`, `locket_gold_annual`).
- `purchase_date` / `original_purchase_date`: Thời điểm mua kỳ hiện tại và thời điểm mua lần đầu tiên (ISO 8601 UTC).
- `expires_date`: Mốc thời gian hết hạn quyền lợi; giá trị `<= now` đồng nghĩa hết hạn.
- `original_app_user_id`: Định danh gốc (Firebase UID) gắn liền với vòng đời thuê bao của người dùng.
- `ownership_type`: Phân biệt tự mua (`PURCHASED`) với chia sẻ gia đình (`FAMILY_SHARED`).
- `period_type`: Phân biệt giai đoạn thông thường (`normal`), dùng thử (`trial`), hoặc ưu đãi (`intro`).
- `is_sandbox`: Cờ boolean phân biệt biên lai Apple Sandbox/Xcode (`true`) với App Store Production (`false`).
- `refunded_at`: Thời điểm giao dịch bị Apple hoàn tiền/thu hồi — nếu khác `null`, quyền lợi **phải bị hủy ngay lập tức** bất kể `expires_date`.
- `unsubscribe_detected_at`: Thời điểm phát hiện người dùng tắt tự động gia hạn; quyền vẫn giữ đến `expires_date` nếu chưa `refunded_at`.

### Kết quả đánh giá 8 kịch bản fixture trong MVP (`mvp/src/fixtures.js`)

| Kịch bản (`/api/fixtures/:scenario`) | UI ngây thơ hiển thị Gold? | Máy chủ nghiêm ngặt cấp quyền Gold? | Chênh lệch UI/Server? | Lý do từ chối được phát hiện |
| :--- | :---: | :---: | :---: | :--- |
| `valid` | Có | **Có** (chỉ trong Lab) | Không | Không (đủ entitlement, subscription, không refund, chưa hết hạn) |
| `expired` | Không | Không | Không | `missing_gold_entitlement` |
| `revoked` | Không | Không | Không | `missing_gold_entitlement` (kèm `refunded_at != null`) |
| `nonexistent` | Không | Không | Không | `missing_gold_entitlement` |
| `missing_fields` | Có (nếu không check null) | Không | **Có** | `missing_expires_date`, `missing_product_identifier`, `missing_matching_subscription` |
| `inconsistent` | Có (đọc `2099`) | Không | **Có** | `subscription_refunded`, `subscription_expired` |
| `unverified` | Có | Không | **Có** | `missing_cryptographic_verification` |
| `ui_server_desync` | Có | Không | **Có** | `server_feature_authorization_denied` |
