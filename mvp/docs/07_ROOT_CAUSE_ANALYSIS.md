# BÁO CÁO PHÂN TÍCH NGUYÊN NHÂN GỐC TOÀN DIỆN (`07_ROOT_CAUSE_ANALYSIS.md`)

- **Ngày lập:** `2026-12-05`
- **Bối cảnh thực nghiệm:** Người vận hành đã triển khai lên VPS, tải `.mobileconfig`, cài đặt trên iPhone, bật tin cậy Root CA, xóa và tải lại ứng dụng Locket chính thức từ App Store nhưng **không xuất hiện trạng thái Gold và không có chức năng Gold**.
- **Quy tắc bằng chứng:** Mọi nhận định đều trích dẫn trực tiếp từ tệp nguồn, dòng mã, SHA-256 hoặc kết quả đo thực tế. Tuyệt đối **không** khẳng định Locket sử dụng TLS Pinning, Ed25519, Trusted Entitlements hoặc StoreKit 2 khi chưa có bằng chứng trực tiếp; **không** đánh đồng việc VPS chạy, `.mobileconfig` tải được, Root CA cài được hoặc JSON Lab trả Gold là thành công của mục tiêu nghiên cứu.

---

## 1. So sánh khác biệt kiến trúc: Tài liệu gốc vs MVP hiện tại (& Nhánh Python cũ)

> **Lưu ý kiến trúc song song:** Trong kho lưu trữ tồn tại đồng thời nhánh Python/FastAPI trước đó ([app/main.py](../../app/main.py), [app/profile.py](../../app/profile.py), [app/routers/subscribers.py](../../app/routers/subscribers.py), [compose.staging.yaml](../../compose.staging.yaml) — container `locket_staging_api` cổng `18000`) và nhánh Node.js tối giản mới ([mvp/](../README.md) — container `locket_mvp_lab_api` cổng `18080`). Bảng dưới đây đối chiếu trực tiếp **Tài liệu gốc** với **MVP hiện tại (`mvp/`)**, có ghi chú phân biệt với nhánh Python cũ khi liên quan đến vận hành VPS.

| Thành phần | Tài liệu gốc (`Tai_lieu_thiet_ke/`) | MVP hiện tại (`mvp/`) | Khác biệt cốt lõi | Ảnh hưởng tới kết quả iPhone | Bằng chứng trực tiếp |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Mobileconfig** | Tệp tĩnh `3.986 B` (`LocketGold.mobileconfig`) gồm 2 payload: Root CA + DoH. | XML sinh động theo 3 chế độ (`root_ca_only`, `dns_only`, `root_ca_and_dns`); mặc định là `root_ca_only` (chỉ có Root CA). | MVP tách riêng DNS và CA; mặc định **không** có `DNSSettings`. | iPhone cài `root_ca_only` không chuyển hướng bất kỳ truy vấn DNS nào. | `Tai_lieu_thiet_ke/LocketGold-Installer/LocketGold.mobileconfig:26-85`, `mvp/src/mobileconfig.js:140-191`. |
| **Root CA** | `LocketGoldCA.cer` (`CN=LocketProxy CA`, RSA 2048, 10 năm, không `KeyUsage`, không `NameConstraints`). | ECDSA P-256 (`CN=Locket Research Lab Root CA (<domain>)`), 365 ngày, bắt buộc `keyUsage` và `nameConstraints=critical,permitted;DNS:${CLEAN_DOMAIN}`. | CA của MVP bị khóa phạm vi vào đúng 1 tên miền Lab sở hữu. | Bật Full Trust trên iPhone chỉ có hiệu lực cho `$LAB_DOMAIN`, không áp dụng cho tên miền ngoài. | `mvp/scripts/check-cert.mjs:15-43`, `mvp/scripts/generate-lab-ca.sh:44-69`. |
| **Private key** | **Không có** private key trong toàn bộ `Tai_lieu_thiet_ke/`. | Sinh trên VPS trong `certs/private/` (`0700`/`0600`), **không** commit Git, **không** nhúng vào `.mobileconfig`. | MVP tự quản lý khóa bí mật Lab an toàn; gói gốc không thể tái lập TLS proxy. | Không ảnh hưởng tới app chính thức vì chỉ ký cho tên miền Lab. | `check-cert.mjs:62-73` (`private_key_in_reference_package: false`), `mvp/.gitignore`, `generate-lab-ca.sh:29,60-89`. |
| **DNS** | `SupplementalMatchDomains` liệt kê 7 domain bên thứ ba (`api.revenuecat.com`, `googleapis.com`, `adsbynimbus.com`, ...). | `BLOCKED_THIRD_PARTY_DOMAINS` chặn cứng toàn bộ domain bên thứ ba; chỉ cho phép `ALLOWED_LAB_DOMAINS`. | MVP cấm tuyệt đối chuyển hướng DNS của Locket, RevenueCat, Firebase, Nimbus, Apple. | Lưu lượng DNS của Locket vẫn đi thẳng qua DNS nhà mạng/iOS tới máy chủ thật. | `LocketGold.mobileconfig:74-83`, `mvp/src/config.js:12-54`, `mvp/src/mobileconfig.js:104-110`. |
| **DoH** | Trỏ tới dịch vụ bên thứ ba `https://dns.nodns.vn/dns-query`; `locket_gold_mitm_server.js` import `dns` nhưng không cài DoH. | Tắt mặc định (`DNS_SERVER_URL=` rỗng → `custom_doh: "disabled"`); nếu bật cũng bị giới hạn vào domain Lab. | MVP không chạy DoH server và không trỏ `dns.nodns.vn`. | Không có quá trình phân giải DNS giả mạo nào xảy ra trên iPhone. | `locket_gold_mitm_server.js:6`, `mvp/.env.example:22`, `mvp/src/server.js:215`. |
| **HTTPS** | `server.js` và `locket_gold_mitm_server.js` đều dùng `http.createServer` (HTTP thuần, không HTTPS). | `mvp/src/server.js` nghe HTTP sau `caddy` TLS tự động (`Caddyfile`), hỗ trợ trực tiếp `https.createServer` khi cấu hình cert/key. | MVP tách TLS termination qua Caddy với security headers. | Trình trạng hiện tại trên VPS `103.118.29.159:443` **đang lỗi bắt tay TLS** (`ERR_SSL_TLSV1_ALERT_INTERNAL_ERROR`) khi đo từ ngoài. | `LocketGold-Installer/server.js:132`, `locket_gold_mitm_server.js:63`, `mvp/Caddyfile:1-15`, đo TLS ngày `2026-12-05`. |
| **TLS** | Mô tả MITM HTTPS qua `LocketProxy CA`, không có code TLS thực tế. | Caddy TLS chuẩn công khai (hoặc Leaf ECDSA P-256 180 ngày `SAN=DNS:${CLEAN_DOMAIN}`). | TLS chỉ phục vụ giao tiếp hợp lệ với `$LAB_DOMAIN`, không chặn bắt kết nối ngoài. | Kết nối TLS của app Locket tới backend production hoàn toàn không bị can thiệp. | `generate-lab-ca.sh:50-87`, `mvp/scripts/verify-vps-lab.mjs:69-85`. |
| **Node.js** | `server.js` (`181` dòng) & `locket_gold_mitm_server.js` (`98` dòng): thiếu `try/catch`, dễ crash `URIError`, không sanitizer, không test tự động. | Node `v22` ESM (`0` dependency ngoài), xử lý `400/405/413/422/500`, `sanitizer.js`, 4 bộ script kiểm thử tự động. | MVP ổn định, không rò rỉ dữ liệu nhạy cảm, không UI/DB dư thừa. | Đảm bảo độ tin cậy ở tầng API Lab; không tạo tác động lên app chính thức. | `mvp/package.json`, `mvp/src/server.js:188-386`, `mvp/src/sanitizer.js:1-89`. |
| **Subscription API** | Giả lập `/v1/subscribers/:uid` & `/v1/receipts`, bỏ qua body receipt, trả tĩnh Gold `2099` cho mọi UID. | Chỉ có `/api/fixtures/:scenario` gắn header `X-Lab-Simulated: true`; không giả danh `/v1/subscribers/*`. | MVP tách hẳn khỏi endpoint RevenueCat thật; dùng để nghiên cứu 8 kịch bản dữ liệu. | App Locket không bao giờ gọi `/api/fixtures/:scenario`. | `LocketGold-Installer/server.js:151-161`, `mvp/src/fixtures.js:5-7,230-236`. |
| **Entitlement** | `server.js` trả 4 khóa (`Gold`, `gold`, `locket_gold`, `profile_badge`); `locket_gold_mitm_server.js` trả 2 khóa (`Gold`, `pro`). | `fixtures.js` trả cấu trúc mô phỏng `Gold`/`pro` kèm `evaluateGoldPayload()` đối chiếu chéo `subscriptions`, `refunded_at`, `expires_date`, chữ ký. | Tài liệu gốc tự mâu thuẫn schema; MVP bổ sung engine đánh giá strict vs naive. | Chỉ có tác dụng chứng minh logic đánh giá trong Lab, không cấp quyền cho Locket. | `LocketGold-Installer/server.js:63-68`, `locket_gold_mitm_server.js:21-34`, `mvp/src/fixtures.js:243-269`. |
| **Feature flags** | `Tai_lieu_thiet_ke/` không có cơ chế feature flag server-side thật; `amlongtruc-source` chỉ mô phỏng UI web. | MVP không chứa feature flags ứng dụng; nhánh Python cũ có `LabGoldFeatures` tại `/api/lab/accounts/{id}/features`. | MVP giữ tối giản, không gán cờ tính năng của Locket. | Không có cờ tính năng nào được nạp vào app Locket. | `app/routers/subscribers.py:23-30`, `mvp/src/server.js` (không có route feature flags). |
| **Cơ chế xác thực quyền lợi** | Tin tuyệt đối phản hồi JSON proxy, không kiểm tra chữ ký số hay StoreKit receipt. | `evaluateGoldPayload()` phân biệt cờ `signature_present` và `server_authorized`; `POST /api/test-results` chặn `level=3, status=PASS` từ `lab_fixture` bằng `HTTP 422`. | MVP buộc phân tách dữ liệu mô phỏng với bằng chứng xác thực thật. | Chống ngộ nhận kết quả Lab là xác thực giao dịch thật. | `mvp/src/fixtures.js:258-266`, `mvp/src/server.js:126-144`. |
| **Trạng thái giao diện (UI)** | Mặc định coi cứ có JSON `entitlements.Gold` là mở giao diện Gold. | Trường `naive_ui_gold_displayed` trong `evaluateGoldPayload()` mô hình hóa client đọc nông JSON. | Cho phép tái hiện tình trạng `ui_server_desync` trong Lab. | Trên app thật của bạn: tài khoản là Free nên UI hiển thị Free là đúng. | `mvp/src/fixtures.js:207-221,247-266`. |
| **Quyền sử dụng tính năng phía máy chủ** | Không có backend Locket; không kiểm chứng được tính năng nào đòi hỏi backend Locket kiểm tra. | Trường `strict_server_gold_authorized` yêu cầu đồng thời đủ trường, khớp `subscriptions`, chưa hết hạn, chưa hoàn tiền, có chữ ký và `server_authorized`. | MVP mô hình hóa yêu cầu xác thực phía máy chủ; thực tế trên Locket cần test đối chứng bằng tài khoản thật. | Máy chủ Locket chính thức vẫn nhận diện tài khoản Free của bạn và giữ toàn bộ giới hạn Free. | `mvp/src/fixtures.js:250-267`, `mvp/docs/06_AUTHORIZED_APP_TESTING_PLAN.md`. |

### Phân loại thực tế các thành phần
- **Đang hoạt động thực tế (đã chạy kiểm chứng cục bộ):** Các endpoint API Node.js của MVP (`mvp/src/server.js`), bộ kiểm tra X.509/Plist/API (`check-cert.mjs`, `check-plist.mjs`, `check-api.mjs`), cơ chế che giấu dữ liệu nhạy cảm (`sanitizer.js`), DNS `A` của `locketgold/mock.lab/sub.lab.vuthanhluan.bond`, và Caddy HTTP cổng `:80` (`308`).
- **Chỉ là dữ liệu thử nghiệm:** Toàn bộ 8 kịch bản tại `/api/fixtures/:scenario` (`mvp/src/fixtures.js`), `server.js` & `locket_gold_mitm_server.js` trong `Tai_lieu_thiet_ke/`, `amlongtruc-source/` (shell web tĩnh + `invites.json`).
- **Chưa được chứng minh / Đang lỗi ngoài mạng:** Kết nối HTTPS `:443` và DNS `lab.vuthanhluan.bond` trên VPS `103.118.29.159` (đang `FAIL` từ ngoài); commit thực tế đang chạy bên trong VPS (chưa có SSH); cơ chế bảo vệ nội bộ của ứng dụng Locket App Store (chưa có bằng chứng trực tiếp).

---

## 2. Kiểm tra `mobileconfig` thực tế từ VPS & Đối chiếu phiên bản

### 2.1. Thực trạng truy cập file `.mobileconfig` trực tiếp từ VPS `103.118.29.159`
- Khi kiểm tra từ máy ngoài ngày `2026-12-05`:
  - `https://lab.vuthanhluan.bond/api/mobileconfig/root_ca_only` **không kết nối được** vì `lab.vuthanhluan.bond` trả `ENOTFOUND` (chưa có bản ghi DNS `A`).
  - Các tên miền đã có DNS `A` về `103.118.29.159` (`locketgold.vuthanhluan.bond`, `mock.lab.vuthanhluan.bond`, `sub.lab.vuthanhluan.bond`) khi kết nối tới `:443` đều trả lỗi `ERR_SSL_TLSV1_ALERT_INTERNAL_ERROR`.
  - **Kết luận trung thực:** **Không thể tải trực tiếp file `.mobileconfig` đang phát từ VPS** từ bên ngoài trong phiên này (`BLOCKED BY DNS/TLS`), do đó **chưa thể xác nhận trực tiếp** trên VPS đang phát file từ `mvp` (cổng `18080`) hay từ `locket_staging_api` (cổng `18000` của `app/profile.py`) hay từ `locketgold_domain_caddy`.

### 2.2. Đối chiếu cấu trúc 3 nguồn sinh `.mobileconfig` trong repository

| Thuộc tính kiểm tra | File gốc (`Tai_lieu_thiet_ke/`) | MVP (`mvp/src/mobileconfig.js`) | Nhánh Python cũ (`app/profile.py`) |
| :--- | :--- | :--- | :--- |
| **SHA-256** | Cố định `d146d3c9c7f327fa08c2164d167c8bfdb9347f7cf08ddb38006bbb4e7cb46ac3` (`3.986 B`) | **Biến thiên mỗi lần gọi** vì `PayloadUUID` sinh mới bằng `crypto.randomUUID()` | **Biến thiên** (`uuid4()` mỗi lần gọi `build_profile`) |
| **PayloadContent / PayloadType** | `com.apple.security.root` + `com.apple.dnsSettings.managed` | Mặc định `root_ca_only`: **chỉ** `com.apple.security.root` (`dns_only` / `root_ca_and_dns` yêu cầu `DNS_SERVER_URL` rõ ràng) | `com.apple.dnsSettings.managed` + tùy chọn `com.apple.security.root` |
| **PayloadIdentifier** | `com.locketgold.config`, `com.locketgold.ca`, `com.locketgold.dns` | `bond.vuthanhluan.lab.profile.<mode>`, `bond.vuthanhluan.lab.ca`, `bond.vuthanhluan.lab.dns` | `bond.vuthanhluan.locketgold.profile`, `.dns`, `.root-ca` |
| **PayloadUUID** | Cố định (`7EFC14CA-...`, `80330486-...`, `2D829C72-...`) | UUID v4 chữ hoa sinh động, duy nhất cho root và từng payload | UUID v4 chữ hoa sinh động |
| **Root CA nhúng & Fingerprint** | `CN=LocketProxy CA`, `SHA-256 = 16:2C:34:B4:...` | `CN=Locket Research Lab Root CA (<LAB_DOMAIN>)` sinh bởi `generate-lab-ca.sh` (tùy `LAB_CA_CERT_PATH`) | Chứng chỉ cấu hình trong `ROOT_CA_PATH` / `ROOT_CA_PEM` |
| **Phạm vi hiệu lực, NameConstraints, KeyUsage** | CA 10 năm; **không** `NameConstraints`; **không** `KeyUsage` | CA 365 ngày; `KeyUsage=critical,keyCertSign,cRLSign`; `NameConstraints=critical,permitted;DNS:${CLEAN_DOMAIN}` | Yêu cầu `CA:TRUE`, tự ký; kiểm tra `key_cert_sign` nếu có `KeyUsage` |
| **DNSSettings** | `HTTPS`, `https://dns.nodns.vn/dns-query`, 7 domain bên thứ ba | `root_ca_only`: **không có**; `dns_only`/`root_ca_and_dns`: chỉ `ALLOWED_LAB_DOMAINS` | `HTTPS`, NextDNS hoặc `DOH_SERVER_URL`, tùy chọn `SupplementalMatchDomains` |
| **XML Plist, Phiên bản, Gỡ bỏ** | XML Plist 1.0 không ký CMS, `PayloadVersion=1`, `PayloadRemovalDisallowed=false` | XML Plist 1.0 không ký CMS, `PayloadVersion=1`, `PayloadRemovalDisallowed=false` | XML Plist 1.0 không ký CMS, `PayloadVersion=1`, `PayloadRemovalDisallowed=false` |

### 2.3. Lệnh kiểm tra trực tiếp `.mobileconfig` đang chạy trên VPS (chủ dự án tự chạy qua SSH)
Lệnh dưới đây kiểm tra đồng thời cổng `18080` (`mvp`), cổng `18000` (`locket_staging_api` nếu còn chạy) và trích xuất SHA-256 + thông số XML + CA nhúng (không in bí mật):

```bash
# Kiểm tra file mobileconfig thực tế từ container MVP (port 18080)
curl -fsS -o /tmp/vps_mvp.mobileconfig http://127.0.0.1:18080/api/mobileconfig/root_ca_only && \
  sha256sum /tmp/vps_mvp.mobileconfig && \
  grep -E '<key>(PayloadDisplayName|PayloadIdentifier|PayloadType|PayloadRemovalDisallowed|ServerURL)</key>|<string>' /tmp/vps_mvp.mobileconfig

# Trích xuất & kiểm tra X.509 certificate được nhúng bên trong /tmp/vps_mvp.mobileconfig
python3 -c "import plistlib,subprocess; d=plistlib.load(open('/tmp/vps_mvp.mobileconfig','rb')); [print(p['PayloadType'],p['PayloadIdentifier'],p.get('DNSSettings')) for p in d['PayloadContent']]; certs=[p['PayloadContent'] for p in d['PayloadContent'] if p['PayloadType']=='com.apple.security.root']; certs and subprocess.run(['openssl','x509','-inform','DER','-noout','-subject','-issuer','-dates','-fingerprint','-sha256','-ext','keyUsage,nameConstraints'], input=certs[0])"

# Kiểm tra xem có đang tải nhầm từ nhánh Python cũ (port 18000) hay không:
curl -sI http://127.0.0.1:18000/download-profile | head -n 10
```

### 2.4. Cài đặt thành công `.mobileconfig` chứng minh được gì và KHÔNG chứng minh được gì?
- **Chứng minh được:** (1) Tệp là XML Plist đúng chuẩn Apple (`Configuration`), `PayloadUUID` hợp lệ; (2) Cho phép người dùng cài vào iOS và gỡ bỏ bình thường (`PayloadRemovalDisallowed = false`); (3) Nếu có `com.apple.security.root`, chứng chỉ DER bên trong hợp lệ về cú pháp X.509 và được đưa vào Trust Store người dùng.
- **KHÔNG chứng minh được:** (1) Không chứng minh lưu lượng của Locket đang đi qua VPS (đặc biệt khi dùng `root_ca_only` không có `DNSSettings`); (2) Không chứng minh chứng chỉ có hiệu lực ngoài phạm vi `NameConstraints`; (3) Không chứng minh iOS/app Locket đã thay đổi dữ liệu thuê bao hoặc cấp quyền Gold.

---

## 3. Kiểm tra Root CA và HTTPS

### 3.1. Đối chiếu X.509 giữa Root CA gốc và Lab Root CA của MVP

| Thông số | Root CA tài liệu gốc (`LocketGoldCA.cer`) | Lab Root CA MVP (`mvp/scripts/generate-lab-ca.sh`) |
| :--- | :--- | :--- |
| **Subject & Issuer** | `CN=LocketProxy CA, O=Local Research, C=VN` (tự ký) | `C=VN, O=Security Research Lab, CN=Locket Research Lab Root CA (<LAB_DOMAIN>)` (tự ký) |
| **Certificate Chain** | Chỉ 1 chứng chỉ Root đơn lẻ (`781 B` DER) | Root CA (`pathlen:0`) ký Leaf TLS (`SAN=DNS:${CLEAN_DOMAIN}`); không chấp nhận CA trung gian hoặc domain ngoài |
| **Fingerprint (SHA-256)** | `16:2C:34:B4:EB:9C:15:42:4D:DE:28:4B:72:9F:A7:0D:35:0C:EB:91:E5:EC:ED:1A:AA:49:FD:E3:B5:85:AF:F1` | Sinh mới duy nhất mỗi lần chạy `generate-lab-ca.sh` trên VPS |
| **Public Key** | RSA `2048-bit` (`e = 65537`), `sha256WithRSAEncryption` | ECDSA P-256 (`prime256v1`), `ecdsa-with-SHA256` |
| **Tương ứng Cert ↔ Private Key** | **Không thể kiểm chứng / không có private key** trong `Tai_lieu_thiet_ke/` | Đảm bảo bằng lệnh `openssl verify -CAfile lab-root-ca.pem lab-leaf.pem` ở dòng 93 của `generate-lab-ca.sh` |
| **Thời hạn hiệu lực** | `2026-09-26` → `2036-09-26` (10 năm) | Root CA: `365` ngày; Leaf TLS: `180` ngày (tuân thủ giới hạn <= 398 ngày của Apple) |
| **Phạm vi tin cậy** | Không có `NameConstraints`, không có `KeyUsage` | `keyUsage = critical,keyCertSign,cRLSign` + `nameConstraints = critical,permitted;DNS:${CLEAN_DOMAIN}` |

### 3.2. Cấu hình HTTPS trên VPS & Chứng chỉ TLS của Caddy
- Trong thiết kế [mvp/Caddyfile](../Caddyfile): Caddy lắng nghe `{$LAB_DOMAIN:lab.vuthanhluan.bond}`, tự cấp chứng chỉ TLS công khai (ACME/Let's Encrypt), gắn header `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` và reverse proxy tới `lab-api:8080`.
- **Thực trạng đo trực tiếp trên `103.118.29.159` ngày `2026-12-05`:**
  - Cổng `:80` phản hồi `HTTP 308` từ `Caddy`.
  - Cổng `:443` **thất bại** (`ERR_SSL_TLSV1_ALERT_INTERNAL_ERROR`) cho toàn bộ SNI thử nghiệm (`locketgold.vuthanhluan.bond`, `lab.vuthanhluan.bond`, `mock.lab.vuthanhluan.bond`, `sub.lab.vuthanhluan.bond`, `vuthanhluan.bond`). Nguyên nhân thường gặp của cảnh báo TLS `internal_error` ở Caddy là container Caddy chưa có chứng chỉ cho hostname được hỏi (ví dụ site block chỉ cấu hình một domain khác, chưa trỏ DNS `lab.vuthanhluan.bond`, hoặc bị rate-limit/lỗi ACME challenge). Cần xem `docker logs locketgold_domain_caddy` trên VPS để xác định chính xác.

### 3.3. Tại sao bật Root CA trên iPhone KHÔNG đồng nghĩa ứng dụng nhận được quyền Gold?
1. **Root CA chỉ là neo tin cậy mật mã (Trust Anchor) ở tầng Transport (TLS):** Nó chỉ quy định hệ điều hành có chấp nhận chữ ký TLS cho một máy chủ hay không, hoàn toàn **không chứa** thông tin tài khoản, biên lai hay quyền thuê bao.
2. **Không có chuyển hướng lưu lượng của Locket:** Lab Root CA của MVP có `NameConstraints` khóa vào `$LAB_DOMAIN`, và `.mobileconfig` mặc định không định tuyến DNS của Locket/RevenueCat. App Locket vẫn kết nối tới máy chủ production bằng chứng chỉ gốc công khai có sẵn trong iOS.
3. **Giả sử ngay cả khi một ứng dụng kết nối tới máy chủ Lab:** Việc cài CA chỉ cho phép kết nối TLS thành công, không tự động biến tài khoản Free thành Gold trên backend chính thức của LocketLabs.

---

## 4. Kiểm tra VPS và Phiên bản Mã nguồn

### 4.1. Những gì đã xác minh được từ Repo & Đo đạc từ ngoài (`2026-12-05`)
- **Commit mới nhất trên `origin/main`:** `72e816e4d171d882d6fd17e37342cf3a613b018f` (`2026-12-05 23:15:32 +0700`, `feat(mvp): harden research MVP for VPS deployment and verification`). Lưu ý: các file mới cập nhật cục bộ (`mvp/scripts/verify-vps-lab.mjs`, `mvp/docs/02..07`, `mvp/README.md`) hiện đang ở working tree máy bạn, **chưa** push lên `origin/main`.
- **Dữ liệu hạ tầng đã ghi nhận từ các lần bạn cung cấp log trước đây:** Trên VPS `/opt/locketgold_system` từng chạy `locket_staging_api` (`compose.staging.yaml`, cổng `127.0.0.1:18000->8000`) và `locketgold_domain_caddy` (`0.0.0.0:80/443`, `file=`, ngoài compose staging).
- **DNS record đo thực tế (`2026-12-05`):**
  - `locketgold.vuthanhluan.bond` → `103.118.29.159`
  - `mock.lab.vuthanhluan.bond` → `103.118.29.159`
  - `sub.lab.vuthanhluan.bond` → `103.118.29.159`
  - `vuthanhluan.bond` → `172.67.200.175, 104.21.85.10` (Cloudflare)
  - `lab.vuthanhluan.bond` → **không có bản ghi `A`** (`ENOTFOUND`).
- **HTTPS:** Đang lỗi TLS `:443` từ ngoài (`ERR_SSL_TLSV1_ALERT_INTERNAL_ERROR`).

### 4.2. Giới hạn xác minh & Lệnh chẩn đoán an toàn trên VPS
Do môi trường hiện tại **không có kết nối SSH trực tiếp tới `103.118.29.159`**, các thông số bên trong VPS (commit đang checkout, container đang chạy, Caddy/Node logs, `.env`, cổng mở thực tế, thời điểm deploy) hiện ở trạng thái **`UNCONFIRMED / BLOCKED`**. Vui lòng chạy bộ lệnh an toàn dưới đây trên VPS (lọc bỏ toàn bộ khóa/token/mật khẩu/cookie):

```bash
cd /opt/locketgold_system
echo "=== 1. GIT COMMIT & STATUS ==="
git log -1 --format="%H %ci %s"
git status --short

echo "=== 2. CONTAINERS, IMAGES & PORTS ==="
docker ps --format "table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"
ss -tulpn | grep -E ':(80|443|8000|8080|18000|18080|18443|18448)\b' || true

echo "=== 3. SAFE ENV CHECK (NO SECRETS) ==="
grep -E '^(PORT|HOST|LAB_DOMAIN|ALLOWED_LAB_DOMAINS|LAB_LOOPBACK_PORT|CADDY_HTTP_PORT|CADDY_HTTPS_PORT|LAB_CA_CERT_PATH|DNS_SERVER_URL|LOG_LEVEL|APP_ENV)=' mvp/.env 2>/dev/null || echo "No mvp/.env"

echo "=== 4. HEALTH & CERT INFO ON LOOPBACK ==="
curl -fsS http://127.0.0.1:18080/health || echo "mvp loopback 18080 down"
curl -fsS http://127.0.0.1:18080/api/cert/info || true
curl -fsS http://127.0.0.1:18000/api/ready || echo "staging 18000 down"

echo "=== 5. LOGS (SANITIZED) ==="
docker logs --tail=30 locket_mvp_lab_api 2>/dev/null || true
docker logs --tail=40 locketgold_domain_caddy 2>/dev/null | grep -viE 'authorization|cookie|token|secret|password|key' || true
docker logs --tail=30 locket_mvp_caddy 2>/dev/null | grep -viE 'authorization|cookie|token|secret|password|key' || true
```

> **Cách nhận biết VPS có đang chạy nhầm phiên bản cũ hay không:**
> - Nếu `docker ps` chỉ thấy `locket_staging_api` (`:18000`) và `locketgold_domain_caddy`, không thấy `locket_mvp_lab_api` (`:18080`) → VPS **chưa chạy MVP** mà vẫn đang chạy nhánh Python cũ (hoặc bạn đã tải `.mobileconfig` từ cổng `18000` chứ không phải `18080`).
> - Nếu `/tmp/vps_mvp.mobileconfig` hoặc file tải về trên iPhone có `<string>Locket Gold</string>` + `ServerURL` trỏ `dns.nextdns.vn` / `dns.nodns.vn` → đó **không phải** hồ sơ `root_ca_only` của MVP (`Locket Security Research Lab (root_ca_only)`).

---

## 5. Phân tích dữ liệu thuê bao (`Tai_lieu_thiet_ke/` vs `mvp/src/fixtures.js` & `app/models.py`)

### 5.1. Ý nghĩa các trường dữ liệu thuê bao
1. **`subscriber`:** Đối tượng gốc chứa toàn bộ hồ sơ thuê bao của người dùng (`aliases`, `app_user_id`, `entitlements`, `subscriptions`, `first_seen`, `last_seen`).
2. **`entitlements`:** Từ điển quyền logic mà SDK/client đọc để hiển thị trạng thái (ví dụ khóa `Gold` hoặc `pro`). Có thể bị giả mạo nếu không có chữ ký xác thực từ nguồn tin cậy.
3. **`subscriptions`:** Từ điển giao dịch thuê bao gốc theo mã sản phẩm, lưu trạng thái gốc từ App Store (`expires_date`, `refunded_at`, `ownership_type`, `is_sandbox`, `unsubscribe_detected_at`).
4. **`product_identifier`:** Định danh gói sản phẩm trên App Store (ví dụ `locket_1600_1y`, `locket_gold_annual` trong tài liệu tham khảo).
5. **`expires_date`:** Thời điểm hết hạn quyền lợi theo UTC ISO 8601; nếu `<= now`, quyền phải hết hiệu lực.
6. **`purchase_date`:** Thời điểm mua/gia hạn chu kỳ hiện tại (`original_purchase_date` là lần mua đầu tiên).
7. **`original_app_user_id`:** Mã định danh gốc của người dùng (trên hệ sinh thái Firebase/Locket thường là UID).
8. **`subscription_status`:** Trạng thái tổng hợp tính từ vòng đời thuê bao. Trong `app/models.py:7,91-140`, `compute_entitlement_status()` phân thành 5 trạng thái (`active`, `expired`, `revoked`, `pending`, `unauthorized`); trong `mvp/src/fixtures.js:243-269`, `evaluateGoldPayload()` kiểm tra chéo `entitlements.Gold` với `subscriptions[product_identifier]`, `refunded_at`, `expires_date`, `signature_present` và `server_authorized`.
9. **`feature flags`:** Cờ bật/tắt tính năng chi tiết (như `LabGoldFeatures` trong `app/routers/subscribers.py:23-30`: chỉ mở khi `status == 'active'`). Trong MVP, không giả lập feature flags riêng để tránh đánh đồng với quyền backend Locket.

### 5.2. Phân biệt 4 khái niệm cốt lõi

| Khái niệm | Bản chất kỹ thuật | Có cấp quyền Gold thật trên Locket chính thức không? |
| :--- | :--- | :---: |
| **1. JSON mô phỏng quyền Gold** | Dữ liệu tĩnh hoặc fixture trong `server.js` / `mvp/src/fixtures.js` (`X-Lab-Simulated: true`). | **KHÔNG** — chỉ là mẫu dữ liệu phục vụ kiểm thử cấu trúc và logic. |
| **2. Quyền Gold đã được xác thực** | Giao dịch hợp lệ được Apple App Store / StoreKit xác nhận và backend LocketLabs ghi nhận cho đúng tài khoản. | **CÓ** — là nguồn chân lý duy nhất cho thuê bao thật. |
| **3. Giao diện Gold (UI State)** | Huy hiệu, nút hoặc màn hình hiển thị trạng thái Gold trên iOS app (có thể lệch nếu client tin cache cũ hoặc dữ liệu chưa xác thực). | **KHÔNG TỰ ĐỦ** — chỉ phản ánh lớp hiển thị của client. |
| **4. Quyền sử dụng tính năng thực tế** | Việc backend Locket chấp nhận và phân phối nội dung Gold (video dài Gold, Private Posts, bộ lọc/hiệu ứng đặc quyền) tới tài khoản nhận. | **CÓ** — là bằng chứng cuối cùng về phân quyền phía máy chủ. |

### 5.3. Kết quả kiểm tra 8 kịch bản trong môi trường Lab (`mvp/src/fixtures.js` & `check-api.mjs`)
Đã chạy kiểm chứng trực tiếp bằng `node e:\locketgold\mvp\scripts\check-api.mjs` (`PASS`):
- `valid` → `naive_ui = true`, `strict_server = true` *(chỉ trong ngữ cảnh Lab fixture, không phải biên lai App Store)*.
- `expired` (`Free/hết hạn`), `revoked` (`refunded_at != null`), `nonexistent` (`Free chưa mua`) → `naive_ui = false`, `strict_server = false`.
- `missing_fields`, `inconsistent` (`entitlements 2099` nhưng `subscriptions` đã `refunded` + `expired`), `unverified` (`signature_present: false`), `ui_server_desync` (`server_authorized: false`) → `naive_ui = true`, **`strict_server = false`** (`ui_server_desync = true`).

---

## 6. Kiểm tra hành vi trên ứng dụng Locket chính thức

1. **Xóa và cài lại Locket ảnh hưởng thế nào đến dữ liệu cục bộ?**
   - Xóa ứng dụng làm mất toàn bộ sandbox dữ liệu cục bộ (cache UI, UserDefaults, file tạm thuộc container của app trên iOS). Khi tải lại từ App Store và đăng nhập lại, ứng dụng buộc truy vấn lại trạng thái tài khoản và giao dịch trực tiếp từ dịch vụ chính thức.
2. **Trạng thái thuê bao có thay đổi hay không?**
   - **Không.** Tài khoản thử nghiệm vẫn là tài khoản Free trên hệ thống của LocketLabs/Apple; không có bất kỳ giao dịch mua hàng hay thay đổi entitlement nào phát sinh.
3. **Ứng dụng Locket có sử dụng dịch vụ Lab nào theo cấu hình hiện tại không?**
   - **Không.** Toàn bộ cấu hình của MVP (`root_ca_only`, `NameConstraints`, `BLOCKED_THIRD_PARTY_DOMAINS`) ngăn tuyệt đối mọi sự điều hướng hay kết nối từ app chính thức vào Lab API.
4. **Không xuất hiện Gold có phải hành vi đúng với kiến trúc hiện tại không?**
   - **Đúng hoàn toàn.** Đây là bằng chứng cho thấy ranh giới bảo mật của MVP hoạt động chính xác và ứng dụng chính thức phản ánh đúng trạng thái Free thực tế của tài khoản.
5. **Những bằng chứng nào còn thiếu để xác minh hành vi của ứng dụng chính thức?**
   - Cần môi trường được Locket cấp phép (TestFlight / StoreKit Sandbox / Staging / Research Build) cùng bộ 5 tài khoản đối chứng (`Free`, `Gold hợp lệ`, `Gold hết hạn`, `Gold bị thu hồi`, `Receiver R`) theo quy trình tại [06_AUTHORIZED_APP_TESTING_PLAN.md](06_AUTHORIZED_APP_TESTING_PLAN.md).
   - **Tuyên bố kỷ luật bằng chứng:** Hiện **chưa có bằng chứng trực tiếp** (mã nguồn, binary hoặc lưu lượng giải mã hợp lệ) nên **không khẳng định** Locket chính thức có dùng TLS Pinning, Ed25519, Trusted Entitlements hay StoreKit 2 hay không.

---

## 7. Phân tích Nguyên nhân Gốc (Sắp xếp theo mức độ ảnh hưởng)

| Mã & Trạng thái | Mô tả vấn đề | File & Dòng mã liên quan | Bằng chứng thực tế | Mức độ ảnh hưởng | Cách kiểm chứng | Phương án khắc phục hợp lệ | Tiêu chí xác nhận đã xử lý |
| :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| **`RC-01` `[CONFIRMED]`** | Thiết kế cô lập của MVP cố ý không chuyển hướng lưu lượng và không cấp quyền cho app Locket chính thức (`root_ca_only` không có DNS, chặn domain thứ 3, `fixtures.js` độc lập). | `mvp/src/config.js:12-54`, `mvp/src/mobileconfig.js:140-160`, `mvp/src/fixtures.js:5-7,230-236` | `check-plist.mjs` (`root_ca_only` có `dnsProtocol: null`), `check-api.mjs` xác nhận `X-Lab-Simulated: true`, thực tế trên iPhone không hiện Gold. | **Cao nhất** *(Giải thích trực tiếp kết quả iPhone)* | Cài `root_ca_only`, kiểm tra *Settings → VPN & Device Management → DNS* (không có DNS Locket/RevenueCat). | **Không sửa đổi** — đây là ranh giới an toàn bắt buộc của Lab. Để nghiên cứu hành vi Locket, dùng môi trường được cấp phép ở `RC-05`. | Giữ nguyên cấu trúc MVP; mọi kết quả Cấp độ 3 dùng tài khoản/build được cấp phép. |
| **`RC-02` `[CONFIRMED]`** | Lab Root CA gắn `nameConstraints=critical,permitted;DNS:${CLEAN_DOMAIN}` giới hạn phạm vi tin cậy chỉ trong tên miền Lab. | `mvp/scripts/generate-lab-ca.sh:48,54`, `mvp/src/mobileconfig.js:80-99` | Kiểm tra mã `generate-lab-ca.sh` và định nghĩa Leaf SAN `DNS:${CLEAN_DOMAIN}`. | **Cao** *(Giải thích vì sao bật Root CA không tác động tới app)* | Chạy `openssl x509 -in certs/public/lab-root-ca.cer -inform DER -noout -text` trên VPS. | **Không sửa đổi** — đảm bảo không trở thành CA ký chứng chỉ giả mạo bên thứ ba. | `NameConstraints` tiếp tục khớp duy nhất `$LAB_DOMAIN`. |
| **`RC-03` `[FAIL]`** | DNS `lab.vuthanhluan.bond` chưa trỏ (`ENOTFOUND`) và Caddy trên `103.118.29.159:443` trả lỗi `ERR_SSL_TLSV1_ALERT_INTERNAL_ERROR` cho mọi SNI thử nghiệm. | `mvp/Caddyfile:1`, `mvp/.env.example:6-12`, `mvp/scripts/verify-vps-lab.mjs:69-85` | Đo trực tiếp ngày `2026-12-05`: DNS `lab.vuthanhluan.bond` rỗng; `HTTP :80` trả `308`, `TLS :443` lỗi `internal_error`; `verify-vps-lab.mjs` fail `ENOTFOUND`. | **Cao** *(Chặn nghiệm thu HTTPS VPS & Cấp độ 1–2 từ ngoài)* | Chạy `Resolve-DnsName`, probe TLS `:443` và `verify-vps-lab.mjs https://$LAB_DOMAIN`. | Trỏ bản ghi DNS `A` cho `$LAB_DOMAIN` về `103.118.29.159`, kiểm tra `docker logs` Caddy trên VPS để cấp chứng chỉ TLS hợp lệ và proxy đúng tới `127.0.0.1:18080`. | `verify-vps-lab.mjs https://$LAB_DOMAIN` đạt 100% (`TLS authorized=true`, API & burst `PASS`). |
| **`RC-04` `[CONFIRMED]`** | Bộ tài liệu gốc `Tai_lieu_thiet_ke/` thiếu thành phần cốt lõi (không có private key CA, không có DoH server thực tế, không có HTTPS/TLS, tự mâu thuẫn schema & chú thích). | `Tai_lieu_thiet_ke/LocketGold-Installer/LocketGoldCA.cer`, `LocketGold.mobileconfig:56,74-83`, `locket_gold_mitm_server.js:2,6,21-34,63`, `server.js:63-88,132` | `check-cert.mjs` (`private_key_in_reference_package: false`), `check-plist.mjs`, so sánh 2 file JS. | **Cao** *(Không thể xác minh độc lập cơ chế tài liệu gốc)* | Đọc trực tiếp từng file và chạy `check-cert.mjs`, `check-plist.mjs`. | Không dựa vào tuyên bố chưa kiểm chứng của tài liệu gốc; thực hiện kiểm chứng trên build/tài khoản hợp lệ. | Đã ghi nhận đầy đủ tại `05_CREDIBILITY_AND_RESEARCH_REPORT.md`. |
| **`RC-05` `[BLOCKED]`** | Thiếu tài khoản đối chứng hợp lệ (`Free`, `Gold`, `Expired`, `Revoked`), thiết bị nhận `R`, và quyền truy cập TestFlight / StoreKit Sandbox / Staging từ Locket. | `mvp/src/server.js:126-144`, `mvp/docs/06_AUTHORIZED_APP_TESTING_PLAN.md` | Chưa có bản ghi kiểm thử Cấp độ 3 hợp lệ (`official_app_sandbox` / `official_app_production`). | **Cao** *(Chặn nghiệm thu Cấp độ 3 trên app chính thức)* | Kiểm tra `GET /api/test-results` và đối chiếu yêu cầu Cấp độ 3. | Xin cấp phép từ Locket theo danh sách 3 bảng ở Mục 4 tài liệu `06_AUTHORIZED_APP_TESTING_PLAN.md`. | Hoàn tất `TC-01` → `TC-12` trên đủ 4 trạng thái tài khoản & máy nhận `R`. |
| **`RC-06` `[SUSPECTED]`** | VPS có khả năng đang chạy nhầm/song song container cũ (`locket_staging_api:18000`, `locketgold_domain_caddy`) hoặc chưa pull commit mới nhất / chưa chạy `mvp/docker-compose.yml`. | `compose.staging.yaml:15-46`, `mvp/docker-compose.yml:2-45` | Log user cung cấp trước đó cho thấy `locket_staging_api` (`18000`) & `locketgold_domain_caddy` chạy sẵn trên VPS; chưa xác minh lại qua SSH sau triển khai mới nhất. | **Trung bình – Cao** *(Có thể làm iPhone tải nhầm mobileconfig bản cũ)* | Chạy bộ lệnh SSH chẩn đoán ở Mục 4.2 trên VPS (`docker ps`, `curl 127.0.0.1:18080`, `git log -1`). | Chuẩn hóa routing Caddy trên VPS sao cho domain Lab trỏ đúng `locket_mvp_lab_api`, tách biệt với staging cũ (hoặc dừng dịch vụ cũ nếu không dùng). | `curl` vào URL HTTPS công khai trả đúng JSON `/health` của `locket-gold-security-research-mvp` và `.mobileconfig` `bond.vuthanhluan.lab.profile.root_ca_only`. |
| **`RC-07` `[UNCONFIRMED]`** | Cơ chế kiểm tra & phòng thủ nội bộ thực sự của app Locket App Store (có dùng TLS Pinning, Ed25519, Trusted Entitlements, StoreKit 2, hay server-side gating từng tính năng nào). | `mvp/docs/05_CREDIBILITY_AND_RESEARCH_REPORT.md` (Mục 2) | Chưa có mã nguồn Locket, chưa có bản build nghiên cứu hay traffic giải mã hợp lệ. | **Chưa xác định** | Chỉ kiểm chứng được khi có Research Build / Staging / TestFlight được cấp phép. | Tuyệt đối không suy đoán; ghi nhận đúng quan sát hộp đen khi chạy `TC-01` → `TC-12`. | Có biên bản quan sát trực tiếp từ môi trường được cấp phép. |
| **`RC-08` `[PASS]`** | Bộ kiểm thử cục bộ MVP (`check-cert`, `check-plist`, `check-api`, `verify-vps-lab` loopback) hoạt động chính xác và giữ nguyên giới hạn bảo mật Lab. | `mvp/scripts/check-cert.mjs`, `check-plist.mjs`, `check-api.mjs`, `verify-vps-lab.mjs` | Cả 4 script chạy ngày `2026-12-05` sau lần sửa cuối cùng đều trả mã thoát `0` (`PASS`). | **Kiểm chứng đạt phạm vi cục bộ** | Chạy `node mvp/scripts/check-cert.mjs` v.v. | Không cần sửa logic kiểm thử cục bộ; chỉ chạy lại `verify-vps-lab.mjs` lên URL HTTPS VPS sau khi sửa `RC-03`. | `verify-vps-lab.mjs https://$LAB_DOMAIN` đạt `PASS` từ bên ngoài. |

---

## 8. Trả lời trực tiếp 12 câu hỏi & Kết luận trạng thái hệ thống

1. **Tại sao tôi đã cài mobileconfig và bật Root CA nhưng Locket vẫn không hiện Gold?**
   Vì 3 lý do đã chứng minh (`CONFIRMED`): (a) `.mobileconfig` mặc định của MVP (`root_ca_only`) không chuyển hướng DNS nào và `config.js` chặn cứng domain của Locket/RevenueCat; (b) Lab Root CA bị `NameConstraints` giới hạn chỉ dùng cho tên miền Lab; (c) Dữ liệu Gold trong `fixtures.js` chỉ là JSON mô phỏng nội bộ Lab, ứng dụng Locket vẫn lấy trạng thái Free thật từ máy chủ chính thức.
2. **VPS có đang chạy đúng phiên bản không?**
   **Chưa xác nhận được trực tiếp (`UNCONFIRMED / BLOCKED`)** do không có SSH và cổng HTTPS `:443` trên `103.118.29.159` đang lỗi từ ngoài. Đáng chú ý, repo cục bộ có các cập nhật docs/script mới chưa push lên `origin/main` (`72e816e`), và trước đó VPS từng chạy `locket_staging_api` (`:18000`), nên cần chạy bộ lệnh ở Mục 4.2 để xác nhận VPS không tải nhầm bản cũ.
3. **Mobileconfig tải về có đúng phiên bản không?**
   **Chưa thể kết luận cho file thực tế phát từ VPS (`BLOCKED BY DNS/TLS`)** vì không tải được từ ngoài mạng. Hãy chạy 3 dòng kiểm tra `/tmp/vps_mvp.mobileconfig` ở Mục 2.3 trên VPS để đối chiếu `PayloadIdentifier` (`bond.vuthanhluan.lab.profile.root_ca_only`) với file gốc hoặc file của Python cũ (`bond.vuthanhluan.locketgold.profile`).
4. **Root CA có hoạt động đúng phạm vi thiết kế không?**
   **Đúng theo thiết kế mã nguồn (`CONFIRMED` trên script `generate-lab-ca.sh`)**, vì CA bị giới hạn nghiêm ngặt bằng `NameConstraints` vào `$LAB_DOMAIN` và không can thiệp vào bất kỳ kết nối nào của ứng dụng Locket. *(Chứng chỉ cụ thể đang nằm trên VPS cần xác nhận lại qua SSH theo Mục 2.3.)*
5. **HTTPS có hoạt động không?**
   **KHÔNG (`FAIL`)** khi đo trực tiếp tới VPS `103.118.29.159` ngày `2026-12-05`: `lab.vuthanhluan.bond` chưa có bản ghi DNS `A` (`ENOTFOUND`), và cổng `:443` trên `locketgold/mock.lab/sub.lab.vuthanhluan.bond` đều trả `ERR_SSL_TLSV1_ALERT_INTERNAL_ERROR`.
6. **Dữ liệu Gold hiện tại thực chất được sử dụng ở đâu?**
   Chỉ được dùng tại API nghiên cứu `GET /api/fixtures/:scenario` trên Lab (`mvp/src/fixtures.js`) và bộ test tự động (`check-api.mjs`, `verify-vps-lab.mjs`) để phân tích sự khác biệt giữa UI ngây thơ và xác thực máy chủ nghiêm ngặt.
7. **Có bằng chứng ứng dụng Locket sử dụng dữ liệu Lab không?**
   **Không.** Ngược lại, mọi bằng chứng hiện có (`BLOCKED_THIRD_PARTY_DOMAINS`, `NameConstraints`, và kết quả thực tế bạn quan sát trên iPhone) đều chứng minh ứng dụng Locket **không** sử dụng dữ liệu Lab.
8. **Tài liệu gốc có đủ để chứng minh cơ chế được mô tả không?**
   **Không (`CONFIRMED`).** `Tai_lieu_thiet_ke/` thiếu private key CA, thiếu DoH server, thiếu TLS/HTTPS, mâu thuẫn giữa file hướng dẫn/chú thích/2 file `.js`, và không kèm bằng chứng mạng hay phiên bản ứng dụng đối chứng.
9. **Những nguyên nhân nào đã được xác nhận?**
   `RC-01` (cô lập MVP), `RC-02` (`NameConstraints` Lab CA), `RC-03` (`FAIL` DNS `lab.vuthanhluan.bond` & TLS `:443` trên VPS), `RC-04` (thiếu sót & mâu thuẫn tài liệu gốc), và `RC-05` (`BLOCKED` do thiếu tài khoản/build được Locket cấp phép).
10. **Những giả thuyết nào chưa được kiểm chứng?**
    `RC-06` (khả năng VPS chạy song song/nhầm service cũ chưa check được qua SSH) và `RC-07` (cơ chế bảo vệ nội bộ của Locket chính thức như TLS Pinning, Ed25519, Trusted Entitlements, StoreKit 2 hay ranh giới kiểm tra server-side từng tính năng).
11. **Cần thêm điều kiện gì để kiểm thử trên ứng dụng được Locket cấp phép?**
    Cần văn bản ủy quyền phạm vi, lời mời TestFlight hoặc bản build nghiên cứu/staging hỗ trợ StoreKit Sandbox, đặc tả tính năng Gold client/server, và bộ 5 tài khoản đối chứng (`Free`, `Gold hợp lệ`, `Expired`, `Revoked`, `Receiver R`) theo [06_AUTHORIZED_APP_TESTING_PLAN.md](06_AUTHORIZED_APP_TESTING_PLAN.md).
12. **Những phần nào của MVP cần sửa và những phần nào không cần sửa?**
    - **KHÔNG cần sửa:** Mã nguồn ứng dụng MVP (`mvp/src/config.js`, `mobileconfig.js`, `fixtures.js`, `sanitizer.js`, `server.js`, `generate-lab-ca.sh`) — các kiểm tra cục bộ đều `PASS` và giữ đúng ranh giới an toàn.
    - **CẦN sửa (vận hành VPS & đồng bộ):** (1) Cấu hình bản ghi DNS `A` cho `$LAB_DOMAIN` trỏ `103.118.29.159`; (2) Sửa cấu hình Caddy trên VPS để khắc phục lỗi TLS `:443` `ERR_SSL_TLSV1_ALERT_INTERNAL_ERROR` và trỏ đúng `lab-api:8080`; (3) Đồng bộ/push các cập nhật `verify-vps-lab.mjs` & `docs/` lên Git rồi chạy lại `verify-vps-lab.mjs https://$LAB_DOMAIN`.

### Kết luận trạng thái thực tế của hệ thống
- **Phạm vi mã nguồn & kiểm thử cục bộ MVP:** Đạt yêu cầu nghiên cứu tối giản (`PASS` cục bộ).
- **Hạ tầng HTTPS/DNS trên VPS thực tế (`103.118.29.159`):** **CHƯA ĐẠT (`FAIL`)** do thiếu DNS `lab.vuthanhluan.bond` và lỗi TLS `:443`, cần xử lý trước khi nghiệm thu Cấp độ 1–2 trên VPS.
- **Kiểm chứng trên ứng dụng Locket iOS:** **BỊ CHẶN (`BLOCKED`)** do chưa có môi trường/tài khoản được Locket cấp phép; việc không hiện Gold khi thử nghiệm trên App Store là kết quả đúng với giới hạn kỹ thuật và đạo đức nghiên cứu của MVP.
