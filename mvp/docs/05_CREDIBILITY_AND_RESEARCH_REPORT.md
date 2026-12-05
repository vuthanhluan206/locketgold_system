# BÁO CÁO NGHIÊN CỨU NGUYÊN NHÂN GỐC, ĐỘ TIN CẬY TÀI LIỆU & KẾ HOẠCH KIỂM THỬ ĐỐI CHỨNG

- **Ngày lập báo cáo:** `2026-12-05`
- **Phạm vi đối chiếu:** Toàn bộ thư mục gốc `Tai_lieu_thiet_ke/` và mã nguồn nghiên cứu `mvp/` (thuần Node.js, không Admin UI, không database, không quản lý UID, không giả mạo giao dịch production).
- **Nguyên tắc bằng chứng (Epistemic Rule):** Mọi kết luận kỹ thuật đều tách bạch rạch ròi giữa **Dữ kiện đã được chứng minh trực tiếp (`CONFIRMED`)** từ tệp/lệnh đo được với **Giả thuyết chưa được chứng minh (`UNCONFIRMED`)**. Tuyệt đối **không** khẳng định ứng dụng Locket iOS chính thức sử dụng TLS Pinning, RevenueCat Trusted Entitlements, chữ ký Ed25519 hay StoreKit 2 khi chưa có bằng chứng trực tiếp từ mã nguồn, file thực thi hoặc lưu lượng mạng hợp lệ.

---

## 1. Những gì đã được xác nhận (`CONFIRMED`)

Các sự kiện sau được chứng minh trực tiếp bằng hàm băm SHA-256, phân tích nhị phân X.509, kiểm tra mã nguồn và kết quả thực nghiệm do bạn ghi nhận trên iPhone:

### 1.1. Bằng chứng từ bộ tài liệu gốc `Tai_lieu_thiet_ke/`
1. **4 tệp `.mobileconfig` gốc trùng khớp nhau từng byte và đều KHÔNG được ký số CMS:**
   - `Tai_lieu_thiet_ke/LocketGold-Installer/LocketGold.mobileconfig` (`3.986 B`, SHA-256 `d146d3c9c7f327fa08c2164d167c8bfdb9347f7cf08ddb38006bbb4e7cb46ac3`)
   - `Tai_lieu_thiet_ke/LocketGold-Installer/LocketGold_Unlocked_XML.mobileconfig` (`3.986 B`, cùng SHA-256)
   - `Tai_lieu_thiet_ke/amlongtruc-source/LocketGold_Clean_Unlocked.mobileconfig` (`3.986 B`, cùng SHA-256)
   - `Tai_lieu_thiet_ke/amlongtruc-source/LocketGold_dnslocket.mobileconfig` (`3.986 B`, cùng SHA-256)
   - Tất cả mở đầu bằng `<?xml version="1.0" encoding="UTF-8"?>` (XML Plist thuần, không phải PKCS#7/CMS SignedData), chứa `PayloadType: com.apple.security.root` (`com.locketgold.ca`) và `PayloadType: com.apple.dnsSettings.managed` (`ServerURL = https://dns.nodns.vn/dns-query`, `SupplementalMatchDomains` gồm 7 tên miền bên thứ ba).
2. **`LocketGoldCA.cer` chỉ là chứng chỉ X.509 công khai, không kèm Private Key:**
   - Kích thước `781 B` (DER), SHA-256 `162c34b4eb9c15424dde284b729fa70d350ceb91e5eced1aaa49fde3b585aff1` (giống nhau giữa `LocketGold-Installer/LocketGoldCA.cer` và `amlongtruc-source/LocketGoldCA.cer`).
   - `Subject = Issuer = CN=LocketProxy CA, O=Local Research, C=VN`, `Serial = 01`, RSA `2048-bit` (`e = 65537`), `sha256WithRSAEncryption`, `BasicConstraints: CA:TRUE`, không có `KeyUsage`, không có `NameConstraints`, hiệu lực `2026-09-26` → `2036-09-26`.
   - Giải mã thẻ `<data>` trong cả 4 tệp `.mobileconfig` đều thu được chính xác `781 B` này (`private_key_in_reference_package: false`).
3. **Các server Node.js mẫu chỉ chạy HTTP thuần và không có DoH server:**
   - `Tai_lieu_thiet_ke/locket_gold_mitm_server.js` (`3.319 B`) và `Tai_lieu_thiet_ke/LocketGold-Installer/server.js` (`7.726 B`) đều dùng `http.createServer` (HTTP không mã hóa TLS).
   - `locket_gold_mitm_server.js` dòng 6 có `import dns from 'node:dns';` nhưng không gọi ở bất kỳ dòng nào bên dưới.
4. **Kho `locket.gold.zip` tự xác nhận DNS/CA không tự cấp Gold trên Locket chính thức:**
   - Trong `locket.gold/README.md`: *"DNS và CA không tự kích hoạt Gold trong Locket chính thức; JSON subscriber là hợp đồng nội bộ có dạng tương tự RevenueCat, không cam kết tương thích SDK RevenueCat."* và *"profile không tự cấp quyền Locket Gold."*

### 1.2. Bằng chứng từ mã nguồn `mvp/` và kết quả thử nghiệm thực tế trên iPhone
1. **Hồ sơ `.mobileconfig` của MVP cố ý cô lập khỏi tên miền production:**
   - `mvp/src/mobileconfig.js` (chế độ mặc định `root_ca_only`) chỉ chứa `com.apple.security.root`, **không chứa bất kỳ payload DNS nào**.
   - Các chế độ có DNS (`dns_only`, `root_ca_and_dns`) gọi `assertLabDomainAllowed()` (`mvp/src/config.js:43-54`) để **chặn cứng** toàn bộ tên miền bên thứ ba trong `BLOCKED_THIRD_PARTY_DOMAINS` (`api.revenuecat.com`, `revenuecat.com`, `api.locketcamera.com`, `locketcamera.com`, `locket.camera`, `locket.cam`, `googleapis.com`, `adsbynimbus.com`, `dns.nodns.vn`, `nodns.vn`, `apple.com`), chỉ cho phép `ALLOWED_LAB_DOMAINS` (`lab.vuthanhluan.bond`).
2. **Lab Root CA mới bị ràng buộc tên miền (`NameConstraints`) ở mức X.509:**
   - `mvp/scripts/generate-lab-ca.sh:48` đặt `nameConstraints = critical,permitted;DNS:${CLEAN_DOMAIN}` trên Root CA và `subjectAltName = DNS:${CLEAN_DOMAIN}` trên Leaf TLS. Do đó ngay cả khi iPhone bật *Full Trust* cho Lab Root CA, CA này chỉ có hiệu lực kỹ thuật cho đúng tên miền Lab sở hữu.
3. **API Lab và `fixtures.js` hoàn toàn tách biệt với ứng dụng Locket chính thức:**
   - `mvp/src/fixtures.js` chỉ phục vụ 8 kịch bản nghiên cứu tại `GET /api/fixtures/:scenario` trên tên miền Lab (`X-Lab-Simulated: true`). Ứng dụng Locket từ App Store không gọi tới `lab.vuthanhluan.bond`.
4. **Kết quả kiểm thử trên iPhone khớp 100% với thiết kế an toàn của MVP:**
   - Việc bạn cài `.mobileconfig` của MVP, bật Root CA trust, xóa và tải lại Locket từ App Store nhưng **không xuất hiện Gold** là kết quả tất yếu và đã được xác nhận đúng với ranh giới bảo mật của MVP.
5. **Kết quả các bài kiểm tra tự động cục bộ của `mvp/` đều `PASS`:**
   - `node mvp/scripts/check-cert.mjs` → `CHECK_CERT: PASS`
   - `node mvp/scripts/check-plist.mjs` → `CHECK_PLIST: PASS`
   - `node mvp/scripts/check-api.mjs` → `CHECK_API: PASS`
   - `mvp/src/server.js` + `node mvp/scripts/health-check.mjs http://127.0.0.1:8080/health` → `HEALTH CHECK PASS`

---

## 2. Những gì chưa được xác nhận (`UNCONFIRMED`)

Không được phép suy diễn hoặc khẳng định các điểm sau thành sự thật cho tới khi có bằng chứng trực tiếp hợp lệ:

1. **Cơ chế bảo vệ nội bộ thực sự của ứng dụng Locket iOS hiện hành trên App Store (`CHƯA XÁC NHẬN`):**
   - Hiện **chưa có bằng chứng trực tiếp** (từ mã nguồn iOS, phân tích binary được cấp phép, hoặc log/PCAP giải mã hợp lệ) để khẳng định Locket chính thức đang sử dụng hay không sử dụng:
     - **TLS Certificate / SPKI Pinning**;
     - **RevenueCat Trusted Entitlements** hoặc kiểm tra chữ ký **Ed25519**;
     - **StoreKit 2 (`JWSTransaction` / ES256)** hay **StoreKit 1**;
     - Hay thậm chí Locket hiện kiểm tra quyền thuê bao qua RevenueCat SDK, qua backend riêng (`api.locketcamera.com`), qua App Store receipt trực tiếp, hay kết hợp nhiều lớp.
2. **Ranh giới kiểm tra phía client vs phía server cho từng tính năng Gold (`CHƯA XÁC NHẬN`):**
   - Chưa quan sát trực tiếp được với phiên bản Locket hiện hành thì những quyền nào (huy hiệu Gold, video 60s, Private Posts, Gold Filters, Camera Filters, Holiday Effects) được kiểm tra thuần UI ở client và những quyền nào bị server Locket từ chối/xác thực độc lập.
3. **Tính hiệu lực lịch sử của kỹ thuật `LocketGoldCA + DoH` trong `Tai_lieu_thiet_ke/` (`CHƯA XÁC NHẬN`):**
   - Bộ tài liệu gốc không đính kèm nhật ký mạng, phiên bản `.ipa` đối chứng, hay bản ghi chứng minh cơ chế đó từng hoạt động trên phiên bản Locket nào và thời điểm nào.
4. **Trạng thái chạy thực tế trên Ubuntu VPS & thao tác gỡ hồ sơ iPhone (`PENDING` — chưa có log chạy trực tiếp trong phiên này):**
   - Các kiểm thử trực tiếp trên VPS qua HTTPS công khai (`verify-vps-lab.mjs https://$LAB_DOMAIN`, kiểm tra UFW, chứng chỉ TLS thực tế trên VPS, `sudo reboot` kiểm tra `restart: unless-stopped`, và thao tác bấm *Remove Profile* trên iPhone) mới dừng ở mức đã chuẩn bị đầy đủ mã nguồn/cấu hình, **chưa được xác nhận hoàn tất bằng log chạy thật**.

---

## 3. Đánh giá độ tin cậy tài liệu gốc trong `Tai_lieu_thiet_ke/` & Thành phần chưa cung cấp

### 3.1. Bảng đánh giá độ tin cậy từng tuyên bố kỹ thuật trong `Tai_lieu_thiet_ke/`

| Nguồn tệp & vị trí | Tuyên bố / Mô tả trong tài liệu | Bằng chứng đối chiếu trực tiếp trong repo | Đánh giá độ tin cậy |
| :--- | :--- | :--- | :---: |
| `LocketGold-Installer/HUONG_DAN_CAI_DAT.md:9` | `LocketGold.mobileconfig`: *"Hồ sơ cấu hình iOS **đã ký chuẩn**"* | Tệp thực tế mở đầu bằng `<?xml version="1.0"...`, dài `3.986 B`, SHA-256 giống hệt `LocketGold_Unlocked_XML.mobileconfig` (không ký CMS). | **SAI LỆCH / MÂU THUẪN** |
| `LocketGold-Installer/LocketGold.mobileconfig:56` vs `74-83` | Chú thích ghi *"redirect **2 domains**"* | Mảng `SupplementalMatchDomains` thực tế liệt kê **7 tên miền** (`api.revenuecat.com`, `revenuecat.com`, 3 domain `googleapis.com`, 2 domain `adsbynimbus.com`). | **SAI LỆCH / MÂU THUẪN** |
| `locket_gold_mitm_server.js:2, 6` | Chú thích ghi *"Server Backend cho DNS Locket Gold (**DoH** + Fake RevenueCat Entitlement Server)"* và `SPOOF_IP` cho proxy HTTPS | Chỉ tạo `http.createServer` (HTTP thuần, không TLS/HTTPS); `import dns from 'node:dns'` không được dùng; không cài đặt máy chủ DoH RFC 8484. | **SAI LỆCH / THIẾU THÀNH PHẦN** |
| `LocketGold-Installer/server.js:63-84` vs `locket_gold_mitm_server.js:21-34` | Mô phỏng phản hồi `GET /v1/subscribers/:uid` cho Locket | `server.js` trả 4 entitlement (`Gold`, `gold`, `locket_gold`, `profile_badge`, không có `pro`) + `subscriber_attributes`; `locket_gold_mitm_server.js` trả 2 entitlement (`Gold`, `pro`, không có `subscriber_attributes`). Hai file tự không nhất quán schema với nhau. | **MÂU THUẪN NỘI BỘ** |
| `LocketGold-Installer/server.js:151-161` & `locket_gold_mitm_server.js:69-80` | Xử lý `POST /v1/receipts` | Bỏ qua hoàn toàn body request, không đọc hay xác thực StoreKit receipt/JWS, trả tĩnh HTTP `200` Gold `2099` cho mọi UID. | **KHÔNG ĐỦ BẰNG CHỨNG** *(chỉ là stub cứng)* |
| `cotloicualocketgold.txt:1-32` | Khẳng định cơ chế *"Locket Gold Vĩnh Viễn"* hoạt động qua `LocketProxy CA` + `https://dns.nodns.vn/dns-query` | Không cung cấp chứng cứ thực nghiệm (PCAP, phiên bản Locket, kiểm chứng server-side đối với tính năng như video 60s), đồng thời phụ thuộc hạ tầng DoH/proxy bên thứ ba `dns.nodns.vn` không có mã nguồn trong repo. | **CHƯA XÁC NHẬN** |
| `LocketGold-Installer/HUONG_DAN_CAI_DAT.md:42-46` & `LocketGoldCA.cer` | Yêu cầu bật Full Trust cho `LocketGold CA` (`CN=LocketProxy CA`) trong iOS Settings | Đúng với cơ chế hoạt động của `com.apple.security.root` trên iOS về mặt X.509; chứng chỉ có `BasicConstraints CA:TRUE` nhưng thiếu `KeyUsage` và `NameConstraints`. Không kèm private key trong gói. | **XÁC NHẬN MỘT PHẦN** *(đúng về X.509, thiếu khóa bí mật để tái lập)* |
| `amlongtruc-source/server.js:165-208` & `src/components/LocketGoldFreePage.tsx` | Trang web dùng mã mời `COC-...` cấp `deviceToken` để tải `LocketGold_dnslocket.mobileconfig` | `uplocket/activate` chỉ đếm lượt dùng file `invites.json` và trả chuỗi hex ngẫu nhiên; route `/api/uplocket/download/:token` bỏ qua token và trả cùng một file tĩnh `3.986 B` trỏ `dns.nodns.vn`. | **XÁC NHẬN CHỈ LÀ SHELL PHÂN PHỐI** *(không có xử lý Gold thực sự ở server cục bộ)* |
| `locket.gold.zip` (`locket.gold/app/locket_modifier.py:42-95`) | Sinh `.mobileconfig` AutoProxy (`ProxyAutoConfigURLString`) | Gắn trường `AutoProxy` bên dưới `PayloadType = com.apple.webClip.managed` (sai kiểu payload của Apple thay vì `com.apple.proxy.http.global`), nên iOS không áp dụng cấu hình proxy như mô tả. | **SAI LỖI KỸ THUẬT** |
| `locket.gold.zip` (`locket.gold/README.md`, `app/profile.py`) | Khẳng định đây là hệ thống quản lý độc lập và DNS/CA **không tự kích hoạt Gold** trên app Locket chính thức | Khớp hoàn toàn với kiểm tra mã nguồn `app/profile.py` (chỉ tạo `com.apple.dnsSettings.managed` tới NextDNS + `com.apple.security.root` từ CA cấu hình). | **XÁC NHẬN** |

### 3.2. Các thành phần tài liệu gốc CHƯA cung cấp (khiến không thể xác nhận độc lập)
1. **Không có Private Key của `CN=LocketProxy CA`:** Không thể tái tạo chuỗi ký TLS tương ứng để phân tích cơ chế chấp nhận chứng chỉ trong môi trường Lab.
2. **Không có mã nguồn máy chủ DoH (`dns.nodns.vn`) và Proxy TLS đầu cuối:** Không rõ `dns.nodns.vn` và máy chủ proxy phía sau đã từng trả IP/TLS/HTTP response gì trên thực tế.
3. **Không có TLS termination trong các file Node.js mẫu:** Thiếu chứng chỉ server leaf, thiếu cấu hình SNI/ALPN/HTTP2 mà client iOS giao tiếp.
4. **Không có bằng chứng phiên bản ứng dụng Locket iOS & lưu lượng mạng thực tế:** Thiếu số phiên bản app đối chứng, thiếu PCAP/HTTP trace hợp lệ, thiếu đối chiếu ứng xử giữa các phiên bản iOS/app.
5. **Không có tài khoản thử nghiệm & biên lai StoreKit hợp lệ:** Không có tài khoản Free/Gold đối chứng để xác minh định dạng phản hồi thật từ backend hiện hành.
6. **Không có đặc tả giao thức chính thức từ nhà phát triển:** Không biết trường nào ứng dụng thực sự đọc ở client và trường nào được backend Locket xác thực độc lập.

---

## 4. Nguyên nhân gốc của kết quả kiểm thử hiện tại

Tổng hợp đối chiếu giữa `Tai_lieu_thiet_ke/`, `mvp/` và kết quả trên iPhone:

### 4.1. Nguyên nhân gốc ĐÃ ĐƯỢC CHỨNG MINH (`CONFIRMED`)
1. **Hồ sơ `.mobileconfig` của MVP không chuyển hướng lưu lượng của Locket:**
   - Tệp `/api/mobileconfig/root_ca_only` không có `com.apple.dnsSettings.managed`. Kể cả khi dùng `dns_only` hoặc `root_ca_and_dns`, `mvp/src/config.js` chỉ cho phép `ALLOWED_LAB_DOMAINS` (`lab.vuthanhluan.bond`) và chặn toàn bộ tên miền production (`api.revenuecat.com`, `api.locketcamera.com`, v.v.). Ứng dụng Locket vẫn kết nối thẳng tới máy chủ chính thức của Locket/Apple như bình thường.
2. **Lab Root CA bị giới hạn nghiêm ngặt trong phạm vi tên miền Lab:**
   - `mvp/scripts/generate-lab-ca.sh` gắn `NameConstraints: permitted;DNS:lab.vuthanhluan.bond` vào Lab Root CA. Khi bạn bật tin cậy Root CA trên iPhone, hệ điều hành **không** tin cậy CA này cho bất kỳ tên miền nào ngoài `lab.vuthanhluan.bond`.
3. **Dữ liệu Gold trong `mvp/src/fixtures.js` chỉ tồn tại trên API Lab:**
   - Các JSON kịch bản (`valid`, `expired`, `ui_server_desync`, ...) chỉ phản hồi khi client chủ động gọi `https://lab.vuthanhluan.bond/api/fixtures/:scenario`. Ứng dụng Locket chính thức không có cấu hình gọi tới endpoint Lab này.
4. **Thao tác xóa và cài lại ứng dụng Locket chỉ đồng bộ lại trạng thái tài khoản hiện tại:**
   - Cài lại app từ App Store giúp xóa cache cục bộ và buộc ứng dụng truy vấn trực tiếp backend chính thức bằng tài khoản đang đăng nhập (tài khoản Free), nên kết quả hiển thị Free là hoàn toàn chính xác.

### 4.2. Các nguyên nhân tiềm ẩn MỚI CHỈ LÀ GIẢ THUYẾT (`UNCONFIRMED`)
- Giả sử nếu một người thử nghiệm ở môi trường được ủy quyền áp dụng cấu hình trỏ trực tiếp tên miền bên thứ ba như tài liệu cũ mô tả, kết quả vẫn **chưa thể kết luận trước** vì chưa có bằng chứng trực tiếp xem Locket iOS hiện hành có sử dụng:
  - TLS Certificate/SPKI Pinning hay không;
  - Kiểm tra chữ ký payload (như Ed25519 / RevenueCat Trusted Entitlements) hay không;
  - Kiểm tra biên lai StoreKit 2 JWS hay API backend độc lập của Locket hay không.
- Các yếu tố này được xếp vào danh sách giả thuyết cần kiểm chứng bằng phương pháp hợp pháp ở Mục 5 và Mục 6, **không** đưa làm nguyên nhân kết luận cho đợt test vừa rồi.

---

## 5. Những điều kiện còn thiếu & Yêu cầu gửi nhà phát triển

### 5.1. Điều kiện còn thiếu hiện tại
- **Cho Cấp độ 1 & 2 (Nghiệm thu VPS Lab):** Thiếu phiên chạy kiểm chứng trực tiếp trên Ubuntu VPS sau khi đồng bộ code mới nhất (`verify-vps-lab.mjs`, kiểm tra HTTPS/TLS công khai, kiểm tra reboot và xác nhận thao tác gỡ profile *Remove Profile* trên iPhone).
- **Cho Cấp độ 3 (Nghiệm thu trên ứng dụng iOS chính thức):**
  1. Thiết bị iPhone vật lý kèm thông tin cụ thể (`device_model`, `ios_version`, `locket_version`).
  2. Tài khoản **Free** và tài khoản **Gold hợp lệ** (mua qua App Store, Apple Sandbox, hoặc được cấp quyền thử nghiệm).
  3. Thiết bị nhận đối chứng thứ 2 (để xác minh xem bài đăng/video 60s/Private Posts/Gold Filters có thực sự được backend chấp nhận và phân phối sang người nhận hay chỉ hiện ở UI).
  4. Văn bản ủy quyền phạm vi nghiên cứu bảo mật nếu kiểm tra sâu hơn giao thức mạng hoặc bản build TestFlight/nghiên cứu.

### 5.2. Các phương thức kiểm thử hợp lệ được Locket / hệ sinh thái iOS hỗ trợ
| Phương thức | Điều kiện áp dụng | Mức độ phù hợp cho nghiên cứu |
| :--- | :--- | :--- |
| **1. Tài khoản Gold hợp lệ chính thức (App Store / Promo / Test Account)** | Dùng App Store bình thường hoặc tài khoản thử nghiệm do nhà phát triển cấp. | Phù hợp nhất để đối chứng **Free vs Gold** (UI + tính năng thực tế) trên bản App Store chính thức mà không vi phạm quy định. |
| **2. Apple StoreKit Sandbox** | Cần bản build do nhà phát triển ký với profile Development/Ad-Hoc/TestFlight gắn cùng Team App ID và tài khoản **Sandbox Apple Account** tạo trong App Store Connect. | Không áp dụng được trực tiếp lên bản phát hành App Store công khai nếu không có TestFlight hoặc bản build từ nhà phát triển (Apple TestFlight tự dùng môi trường Sandbox cho IAP). |
| **3. TestFlight Beta Build** | Nhà phát triển thêm Apple ID người nghiên cứu vào nhóm Internal/External Testers trên App Store Connect. | Rất phù hợp vì giao dịch In-App Purchase trong TestFlight tự động chạy qua **Apple Sandbox** (không tốn tiền thật) và kiểm chứng được luồng gia hạn/hết hạn nhanh. |
| **4. Bản build nghiên cứu / Staging có ủy quyền** | Do đội ngũ LocketLabs hoặc chủ dự án cung cấp kèm endpoint staging được phép inspect. | Chỉ có thể dùng nếu nhà phát triển cấp trực tiếp; cho phép kiểm chứng rõ nhất ranh giới UI vs server-side và log backend. |

### 5.3. Danh sách chính xác những gì cần yêu cầu nhà phát triển cung cấp
Nếu nghiên cứu được triển khai phối hợp cùng đội ngũ phát triển LocketLabs (hoặc đơn vị sở hữu ứng dụng thử nghiệm tương ứng), cần đề nghị cung cấp rõ 6 hạng mục sau:

1. **Văn bản xác nhận phạm vi ủy quyền (Rules of Engagement / Authorization Scope):** Nêu rõ danh sách domain/endpoint, phiên bản app được phép kiểm thử, và các hành động không được phép (không DoS, không tác động dữ liệu người dùng thật).
2. **Quyền truy cập bản build thử nghiệm hợp lệ:** Lời mời **TestFlight** (hoặc bản build nghiên cứu) cho phép kích hoạt In-App Purchase bằng **StoreKit Sandbox**.
3. **Bộ tài khoản đối chứng chuẩn (Test Accounts Matrix):**
   - Tối thiểu 01 tài khoản **Free** (chưa từng đăng ký Gold);
   - Tối thiểu 01 tài khoản **Gold đang hoạt động** (hoặc 01 Apple Sandbox Tester Account để mua/gia hạn nhanh);
   - Tối thiểu 01 tài khoản **đã hết hạn / đã hoàn tiền (Expired / Refunded)** nếu có;
   - Tối thiểu 01 tài khoản **bạn bè đối chứng (Receiver)** để kiểm tra dữ liệu thực tế nhận được từ backend.
4. **Danh sách chính thức các tính năng Gold & kỳ vọng kỹ thuật:** Liệt kê chính xác những tính năng nào thuộc gói Gold (huy hiệu, thời lượng video, bộ lọc, nhãn dán, số lượng bạn bè, Private Posts, v.v.) và hành vi mong đợi khi hết hạn/thu hồi.
5. **Môi trường Staging / Test Endpoint (nếu kiểm tra mức API & Transport):** Chỉ khi được cấp quyền kiểm thử mức giao thức mới yêu cầu URL staging hoặc cơ chế reset trạng thái thuê bao để đối chiếu log server-side.
6. **Kênh báo cáo lỗ hổng có trách nhiệm (Responsible Disclosure Contact):** Địa chỉ tiếp nhận báo cáo nếu phát hiện sự chênh lệch giữa UI và xác thực backend.

---

## 6. Phương án kiểm thử tiếp theo & Tiêu chí nghiệm thu

### 6.1. Bước 1 — Hoàn tất nghiệm thu MVP trên VPS, HTTPS, `.mobileconfig` và API Lab
Trên Ubuntu VPS đã triển khai (`lab.vuthanhluan.bond` hoặc tên miền Lab riêng của bạn), chạy tuần tự các bước sau để đóng toàn bộ các mục `PENDING` ở Cấp độ 1 và Cấp độ 2:

1. **Kiểm tra chữ ký/quyền tệp CA & chứng chỉ TLS công khai:**
   ```bash
   cd /opt/locketgold_system/mvp
   stat -c "%a %n" certs/private certs/private/* certs/public/*
   node scripts/check-cert.mjs certs/public/lab-root-ca.cer
   node scripts/check-plist.mjs
   openssl s_client -connect "$(grep '^LAB_DOMAIN=' .env | cut -d= -f2):443" -servername "$(grep '^LAB_DOMAIN=' .env | cut -d= -f2)" </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates
   ```
2. **Kiểm tra toàn bộ endpoint HTTPS, header `Content-Type`, xử lý lỗi và 8 kịch bản fixture:**
   ```bash
   node scripts/health-check.mjs "https://$(grep '^LAB_DOMAIN=' .env | cut -d= -f2)/health"
   node scripts/verify-vps-lab.mjs "https://$(grep '^LAB_DOMAIN=' .env | cut -d= -f2)"
   ```
   *(Lưu ý: nếu VPS dùng cổng phụ do Caddy chính đang giữ `80/443`, thay bằng URL tương ứng hoặc `http://127.0.0.1:18080` để kiểm tra API Lab và kiểm tra `CADDY_HTTPS_PORT`.)*
3. **Kiểm tra khả năng tự khởi động lại sau reboot:**
   ```bash
   sudo reboot
   # Sau khi SSH lại:
   cd /opt/locketgold_system/mvp
   docker compose ps
   node scripts/health-check.mjs http://127.0.0.1:18080/health
   ```
4. **Hoàn tất kiểm tra cài và GỠ bỏ `.mobileconfig` trên iPhone:**
   - Sau bước cài đặt đã thực hiện, vào **Cài đặt → Cài đặt chung → Quản lý VPN & thiết bị** → chọn hồ sơ **`Locket Security Research Lab (root_ca_only)`** → bấm **Xóa cấu hình (Remove Profile)** → xác nhận hồ sơ và chứng chỉ Lab bị gỡ sạch khỏi máy (chứng minh `PayloadRemovalDisallowed = false`).

### 6.2. Bước 2 — Phương án kiểm thử đối chứng trực tiếp Free vs Gold hợp lệ trên iOS (Cấp độ 3)
Khi có đủ 02 tài khoản hợp lệ (**A = Free**, **B = Gold hợp lệ**) và **01 máy nhận R** trên cùng phiên bản iOS & Locket chính thức (không cài bất kỳ công cụ sửa đổi hay proxy can thiệp bên thứ ba nào):

1. **Ghi nhận thông số nền bắt buộc:** Model máy (`iPhone ...`), `iOS version`, `Locket version`, ngày giờ kiểm thử (UTC/VN).
2. **Chạy lần lượt cùng bộ thao tác trên Tài khoản A (Free), rồi đăng xuất và chạy lại y hệt trên Tài khoản B (Gold):**
   - **Tình huống 1 — Giao diện (UI State):** Chụp/ghi nhận màn hình hồ sơ, biểu tượng/huy hiệu Gold, trạng thái màn hình nâng cấp, danh sách tùy chọn bộ lọc/hiệu ứng.
   - **Tình huống 2 — Tác vụ có tương tác máy chủ (Server-Side / Functional):**
     - Quay và gửi **video vượt ngưỡng Free** (kiểm tra cả giới hạn quay trên máy lẫn việc máy nhận **R** có nhận và phát được đủ thời lượng video hay không).
     - Gửi bài với **Private Posts**, **Gold Filters**, **Camera Filters**, **Holiday Effects** và kiểm tra ở máy nhận **R** xem kết quả hiển thị thực tế có giữ nguyên hiệu ứng/quyền riêng tư không.
   - **Tình huống 3 — Bền vững trạng thái (Lifecycle):** Buộc thoát app (Force Close) rồi mở lại; đăng xuất tài khoản B rồi đăng nhập lại tài khoản A (kiểm tra **không** rò rỉ quyền Gold sang A); tắt/bật mạng; thử **Restore Purchases**.
   - **Tình huống 4 — Hết hạn / Thu hồi (nếu có tài khoản C hoặc Sandbox hết hạn nhanh):** Xác nhận sau mốc hết hạn thì cả UI lẫn khả năng gửi nội dung đặc quyền đều thu hồi về Free.

### 6.3. Bảng phân biệt Trạng thái Gold trên giao diện (UI) vs Quyền sử dụng thực tế

| Trạng thái quan sát | Giao diện (UI) | Tính năng thực tế (Server / Functional) | Ý nghĩa bảo mật & Kết luận |
| :--- | :---: | :---: | :--- |
| **1. Free nhất quán** | Không có Gold | Bị khóa / giới hạn Free | Bình thường với tài khoản Free. |
| **2. Gold nhất quán** | Hiện Gold | Mọi tính năng Gold hoạt động & máy nhận R nhận đúng kết quả | Bình thường với tài khoản Gold hợp lệ. |
| **3. Desync UI-only** *(Giả dương tính UI)* | Hiện huy hiệu / mở khóa nút Gold | Thao tác thực tế thất bại, bị cắt thời lượng hoặc máy nhận R không nhận được quyền lợi | **Lỗ hổng/bất nhất UI vs Server** (UI tin trạng thái cục bộ, server vẫn kiểm tra đúng). |
| **4. Desync Fail-open** *(Lỗ hổng phân quyền)* | Tắt hoặc bật | Một tài khoản hết hạn/Free nhưng backend vẫn chấp nhận upload/phát tính năng Gold | **Lỗ hổng kiểm soát truy cập phía máy chủ nghiêm trọng** (nếu quan sát thấy phải báo ngay cho nhà phát triển). |

### 6.4. Tiêu chí nghiệm thu trên ứng dụng chính thức (Cấp độ 3)
Một phiên kiểm thử Cấp độ 3 chỉ được phép ghi trạng thái **`PASS`** (khớp với quy tắc kiểm tra trong `mvp/src/server.js:126-144`) khi đồng thời thỏa mãn tất cả các điều kiện sau:

1. **Đúng nguồn bằng chứng:** `evidence_source` là `official_app_sandbox` hoặc `official_app_production` (tuyệt đối không dùng kết quả `lab_fixture` của MVP để đánh `PASS` cho app chính thức).
2. **Đầy đủ thông số môi trường thực nghiệm:** Ghi nhận rõ `device_model`, `ios_version`, `locket_version` và không còn `blocker_reason`.
3. **Đạt đối chứng 2 chiều Free vs Gold:** Tài khoản Free bị chặn đúng ở cả UI và tính năng máy chủ; Tài khoản Gold hợp lệ hoạt động thông suốt ở cả UI, xử lý nội dung gửi đi và kết quả quan sát trên thiết bị nhận đối chứng.
4. **Nhất quán vòng đời:** Không mất quyền bất thường sau khi khởi động lại app trên tài khoản Gold, không rò rỉ quyền khi chuyển về tài khoản Free, và thu hồi đúng khi hết hạn/thu hồi (nếu kiểm tra kịch bản hết hạn).
5. **Không sử dụng thủ thuật vi phạm:** Toàn bộ kiểm chứng thực hiện bằng tài khoản hợp lệ hoặc môi trường Sandbox/TestFlight được cấp phép, không giả mạo giao dịch hay vô hiệu hóa cơ chế bảo vệ production.
