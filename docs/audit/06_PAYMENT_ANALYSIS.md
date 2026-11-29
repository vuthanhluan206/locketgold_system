# 06. PHÂN TÍCH CHUYÊN SÂU CƠ CHẾ THANH TOÁN VÀ ENTITLEMENT (`PAYMENT & ENTITLEMENT SECURITY ANALYSIS`)

Tài liệu này phân tích toàn diện kiến trúc xác thực giao dịch, vòng đời subscription, cơ chế chống giả mạo/chống replay và sự phân tách rạch ròi giữa **8 lớp nguồn tin cậy và trạng thái quyền (Trust Anchors & Entitlement Layers)** trong `locketgold_system`.

---

## 1. Phân biệt 8 nguồn tin cậy và trạng thái quyền (Strict Separation of Trust Anchors)

Hệ thống `locketgold_system` tại [app/services/payment_service.py](file:///e:/locketgold/app/services/payment_service.py) và [app/models.py](file:///e:/locketgold/app/models.py) phân biệt rõ 8 khái niệm không được phép đánh đồng:

| STT | Lớp / Nguồn tin cậy | Định danh kỹ thuật trong hệ thống | Bản chất mật mã & Nguồn gốc | Có được đánh dấu `verified_by_apple` / `_server_uid_proof`? | Phạm vi hiệu lực |
| :---: | :--- | :--- | :--- | :---: | :--- |
| 1 | **Giao dịch Apple StoreKit Production** | `trust_anchor = "apple_storekit2_x5c"`, `environment = "Production"` | JWS ký bằng thuật toán `ES256` (ECDSA P-256), header chứa chuỗi chứng chỉ X.509 `x5c` 3 tầng (Leaf -> Intermediate -> **Apple Root CA - G3**) được xác thực chữ ký mật mã đầy đủ. | **CÓ (`True`)** | Hiệu lực thật trên hệ sinh thái Apple App Store Production. |
| 2 | **Giao dịch Apple Sandbox** | `trust_anchor = "apple_storekit2_x5c"`, `environment = "Sandbox"` | JWS ký bởi Apple App Store Server cho môi trường Sandbox, xác thực qua chuỗi chứng chỉ X.509 `x5c` 3 tầng dẫn tới Apple Root CA, với trường `environment = "Sandbox"`. | **CÓ (`True`)** | Hiệu lực trên bản build Debug / TestFlight kết nối Apple Sandbox. |
| 3 | **Xcode StoreKit Testing** | `trust_anchor = "xcode_storekit_testing"` / `environment = "Xcode"` | Giao dịch sinh cục bộ bởi khung kiểm thử StoreKit trong Xcode (sử dụng chứng chỉ cục bộ xuất từ file `.storekit`). | **KHÔNG (`False`)** | Chỉ có hiệu lực trong phiên gỡ lỗi Xcode cục bộ của nhà phát triển. |
| 4 | **Giao dịch mô phỏng do Lab phát hành** | `trust_anchor = "lab_simulated_jws"`, `environment = "LabSandbox"`, `kid = "lab-storekit-key-1"` | JWS ký bằng khóa riêng ECDSA P-256 của phòng Lab (`get_lab_storekit_keypair()`) để kiểm thử luồng xác thực mật mã ES256 end-to-end mà không giả mạo chuỗi `x5c` của Apple. | **KHÔNG (`False`)** (`uid_source = "lab_simulated_jws"`) | Chỉ có hiệu lực kiểm thử bên trong hệ thống Lab (`locketgold_system`). |
| 5 | **Entitlement do RevenueCat Production xác nhận** | `api.revenuecat.com` `CustomerInfo` | Quyền được máy chủ RevenueCat chính thức xác nhận sau khi RevenueCat gửi biên lai/JWS của người dùng lên máy chủ Apple để kiểm tra. | **CÓ** (trên hệ thống của LocketLabs/RevenueCat) | Quyết định trạng thái Gold trên ứng dụng Locket chính thức khi kết nối thẳng tới RevenueCat. |
| 6 | **Entitlement trong MongoDB SSOT** | Collection `accounts_v2` & `accounts` (`compute_entitlement_status`) | Trạng thái quyền (`active`, `expired`, `revoked`, `unauthorized`) được lưu trữ và tính toán nhất quán trên cơ sở dữ liệu của `locketgold_system`. | Phụ thuộc vào `uid_source` và `payment_trust_anchor` của bản ghi | Nguồn dữ liệu chuẩn (SSOT) cho mọi API của `locketgold_system`. |
| 7 | **Trạng thái Gold hiển thị trên giao diện (UI Gold Display)** | Phản hồi JSON `/v1/subscribers/{id}` -> Client UI rendering | Giao diện ứng dụng mở khóa huy hiệu vương miện Gold, biểu tượng ứng dụng hoặc khung tùy chỉnh dựa trên JSON `CustomerInfo` mà client nhận được. | **KHÔNG** (chỉ là trạng thái hiển thị phía Client) | Chỉ phản ánh những gì tầng giao diện (UI) của client vẽ ra trên màn hình. |
| 8 | **Quyền sử dụng tính năng thực tế phía Server (Server-Authoritative Functional Gold)** | Kiểm tra quyền tại backend ứng dụng khi tải video 60s / lưu dữ liệu | Máy chủ backend của ứng dụng kiểm tra độc lập với cơ sở dữ liệu gói cước trước khi xử lý các tác vụ tốn tài nguyên (như lưu trữ/phân phối video 60s). | Đòi hỏi entitlement hợp lệ được backend ứng dụng công nhận | Chỉ hoạt động khi backend xử lý tính năng công nhận entitlement của tài khoản đó. |

---

## 2. Cơ chế xác thực chữ ký mật mã StoreKit 2 JWS (`app/services/payment_service.py`)

Hệ thống triển khai quy trình xác thực 6 bước nghiêm ngặt trong hàm `verify_storekit2_jws_transaction()` ([app/services/payment_service.py](file:///e:/locketgold/app/services/payment_service.py#L225-L370)):

1. **Kiểm tra cấu trúc JWS Compact Serialization:**
   - Tách 3 phần `header.payload.signature` mã hóa Base64URL. Nếu thiếu hoặc sai định dạng -> trả lỗi `422 Unprocessable Entity`.
2. **Kiểm tra thuật toán ký (`alg`):**
   - Bắt buộc `header.alg == "ES256"` (ECDSA trên đường cong P-256 với SHA-256 theo chuẩn Apple StoreKit 2). Từ chối ngay lập tức `alg: "none"`, `HS256` hoặc bất kỳ thuật toán nào khác (`422 Unsupported JWS algorithm`).
3. **Xác thực nguồn khóa công khai (Trust Anchor Resolution):**
   - **Trường hợp 1 — Chuỗi chứng chỉ X.509 `x5c` (`_verify_x5c_certificate_chain` tại dòng 118–208):**
     - Yêu cầu chuỗi `x5c` có tối thiểu **3 chứng chỉ** (`Leaf` -> `Intermediate` -> `Root`). Từ chối chuỗi 1 hoặc 2 chứng chỉ tự ký.
     - Kiểm tra thời hạn hiệu lực (`not_valid_before` / `not_valid_after`) của từng chứng chỉ trong chuỗi.
     - Kiểm tra `BasicConstraints(ca=True)` trên chứng chỉ Intermediate và Root.
     - Xác minh chữ ký mật mã của từng chứng chỉ con bằng khóa công khai của chứng chỉ cha (`issuer == subject`) và chữ ký tự ký của Root CA.
     - Đối chiếu chứng chỉ gốc với kho chứng chỉ gốc đáng tin cậy (Apple Root CA - G3 SHA-256 fingerprint hoặc Root CA được cấu hình trong `trusted_root_pem`).
     - Trích xuất khóa công khai `EllipticCurvePublicKey` từ chứng chỉ lá (`Leaf Certificate`) để xác minh chữ ký JWS.
   - **Trường hợp 2 — Khóa Lab mô phỏng (`kid == "lab-storekit-key-1"`):**
     - Chỉ được chấp nhận khi JWS **không** giả mạo `x5c` và dùng đúng `kid = "lab-storekit-key-1"`.
     - Xác minh chữ ký bằng khóa công khai ECDSA P-256 của Lab.
     - Gắn nhãn tường minh: `trust_anchor = "lab_simulated_jws"`, `x5c_chain_verified = False`, `verified_by_apple = False`.
4. **Xác minh chữ ký số ECDSA (`r || s` 64-byte IEEE P1363 -> ASN.1 DER):**
   - Chuyển đổi chữ ký 64-byte `r || s` của JWS sang định dạng DER bằng `encode_dss_signature(r, s)` và gọi `public_key.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))`. Nếu bất kỳ byte nào của payload hoặc chữ ký bị sửa đổi -> từ chối với lỗi `401 Unauthorized (JWS cryptographic signature verification failed)`.
5. **Kiểm tra ràng buộc nghiệp vụ trong Payload:**
   - Kiểm tra các trường bắt buộc: `transactionId`, `originalTransactionId`, `productId`, `bundleId`, `purchaseDate`.
   - Kiểm tra `bundleId` phải nằm trong tập hợp được phép (`ALLOWED_BUNDLE_IDS`: `com.locket.Locket`, `com.locket.Locket.dev`, `bond.vuthanhluan.locketgold.lab`).
   - Kiểm tra `productId` phải thuộc danh mục gói cước hợp lệ (`SUPPORTED_GOLD_PRODUCTS`).
6. **Chống phát lại giao dịch sang tài khoản khác (Anti-Replay & Ownership Binding):**
   - Trong `apply_verified_payment_state_to_ssot()` ([app/services/payment_service.py](file:///e:/locketgold/app/services/payment_service.py#L400-L435)), hệ thống tra cứu `transaction_id` và `original_transaction_id` trong collection `payment_transactions`.
   - Nếu `transaction_id` đã từng được sử dụng bởi một `account_id` khác -> chặn ngay lập tức với lỗi **`HTTP 409 Conflict`** (`Transaction replay detected: transactionId ... is already bound to another account`).
   - Nếu cùng một `account_id` gửi lại cùng một `transaction_id` (ví dụ khi bấm *Restore Purchases*) -> xử lý idempotent an toàn.

---

## 3. Vòng đời giao dịch và đồng bộ RevenueCat Server Webhook

Endpoint `POST /v1/webhooks/revenuecat` ([app/routers/subscribers.py](file:///e:/locketgold/app/routers/subscribers.py#L195-L209) và `process_revenuecat_webhook_event()` trong [app/services/payment_service.py](file:///e:/locketgold/app/services/payment_service.py#L510-L645)) đảm bảo tính toàn vẹn theo 4 cơ chế:

1. **Xác thực Webhook Secret:**
   - Kiểm tra header `Authorization: Bearer <secret>` bằng ` hmac.compare_digest()` chống tấn công timing attack.
2. **Chống xử lý trùng lặp sự kiện (Event ID Idempotency):**
   - Mỗi sự kiện webhook có `event.id` được lưu vào collection `webhook_events`. Nếu `event.id` đã tồn tại -> trả kết quả thành công kèm `idempotent_replay: True` mà không ghi đè hay tăng `grant_revision` lần hai.
3. **Chống sự kiện cũ đến muộn (Out-of-Order / Stale Event Protection):**
   - Mỗi bản ghi tài khoản lưu `last_webhook_event_timestamp_ms`. Nếu một sự kiện webhook đến muộn có `event_timestamp_ms < last_webhook_event_timestamp_ms` -> từ chối với **`HTTP 409 Conflict`** để ngăn sự kiện cũ ghi đè trạng thái mới nhất của tài khoản.
4. **Ánh xạ trạng thái theo loại sự kiện (`event.type`):**
   - `INITIAL_PURCHASE`, `RENEWAL`, `UNCANCELLATION`, `PRODUCT_CHANGE`, `NON_RENEWING_PURCHASE`: cập nhật `expires_date` mới -> trạng thái `active`.
   - `EXPIRATION`: cập nhật `expires_date` về thời điểm hết hạn -> trạng thái `expired`.
   - `CANCELLATION`, `BILLING_ISSUE`: nếu có `cancel_reason == "CUSTOMER_SUPPORT"` (hoàn tiền/thu hồi ngay) hoặc không còn hạn tương lai -> chuyển sang `revoked` / `expired`; nếu vẫn còn thời hạn trả trước (`expires_date > now`) -> giữ quyền `active` cho đến hết chu kỳ thanh toán theo đúng chuẩn Apple StoreKit.

---

## 4. Giải thích nguyên nhân kết quả Gold trong Lab Backend không tự động áp vào ứng dụng Locket App Store chính thức

1. **Ứng dụng Locket chính thức trên App Store:**
   - Khi khởi động, SDK `Purchases` (RevenueCat iOS SDK) bên trong ứng dụng Locket gọi tới `https://api.revenuecat.com/v1/subscribers/<firebase_uid>` bằng API Key sản xuất của LocketLabs.
   - Khi người dùng bấm mua gói Gold trên ứng dụng thật, StoreKit 2 trên iOS giao tiếp trực tiếp với máy chủ Apple (`sandbox.itunes.apple.com` / `buy.itunes.apple.com`) và gửi biên lai đã ký của Apple lên máy chủ RevenueCat.
2. **Ranh giới của hệ thống Lab (`locketgold_system`):**
   - Hệ thống Lab không sở hữu khóa riêng của Apple Root CA và không chiếm quyền điều khiển tên miền `api.revenuecat.com` trên mạng công cộng.
   - Do đó, khi một tài khoản được kích hoạt Gold trong MongoDB SSOT của Lab (bằng Admin, bằng Invite Code `COC-CON6EMEYG`, hoặc bằng giao dịch `lab_simulated_jws`), trạng thái Gold đó có hiệu lực đầy đủ trên seluruh hệ thống API của Lab (`/v1/subscribers/{id}`, `/api/gold/status`, Web Portal & Gold Studio) và trên các bản build ứng dụng được cấu hình trỏ về endpoint của Lab, nhưng **không thay đổi cơ sở dữ liệu sản xuất của Apple hay RevenueCat**.
