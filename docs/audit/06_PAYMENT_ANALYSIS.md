# 06. PHÂN TÍCH CHUYÊN SÂU CƠ CHẾ THANH TOÁN VÀ ENTITLEMENT (`PAYMENT & ENTITLEMENT SECURITY ANALYSIS`)

Tài liệu này phân tích toàn diện kiến trúc xác thực giao dịch, vòng đời subscription, cơ chế chống giả mạo/chống replay, chữ ký phản hồi Ed25519 và sự phân tách rạch ròi giữa **8 lớp nguồn tin cậy và trạng thái quyền (Trust Anchors & Entitlement Layers)** trong `locketgold_system` tại trạng thái mã nguồn hiện tại (`819a061`).

---

## 1. Phân biệt 8 nguồn tin cậy và trạng thái quyền (`Trust Anchors & Entitlement Layers`)

Hệ thống `locketgold_system` tại [app/services/payment_service.py](file:///e:/locketgold/app/services/payment_service.py) và [app/models.py](file:///e:/locketgold/app/models.py) tách biệt 8 lớp khái niệm để không đánh đồng mô phỏng Lab với giao dịch Apple/RevenueCat thật:

| STT | Lớp / Nguồn tin cậy | Định danh kỹ thuật trong hệ thống | Bản chất mật mã & Nguồn gốc | Có được đánh dấu `_server_uid_proof = True` / chấp nhận trên `production`? | Phạm vi hiệu lực |
| :---: | :--- | :--- | :--- | :---: | :--- |
| 1 | **Giao dịch Apple StoreKit Production** | `payment_trust_anchor = "x5c_pinned_root_ca"`, `payment_trust_level = "x5c_chain_verified"`, `environment = "Production"` | JWS ký bằng thuật toán `ES256` (ECDSA P-256), header chứa chuỗi chứng chỉ X.509 `x5c` (`Leaf -> Intermediate -> Root`) khớp dấu vân tay SHA-256 của Root CA đã ghim (`STOREKIT_ROOT_CA_PATH`). Chỉ mở môi trường `'Production'` khi `app_env == 'production'` và `allow_production_x5c = True`. | **CHẤP NHẬN TRÊN PRODUCTION** (nếu đã có proof UID độc lập thì giữ `independently_verified`, ngược lại `grant_basis = "verified_payment"`) | Hiệu lực trên ứng dụng/bundle ID thuộc quyền sở hữu đã cấu hình trong `ALLOWED_STOREKIT_BUNDLE_IDS` (`app/config.py:77-80`). |
| 2 | **Giao dịch Apple Sandbox** | `payment_trust_anchor = "x5c_pinned_root_ca"`, `payment_trust_level = "x5c_chain_verified"`, `environment = "Sandbox"` | JWS ký theo chuẩn StoreKit 2 với chuỗi chứng chỉ `x5c` dẫn tới Root CA đã ghim và `environment = "Sandbox"`. | **CHẤP NHẬN** (chỉ cho bundle được cấu hình, không tự phong `_server_uid_proof`) | Hiệu lực trên môi trường Debug / TestFlight kết nối StoreKit Sandbox. |
| 3 | **Xcode StoreKit Testing** | `environment = "Xcode"` | Giao dịch tạo cục bộ từ Xcode StoreKit Testing (tập hợp môi trường cho phép `{'Sandbox', 'Xcode'}` ở chế độ non-production). Chưa có tệp `.storekit`/`.xcodeproj` trong kho thiết kế gốc (`01_FILE_INVENTORY.md`). | **CHỈ NON-PRODUCTION** | Phiên kiểm thử cục bộ Xcode. |
| 4 | **Giao dịch mô phỏng do Lab phát hành** | `payment_trust_anchor = "lab_internal_sandbox_key"`, `payment_trust_level = "lab_simulated_jws"`, `payment_store = "lab"` | JWS ký bằng khóa riêng ECDSA P-256 của Lab (`get_or_create_sandbox_storekit_key()`), `kid` 16 ký tự SHA-256 đăng ký trong collection `lab_signers` (`receipt_lab_public_key()`, `app/services/payment_service.py:142-157`). Bị chặn hoàn toàn (`HTTP 403` và `has_verified_payment() == False`) khi `APP_ENV == 'production'`. | **KHÔNG (`_server_uid_proof = False`, `uid_assurance = "none"`)**; Bị cấm trên `production` | Chỉ dùng để kiểm thử luồng StoreKit 2 ES256 JWS end-to-end trong môi trường Lab. |
| 5 | **Entitlement do RevenueCat Production xác nhận** | Webhook xác thực `REVENUECAT_WEBHOOK_TOKEN` (`payment_trust_anchor = "revenuecat_webhook_token"`, `payment_trust_level = "webhook_authenticated"`) | Sự kiện Server-to-Server gửi tới `POST /api/webhooks/revenuecat` (`app/routers/subscribers.py:386-505`), kiểm tra `app_id` (`REVENUECAT_APP_ID`), `entitlement_ids` (`REVENUECAT_GOLD_ENTITLEMENT_ID`) và `environment` (`PRODUCTION` / `SANDBOX`). | **CHẤP NHẬN** khi cấu hình đủ `REVENUECAT_WEBHOOK_TOKEN`, `REVENUECAT_APP_ID`, `REVENUECAT_GOLD_ENTITLEMENT_ID` | Đồng bộ vòng đời thuê bao từ dự án RevenueCat thuộc quyền sở hữu. |
| 6 | **Entitlement trong MongoDB SSOT** | Collection `accounts_v2`, `accounts`, `entitlements` (`compute_entitlement_status`, `app/models.py:91-159`) | Trạng thái (`active`, `expired`, `revoked`, `pending`, `unauthorized`) được tính thời gian thực, yêu cầu `grant_revision` khớp giữa `accounts_v2` và `entitlements` (`effective_gold_account`, `app/services/entitlement_service.py`). | Phụ thuộc vào `grant_basis`, `verification_status` và `has_verified_payment()` | Nguồn dữ liệu chuẩn (SSOT) cho toàn bộ backend `locketgold_system`. |
| 7 | **Trạng thái Gold hiển thị trên giao diện (UI Gold Display)** | JSON `CustomerInfo` từ `/v1/subscribers/{account_id}` (`subscriber_response`, `app/models.py:419-504`) kèm chữ ký Ed25519 | Phản hồi tương thích RevenueCat chứa 5 khóa entitlement (`Gold`, `gold`, `locket_gold`, `profile_badge`, `pro`) và `subscriber_attributes`, được ký Ed25519 (`X-RevenueCat-Signature`, `X-RevenueCat-Request-Time`, `X-RevenueCat-Key-Id`). | **KHÔNG** tự chứng minh quyền trên máy chủ bên thứ ba | Phản ánh trạng thái từ Lab SSOT tới Lab Client hoặc Web Portal. |
| 8 | **Quyền sử dụng tính năng thực tế phía Server (Server-Authoritative Functional Gold)** | `GET /api/lab/accounts/{account_id}/features` (`app/routers/subscribers.py:23-30`) và backend của ứng dụng iOS thật | Backend tự kiểm tra `compute_entitlement_status(effective, now)` độc lập với UI trước khi trả `gold.enabled = true` và `max_video_duration_seconds: 60`. Với ứng dụng Locket App Store chính thức, máy chủ LocketLabs kiểm tra riêng và không phụ thuộc Lab SSOT. | Cần entitlement hợp lệ trên backend đích | Đã triển khai phía Lab Backend (`PASS`); trên app Locket chính thức là `BLOCKED`. |

---

## 2. Cơ chế xác thực chữ ký mật mã StoreKit 2 JWS (`app/services/payment_service.py`)

Hàm `verify_storekit2_sandbox_jws()` ([app/services/payment_service.py](file:///e:/locketgold/app/services/payment_service.py#L400-L491)) thực thi quy trình xác thực mật mã 6 tầng:

1. **Kiểm tra cấu trúc Compact JWS:** Tách 3 đoạn Base64URL (`header.payload.signature`). Sai định dạng ném `ValueError` -> endpoint trả `HTTP 422`.
2. **Bắt buộc thuật toán `ES256` & chữ ký 64 byte:** Từ chối mọi header có `alg != 'ES256'` hoặc chữ ký thô `r || s` khác 64 byte (`app/services/payment_service.py:427-430`).
3. **Phân tách Trust Anchor giữa `x5c` và Khóa Lab (`lines 432-443` & `app/routers/subscribers.py:193-202`):**
   - Nếu header chứa **`x5c`**: gọi `_verify_x5c_certificate_chain()` (`lines 338-397`), bắt buộc chuỗi từ 2–5 chứng chỉ DER (`Leaf -> ... -> Root`), đối chiếu `certs[-1].fingerprint(SHA256)` với `trusted_root_ca_cert` đã ghim trên server (chống chứng chỉ gốc tự phong của kẻ tấn công), kiểm tra `not_valid_before_utc <= now < not_valid_after_utc`, `BasicConstraints(ca=False)` cho lá và `ca=True` cho CA, xác minh chữ ký cha-con bằng `verify_cert_directly_issued_by()` (tương thích `cryptography <40` và `>=42`), và kiểm tra khóa công khai lá là ECDSA `SECP256R1`. Gắn `trust_anchor = 'x5c_pinned_root_ca'`, `payment_trust_level = 'x5c_chain_verified'`.
   - Nếu **không** chứa `x5c`: `receipt_lab_public_key()` (`lines 142-157`) yêu cầu `kid` dài 16 ký tự đã được đăng ký trong collection `lab_signers` của MongoDB. Khi `settings.app_env == 'production'`, endpoint `/v1/receipts` từ chối ngay với `HTTP 403` (`app/routers/subscribers.py:194-195`). Gắn `trust_anchor = 'lab_internal_sandbox_key'`, `payment_trust_level = 'lab_simulated_jws'`.
4. **Xác minh chữ ký ECDSA P-256 (`lines 445-453`):** Chuyển `r || s` sang ASN.1 DER bằng `encode_dss_signature(r, s)` và xác minh bằng `verify_pub_key.verify(..., ec.ECDSA(hashes.SHA256()))`.
5. **Kiểm tra ràng buộc `bundleId`, `productId`, `environment` và dấu thời gian (`lines 458-487`):**
   - `bundleId` phải nằm trong `settings.allowed_storekit_bundle_ids` (mặc định `'bond.vuthanhluan.locketgold.lab'`, có thể cấu hình qua `ALLOWED_STOREKIT_BUNDLE_IDS`, không còn tự ý cấp quyền cho bundle ID bên thứ ba).
   - `productId` phải thuộc `SUPPORTED_GOLD_PRODUCTS` (`'com.locket.gold.yearly'`, `'locket_1600_1y'`, `'locket_gold_annual'`, `'com.locket.gold.monthly'`).
   - `'Production'` chỉ được phép khi `allow_production_x5c=True` **và** `trust_anchor == 'x5c_pinned_root_ca'`.
   - Kiểm tra phạm vi dấu thời gian `purchaseDate`, `expiresDate`, `signedDate`, `expiresDate >= purchaseDate`, và sự nhất quán giữa `app_user_id` với `appAccountToken`.
6. **Đồng bộ SSOT nguyên tử, chống replay & giữ `_server_uid_proof` trung thực (`apply_verified_payment_state_to_ssot`, `lines 494-728`):**
   - Yêu cầu `app_user_id` là Firebase UID 28 ký tự hợp lệ (`FIREBASE_UID_RE`).
   - Sử dụng transaction MongoDB (`account_write_options(request)`): kiểm tra bảng `entitlements` và ghi nguyên tử cả `transaction_id` lẫn `original_transaction_id` vào `payment_transactions`. Nếu giao dịch đã thuộc tài khoản khác (`DuplicateKeyError` hoặc `persisted_owner`) -> trả **`HTTP 409 Conflict`**.
   - Nếu đã ghi `payment_events` với cùng `event_id` và `event_fingerprint` -> trả kết quả idempotent (`_duplicate = True`); nếu cùng `event_id` nhưng khác `fingerprint` -> `HTTP 409`.
   - Từ chối sự kiện cũ / sai thứ tự (`eff_event_ms < prev_event_ms` hoặc `tied_reactivation`) với `HTTP 409`.
   - Không bao giờ nâng khống `_server_uid_proof = True` từ một JWS mô phỏng (`lines 603-618`).

---

## 3. Chữ ký Ed25519 trên phản hồi Entitlement (`Trusted Entitlements Signing`)

Từ các commit `db821ce` và `da94271`, toàn bộ phản hồi từ `/v1/subscribers/{account_id}`, `/api/lab/subscribers/{account_id}` và `/v1/receipts` được ký bằng Ed25519 ([app/routers/subscribers.py](file:///e:/locketgold/app/routers/subscribers.py#L57-L77)):
- Server ký thông điệp `f"{req_ts_ms}:{raw_json}"` bằng `get_or_create_entitlement_signing_key()` (nạp khóa cố định từ `TRUSTED_ENTITLEMENTS_PRIVATE_KEY_PEM` nếu có, hoặc sinh khóa Ed25519 cho tiến trình Lab).
- Đính kèm các header: `X-RevenueCat-ETag`, `X-RevenueCat-Request-Time`, `X-RevenueCat-Key-Id`, `X-RevenueCat-Signature`.
- Phơi bày khóa công khai qua `GET /api/lab/entitlement-public-key` (`lines 108-126`).
- Client kiểm chứng tại [scripts/lab_test_client.py](file:///e:/locketgold/scripts/lab_test_client.py#L52-L102) dùng khóa công khai đã ghim (`pinned_key` + `pinned_key_id`), kiểm tra độ tươi dấu thời gian trong cửa sổ `+/- 300s`, đối chiếu `request_date_ms` và `app_user_id`, chặn hoàn toàn giả mạo nội dung hoặc replay phản hồi cũ.

---

## 4. Vòng đời Sandbox JWS & RevenueCat Server Webhook (`app/routers/subscribers.py`)

1. **Mô phỏng vòng đời StoreKit 2 Sandbox (`POST /api/lab/storekit/sandbox-transaction`, `lines 280-383`):**
   - `purchase`: phát hành `transactionId` và `originalTransactionId` mới.
   - `renew`: tra `accounts_v2.original_transaction_id` hiện có của tài khoản để giữ nguyên `originalTransactionId` xuyên suốt các lần gia hạn, chỉ tạo `transactionId` mới (commit `b9012a5`).
   - `expire` / `revoke`: tác động đúng lên `transactionId`/`originalTransactionId` hiện có của tài khoản.
   - `fail`: trả `PURCHASE_DECLINED` (`jws_transaction: None`, `success: False`) và tuyệt đối không ghi hay đổi trạng thái SSOT.
2. **Webhook RevenueCat (`POST /api/webhooks/revenuecat`, `lines 386-505`):**
   - Xác thực `Authorization: Bearer <REVENUECAT_WEBHOOK_TOKEN>` bằng `secrets.compare_digest` (tách biệt với `SUBSCRIBER_API_TOKEN`, trả `HTTP 503` nếu chưa cấu hình).
   - Xử lý đầy đủ 7 sự kiện: `INITIAL_PURCHASE`, `RENEWAL`, `UNCANCELLATION`, `EXPIRATION`, `REFUND` (thu hồi ngay với `revoked_dt=now`), `CANCELLATION`, `BILLING_ISSUE` (trả `entitlement_changed: False`, không thu hồi quyền trước hạn khi người dùng chỉ tắt tự động gia hạn).
   - Idempotency theo `'rc:' + event.id` trong `payment_events` và chống sự kiện cũ theo `event_timestamp_ms`.

---

## 5. Vì sao trạng thái Gold trong Lab Backend không tự áp vào ứng dụng Locket App Store chính thức?

1. **Ứng dụng Locket App Store chính thức (`com.locket.Locket`):** SDK RevenueCat bên trong app gửi yêu cầu trực tiếp tới `https://api.revenuecat.com` và giao tiếp StoreKit với máy chủ Apple (`buy.itunes.apple.com` / `sandbox.itunes.apple.com`); backend `api.locketcamera.com` của LocketLabs xác thực độc lập trước khi cho phép tính năng phía server.
2. **Ranh giới tuân thủ của `locketgold_system`:** Hệ thống chủ động cấm MITM/hijack tên miền sản xuất của bên thứ ba (`api.revenuecat.com`, `api.locketcamera.com`), giới hạn `ALLOWED_STOREKIT_BUNDLE_IDS` mặc định ở `'bond.vuthanhluan.locketgold.lab'`, và cấm `lab_simulated_jws` trên `APP_ENV=production`. Vì vậy:
   - Mọi luồng thanh toán, chữ ký, replay, webhook và quyền Gold hoạt động **end-to-end 100%** trong phạm vi Lab Backend, Lab Test Client và các bản build iOS được cấp quyền trỏ về hệ thống.
   - Trên ứng dụng Locket chính thức tải từ App Store mà chưa có gói thuê bao Apple ID hợp lệ hoặc bản build nghiên cứu của nhà phát triển, trạng thái nghiệm thu thực tế trên app là **`BLOCKED`** — tuyệt đối không dùng kết quả Mock/Lab để báo `PASS`.
