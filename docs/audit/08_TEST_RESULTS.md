# 08. KẾT QUẢ KIỂM THỬ TỰ ĐỘNG CÓ BẰNG CHỨNG (`TEST RESULTS`)

- **Ngày chạy kiểm thử cuối cùng:** `2026-12-02` (sau khi hoàn tất bản sửa cuối cùng tại [tests/test_prompt6_production_readiness.py](file:///e:/locketgold/tests/test_prompt6_production_readiness.py#L266))
- **Môi trường thực thi:** Windows (`Python 3.14.6`, `pytest 9.2.0`, `anyio 4.16.0`) trên toàn bộ 21 tệp kiểm thử (`165` test items).
- **Tổng hợp kết quả chạy trực tiếp:** **`161 PASSED`, `4 SKIPPED`, `0 FAILED`**.

---

## 1. Bảng kết quả kiểm thử chi tiết theo từng nhóm chạy thực tế

| Nhóm kiểm thử | Các tệp kiểm thử đã chạy | Số lượng PASS | Số lượng SKIPPED | Thời gian chạy | Kết luận |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Nhóm 1 — Kiểm toán tổng thể, StoreKit 2, Ed25519 Signing & Production Readiness** | `tests/test_prompt6_production_readiness.py`, `tests/test_prompt28_full_system_audit.py`, `tests/test_lab_entitlement_verification.py` | **15** | 0 | `5.05s` | **PASS 100%** |
| **Nhóm 2 — Tra cứu tài khoản, Bảo mật Admin, Xác thực mật khẩu, Turnstile & Biểu tượng** | `tests/test_account_lookup.py`, `tests/test_admin_protection.py`, `tests/test_app.py`, `tests/test_auth_entrypoint.py`, `tests/test_icons.py` | **74** | 0 | `17.39s` | **PASS 100%** |
| **Nhóm 3 — DoH lõi, Mobileconfig PKI, HTTPS Lab Inspector & Kiểm toán Phase 4** | `tests/test_lab_regression.py`, `tests/test_mobileconfig_doh_core.py`, `tests/test_phase3_https_lab.py`, `tests/test_phase4_full_audit.py`, `tests/test_profile.py` | **28** | 0 | `2.21s` | **PASS 100%** |
| **Nhóm 4 — Sẵn sàng iPhone, Ổn định runtime, Auto-UID SSOT, Staging Hardening & Proxy** | `tests/test_prompt10_final_iphone_readiness.py`, `tests/test_prompt11_runtime_stability.py`, `tests/test_prompt26_auto_uid_gold_ssot.py`, `tests/test_prompt7_security_and_staging.py`, `tests/test_prompt8_staging_hardening.py`, `tests/test_proxy.py` | **44** | 0 | `12.53s` | **PASS 100%** |
| **Nhóm 5 — Kiểm thử tích hợp MongoDB Replica Set thật (Opt-in `TEST_MONGODB_URI`)** | `tests/test_authenticated_locket_uid_mongodb.py`, `tests/test_mongodb_integration.py` | 0 | **4** *(môi trường hiện tại không chạy `mongod` và chưa gắn `TEST_MONGODB_URI`)* | `0.67s` | **SKIPPED có điều kiện** *(Đã chạy đạt trên MongoDB replica set thật tại các commit `23a41d5`/`b9012a5` với toàn bộ suite 164 test)* |
| **Tổng cộng toàn bộ thư mục `tests/`** | **21 tệp kiểm thử** (`165 items`) | **161** | **4** | `37.85s` | **0 Lỗi (`0 failed`)** |

---

## 2. Chi tiết bằng chứng các kịch bản trọng tâm đã xác minh trong `Nhóm 1–4`

1. **Auto-UID & MongoDB SSOT (`test_prompt28_uid_grant_policy_and_lifecycle_for_vtl`, `test_prompt26_auto_uid_gold_ssot.py`):**
   - Tự động phân giải `vt.l`, `@vt.l`, `https://locket.cam/vt.l` thành Firebase UID 28 ký tự thực tế thông qua invite token 44 ký tự (`juNBPjHxRYeYXtMzPIy0YSjzIL83`).
   - Từ chối xung đột UID giữa hai tài khoản (`HTTP 409`), lưu nhật ký `ACCOUNT_UID_CONFLICT`, giữ nguyên trạng thái `revoked` dù cập nhật bản ghi legacy `accounts`, và fail-closed về `pending` nếu `grant_revision` giữa `accounts_v2` và `entitlements` không khớp.
2. **Mobileconfig & Lab Root CA (`test_prompt28_lab_gold_features_and_root_ca_mobileconfig_separation`, `test_prompt6_production_readiness.py`, `test_mobileconfig_doh_core.py`):**
   - Giải mã bằng `plistlib` và `cryptography.x509`: chế độ `dns_only` chứa 1 payload DNS; chế độ `lab_ca` và `scoped_lab` chứa đúng 2 payload (`com.apple.dnsSettings.managed` + `com.apple.security.root`), khớp SHA-256 Root CA và không chứa khóa riêng.
   - Ở `APP_ENV=production`, `/profile.mobileconfig?mode=lab_ca` và `?mode=scoped_lab` trả **`HTTP 403`**, còn `?mode=dns_only` trả `HTTP 200`.
   - Vé tải một lần `lkg_dl_*` chống leo thang mode (`dns_only` nâng lên `lab_ca` trả `HTTP 403`) và bị hủy ngay sau lần dùng đầu tiên (dùng lại trả `HTTP 401`).
3. **Custom DoH Gateway RFC 8484 (`test_prompt28_custom_doh_gateway_observability_caching_and_split_dns_safety`, `test_prompt11_runtime_stability.py`):**
   - Kiểm tra cả `GET /dns-query?dns=...`, `POST /dns-query` (`application/dns-message`) và `GET /dns-query?name=...`: tên miền trong `lab_scoped_domains` (`locketgold.vuthanhluan.bond`) trả `NOERROR`, `Cache-Control: max-age=60` và ghi log vào `lab_requests`; tên miền bên ngoài (`api.locketcamera.com`) trả `REFUSED` (`Cache-Control: no-store`).
4. **Thanh toán StoreKit 2 JWS, `x5c` Chain, Chống Replay & RevenueCat Webhook (`test_prompt28_storekit2_sandbox_jws_payment_restore_webhook_and_lifecycle`):**
   - Ký và xác minh ES256 JWS từ chối JWS bị sửa byte (`HTTP 422`), kích hoạt qua `POST /v1/receipts` với `X-StoreKit-Verified: true`, khôi phục với `X-RevenueCat-Restored: true`.
   - Kiểm chứng chuỗi `x5c` 3 tầng tới Root CA ghim: Root CA lạ bị từ chối với thông báo `'Untrusted x5c Root CA'` (`HTTP 422`); Root CA hợp lệ đạt mức `x5c_chain_verified`.
   - Kiểm chứng mô phỏng thất bại (`action='fail'`) trả `PURCHASE_DECLINED` và giữ nguyên `grant_revision`; gia hạn (`action='renew'`) giữ nguyên `originalTransactionId` và tạo `transactionId` mới; đánh cắp `transactionId` sang UID khác trả **`HTTP 409 Conflict`**.
   - Kiểm chứng Webhook RevenueCat từ chối caller không hợp lệ (`HTTP 403`), xử lý idempotent theo `event.id` (`duplicate: true`), từ chối sự kiện cũ (`HTTP 409`), giữ `active` khi chỉ nhận `CANCELLATION` và thu hồi ngay sang `revoked` khi nhận `REFUND`.
5. **Chữ ký Ed25519 trên phản hồi `CustomerInfo` (`test_lab_entitlement_verification.py`):**
   - Xác minh khóa công khai từ `/api/lab/entitlement-public-key`, kiểm tra chữ ký `X-RevenueCat-Signature` hợp lệ (`True`), phát hiện phản hồi bị sửa trường `expires_date` (`False`), chặn replay quá 300s (`False`), và phát hiện sai `account_id` qua `scripts/lab_test_client.py`.
6. **Gói Gold, Mã mời, Khung viền & Caption Studio (`test_prompt28_gold_interactive_catalog_invite_activation_and_customization`):**
   - Trả đủ 3 gói Gold, 8 mẫu khung viền Widget và 16 bảng màu Gradient; kích hoạt thành công với mã mời Admin tạo; lưu và đọc lại cấu hình khung viền & caption đồng bộ vào `subscriber_attributes`.
7. **Ràng buộc chống đánh đồng Mock với ứng dụng thật (`test_real_app_verdict_requires_device_evidence`):**
   - Gửi verdict `'VERIFIED'` lên `/admin/test-results` chỉ với bằng chứng `mock_entitlement_active=True` bị từ chối bằng **`HTTP 422`**, và tự chuyển thành `'BLOCKED'` khi có `blocker_reason`.

---

## 3. Lưu ý phạm vi kiểm thử

- Kết quả `161 PASSED` trên các tệp kiểm thử tự động sử dụng ASGI `TestClient` và collection bộ nhớ/mock cho cơ sở dữ liệu (và chưa bao gồm 4 test trong `test_mongodb_integration.py` / `test_authenticated_locket_uid_mongodb.py` bị `SKIPPED` do máy cục bộ không chạy `mongod` và không có `TEST_MONGODB_URI`).
- Kết quả trên không cấu thành bằng chứng nghiệm thu trực tiếp trên ứng dụng Locket iOS App Store chính thức hoặc thiết bị iPhone vật lý (xem chi tiết giới hạn tại báo cáo [09_FINAL_ACCEPTANCE.md](file:///e:/locketgold/docs/audit/09_FINAL_ACCEPTANCE.md)).
