# QUY TRÌNH KIỂM THỬ ĐỐI CHỨNG FREE vs GOLD TRÊN ỨNG DỤNG LOCKET CHÍNH THỨC (CẤP ĐỘ 3)

Tài liệu này dùng để chuẩn bị và thực hiện kiểm thử Cấp độ 3 (Yêu cầu 12 & 13) khi có thiết bị iPhone thử nghiệm và tài khoản đối chứng hợp lệ trong phạm vi được LocketLabs / Apple StoreKit ủy quyền.

> **Nguyên tắc bắt buộc:** Tuyệt đối **không** dùng kết quả từ `/api/fixtures/*` để điền `PASS` cho Cấp độ 3. Chỉ được ghi `PASS` khi quan sát trực tiếp trên ứng dụng Locket iOS chạy với tài khoản thuê bao hợp lệ (Apple App Store / Apple Sandbox / TestFlight / bản build được cấp quyền) và ghi đủ `device_model`, `ios_version`, `locket_version`. Các trường nội bộ chưa quan sát trực tiếp (như ứng dụng có dùng RevenueCat hay StoreKit 2 hay backend riêng) tuyệt đối không tự khẳng định là sự thật (xem [05_CREDIBILITY_AND_RESEARCH_REPORT.md](05_CREDIBILITY_AND_RESEARCH_REPORT.md)).

---

## 1. Điều kiện đầu vào cần chuẩn bị trước khi kiểm thử

| Hạng mục | Thông số cần ghi nhận trước khi chạy | Trạng thái chuẩn bị |
| :--- | :--- | :---: |
| **Thiết bị iPhone thử nghiệm** | Model (vd: iPhone 14 Pro) & phiên bản iOS (vd: `iOS 18.x`) | Cần người vận hành cung cấp |
| **Ứng dụng Locket iOS** | Phiên bản cài đặt từ App Store / TestFlight (`Bundle ID` & `App Version`) | Cần người vận hành cung cấp |
| **Tài khoản A (Đối chứng Free)** | Tài khoản Locket chưa từng mua Gold | Cần người vận hành cung cấp |
| **Tài khoản B (Gold hợp lệ)** | Tài khoản có thuê bao Apple StoreKit / RevenueCat hợp lệ (hoặc Sandbox Tester trên bản build được cấp quyền) | Cần người vận hành cung cấp |
| **Tài khoản C (Hết hạn / Khôi phục)** | Tài khoản đã hết hạn chu kỳ & Apple ID gốc để bấm *Restore Purchases* | Nếu được nhà phát triển cấp |

---

## 2. Bảng đối chứng 11 bước giữa Tài khoản Free và Tài khoản Gold

| STT | Hạng mục kiểm tra | Kỳ vọng ở Tài khoản Free (A) | Kỳ vọng ở Tài khoản Gold hợp lệ (B) | Tiêu chí nhất quán UI vs Quyền lợi máy chủ |
| :---: | :--- | :--- | :--- | :--- |
| 1 | Huy hiệu Gold trên giao diện | Không hiển thị | Hiển thị đúng huy hiệu Gold | UI khớp với trạng thái thuê bao hợp lệ của tài khoản |
| 2 | Quay & gửi Video 60 giây | Giới hạn thời lượng Free | Cho phép quay và **máy chủ tiếp nhận/phân phối** thành công video <= 60s | Nếu UI cho quay 60s nhưng server trả `403`/cắt ngắn/lỗi ở máy nhận -> ghi nhận **Desync (Lỗ hổng UI/Server)** |
| 3 | Private Posts | Không có quyền / bị khóa | Gửi và hiển thị bình thường | Kiểm tra trên tài khoản nhận xem bài có lên feed đúng không |
| 4 | Bộ lọc Gold (`Gold Filters`) | Bị khóa hoặc hiện nút nâng cấp | Áp dụng và ảnh gửi đi giữ nguyên bộ lọc | Ảnh nhận ở máy đối chứng phải có bộ lọc |
| 5 | Camera Filters | Bộ lọc cơ bản | Mở khóa đầy đủ bộ lọc | Khớp với quyền của tài khoản đang kiểm thử |
| 6 | Holiday Effects | Chỉ hiệu ứng miễn phí | Mở khóa theo gói Gold | Khớp với kết quả hiển thị thực tế |
| 7 | Tắt app đa nhiệm & mở lại | Vẫn giữ trạng thái Free | Tự đồng bộ lại và giữ trạng thái Gold từ nguồn thuê bao hợp lệ | Không bị mất quyền đột ngột |
| 8 | Đăng xuất & đăng nhập lại | Trạng thái Free | Gắn đúng lại thuê bao của tài khoản B (hoặc giữ nguyên Free ở A) | Không rò rỉ quyền sang tài khoản khác |
| 9 | Ngắt mạng (Airplane Mode) rồi bật lại | Không có quyền Gold | Duy trì cache hợp lệ ngắn hạn và tự kiểm tra lại ngay khi có mạng | Nếu hết hạn khi mất mạng -> thu hồi ngay khi online lại |
| 10 | Bấm `Restore Purchases` | Không khôi phục được Gold | Tài khoản Apple ID sở hữu giao dịch khôi phục thành công, tài khoản khác không ăn ké được | Chống replay giao dịch giữa các UID |
| 11 | Tài khoản hết hạn (`Expired`) | N/A | Quay về trạng thái Free cả UI lẫn server | Không giữ quyền ma (stale cache) |

---

## 3. Ghi nhận kết quả đã loại bỏ thông tin nhạy cảm vào MVP

Sau khi kiểm thử thực tế trên iPhone (tuyệt đối không gửi email, token, password hay receipt thô), gửi bản ghi vào endpoint thu thập kết quả trên VPS:

- **Khi chưa đủ tài khoản/thiết bị được ủy quyền (trạng thái hiện tại):**
```bash
curl -fsS -X POST https://lab.vuthanhluan.bond/api/test-results \
  -H "Content-Type: application/json" \
  -d '{
    "level": 3,
    "scenario": "Official Locket iOS Free vs Gold Verification",
    "status": "BLOCKED",
    "evidence_source": "official_app_production",
    "observed_behavior": "Not executed: awaiting authorized iPhone test device and valid StoreKit Gold subscription.",
    "blocker_reason": "Missing authorized physical iPhone test device and developer-approved Free/Gold StoreKit accounts."
  }'
```

- **Chỉ khi đã kiểm chứng trực tiếp thành công trên thiết bị thật (đủ 3 trường thiết bị/phiên bản):**
```bash
curl -fsS -X POST https://lab.vuthanhluan.bond/api/test-results \
  -H "Content-Type: application/json" \
  -d '{
    "level": 3,
    "scenario": "Official Locket iOS Free vs Gold Verification",
    "status": "PASS",
    "evidence_source": "official_app_production",
    "device_model": "iPhone 15 Pro",
    "ios_version": "18.2",
    "locket_version": "1.x.x",
    "observed_behavior": "Free vs Gold verified across UI badges, 60s video delivery, restart, and Restore Purchases."
  }'
```
