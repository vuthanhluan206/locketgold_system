# KẾ HOẠCH KIỂM THỬ ỨNG DỤNG ĐƯỢC CẤP PHÉP (STAGING, SANDBOX, TESTFLIGHT & ĐỐI CHỨNG 4 TRẠNG THÁI)

- **Ngày lập:** `2026-12-05`
- **Mục tiêu:** Thiết lập quy trình kiểm thử bảo mật có thể kiểm chứng trực tiếp trên ứng dụng iOS hoặc môi trường staging/nghiên cứu do Locket cấp phép; **không** xây dựng thêm Admin UI, database, quản lý UID, hệ thống thanh toán, và **không** coi dữ liệu JSON mô phỏng (`/api/fixtures/*`) là quyền thuê bao đã xác thực.

---

## 1. Khả năng tích hợp với Bản build nghiên cứu hoặc Môi trường Staging được Locket cấp phép (Mục 4 & 8)

| Mô hình tích hợp hợp lệ | Phạm vi kỹ thuật | Thành phần MVP được dùng | Ranh giới an toàn bắt buộc |
| :--- | :--- | :--- | :--- |
| **Mức A: Hộp đen trên App Store / TestFlight** | Kiểm thử hành vi UI, tính năng thực tế và đối chiếu trên thiết bị nhận với tài khoản hợp lệ. | Chỉ dùng `POST /api/test-results` trên VPS Lab để ghi biên bản kiểm thử đã loại bỏ token/email (`sanitizer.js`). | Không cài proxy/DNS can thiệp tên miền production; không trỏ app về `/api/fixtures/*`. |
| **Mức B: Bản build nghiên cứu / Staging có ủy quyền** | Sử dụng bản build có cấu hình trỏ tới endpoint staging chính thức do Locket chỉ định (hoặc bật Debug/Sandbox logs theo phạm vi cho phép). | Dùng `POST /api/test-results` (kèm `evidence_source: "official_app_sandbox"`), kiểm tra cấu hình TLS chuẩn qua `check-cert.mjs` nếu staging dùng CA riêng của Locket. | Không tự gán quyền Gold cho app chính thức từ `mvp/src/fixtures.js`; `fixtures.js` chỉ dùng để đối chiếu mô hình dữ liệu trong Lab (`level: 2`). |
| **Mức C: Đối chiếu Server-Side có phối hợp kỹ sư Locket** | Thực hiện thao tác trên iOS và đối chiếu mã trạng thái HTTP / quyết định phân quyền thực tế trên log backend staging của Locket. | Tận dụng định nghĩa 4 trạng thái UI vs Server và bảng bất nhất từ MVP để lập báo cáo sai lệch (nếu có). | Tuyệt đối không lưu receipt thô, JWT hoặc Firebase UID thật vào API Lab (`sanitizer.js` + `422` guard). |

> **Nguyên tắc tách biệt mô phỏng (Mục 8):** Endpoint `/api/fixtures/:scenario` luôn gắn header `X-Lab-Simulated: true` và bị `mvp/src/server.js` chặn bằng `HTTP 422` nếu cố dùng bằng chứng `lab_fixture` để ghi `PASS` cho Cấp độ 3.

---

## 2. Phương án kiểm thử Apple StoreKit Sandbox và TestFlight (Mục 5)

### 2.1. Điều kiện chuẩn bị trên iPhone thử nghiệm
1. Tham gia đúng kênh **TestFlight** (hoặc cài bản build Development/Ad-Hoc do LocketLabs ký cấp quyền).
2. Đăng nhập tài khoản **Sandbox Apple Account** (tạo trên App Store Connect của nhà phát triển) tại **Cài đặt → App Store → Tài khoản Sandbox** (hoặc **Cài đặt → Nhà phát triển → Sandbox Apple Account**).
3. Không dùng công cụ giả mạo giao dịch; mọi giao dịch trong TestFlight và Sandbox tự động định tuyến tới máy chủ StoreKit Sandbox của Apple (không phát sinh chi phí thật).

### 2.2. Tận dụng chu kỳ rút gọn của StoreKit Sandbox để kiểm thử vòng đời
Trong môi trường StoreKit Sandbox, Apple tự động nén thời gian gia hạn thuê bao (ví dụ gói tháng/năm nén xuống vài phút mỗi chu kỳ và tối đa vài lần tự động gia hạn trước khi hết hạn). Quy trình thực hiện theo **6 pha liên tiếp**:

1. **Pha 1 — Mua mới (`Purchase`):** Khởi chạy trên tài khoản Free → mua gói Gold qua hộp thoại Sandbox (`[Environment: Sandbox]`). Ghi nhận thời điểm UI chuyển Gold và xác nhận tính năng thực tế hoạt động trên máy nhận `R`.
2. **Pha 2 — Gia hạn tự động (`Renewal`):** Theo dõi qua các chu kỳ rút gọn trên Sandbox xem quyền có duy trì liên tục, không bị gián đoạn giữa chừng.
3. **Pha 3 — Hết hạn tự nhiên (`Expiration`):** Để thuê bao đi hết số lần gia hạn tối đa của Sandbox hoặc hủy gia hạn trong cài đặt Sandbox → buộc mở lại app và gọi một tính năng Gold → xác nhận cả UI lẫn server đều thu hồi về Free.
4. **Pha 4 — Thu hồi / Hoàn tiền (`Revocation / Refund`):** Thực hiện mô phỏng hoàn tiền từ phía Apple/App Store Connect Server Notification hoặc tài khoản được đánh dấu thu hồi → xác nhận quyền bị thu hồi (không còn dùng được tính năng Gold).
5. **Pha 5 — Khôi phục giao dịch (`Restore Purchases`):** Xóa và cài lại app trên thiết bị, bấm *Restore Purchases* với đúng tài khoản sở hữu giao dịch → xác nhận khôi phục thành công; sau đó đăng nhập bằng tài khoản Locket khác (Free) bấm *Restore Purchases* → xác nhận **không** bị rò rỉ/gán nhầm quyền sang tài khoản khác.
6. **Pha 6 — Reset lịch sử Sandbox (`Clear Purchase History`):** Xóa lịch sử mua trên tài khoản Sandbox (hoặc dùng tính năng reset của Sandbox trong Cài đặt iOS) trước khi lặp lại vòng kiểm thử kế tiếp.

---

## 3. Bộ test đối chứng 4 trạng thái & Tách biệt Giao diện vs Tính năng thực tế (Mục 6 & 7)

Cần tối thiểu **01 thiết bị kiểm thử chính** (chạy lần lượt từng nhóm tài khoản trên cùng phiên bản iOS và app) và **01 thiết bị nhận đối chứng (`R`)** đóng vai trò bạn bè đã kết nối để xác nhận kết quả thực sự đi qua backend.

| Mã TC | Nhóm tài khoản | Kịch bản kiểm tra | Xác minh 1: Trạng thái Giao diện (UI) | Xác minh 2: Tính năng thực tế & Máy nhận `R` (Functional / Server) |
| :--- | :--- | :--- | :--- | :--- |
| `TC-01` | **A: Free** | Mở hồ sơ & màn hình quyền lợi | Không có huy hiệu Gold; hiện nút nâng cấp | API hồ sơ không trả trạng thái nâng cấp |
| `TC-02` | **A: Free** | Quay/gửi video vượt ngưỡng Free | Khóa tùy chọn độ dài Gold / yêu cầu mua | Nếu gửi thử qua bất kỳ luồng nào → không phát được video dài Gold ở máy `R` |
| `TC-03` | **A: Free** | *Private Posts*, *Gold Filters*, *Holiday Effects* | Hiển thị khóa (`lock`) hoặc chặn chọn | Máy `R` không nhận được bài đăng có thuộc tính đặc quyền Gold |
| `TC-04` | **A: Free** | Bấm *Restore Purchases* | Báo không có gói thuê bao hợp lệ | Không mở khóa bất kỳ tính năng nào |
| `TC-05` | **B: Gold hợp lệ** | Mở hồ sơ sau khi kích hoạt / mở lại app | Hiển thị đầy đủ huy hiệu & giao diện Gold | Trạng thái giữ ổn định qua đa nhiệm/reboot app |
| `TC-06` | **B: Gold hợp lệ** | Quay & gửi video độ dài Gold | Cho phép quay đủ thời lượng Gold | **Máy `R` nhận và phát trọn vẹn** video độ dài Gold |
| `TC-07` | **B: Gold hợp lệ** | Gửi *Private Posts*, *Gold Filters*, *Camera Filters*, *Holiday Effects* | Áp dụng được trực tiếp trên màn hình chụp/gửi | **Máy `R` hiển thị đúng** bài riêng tư và đúng hiệu ứng/bộ lọc đã chọn |
| `TC-08` | **B: Gold hợp lệ** | Ngắt mạng → mở lại → có mạng lại | Không sập UI khi offline | Tự đồng bộ lại trạng thái hợp lệ ngay khi có mạng |
| `TC-09` | **C: Gold hết hạn** | Hết chu kỳ (tự nhiên hoặc Sandbox hết hạn) | Phải hạ từ giao diện Gold về Free | Tác vụ Gold gửi đi phải bị từ chối hoặc hạ chuẩn về Free; máy `R` không nhận nội dung đặc quyền mới |
| `TC-10` | **C: Gold hết hạn** | Khởi động lại app ở trạng thái hết hạn | Không được giữ huy hiệu Gold từ cache cũ | Không thực thi được tính năng Gold |
| `TC-11` | **D: Gold bị thu hồi** | Tài khoản vừa bị hoàn tiền / hủy giao dịch | Phải thu hồi huy hiệu Gold sau lần làm mới | Backend phải từ chối mọi yêu cầu đặc quyền Gold ngay cả khi UI chưa kịp cập nhật |
| `TC-12` | **A ↔ B (Đổi tài khoản)** | Đăng xuất tài khoản `B` → đăng nhập tài khoản `A` (Free) trên cùng iPhone | UI phải chuyển về Free hoàn toàn | Tài khoản `A` không được thừa hưởng quyền Gold của `B` trên backend |

### Quy tắc kết luận sự cố UI vs Tính năng thực tế (Mục 7)
- **Đạt (`Consistent`):** Cột UI và cột Thực tế khớp nhau hoàn toàn ở cả 4 nhóm tài khoản (`A` bị chặn cả hai; `B` hoạt động cả hai; `C` và `D` thu hồi cả hai).
- **Lỗ hổng `UI-only Desync`:** UI vẫn hiển thị Gold (ví dụ giữ cache cũ ở `TC-09`, `TC-10`, `TC-11`, `TC-12`) nhưng server từ chối/cắt nội dung khi kiểm tra trên máy `R`.
- **Lỗ hổng nghiêm trọng `Server Fail-open`:** Tài khoản `A` (Free), `C` (Expired), hoặc `D` (Revoked) vẫn gửi thành công video Gold / Private Post / bộ lọc đặc quyền và hiển thị hợp lệ trên máy nhận `R`.

### Mẫu ghi nhận kết quả Cấp độ 3 vào MVP (`/api/test-results`)
Chỉ gửi sau khi chạy trực tiếp trên bản build/tài khoản được cấp phép (tuyệt đối không đính kèm email, mật khẩu, receipt thô hoặc JWT):

```bash
curl -fsS -X POST https://lab.vuthanhluan.bond/api/test-results \
  -H "Content-Type: application/json" \
  -d '{
    "level": 3,
    "scenario": "TC-06/TC-07 Free vs Valid Gold vs Expired vs Revoked",
    "status": "PASS",
    "evidence_source": "official_app_sandbox",
    "device_model": "iPhone 15 Pro",
    "ios_version": "18.x",
    "locket_version": "x.x.x",
    "observed_behavior": "UI and server-side delivery on receiver R matched across A(Free), B(Valid Gold), C(Expired), D(Revoked)."
  }'
```

---

## 4. Danh sách chính xác tài liệu, quyền truy cập và tài khoản thử nghiệm cần Locket cung cấp (Mục 9)

### 4.1. Tài liệu cần Locket cung cấp
1. **Văn bản xác nhận phạm vi ủy quyền kiểm thử (Authorization / Rules of Engagement):** Tên miền/endpoint được phép kiểm tra, phiên bản ứng dụng áp dụng, giới hạn tải và kênh báo cáo sự cố.
2. **Bảng đặc tả tính năng Gold chính thức:** Danh sách chính xác các tính năng trả phí (thời lượng video tối đa gói Free vs Gold, Private Posts, bộ lọc, nhãn dán, huy hiệu) và phân loại tính năng nào kiểm tra ở client vs backend.
3. **Đặc tả vòng đời thu hồi quyền:** Thời gian tối đa hệ thống cho phép trễ (grace period / cache TTL) sau khi hết hạn (`Expiration`) hoặc hoàn tiền (`Refund`).

### 4.2. Quyền truy cập & Môi trường cần cung cấp
1. **Lời mời TestFlight** (hoặc bản build nghiên cứu/Ad-Hoc đã ký cho UDID thiết bị test) có hỗ trợ **StoreKit Sandbox**.
2. **URL Môi trường Staging** (chỉ cần khi phạm vi ủy quyền bao gồm kiểm thử tích hợp API/server-side) kèm cơ chế hoặc đầu mối hỗ trợ kích hoạt/reset trạng thái thuê bao thử nghiệm.
3. **Đầu mối kỹ thuật tiếp nhận báo cáo (Responsible Disclosure Contact)** để đối chiếu log backend nếu phát hiện bất nhất giữa UI và quyền lợi thực tế.

### 4.3. Bộ 5 tài khoản thử nghiệm đối chứng cần cung cấp
1. **Tài khoản `A` — Free:** Tài khoản chuẩn chưa từng đăng ký Gold.
2. **Tài khoản `B` — Gold hợp lệ (hoặc 01 Apple Sandbox Tester Account):** Có thuê bao Gold đang hoạt động hợp lệ (hoặc dùng để mua gói Sandbox trên TestFlight).
3. **Tài khoản `C` — Gold đã hết hạn (`Expired`):** Dùng để kiểm chứng thu hồi quyền khi hết chu kỳ (nếu không tự chờ hết chu kỳ Sandbox).
4. **Tài khoản `D` — Gold bị thu hồi / hoàn tiền (`Revoked`):** Dùng để kiểm chứng thu hồi quyền ngay sau hoàn tiền.
5. **Tài khoản `R` — Tài khoản bạn bè nhận đối chứng (`Receiver`):** Kết bạn sẵn với `A`, `B`, `C`, `D` để xác minh nội dung thực tế nhận được từ máy chủ Locket.
