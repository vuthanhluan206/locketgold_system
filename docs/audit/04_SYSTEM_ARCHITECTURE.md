# Kiến trúc và luồng dữ liệu

Có ba bản thiết kế riêng trong kho nguồn. `locket.gold.zip!/locket.gold/app/` là ứng dụng FastAPI cũ. `amlongtruc-source/` là website React, server Node/PHP và các tệp JSON. `LocketGold-Installer/` chứa server tải profile cùng chứng chỉ. Hai payload trong plist liên kết phần mạng và trust trên iOS. Phần thanh toán yêu cầu nguồn xác nhận và trạng thái giao dịch riêng. Xem `Tai_lieu_thiet_ke/cotloicualocketgold.txt`, `CORE_MOBILECONFIG_ARCHITECTURE.md:22` và `app/services/payment_service.py`.

```mermaid
flowchart LR
    Admin[Web Admin] --> API[FastAPI qua Caddy]
    User[Trang Gold Lab] --> API
    API --> Identity[Trình lấy UID]
    Identity --> Public[Liên kết công khai]
    Identity --> Provider[Nguồn đã xác thực nếu có]
    API --> DB[(MongoDB)]
    Device[Thiết bị Lab] -->|vé một lần| API
    API --> Profile[Mobileconfig]
    Profile --> Device
    Device -->|DoH trong phạm vi profile| DNS[Custom DoH Gateway]
    DNS --> Scoped[Địa chỉ dịch vụ Lab]
    Issuer[Bộ ký giao dịch Lab] -->|JWS| Receipts[API receipt]
    RC[RevenueCat của chủ ứng dụng] -. webhook đã cấu hình .-> WH[API webhook]
    Receipts --> Ledger[Sổ giao dịch và sự kiện]
    WH --> Ledger
    Ledger --> DB
    DB --> Reader[Đánh giá tài khoản và entitlement]
    Reader --> Admin
    Reader --> Client[Client Lab]
```

`app/main.py` đăng ký router, `app/database.py` mở client và index khi khởi động. `Caddyfile` chuyển HTTP upstream cho API, `Caddyfile.lab` cấu hình TLS cho hostname Lab. `compose.lab.yaml` gắn listener cục bộ. Sơ đồ thể hiện điểm tích hợp RevenueCat bằng nét đứt vì 08 chỉ kiểm thử đầu nhận bằng dữ liệu kiểm thử.

```mermaid
sequenceDiagram
    participant U as Người dùng
    participant A as FastAPI
    participant I as Nguồn UID
    participant M as MongoDB replica set
    U->>A: Username và mã mời quản trị đã cấp
    A->>I: Chuẩn hóa và tra cứu
    I-->>A: Định danh cùng nguồn và mức xác minh
    A->>M: Giao dịch kiểm tra lượt, account, grant
    alt Ghi toàn bộ thành công
      M-->>A: Commit và số lượt đã dùng
      A-->>U: Trạng thái nội bộ cùng ngày hết hạn
    else Mã đã dùng hoặc xung đột
      M-->>A: Hủy giao dịch
      A-->>U: Lỗi, quyền chưa được cấp
    end
```

- **Đăng ký và quản trị.** Admin đăng nhập, gửi username, máy chủ chuẩn hóa và tìm bản ghi hiện có. Lookup có thể cho kết quả đã xác minh, suy ra công khai, xung đột hoặc chưa tìm thấy. Tài khoản, entitlement và nguồn được lưu riêng. Đọc qua UID đối chiếu trạng thái, ngày hết hạn và phiên bản grant. [Nguồn xử lý tài khoản](../../app/routers/management.py) · [Quy tắc quyền](../../app/services/entitlement_service.py)
- **Thiết bị và cài đặt.** Quản trị viên đăng ký thiết bị, server lưu hash token. Thiết bị đổi bearer lấy vé tải ngắn hạn dùng một lần cho mode được cấp. DNS-only chứa cấu hình DNS. Mode Lab có thể bổ sung CA hợp lệ. iPhone cần tự chấp thuận profile và trust theo cấu hình. [Dịch vụ thiết bị](../../app/services/device_service.py) · [Trình tạo profile](../../app/profile.py)
- **Phân giải mạng.** `DOH_SERVER_URL` được ưu tiên. NextDNS chỉ dùng khi có ID cấu hình rõ ràng và thiếu URL tùy chỉnh. DoH Lab trả DNS message theo domain được quản lý, từ chối truy vấn ngoài scope. Caddy chứng minh hostname bằng TLS. Không bước nào trong luồng DNS cập nhật MongoDB entitlement. [Gateway](../../app/services/doh_service.py) · [RFC 8484](https://www.rfc-editor.org/rfc/rfc8484)
- **Thanh toán và đồng bộ.** Biên nhận ký trong Lab hoặc webhook hợp lệ đi qua kiểm tra nguồn, đối tượng, thời hạn. Ledger ràng buộc cả transaction ID và original transaction ID với account. MongoDB commit sổ sự kiện, trạng thái tài khoản và Gold cùng nhau. Khi đọc, revision và hạn hiệu lực phải khớp. Hủy tự gia hạn của nhà cung cấp khác với thu hồi quyền có hiệu lực. [Thanh toán](../../app/services/payment_service.py) · [Các loại sự kiện RevenueCat](https://www.revenuecat.com/docs/integrations/webhooks/event-types-and-fields)
- **Khung, caption và bộ lọc.** Website lấy catalog, thiết bị hoặc người gọi có quyền lưu preset cho tài khoản đang active. API đọc lại cấu hình và cờ tính năng. Tài liệu Studio còn mô tả upload, hiệu ứng và hiển thị trên ứng dụng ngoài, cần client được ủy quyền để kiểm chứng. [Studio tham chiếu](../../Tai_lieu_thiet_ke/amlongtruc-source/src/components/LocketGoldCustomPage.tsx) · [API tùy chỉnh](../../app/routers/management.py)

## Mâu thuẫn ảnh hưởng đến nghiệm thu

| Tài liệu hoặc hành vi cũ | Quan sát và lựa chọn |
|---|---|
| `HUONG_DAN_CAI_DAT.md` gọi profile là “đã ký”. | Bốn tệp mobileconfig rời đều là XML mở đầu bằng `<?xml` tại byte 0, dài 3.986 byte. Payload chứa chứng chỉ X.509 công khai. Không có vỏ CMS ký toàn bộ profile trong bốn file này. |
| `cotloicualocketgold.txt` và hai server JS mẫu liên hệ phản hồi mạng với “Gold”. | Ghi nhận đây là mô tả của mẫu. Luồng nghiệm thu thật cần client thuộc quyền sử dụng, subscription và bằng chứng chức năng. Bộ profile và gateway hiện tại giới hạn ở Lab. |
| Mẫu DNS cũ và biến mẫu NextDNS. | `app/profile.py:68` ưu tiên Custom DoH. Hai file env ví dụ nay dùng URL gateway và để trống NextDNS. Cấu hình máy chủ đang chạy phải được kiểm tra riêng. |
| Catalog mô tả “vĩnh viễn”, JSON đặt `durationDays=9999` và mô tả video 30 giây. | Gói Lab dài hạn hiển thị thời hạn 9.999 ngày. Cờ Lab hiện là 60 giây theo `DEFAULT_ACTIVE_GOLD_FEATURES`. Chưa có kết quả quay hoặc gửi video dài tương ứng trên iPhone. |
| Mẫu cấp quyền bằng mã tĩnh, lưu JSON và URL token lâu dài. | Hệ thống dùng mã do Admin cấp, ràng buộc lượt với giao dịch MongoDB, token thiết bị dùng trong Authorization và vé tải một lần. Đã kiểm thử đồng thời và restart theo 08. |
