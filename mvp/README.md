# Locket Gold Security Research — MVP

Dự án nghiên cứu tối giản (thuần Node.js, **0** phụ thuộc npm ngoài, **không** database, **không** Admin UI, **không** quản lý UID, **không** DoH riêng mặc định) phục vụ kiểm chứng chứng chỉ X.509, `.mobileconfig`, bảo mật HTTP/HTTPS và 8 kịch bản dữ liệu thuê bao Gold trong phạm vi tên miền Lab thuộc quyền sở hữu.

> **Ranh giới bảo mật:** MVP tuyệt đối không chứa private key trong Git, không giả danh tên miền bên thứ ba (`api.revenuecat.com`, `api.locketcamera.com`, `dns.nodns.vn`) và không đánh đồng JSON fixture của Lab với quyền Gold trên ứng dụng Locket chính thức.

---

## 1. Cấu trúc thư mục tối giản

```text
mvp/
├── package.json
├── Dockerfile
├── docker-compose.yml
├── Caddyfile
├── .env.example
├── .gitignore
├── src/
│   ├── config.js          # Biến môi trường & chặn tên miền bên thứ ba
│   ├── sanitizer.js       # Ẩn Authorization, Cookie, JWT, email, token, PEM key
│   ├── fixtures.js        # 8 kịch bản thuê bao Gold & phát hiện desync UI/Server
│   ├── mobileconfig.js    # Sinh XML plist (PayloadRemovalDisallowed=false)
│   └── server.js          # HTTP/HTTPS server, HEAD, 400/405/413/422/500 safe errors
├── scripts/
│   ├── generate-lab-ca.sh # Sinh Lab Root CA (ECDSA P-256, NameConstraints) & Leaf TLS
│   ├── check-cert.mjs     # Kiểm tra X.509 LocketGoldCA.cer & đối chiếu mobileconfig
│   ├── check-plist.mjs    # Kiểm tra XML Plist & gỡ bỏ hồ sơ trên iOS
│   ├── check-api.mjs      # Kiểm thử tự động endpoint, lỗi, sanitizer & 8 fixture
│   ├── verify-vps-lab.mjs # Kiểm thử end-to-end trực tiếp tới URL HTTPS trên VPS
│   └── health-check.mjs   # CLI /health cho Docker HEALTHCHECK & VPS
└── docs/
    ├── 01_DOCUMENT_AND_CODE_ANALYSIS.md
    ├── 02_VULNERABILITY_AND_REMEDIATION.md
    ├── 03_TEST_AND_ACCEPTANCE_REPORT.md
    ├── 04_OFFICIAL_APP_TEST_PROTOCOL.md
    ├── 05_CREDIBILITY_AND_RESEARCH_REPORT.md
    ├── 06_AUTHORIZED_APP_TESTING_PLAN.md
    └── 07_ROOT_CAUSE_ANALYSIS.md
```

---

## 2. Chạy và kiểm thử tự động trên máy cục bộ

Yêu cầu: Node.js `>= 20.0.0`.

```bash
cd mvp
npm run check:cert
npm run check:plist
npm run check:api
```

Chạy thủ công cục bộ và kiểm tra health:
```bash
LAB_DOMAIN=lab.vuthanhluan.bond node src/server.js
# Terminal khác:
node scripts/health-check.mjs http://127.0.0.1:8080/health
```

---

## 3. Lệnh triển khai & kiểm thử từng bước trên Ubuntu VPS

> **Lưu ý:** Nếu VPS đang chạy sẵn Caddy Production trên cổng `80`/`443` (như máy chủ hiện tại của bạn đang chạy `locketgold_domain_caddy`), **đừng dừng Caddy chính** — ở Bước 4 chỉ cần đổi `CADDY_HTTP_PORT=18088` và `CADDY_HTTPS_PORT=18448` trong `.env` (hoặc chạy ở một VPS trắng mới có tên miền riêng trỏ về IP VPS đó).

### Bước 1: Kiểm tra cổng, RAM và cấu hình tự khởi động Docker khi VPS reboot
```bash
free -m
ss -tulpn | grep -E ':(22|80|443|18080)\b' || true
sudo systemctl enable --now docker
systemctl is-enabled docker
```

### Bước 2: Mở firewall UFW (chỉ cho phép SSH `22`, HTTP `80`, HTTPS `443`)
```bash
sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw --force enable
sudo ufw status verbose
```

### Bước 3: Lấy mã nguồn MVP mới nhất trên VPS
```bash
cd /opt/locketgold_system
git fetch origin && git checkout main && git pull origin main
cd /opt/locketgold_system/mvp
```

### Bước 4: Tạo `.env` riêng cho MVP (không đưa vào Git)
```bash
cp .env.example .env
chmod 0600 .env
nano .env
# Kiểm tra lại các biến:
# LAB_DOMAIN=lab.vuthanhluan.bond
# ALLOWED_LAB_DOMAINS=lab.vuthanhluan.bond
# LAB_LOOPBACK_PORT=18080
# CADDY_HTTP_PORT=80   (hoặc 18088 nếu cổng 80/443 đã có Caddy chính giữ)
# CADDY_HTTPS_PORT=443 (hoặc 18448 nếu cổng 80/443 đã có Caddy chính giữ)
```

### Bước 5: Sinh Lab Root CA + Leaf TLS và kiểm tra quyền Private Key
```bash
bash scripts/generate-lab-ca.sh "$(grep '^LAB_DOMAIN=' .env | cut -d= -f2)"
stat -c "%a %n" certs/private certs/private/* certs/public/*
node scripts/check-cert.mjs certs/public/lab-root-ca.cer
node scripts/check-plist.mjs
```
*(Bắt buộc thấy thư mục `certs/private` ở quyền `700` và các file `*.key` ở quyền `600`, đồng thời `openssl verify` báo `OK`).*

### Bước 6: Build và khởi động MVP (2 container: `lab-api` + `caddy`)
```bash
docker compose build
docker compose up -d
docker compose ps
docker compose logs --tail=30 lab-api caddy
```

### Bước 7: Kiểm thử HTTPS, Health, Mobileconfig, Error Handling & 8 kịch bản Gold trên VPS
```bash
# 1. Kiểm thử nhanh qua loopback của VPS
node scripts/health-check.mjs http://127.0.0.1:18080/health

# 2. Kiểm thử toàn diện qua HTTPS (nếu Caddy đang giữ cổng 80/443 cho LAB_DOMAIN):
node scripts/verify-vps-lab.mjs "https://$(grep '^LAB_DOMAIN=' .env | cut -d= -f2)"

# Hoặc chạy trực tiếp vào loopback API nếu chạy song song không mở 443:
node scripts/verify-vps-lab.mjs http://127.0.0.1:18080
```

### Bước 8: Kiểm tra khả năng tự khởi động lại sau khi VPS reboot
```bash
sudo reboot
```
*(Sau khi SSH lại vào VPS (~30–60 giây)):*
```bash
cd /opt/locketgold_system/mvp
docker compose ps
node scripts/health-check.mjs http://127.0.0.1:18080/health
```

### Bước 9: Cài đặt & Gỡ bỏ `.mobileconfig` trên iPhone
1. **Cài đặt:** Mở Safari trên iPhone → truy cập `https://<LAB_DOMAIN>/api/mobileconfig/root_ca_only` → chọn **Cho phép (Allow)** → **Cài đặt (Settings) → Đã tải về hồ sơ → Cài đặt** → **Cài đặt chung → Giới thiệu → Cài đặt tin cậy chứng nhận** → bật công tắc cho **Locket Research Lab Root CA**.
2. **Gỡ bỏ (xác nhận `PayloadRemovalDisallowed = false`):** Vào **Cài đặt → Cài đặt chung → Quản lý VPN & thiết bị → chọn hồ sơ `Locket Security Research Lab (root_ca_only)` → Xóa cấu hình (Remove Profile)** → nhập mật mã iPhone để xóa sạch.

### Bước 10: Dừng và dọn sạch hoàn toàn môi trường thử nghiệm khi kết thúc
```bash
cd /opt/locketgold_system/mvp
docker compose down -v --rmi local
rm -rf certs/private/* certs/public/* .env
```
