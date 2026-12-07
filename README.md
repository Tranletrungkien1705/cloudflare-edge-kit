# VinaCore Cloud — Bộ Triển Khai Cloudflare Edge ($0/tháng) + Keep-Warm 4 Tài Khoản 24/7

Bộ công cụ hoàn chỉnh giúp đưa toàn bộ hệ sinh thái **35 ứng dụng VinaCore Cloud** lên Cloudflare Edge với chi phí **$0/tháng**, tải trang tĩnh tức thì **0ms tại Việt Nam**, giữ ấm **4 ứng dụng chủ lực 24/7** an toàn tuyệt đối trong hạn mức miễn phí (không phát sinh phí), và hiển thị màn hình chờ tự đánh thức thân thiện cho 31 ứng dụng còn lại.

---

## 1. Kiến trúc 3 lớp ($0/tháng)

| Lớp | Thành phần | Thư mục / File | Nhiệm vụ |
| :--- | :--- | :--- | :--- |
| **Layer 1** | **Cloudflare Pages** | `pages-dist/` | Phục vụ giao diện tĩnh `index.html` (Trung tâm Khách hàng) & `portal.html` (35 ứng dụng + 4 huy hiệu Keep-Warm) trực tiếp từ node Edge Việt Nam (**0ms cold start**), kèm `_headers` & `_redirects`. |
| **Layer 2** | **Cloudflare Worker + Cron** | `worker/src/index.js`<br>`worker/wrangler.toml` | Gateway điều phối 35 prefix (`/sso/*`, `/dms/*`, `/cskh/*`, ...), giữ ấm 4 app mỗi 10 phút (`*/10 * * * *`), endpoint `/edge/status`, WebSocket pass-through (`/cskh/hubs/*`), Edge Cache SWR cho GET công khai và màn hình chờ tự đánh thức trên 502/504/`>6s`. |
| **Layer 3** | **Kiểm thử & Tự động hóa** | `worker/test/worker.test.mjs`<br>`deploy-cloudflare.ps1` | Bộ unit test `node --test` kiểm chứng routing, cron, bảo mật cache (`Authorization`/`Cookie`), `/edge/status`, splash chống XSS và script triển khai 1 lệnh. |

---

## 2. Cơ chế giữ ấm 24/7 an toàn tuyệt đối (4 tài khoản)

Mỗi tài khoản miễn phí có hạn mức **750 giờ/tháng**, trong khi 1 tháng có tối đa **744 giờ** (30 ngày = **720 giờ**). Khi giữ ấm **đúng 1 ứng dụng trên mỗi tài khoản**, tổng giờ chạy luôn là `720h < 750h` → **0đ mãi mãi, không bao giờ vượt hạn mức**:

| Slot | Tài khoản | Prefix | Ứng dụng | Health Endpoint | Vai trò |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **#1** | Acc #1 | `/dms/*` | **MiniDMS** | `/healthz` | Quản trị Bán hàng & Đại lý (189 phân hệ) |
| **#2** | Acc #2 | `/sso/*` | **MiniSSO** | `/healthz` | Identity Provider OIDC dùng chung — giữ đăng nhập tức thì cho **cả 35 app** |
| **#3** | Acc #3 | `/macro/*` | **MacroFlowAtlas** | `/api/v1/health` | Bản đồ dòng chảy kinh tế & dự báo 10 năm |
| **#4** | Acc #4 | `/contract/*` | **MiniContract** | `/healthz` | Cổng ký Hợp đồng điện tử QContract |

> **Đổi slot linh hoạt:** Sửa biến `KEEP_WARM_KEYS` trong `worker/wrangler.toml` (ví dụ đổi `contract` sang `pay` hoặc `ops`). Worker tự động phát hiện và **cảnh báo (`console.warn` + `quotaSafe: false`)** nếu cấu hình nhầm từ 2 app trở lên trên cùng một tài khoản hoặc vượt quá 4 app.

---

## 3. Triển khai nhanh chỉ với 1 lệnh (Windows PowerShell)

Yêu cầu máy đã cài **Node.js (>= 20)** và tài khoản Cloudflare miễn phí:

```powershell
.\deploy-cloudflare.ps1
```

Script sẽ tự động:
1. Chạy `node --check` và `node --test` kiểm tra toàn bộ Worker.
2. Kiểm tra đăng nhập Cloudflare (`npx wrangler whoami`, tự mở `npx wrangler login` nếu chưa đăng nhập).
3. Deploy Worker `vinacore-edge-gateway` + Cron `*/10 * * * *`.
4. Tạo dự án Pages `vinacore-portal` (nếu chưa có) và deploy `pages-dist/`.
5. In ra đầy đủ các URL `*.pages.dev` và `*.workers.dev` đang hoạt động.

Sau khi có URL Worker (`https://vinacore-edge-gateway.<subdomain>.workers.dev`), có thể mở `https://<pages>.pages.dev/portal` → **Cấu hình URL & Edge** → dán URL Worker để toàn bộ 35 thẻ ứng dụng định tuyến qua Edge Gateway và bấm **Kiểm tra 4 Hot Apps** gọi trực tiếp `/edge/status`.

---

## 4. Chạy kiểm thử cục bộ

```powershell
cd worker
npm run check
npm test
```

Kiểm tra nhanh cú pháp toàn bộ JavaScript inline trong các trang HTML tĩnh hoặc chạy trực tiếp từ thư mục gốc:

```powershell
node --check worker/src/index.js
node --test worker/test/worker.test.mjs
```

---

## 5. Bảo mật & Tối ưu tích hợp sẵn

- **Không rò rỉ cache giữa các user:** Mọi request có header `Authorization` hoặc `Cookie` (hoặc response có `Set-Cookie`) đều tự động `BYPASS` khỏi `caches.default`.
- **Edge Cache SWR:** Các API danh mục/tra cứu công khai không xác thực (`/api/v1/mst-*`, `/api/v1/geo/*`, `/healthz`, tài nguyên tĩnh) được cache với `Cache-Control: public, max-age=120, stale-while-revalidate=600`; `/edge/status` cache 30 giây.
- **Chống Open Redirect & Header Spoofing:** Xóa `cf-connecting-ip` và các hop-by-hop headers trước khi chuyển tiếp; chặn `Location` chuyển hướng ra domain lạ.
- **Màn hình chờ tự đánh thức (Zero XSS):** Khi điều hướng HTML tới các app chưa keep-warm bị `502/503/504` hoặc mất quá 6 giây khởi động, Worker trả về trang chờ `VinaCore Cloud` tự động kiểm tra `/healthz` và tải lại trang.
