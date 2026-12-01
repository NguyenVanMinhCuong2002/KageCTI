# KAGE//CTI — Automated Vulnerability Intelligence & Risk Management Platform

Nền tảng CTI tự động: thu thập CVE từ nhiều nguồn, chuẩn hoá & làm giàu dữ liệu, dùng AI Agent nghiên cứu bản vá /
biện pháp giảm thiểu còn thiếu, đối chiếu với Asset Inventory, tính rủi ro, quản lý vòng đời xử lý và thống kê trên Dashboard.

## Kiến trúc

```
                ┌──────────── web network ────────────┐
 Browser ──▶ frontend (nginx + React SPA) ──/api──▶ backend (FastAPI)
                                                     │
                ┌──────────── data network (internal, không ra Internet) ───────────┐
                │  MongoDB  ◀────── backend / worker                                 │
                │  Redis (broker) ◀── backend / worker / scheduler / ai-agent        │
                └────────────────────────────────────────────────────────────────────┘
 worker  (Celery: queues default, collect)  ──egress──▶ NVD, CVE Program, CISA KEV, EPSS, OSV, GHSA, RSS, Telegram
 scheduler (Celery beat → scheduler_tick mỗi phút, đọc lịch từ system_configs)
 ai-agent (Celery: queue ai, KHÔNG có quyền DB) ──egress──▶ Anthropic API (web_search / web_fetch phía server)
```

| Thành phần | Công nghệ | Thư mục |
|---|---|---|
| Front-end | React 19 + TypeScript + Vite, Anime.js v4, Recharts | `frontend/` |
| Sakuga VFX | Bộ hiệu ứng anime/manga tự xây trên Anime.js (impact frame, speed lines, smear, glitch, stamp…) | `frontend/src/vfx/` |
| Back-end | Python 3.12, FastAPI, PyMongo async, Celery | `backend/app/` |
| Database | MongoDB 7.0 (16 collection theo spec) | `backend/app/db/mongo.py` |
| AI Layer | Anthropic Messages API, model `claude-opus-5-5`, server-side web search/fetch, Structured Outputs | `ai_agent/agent/` |

> Không có package npm chính thức tên "Sakuga VFX", nên `frontend/src/vfx/` là một module hiệu ứng tự xây (dựa trên Anime.js),
> mọi hiệu ứng tôn trọng `prefers-reduced-motion`.

### Module back-end

| Spec | Vị trí |
|---|---|
| 4.1 Authentication (JWT + server-side session trong Redis, RBAC, API key) | `core/security.py`, `core/deps.py`, `api/routes/auth.py`, `users.py` |
| 4.2 CVE Collector (NVD, CVE Program, KEV, EPSS, OSV, GHSA, Vendor RSS, Telegram) | `collectors/*.py` |
| 4.3 Enrichment (hợp nhất nguồn theo độ ưu tiên, phân loại reference patch/exploit/mitigation, completeness) | `services/enrichment.py`, `services/cve_store.py` |
| 4.4 Asset Inventory | `api/routes/assets.py` |
| 4.5 Vulnerability Matching (vendor/product/CPE/package + so sánh phiên bản) | `services/matching.py`, `services/versioning.py` |
| 4.6 Risk Engine + Risk Snapshot | `services/risk.py` |
| 4.7 Workflow Engine | `services/workflow.py` |
| 4.8 AI Task Manager | `services/ai_tasks.py` |
| 4.9 Export Excel | `services/export.py` |
| 4.10 Notification (in-app + Telegram) | `services/notifications.py` |
| 4.11 Audit Logger | `services/audit.py` |
| 4.12 Scheduler & Workers | `workers/` |

## Chạy hệ thống

```bash
cp .env.example .env
# Sửa MONGO_ROOT_PASSWORD, REDIS_PASSWORD, JWT_SECRET, SECRETS_ENCRYPTION_KEY, ADMIN_PASSWORD
# (tuỳ chọn) NVD_API_KEY, GITHUB_TOKEN, ANTHROPIC_API_KEY, TELEGRAM_BOT_TOKEN
docker compose up -d --build
```

Mở <http://localhost:8080>, đăng nhập bằng `ADMIN_USERNAME`/`ADMIN_PASSWORD` (bắt buộc đổi mật khẩu lần đầu).
API docs: <http://localhost:8080/api/docs>.

Lần đầu chạy, scheduler sẽ tự kích hoạt toàn bộ collector. NVD lấy `NVD_INITIAL_DAYS` ngày gần nhất
(không có API key: ~6.5 giây/request theo giới hạn của NVD). Import tài sản mẫu: `ops/sample-assets.csv`
(Assets → Import CSV).

> **MongoDB 8.x không chạy được trên Linux kernel 6.19 – 7.0.13** (SERVER-121912: 8.0 từ chối khởi động, 8.2 bị segfault
> do tcmalloc/rseq), vì vậy compose dùng `mongo:7.0`. Trên kernel khác có thể đổi sang `mongo:8.0` với volume mới.

### Dev không dùng Docker cho front-end

```bash
cd frontend && npm install && npm run dev      # proxy /api → http://localhost:8000
```

### Kiểm thử

```bash
cd backend && pip install -r requirements.txt && pytest -q
```

## Luồng dữ liệu CVE

1. Collector chuẩn hoá bản ghi mỗi nguồn thành một *fragment* → `cve_sources` (khoá `cve_id+source`, bỏ qua nếu SHA-256
   nội dung không đổi ⇒ idempotent, deduplicated; lưu kèm bản raw để kiểm tra nguồn gốc).
2. `rebuild_cve` hợp nhất mọi fragment (+ AI finding chưa bị reject) thành `cves`, ghi diff vào `cve_history`.
3. `post_process`: đối chiếu tài sản → `match_summary`, cập nhật risk của case đang mở, thông báo (CVE mới nghiêm trọng,
   KEV, khớp tài sản, thay đổi rủi ro), và tạo AI Research Task nếu thiếu patch/mitigation/affected versions.
4. Sync incremental: NVD theo `lastModified` (cửa sổ ≤120 ngày, phân trang 2000), CVE Program theo `deltaLog.json`,
   GHSA theo `modified` + Link pagination, Telegram theo `update_id`. Mọi request có timeout + retry/backoff (429/5xx).
5. KEV: CVE trong KEV được backfill bản ghi CNA từ CVE Program để có affected versions.

## Workflow

```
CVE:  New → Enrichment (AI đang nghiên cứu) → Pending Review → Affected | Not Affected
Case: Pending Review → Affected → Remediation → Verification → Closed
                                    ▲               │ (không đạt)
                                    └───────────────┘
```

* **Accept** tạo case (Pending Review) kèm danh sách tài sản khớp; **Not Affected** bắt buộc lý do (+ bằng chứng).
* Verification / Closed / Not Affected yêu cầu bằng chứng; mọi chuyển trạng thái lưu người thực hiện, thời gian,
  lý do vào `history`, `assessments` / `remediations`, `audit_logs`, và tạo Risk Snapshot.

## Risk Engine

`risk = Σ wᵢ·fᵢ / Σ wᵢ × 100` với fᵢ ∈ [0,1]: CVSS/10, EPSS, KEV, criticality, exposure, business impact
(+ exploit bonus nếu có PoC nhưng chưa vào KEV). Trọng số, hệ số và ngưỡng chỉnh trong Settings → Risk Scoring.
Case lấy điểm cao nhất trong các tài sản bị ảnh hưởng; chuyên viên có thể override kèm lý do.

## AI Layer

* Backend tạo task (idempotency key theo CVE + cửa sổ cooldown, giới hạn số task/ngày, chỉ CVE ≤ N ngày tuổi hoặc khớp
  tài sản, bỏ qua khi chưa có `ANTHROPIC_API_KEY`) và đẩy vào queue `ai`.
* `ai-agent` chạy lần lượt CVE Research / Patch Research / Mitigation Agent (web search + web fetch phía server Anthropic),
  sau đó Validation Agent mở lại nguồn chính để kiểm chứng và phát hiện mâu thuẫn, cuối cùng một lần gọi Structured
  Outputs chuyển ghi chú thành JSON theo schema.
* **Grounding:** URL nào không thực sự được agent truy xuất (hoặc không có trong references của CVE) sẽ bị loại và hạ
  confidence. Backend validate lại bằng Pydantic trước khi lưu vào `ai_findings`.
* **Không bao giờ tự kết luận ảnh hưởng:** AI chỉ bổ sung patch/mitigation/exploit với trạng thái
  `validated / unverified / conflicting`; chuyên viên Approve/Reject trong hồ sơ CVE.
* Bảo vệ prompt injection: nội dung web được khai báo là dữ liệu không tin cậy trong system prompt, ngữ cảnh CVE được
  rào trong thẻ, ký tự điều khiển bị loại, chặn một số domain; refusal được xử lý bằng server-side fallback.
* Sandbox & least privilege: container read-only, `cap_drop: ALL`, `no-new-privileges`, không có thông tin đăng nhập DB,
  không có tool chạy lệnh/đọc file — chỉ web search/fetch chạy trên hạ tầng Anthropic.

## Bảo mật & vận hành

* RBAC (admin, analyst, asset_manager, viewer + role tuỳ chỉnh), JWT có `jti` + session trong Redis (logout/thu hồi tức thì),
  chính sách mật khẩu, bắt đổi mật khẩu lần đầu, API key lưu dạng hash.
* Rate limiting (Redis) toàn API và riêng cho login; security headers + CSP ở nginx.
* Secrets: biến môi trường; token Telegram lưu trong DB được mã hoá Fernet và luôn hiển thị dạng mask.
* MongoDB/Redis chỉ nằm trên network `internal`, không publish port. Health checks + restart policy cho mọi service.
* Celery: `acks_late`, lock Redis chống chạy trùng job, retry có backoff, time limit.
* Toàn vẹn dữ liệu CTI: chỉ HTTPS, hash nội dung mỗi nguồn, lưu raw record, kiểm tra cấu trúc feed KEV, đánh dấu CVE chỉ có
  nguồn không chính thức (Telegram/RSS) là `unofficial` và tự động truy vấn nguồn chính thức.
* Backup/Restore: `ops/backup.sh`, `ops/restore.sh` (mongodump/mongorestore gzip + SHA-256).
