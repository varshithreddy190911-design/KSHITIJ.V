# PhishGuard

> **"Don't Trust. Verify."**

PhishGuard is an AI-powered digital scam detection and protection platform built to help people identify suspicious SMS, WhatsApp messages, emails, job offers, payment requests, and URLs before losing money, personal information, or account access.

## Current Status: Phase 1 — Foundation

### Implemented in Phase 1
- Clean monorepo structure (`frontend/` + `backend/`).
- **Backend (FastAPI + Pydantic):**
  - `GET /` — service metadata pointer.
  - `GET /api/v1/health` — structured health check with honest subsystem status.
  - `GET /api/v1/info` — public roadmap metadata.
  - Strict CORS configuration (wildcards rejected in production).
  - Defensive HTTP security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store` on `/api/`).
  - Request body size limit middleware (`413 Payload Too Large`).
  - Safe error handlers that avoid leaking internal stack traces.
  - Environment configuration via `.env.example` (zero hardcoded secrets).
  - Automated `pytest` suite.
- **Frontend (React + Vite + TypeScript + Tailwind CSS v4):**
  - Dark-navy cybersecurity design system.
  - Responsive landing page with tagline, capabilities, roadmap, and India cybercrime helplines.
  - Dashboard shell with collapsible mobile drawer sidebar and live backend health ping.
  - Reusable UI components (`Badge`, `Button`, `Card`, `RiskBadge`, `StatusDot`).
  - Settings & Safety page with privacy commitments and official India reporting links (`1930`, `cybercrime.gov.in`, `sancharsaathi.gov.in`).
  - Clearly labeled planned screens for Phases 2–7 (no fake scans or fabricated metrics).
  - Automated `vitest` + Testing Library smoke tests.

### Planned (Not Yet Implemented)
- **Phase 2:** Universal Scam Scanner, rule-based engine, Gemini AI integration, Scam DNA analysis.
- **Phase 3:** Supabase authentication, profiles, scan history, privacy controls.
- **Phase 4:** URL Intelligence (Safe Browsing, VirusTotal, SSRF-safe analysis).
- **Phase 5:** Screenshot Scanner (OCR).
- **Phase 6:** CrowdShield community reporting.
- **Phase 7:** Multilingual support (English, Hindi, Telugu) & Scam Academy.
- **Phase 8:** Family Guardian & notifications.
- **Phase 9:** Full audit, testing, and deployment.

---

## Project Structure

```text
phishguard/
├── backend/
│   ├── app/
│   │   ├── api/v1/          # Versioned REST endpoints (health, info)
│   │   ├── core/            # Environment settings & validation
│   │   ├── schemas/         # Pydantic response models
│   │   └── main.py          # FastAPI factory, CORS, security headers, errors
│   ├── tests/               # pytest test suite
│   ├── .env.example
│   ├── pyproject.toml
│   └── requirements.txt
└── frontend/
    ├── src/
    │   ├── components/
    │   │   ├── features/    # ApiStatusBanner, PlannedFeatureView
    │   │   ├── layout/      # AppShell, BrandLogo, Navbar
    │   │   └── ui/          # Badge, Button, Card, RiskBadge, StatusDot
    │   ├── config/          # Typed env & single-source navigation config
    │   ├── pages/           # LandingPage, DashboardPage, SettingsPrivacyPage, NotFoundPage
    │   ├── services/        # Typed backend API client
    │   ├── test/            # Vitest + Testing Library setup & tests
    │   └── types/           # Shared TypeScript interfaces
    ├── .env.example
    └── package.json
```

---

## Running Locally

### 1. Start the Backend (Terminal 1)

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
# Optional: copy .env.example to .env if you want to override defaults
uvicorn app.main:app --reload --port 8000
```

- Health check: `http://localhost:8000/api/v1/health`
- Interactive Swagger docs (development only): `http://localhost:8000/docs`

### 2. Start the Frontend (Terminal 2)

```powershell
cd frontend
# Optional: copy .env.example to .env if your backend runs on a different URL
npm run dev
```

- Open: `http://localhost:5173`

### 3. Run Tests & Checks

Backend tests:
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest
```

Frontend typecheck, tests, and production build:
```powershell
cd frontend
npm run typecheck
npm test
npm run build
```

---

## Security Notes
- Never commit `.env` files or API keys to Git.
- Only public non-secret configuration belongs in frontend `VITE_*` variables.
- PhishGuard never guarantees that any message is safe — always verify suspicious requests through official channels.

## Official India Cybercrime Resources
- National Cyber Crime Reporting Portal: https://cybercrime.gov.in/
- Cybercrime Helpline: **1930**
- Sanchar Saathi: https://sancharsaathi.gov.in/
