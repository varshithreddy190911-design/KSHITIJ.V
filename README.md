# KSHITIJ.V

> **"Don't Trust. Verify."**

Complete cybersecurity platform rebuilt with a **Dart Frog backend**, **Flutter Material 3 frontend**, and **Supabase PostgreSQL with Row Level Security (RLS)**.

This rebuild preserves every feature, API contract, database schema, and privacy guarantee of the original PhishGuard project (accessible in Git commit history `fe859e5`) while completely migrating the backend and frontend stack and introducing a brand-new Security Operations Center (SOC) UI/UX.

---

## Architecture Overview

```text
phishguard/
├── backend/                   # Dart Frog REST API (100% Dart)
│   ├── lib/
│   │   ├── auth/              # Server-side Supabase JWT verification (publishable key only)
│   │   ├── config/            # Validated AppSettings & .env loader
│   │   ├── core/              # DI container, safe logger, exceptions, HTTP helpers
│   │   ├── models/            # Typed request/response domain models
│   │   ├── repositories/      # CrowdShield (service_role backend-only) & UserData (user JWT + RLS)
│   │   ├── security/          # Sliding-window rate limiter
│   │   └── services/
│   │       ├── analysis/      # 16-rule Scam DNA message analyzer & prompt-injection defense
│   │       ├── crowdshield/   # NFKC canonicalization, PII scrubbing, keyed HMAC-SHA256, similarity
│   │       ├── screenshot/    # In-memory magic-byte validator & stdin/stdout Tesseract OCR
│   │       └── url_intel/     # Zero-fetch URL parser, heuristics, 4-gate Safe Browsing/VirusTotal
│   ├── routes/
│   │   ├── _middleware.dart   # CORS, security headers, body limits, centralized error handler
│   │   ├── index.dart         # GET /
│   │   └── api/v1/            # Versioned REST endpoints
│   └── test/                  # Dart unit, security & corroboration tests
├── frontend/                  # Flutter Material 3 App (Android, iOS, Web, Desktop)
│   ├── lib/
│   │   ├── app/               # App root, GoRouter navigation, dark & light SOC/fintech themes
│   │   ├── core/              # Public AppConfig, Dio API client, secure storage, offline analyzers, Riverpod
│   │   ├── features/          # Splash, Onboarding, Auth, Dashboard, URL/Msg/Screenshot Scanners,
│   │   │                      # Results, History, CrowdShield, Profile, Settings, Privacy, About
│   │   └── shared/            # Domain models, RiskGauge, BrandLogo, adaptive AppShell
│   └── test/                  # Unit & widget tests
└── supabase/
    └── migrations/            # Additive, RLS-enforced PostgreSQL migrations
        ├── 20261219000001_create_scan_history.sql
        ├── 20261219000002_create_crowdshield.sql
        └── 20261220000003_create_profiles_and_preferences.sql
```

---

## Security & Privacy Guarantees

- **Zero Raw Messages. Zero Screenshots. Zero Identities Exposed.**
- **Zero-Fetch URL Analysis:** Submitted URLs are never opened, fetched, redirected, or DNS-resolved. HTTPS is never treated as proof of legitimacy.
- **Zero-Persistence Screenshot OCR:** Images are validated in memory (magic bytes, MIME/extension match, pixel-bomb guard), piped to local Tesseract via `stdin`/`stdout`, and buffer-zeroed immediately.
- **CrowdShield Corroboration:** Uses server-side domain-separated keyed HMAC-SHA256 signatures. Patterns stay private until **at least 2 distinct authenticated users** independently report them. Multiple reports from one user never count as corroboration.
- **Least Privilege & RLS:** `SUPABASE_SERVICE_ROLE_KEY` and `CROWDSHIELD_HMAC_SECRET` live strictly on the Dart backend — never in Flutter. Personal scan history, profiles, and privacy preferences always forward the user's own JWT so Postgres RLS enforces isolation.
- **Honest Risk Assessments:** KSHITIJ.V never guarantees that any message or URL is 100% safe. Offline results are explicitly labeled `OFFLINE LOCAL ANALYSIS`.

---

## Quick Start

### 1. Supabase Database Setup
Run the SQL migrations in order inside your Supabase SQL Editor (or via `supabase db push`):
1. `supabase/migrations/20261219000001_create_scan_history.sql`
2. `supabase/migrations/20261219000002_create_crowdshield.sql`
3. `supabase/migrations/20261220000003_create_profiles_and_preferences.sql`

### 2. Run the Dart Frog Backend
```powershell
cd backend
# Copy .env.example to .env if you haven't already configured it
dart pub get
dart_frog dev --port 8080
```
Health check: `http://localhost:8080/api/v1/health`

Run backend tests:
```powershell
cd backend
dart analyze
dart test
```

Build production backend bundle:
```powershell
cd backend
dart_frog build
```

### 3. Run the Flutter Frontend
```powershell
cd frontend
flutter pub get
flutter run --dart-define=API_BASE_URL=http://localhost:8080 `
            --dart-define=SUPABASE_URL=https://your-project-ref.supabase.co `
            --dart-define=SUPABASE_PUBLISHABLE_KEY=your-publishable-key
```
*(Without Supabase defines, the app still runs cleanly in guest/offline mode with full local URL and message heuristic analysis.)*

Run Flutter tests:
```powershell
cd frontend
flutter analyze
flutter test
```

---

## Official India Cybercrime Resources
- National Cyber Crime Reporting Portal: https://cybercrime.gov.in/
- Cybercrime Helpline (24x7): **1930**
- Sanchar Saathi: https://sancharsaathi.gov.in/
