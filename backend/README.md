# KSHITIJ.V — Dart Frog Backend API Documentation

Base URL (local): `http://localhost:8080`

## Security Middleware
Every response includes:
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Permissions-Policy: camera=(), microphone=(), geolocation=()`
- `Cache-Control: no-store` (for `/api/*`)
- Strict CORS (`*` rejected when `ENVIRONMENT=production`)
- Bounded request-body reading (`413 Payload Too Large`)
- Sliding-window rate limiting (`429 Too Many Requests` + `Retry-After`)
- Centralized safe JSON error format (`{ "error": "...", "message": "..." }`)

## Versioned Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/` | Public | Service metadata pointer |
| `GET` | `/api/v1/health` | Public | Honest subsystem readiness (`api`, `ai_scanner`, `database`, `url_intelligence`, `screenshot_ocr`, `crowdshield`) |
| `GET` | `/api/v1/info` | Public | Capability & architecture metadata |
| `POST` | `/api/v1/scan` | Public | Stateless message phishing analysis (`consent: true` required) + fail-open read-only CrowdShield match |
| `POST` | `/api/v1/url-check` | Public | Zero-fetch URL structural analysis + optional 4-gate Safe Browsing/VirusTotal lookups |
| `POST` | `/api/v1/screenshot-scan` | Public / Optional JWT | Multipart in-memory screenshot validation + stdin/stdout Tesseract OCR + optional server-attested CrowdShield contribution |
| `POST` | `/api/v1/crowdshield/match` | Public | Read-only exact/similar HMAC lookup (hides `< 2` distinct user clusters as `no_match`) |
| `POST` | `/api/v1/crowdshield/contribute` | Bearer JWT | Opt-in anonymized text pattern contribution (`community_consent: true`, `source_type: "text_scan"`) |
| `POST` | `/api/v1/crowdshield/feedback` | Bearer JWT | Deduplicated Community Impact feedback (1 row per user per cluster) |
| `GET` | `/api/v1/crowdshield/stats` | Public | k-anonymous aggregate stats (`>= 2` distinct users floor) |
| `GET` | `/api/v1/crowdshield/clusters` | Public | Paginated anonymized patterns (`>= 2` distinct users only) |
| `GET` | `/api/v1/crowdshield/clusters/:id` | Public | Corroborated pattern detail (`404` if `< 2` distinct users) |
| `DELETE` | `/api/v1/crowdshield/my-contributions` | Bearer JWT | Delete all of the caller's CrowdShield reports & feedback |
| `GET` | `/api/v1/history` | Bearer JWT | User's own scan history (forwarded JWT → Postgres RLS) |
| `DELETE` | `/api/v1/history` | Bearer JWT | Clear caller's own scan history |
| `GET` / `DELETE` | `/api/v1/history/:id` | Bearer JWT | Fetch or delete one scan record owned by caller |
| `GET` / `PATCH` | `/api/v1/profile` | Bearer JWT | Read or update caller's profile metadata |
| `GET` / `PATCH` | `/api/v1/privacy` | Bearer JWT | Read or update caller's explicit opt-in privacy preferences |

## Tests
```powershell
dart analyze
dart test
```

## Production Build
```powershell
dart_frog build
```
