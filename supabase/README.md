# PhishGuard Supabase Database Setup

## Applying the Migration

1. Open your Supabase project dashboard.
2. Go to **SQL Editor** → **New query**.
3. Paste the contents of [`migrations/20261219000001_create_scan_history.sql`](./migrations/20261219000001_create_scan_history.sql).
4. Click **Run**.

*(Alternatively, with the Supabase CLI linked to your project, run `supabase db push`.)*

## What This Creates

- `public.scan_history` table storing:
  - `id` (UUID primary key)
  - `user_id` (foreign key → `auth.users(id)`, `ON DELETE CASCADE`)
  - `scan_input`, `message_type`, `language`
  - `risk_score`, `risk_level`, `risk_label`, `summary`
  - `detected_indicators`, `scam_dna_results`, `evidence`, `missing_verification`, `recommended_actions`, `limitations` (`jsonb`)
  - `confidence`, `prompt_injection_detected`, `analysis_mode`, `provider`, `created_at`
- Index `scan_history_user_created_idx (user_id, created_at desc)`.
- **Row Level Security (RLS)** enabled with `anon` revoked and strict `authenticated` policies:
  - `SELECT`: only where `auth.uid() = user_id`
  - `INSERT`: only where `auth.uid() = user_id`
  - `DELETE`: only where `auth.uid() = user_id`
  - No `UPDATE` policy (records are immutable).

## Verifying RLS Isolation

1. Create and verify **two** separate accounts (User A and User B).
2. Sign in as **User A**, run a scan with **"Save this scan to my private Scan History"** checked, and confirm it appears under `/history`.
3. Sign out and sign in as **User B**:
   - `/history` must NOT show User A's scan.
   - Navigating directly to User A's `/history/<scan-id>` URL must show **"Scan record not found or you do not have access."**
   - Attempting to delete or insert with User A's `user_id` is blocked by Postgres RLS.
