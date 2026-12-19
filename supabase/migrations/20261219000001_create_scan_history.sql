-- PhishGuard Phase 3, Step 3 — Scan History table & Row Level Security (RLS)
--
-- Run this migration in your Supabase Dashboard -> SQL Editor, or via Supabase CLI.
-- Security guarantees:
--   1. Every row belongs to an authenticated user via auth.users(id) with cascade delete.
--   2. Anonymous (anon) access is completely revoked.
--   3. Authenticated users can ONLY SELECT, INSERT, and DELETE their own rows (auth.uid() = user_id).
--   4. No UPDATE policy is granted so historical scan records remain immutable.

create table if not exists public.scan_history (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  scan_input text not null check (char_length(btrim(scan_input)) > 0 and char_length(scan_input) <= 10000),
  message_type text not null default 'auto' check (
    message_type in ('auto', 'sms', 'whatsapp', 'email', 'job_offer', 'payment_request', 'bank_kyc', 'other')
  ),
  language text not null default 'en' check (char_length(language) <= 16),
  risk_score integer not null check (risk_score between 0 and 100),
  risk_level text not null check (risk_level in ('LOW', 'MEDIUM', 'HIGH', 'INCONCLUSIVE')),
  risk_label text not null,
  summary text not null,
  detected_indicators jsonb not null default '[]'::jsonb,
  scam_dna_results jsonb not null default '[]'::jsonb,
  evidence jsonb not null default '[]'::jsonb,
  missing_verification jsonb not null default '[]'::jsonb,
  recommended_actions jsonb not null default '[]'::jsonb,
  limitations jsonb not null default '[]'::jsonb,
  confidence text not null check (confidence in ('LOW', 'MEDIUM', 'HIGH')),
  prompt_injection_detected boolean not null default false,
  analysis_mode text not null check (analysis_mode in ('mock', 'ai')),
  provider text not null,
  created_at timestamptz not null default now()
);

comment on table public.scan_history is
  'User-owned scan results saved only after explicit consent. Protected by RLS.';

-- Efficient lookup for a user's scan history sorted newest-first.
create index if not exists scan_history_user_created_idx
  on public.scan_history (user_id, created_at desc);

-- Enable Row Level Security (mandatory for tenant isolation).
alter table public.scan_history enable row level security;

-- Lock down default privileges: anon gets nothing; authenticated gets select/insert/delete only.
revoke all on table public.scan_history from anon;
revoke all on table public.scan_history from authenticated;
grant select, insert, delete on table public.scan_history to authenticated;

-- Drop & recreate policies so the migration is safe to re-run idempotently.
drop policy if exists "scan_history_select_own" on public.scan_history;
create policy "scan_history_select_own"
  on public.scan_history
  for select
  to authenticated
  using ((select auth.uid()) = user_id);

drop policy if exists "scan_history_insert_own" on public.scan_history;
create policy "scan_history_insert_own"
  on public.scan_history
  for insert
  to authenticated
  with check ((select auth.uid()) = user_id);

drop policy if exists "scan_history_delete_own" on public.scan_history;
create policy "scan_history_delete_own"
  on public.scan_history
  for delete
  to authenticated
  using ((select auth.uid()) = user_id);
