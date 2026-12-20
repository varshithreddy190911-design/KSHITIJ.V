-- KSHITIJ.V — Additive Migration: User Profiles & Privacy Preferences
--
-- IMPORTANT:
--   - Additive migration ONLY. Preserves public.scan_history and all CrowdShield tables untouched.
--   - Enforces strict Row Level Security (RLS): anon revoked, authenticated users can only
--     access and update their own rows ((select auth.uid()) = user_id).
--   - Never stores raw messages, screenshots, tokens, or secrets.

-- =============================================================================
-- 1. USER PROFILES
-- =============================================================================

create table if not exists public.user_profiles (
  user_id uuid primary key references auth.users (id) on delete cascade,
  display_name text null check (display_name is null or char_length(btrim(display_name)) <= 80),
  preferred_language text not null default 'en' check (preferred_language in ('en', 'hi', 'te')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

comment on table public.user_profiles is
  'Minimal non-sensitive user profile metadata for KSHITIJ.V. Protected by strict RLS.';

alter table public.user_profiles enable row level security;

revoke all on table public.user_profiles from public, anon, authenticated;
grant select, insert, update, delete on table public.user_profiles to authenticated;

drop policy if exists "user_profiles_select_own" on public.user_profiles;
create policy "user_profiles_select_own"
  on public.user_profiles
  for select
  to authenticated
  using ((select auth.uid()) = user_id);

drop policy if exists "user_profiles_insert_own" on public.user_profiles;
create policy "user_profiles_insert_own"
  on public.user_profiles
  for insert
  to authenticated
  with check ((select auth.uid()) = user_id);

drop policy if exists "user_profiles_update_own" on public.user_profiles;
create policy "user_profiles_update_own"
  on public.user_profiles
  for update
  to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

drop policy if exists "user_profiles_delete_own" on public.user_profiles;
create policy "user_profiles_delete_own"
  on public.user_profiles
  for delete
  to authenticated
  using ((select auth.uid()) = user_id);


-- =============================================================================
-- 2. USER PRIVACY PREFERENCES
-- =============================================================================

create table if not exists public.user_privacy_preferences (
  user_id uuid primary key references auth.users (id) on delete cascade,
  save_scan_history_default boolean not null default false,
  crowdshield_opt_in_default boolean not null default false,
  offline_mode_preferred boolean not null default false,
  updated_at timestamptz not null default now()
);

comment on table public.user_privacy_preferences is
  'Explicit opt-in privacy preferences for KSHITIJ.V users. All sharing defaults to false.';

alter table public.user_privacy_preferences enable row level security;

revoke all on table public.user_privacy_preferences from public, anon, authenticated;
grant select, insert, update, delete on table public.user_privacy_preferences to authenticated;

drop policy if exists "user_privacy_select_own" on public.user_privacy_preferences;
create policy "user_privacy_select_own"
  on public.user_privacy_preferences
  for select
  to authenticated
  using ((select auth.uid()) = user_id);

drop policy if exists "user_privacy_insert_own" on public.user_privacy_preferences;
create policy "user_privacy_insert_own"
  on public.user_privacy_preferences
  for insert
  to authenticated
  with check ((select auth.uid()) = user_id);

drop policy if exists "user_privacy_update_own" on public.user_privacy_preferences;
create policy "user_privacy_update_own"
  on public.user_privacy_preferences
  for update
  to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

drop policy if exists "user_privacy_delete_own" on public.user_privacy_preferences;
create policy "user_privacy_delete_own"
  on public.user_privacy_preferences
  for delete
  to authenticated
  using ((select auth.uid()) = user_id);


-- =============================================================================
-- 3. UPDATED_AT TRIGGER HELPER
-- =============================================================================

create or replace function public.set_kshitijv_updated_at()
returns trigger
language plpgsql
security invoker
set search_path = public, pg_temp
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists user_profiles_updated_at_trg on public.user_profiles;
create trigger user_profiles_updated_at_trg
  before update on public.user_profiles
  for each row
  execute function public.set_kshitijv_updated_at();

drop trigger if exists user_privacy_preferences_updated_at_trg on public.user_privacy_preferences;
create trigger user_privacy_preferences_updated_at_trg
  before update on public.user_privacy_preferences
  for each row
  execute function public.set_kshitijv_updated_at();
