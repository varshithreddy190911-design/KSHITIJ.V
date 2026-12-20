# KSHITIJ.V Supabase Database Setup

Apply these additive migrations in order in **Supabase Dashboard → SQL Editor** (or via `supabase db push`):

1. [`migrations/20261219000001_create_scan_history.sql`](./migrations/20261219000001_create_scan_history.sql)
   - Creates `public.scan_history` with strict RLS (`SELECT`/`INSERT`/`DELETE` only for `(select auth.uid()) = user_id`, `anon` revoked).
2. [`migrations/20261219000002_create_crowdshield.sql`](./migrations/20261219000002_create_crowdshield.sql)
   - Creates `crowdshield_clusters`, `crowdshield_reports`, `crowdshield_feedback` (default-deny for `public`, `anon`, and `authenticated`; backend `service_role` RPCs enforce `>= 2` distinct users, cooldown throttling, HMAC key rotation, and impact suppression).
3. [`migrations/20261220000003_create_profiles_and_preferences.sql`](./migrations/20261220000003_create_profiles_and_preferences.sql)
   - Additive migration creating `public.user_profiles` and `public.user_privacy_preferences` with strict RLS (`(select auth.uid()) = user_id`). All sharing/history defaults are `false`.
