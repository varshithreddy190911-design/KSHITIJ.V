-- PhishGuard Phase 6 — Stage 1: CrowdShield Community Intelligence Schema & RLS
--
-- IMPORTANT:
--   - Additive migration ONLY. Does not modify public.scan_history or Phase 1-5 tables.
--   - Review carefully before applying in Supabase Dashboard -> SQL Editor (or Supabase CLI).
--
-- Security & Privacy Guarantees:
--   1. NO original raw messages, NO screenshots, and NO reporter emails/names are stored.
--   2. Exact fingerprints are keyed HMAC-SHA256 hex digests (64 lowercase hex chars),
--      generated exclusively by the backend using a secret key with version tracking for rotation.
--   3. Similarity templates (template_signature / token_signature) contain PII-scrubbed
--      placeholders ONLY and are never exposed to anon or authenticated clients.
--   4. All three tables enable RLS (without FORCE ROW LEVEL SECURITY) with ALL privileges
--      revoked from public, anon, and authenticated. Zero anon/authenticated policies exist
--      (default-deny). Direct table access is granted only to service_role (BYPASSRLS).
--      NOTE: SECURITY DEFINER functions execute as the migration owner role (typically
--      `postgres` on Supabase, which bypasses RLS as table owner and holds BYPASSRLS) —
--      NOT as `service_role`. Avoiding FORCE ROW LEVEL SECURITY prevents owner lockout
--      without introducing broad policies. Verify `rolbypassrls` in pg_roles after applying.
--   5. Atomic SECURITY DEFINER RPCs (with pinned search_path = public, pg_temp) handle
--      race-safe exact-match creation, cooldown-protected report counting, distinct-user
--      deduplication, key-rotation re-keying, impact denominator math, and deletion recomputation.
--   6. Public stats and cluster listings enforce a hard minimum privacy threshold of >= 2 distinct users.

-- =============================================================================
-- 1. TABLES
-- =============================================================================

create table if not exists public.crowdshield_clusters (
  id uuid primary key default gen_random_uuid(),
  hmac_key_version integer not null default 1 check (hmac_key_version >= 1),
  exact_fingerprint text not null check (exact_fingerprint ~ '^[0-9a-f]{64}$'),
  previous_hmac_key_version integer null check (
    previous_hmac_key_version is null or previous_hmac_key_version >= 1
  ),
  previous_exact_fingerprint text null check (
    previous_exact_fingerprint is null or previous_exact_fingerprint ~ '^[0-9a-f]{64}$'
  ),
  template_signature text not null check (
    char_length(btrim(template_signature)) > 0 and char_length(template_signature) <= 10000
  ),
  token_signature jsonb not null default '[]'::jsonb check (
    jsonb_typeof(token_signature) = 'array'
  ),
  tactic_signature jsonb not null default '[]'::jsonb check (
    jsonb_typeof(tactic_signature) = 'array'
  ),
  scam_category text not null check (
    scam_category in (
      'job_scam',
      'bank_kyc',
      'impersonation',
      'credential_theft',
      'advance_fee',
      'payment_fraud',
      'authority_scam',
      'reward_lure',
      'malware_install',
      'malicious_link',
      'social_engineering',
      'urgency',
      'scarcity',
      'emotional_manipulation',
      'social_proof',
      'threat',
      'secrecy',
      'general'
    )
  ),
  risk_level text not null check (risk_level in ('LOW', 'MEDIUM', 'HIGH', 'INCONCLUSIVE')),
  total_reports integer not null default 0 check (total_reports >= 0),
  distinct_users integer not null default 0 check (distinct_users >= 0),
  first_seen_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  status text not null default 'active' check (status in ('active', 'quarantined', 'removed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint crowdshield_clusters_distinct_lte_total check (distinct_users <= total_reports),
  constraint crowdshield_clusters_prev_pair check (
    (previous_exact_fingerprint is null and previous_hmac_key_version is null)
    or (previous_exact_fingerprint is not null and previous_hmac_key_version is not null)
  )
);

comment on table public.crowdshield_clusters is
  'Anonymized canonical scam clusters for CrowdShield. Backend service_role access only.';
comment on column public.crowdshield_clusters.exact_fingerprint is
  'Keyed HMAC-SHA256 hex digest of normalized message text (never raw text or unsalted hash).';
comment on column public.crowdshield_clusters.template_signature is
  'Server-side-only PII-scrubbed placeholder template for similarity matching. Never return publicly.';

create unique index if not exists crowdshield_clusters_key_fp_uidx
  on public.crowdshield_clusters (hmac_key_version, exact_fingerprint);

create index if not exists crowdshield_clusters_prev_fp_idx
  on public.crowdshield_clusters (previous_hmac_key_version, previous_exact_fingerprint)
  where previous_exact_fingerprint is not null;

create index if not exists crowdshield_clusters_public_active_idx
  on public.crowdshield_clusters (status, distinct_users, last_seen_at desc);

create index if not exists crowdshield_clusters_category_status_idx
  on public.crowdshield_clusters (status, scam_category, risk_level);


create table if not exists public.crowdshield_reports (
  id uuid primary key default gen_random_uuid(),
  cluster_id uuid not null references public.crowdshield_clusters (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  match_type text not null check (match_type in ('new', 'exact', 'similar')),
  similarity_score numeric(4, 3) null check (
    similarity_score is null or (similarity_score >= 0 and similarity_score <= 1)
  ),
  source_type text not null check (source_type in ('text_scan', 'screenshot_ocr')),
  consent_granted boolean not null check (consent_granted = true),
  created_at timestamptz not null default now()
);

comment on table public.crowdshield_reports is
  'Per-user consented report receipts for exact total_reports & distinct_users counting. No raw text stored.';

create index if not exists crowdshield_reports_cluster_user_created_idx
  on public.crowdshield_reports (cluster_id, user_id, created_at desc);

create index if not exists crowdshield_reports_user_idx
  on public.crowdshield_reports (user_id);


create table if not exists public.crowdshield_feedback (
  id uuid primary key default gen_random_uuid(),
  cluster_id uuid not null references public.crowdshield_clusters (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  warning_helpful boolean null,
  helped_recognize_scam boolean null,
  avoided_suspicious_action boolean null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint crowdshield_feedback_one_per_user_cluster unique (cluster_id, user_id),
  constraint crowdshield_feedback_at_least_one_answer check (
    warning_helpful is not null
    or helped_recognize_scam is not null
    or avoided_suspicious_action is not null
  )
);

comment on table public.crowdshield_feedback is
  'Deduplicated Community Impact responses (one updatable row per user per cluster). Nullable booleans keep each question denominator exact.';

create index if not exists crowdshield_feedback_cluster_idx
  on public.crowdshield_feedback (cluster_id);

create index if not exists crowdshield_feedback_user_idx
  on public.crowdshield_feedback (user_id);


-- =============================================================================
-- 2. ROW LEVEL SECURITY & STRICT PRIVILEGES
-- =============================================================================

alter table public.crowdshield_clusters enable row level security;
alter table public.crowdshield_reports enable row level security;
alter table public.crowdshield_feedback enable row level security;

-- Lock down all direct client access. Zero anon/authenticated policies exist (default-deny).
-- Do NOT use FORCE ROW LEVEL SECURITY: SECURITY DEFINER functions execute as their owner
-- (typically `postgres`, not `service_role`), so avoiding FORCE prevents owner lockout
-- without adding broad or misleading policies.
revoke all on table public.crowdshield_clusters from public, anon, authenticated;
revoke all on table public.crowdshield_reports from public, anon, authenticated;
revoke all on table public.crowdshield_feedback from public, anon, authenticated;

grant select, insert, update, delete on table public.crowdshield_clusters to service_role;
grant select, insert, update, delete on table public.crowdshield_reports to service_role;
grant select, insert, update, delete on table public.crowdshield_feedback to service_role;


-- =============================================================================
-- 3. INTERNAL RECOMPUTATION HELPER & CASCADE-SAFE DELETE TRIGGER
-- =============================================================================

create or replace function public.recompute_crowdshield_cluster_counts(p_cluster_id uuid)
returns boolean
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_total integer;
  v_distinct integer;
  v_first timestamptz;
  v_last timestamptz;
begin
  -- Lock the cluster row first to serialize concurrent recomputations; no-op if already deleted.
  perform 1
  from public.crowdshield_clusters
  where id = p_cluster_id
  for update;

  if not found then
    return false;
  end if;

  select
    count(*)::integer,
    count(distinct user_id)::integer,
    min(created_at),
    max(created_at)
  into v_total, v_distinct, v_first, v_last
  from public.crowdshield_reports
  where cluster_id = p_cluster_id;

  if v_total = 0 then
    -- Prune empty clusters with zero remaining reports (also removes orphaned feedback).
    delete from public.crowdshield_clusters where id = p_cluster_id;
    return false;
  end if;

  update public.crowdshield_clusters
  set
    total_reports = v_total,
    distinct_users = v_distinct,
    first_seen_at = coalesce(v_first, first_seen_at),
    last_seen_at = coalesce(v_last, last_seen_at),
    updated_at = now()
  where id = p_cluster_id;

  return true;
end;
$$;

comment on function public.recompute_crowdshield_cluster_counts(uuid) is
  'Recomputes total_reports, distinct_users, and seen timestamps from remaining report rows; deletes cluster if empty.';

revoke execute on function public.recompute_crowdshield_cluster_counts(uuid)
  from public, anon, authenticated;
grant execute on function public.recompute_crowdshield_cluster_counts(uuid)
  to service_role;


create or replace function public.trg_crowdshield_reports_after_delete()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  perform public.recompute_crowdshield_cluster_counts(old.cluster_id);
  return old;
end;
$$;

revoke execute on function public.trg_crowdshield_reports_after_delete()
  from public, anon, authenticated;
grant execute on function public.trg_crowdshield_reports_after_delete()
  to service_role;

drop trigger if exists crowdshield_reports_after_delete_trg on public.crowdshield_reports;
create trigger crowdshield_reports_after_delete_trg
  after delete on public.crowdshield_reports
  for each row
  execute function public.trg_crowdshield_reports_after_delete();


-- =============================================================================
-- 4. ATOMIC RPC FUNCTIONS (BACKEND service_role ONLY)
-- =============================================================================

-- 4A. Record a consented report atomically (handles concurrent exact-match races,
--     cooldown spam throttling, and accurate distinct_users computation).
create or replace function public.record_crowdshield_report(
  p_user_id uuid,
  p_hmac_key_version integer,
  p_exact_fingerprint text,
  p_template_signature text,
  p_token_signature jsonb,
  p_tactic_signature jsonb,
  p_scam_category text,
  p_risk_level text,
  p_source_type text,
  p_consent_granted boolean,
  p_target_cluster_id uuid default null,
  p_match_type text default 'new',
  p_similarity_score numeric default null,
  p_cooldown_seconds integer default 3600
)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_cluster_id uuid;
  v_cluster_status text;
  v_effective_match_type text;
  v_is_new_distinct_user boolean := false;
  v_report_recorded boolean := false;
  v_recent_exists boolean := false;
  v_cluster public.crowdshield_clusters%rowtype;
begin
  if p_consent_granted is distinct from true then
    raise exception 'Explicit community consent is required before recording a CrowdShield report.'
      using errcode = '22023';
  end if;

  if p_user_id is null then
    raise exception 'Authenticated user_id is required.'
      using errcode = '22023';
  end if;

  if p_match_type is null or p_match_type not in ('new', 'exact', 'similar') then
    raise exception 'Invalid match_type.'
      using errcode = '22023';
  end if;

  if p_cooldown_seconds is null or p_cooldown_seconds < 0 then
    raise exception 'Cooldown seconds must be a non-negative integer.'
      using errcode = '22023';
  end if;

  if p_target_cluster_id is not null and p_match_type is not distinct from 'new' then
    raise exception 'match_type cannot be ''new'' when p_target_cluster_id is provided.'
      using errcode = '22023';
  end if;

  -- Step 1: Resolve or atomically create target cluster.
  if p_target_cluster_id is not null then
    select id, status
    into v_cluster_id, v_cluster_status
    from public.crowdshield_clusters
    where id = p_target_cluster_id
    for update;

    if v_cluster_id is null then
      raise exception 'Target CrowdShield cluster not found.'
        using errcode = 'P0002';
    end if;
    if v_cluster_status <> 'active' then
      raise exception 'Target CrowdShield cluster is % and cannot accept reports.', v_cluster_status
        using errcode = '55000';
    end if;
    v_effective_match_type := p_match_type;
  else
    -- Attempt race-safe insert for a new exact fingerprint.
    insert into public.crowdshield_clusters (
      hmac_key_version,
      exact_fingerprint,
      template_signature,
      token_signature,
      tactic_signature,
      scam_category,
      risk_level,
      total_reports,
      distinct_users
    )
    values (
      p_hmac_key_version,
      p_exact_fingerprint,
      p_template_signature,
      coalesce(p_token_signature, '[]'::jsonb),
      coalesce(p_tactic_signature, '[]'::jsonb),
      p_scam_category,
      p_risk_level,
      0,
      0
    )
    on conflict (hmac_key_version, exact_fingerprint) do nothing
    returning id into v_cluster_id;

    if v_cluster_id is not null then
      v_effective_match_type := 'new';
    else
      -- Concurrent insert won the race — lock the existing cluster and verify it is active.
      select id, status
      into v_cluster_id, v_cluster_status
      from public.crowdshield_clusters
      where hmac_key_version = p_hmac_key_version
        and exact_fingerprint = p_exact_fingerprint
      for update;

      if v_cluster_id is null then
        raise exception 'Could not resolve existing CrowdShield cluster.'
          using errcode = 'P0002';
      end if;
      if v_cluster_status <> 'active' then
        raise exception 'Matched CrowdShield cluster is % and cannot accept reports.', v_cluster_status
          using errcode = '55000';
      end if;
      v_effective_match_type := 'exact';
    end if;
  end if;

  -- Step 2: Check whether this user has ever reported this cluster before.
  select not exists (
    select 1
    from public.crowdshield_reports
    where cluster_id = v_cluster_id
      and user_id = p_user_id
  )
  into v_is_new_distinct_user;

  -- Step 3: Enforce repeat-report cooldown so one user cannot rapidly inflate total_reports.
  if not v_is_new_distinct_user and p_cooldown_seconds > 0 then
    select exists (
      select 1
      from public.crowdshield_reports
      where cluster_id = v_cluster_id
        and user_id = p_user_id
        and created_at > now() - make_interval(secs => p_cooldown_seconds)
    )
    into v_recent_exists;
  end if;

  if v_is_new_distinct_user or not v_recent_exists then
    insert into public.crowdshield_reports (
      cluster_id,
      user_id,
      match_type,
      similarity_score,
      source_type,
      consent_granted
    )
    values (
      v_cluster_id,
      p_user_id,
      v_effective_match_type,
      p_similarity_score,
      p_source_type,
      true
    );
    v_report_recorded := true;
    perform public.recompute_crowdshield_cluster_counts(v_cluster_id);
  end if;

  select * into v_cluster
  from public.crowdshield_clusters
  where id = v_cluster_id;

  return jsonb_build_object(
    'cluster_id', v_cluster.id,
    'match_type', v_effective_match_type,
    'report_recorded', v_report_recorded,
    'is_new_distinct_user', v_is_new_distinct_user,
    'scam_category', v_cluster.scam_category,
    'risk_level', v_cluster.risk_level,
    'tactic_signature', v_cluster.tactic_signature,
    'total_reports', v_cluster.total_reports,
    'distinct_users', v_cluster.distinct_users,
    'first_seen_at', v_cluster.first_seen_at,
    'last_seen_at', v_cluster.last_seen_at
  );
end;
$$;

comment on function public.record_crowdshield_report(
  uuid, integer, text, text, jsonb, jsonb, text, text, text, boolean, uuid, text, numeric, integer
) is
  'Atomically creates/matches a CrowdShield cluster and records a consented report with cooldown throttling and exact counts.';

revoke execute on function public.record_crowdshield_report(
  uuid, integer, text, text, jsonb, jsonb, text, text, text, boolean, uuid, text, numeric, integer
) from public, anon, authenticated;
grant execute on function public.record_crowdshield_report(
  uuid, integer, text, text, jsonb, jsonb, text, text, text, boolean, uuid, text, numeric, integer
) to service_role;


-- 4B. Re-key a cluster during HMAC secret rotation (preserves previous digest for transition window).
create or replace function public.rotate_crowdshield_cluster_fingerprint(
  p_cluster_id uuid,
  p_new_key_version integer,
  p_new_exact_fingerprint text
)
returns boolean
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_row public.crowdshield_clusters%rowtype;
begin
  if p_cluster_id is null or p_new_key_version is null or p_new_exact_fingerprint is null then
    raise exception 'p_cluster_id, p_new_key_version, and p_new_exact_fingerprint are all required.'
      using errcode = '22023';
  end if;

  if p_new_key_version < 1 then
    raise exception 'p_new_key_version must be >= 1.'
      using errcode = '22023';
  end if;

  if p_new_exact_fingerprint !~ '^[0-9a-f]{64}$' then
    raise exception 'p_new_exact_fingerprint must be a 64-character lowercase hex SHA-256 digest.'
      using errcode = '22023';
  end if;

  select * into v_row
  from public.crowdshield_clusters
  where id = p_cluster_id
  for update;

  if not found then
    return false;
  end if;

  if p_new_key_version < v_row.hmac_key_version then
    raise exception 'HMAC key-version downgrade is not allowed (current: %, requested: %).',
      v_row.hmac_key_version, p_new_key_version
      using errcode = '22023';
  end if;

  if v_row.hmac_key_version = p_new_key_version
     and v_row.exact_fingerprint = p_new_exact_fingerprint then
    return true;
  end if;

  update public.crowdshield_clusters
  set
    previous_hmac_key_version = v_row.hmac_key_version,
    previous_exact_fingerprint = v_row.exact_fingerprint,
    hmac_key_version = p_new_key_version,
    exact_fingerprint = p_new_exact_fingerprint,
    updated_at = now()
  where id = p_cluster_id;

  return true;
end;
$$;

revoke execute on function public.rotate_crowdshield_cluster_fingerprint(uuid, integer, text)
  from public, anon, authenticated;
grant execute on function public.rotate_crowdshield_cluster_fingerprint(uuid, integer, text)
  to service_role;


-- 4C. Upsert deduplicated Community Impact feedback (one row per user per cluster).
create or replace function public.upsert_crowdshield_feedback(
  p_user_id uuid,
  p_cluster_id uuid,
  p_warning_helpful boolean default null,
  p_helped_recognize_scam boolean default null,
  p_avoided_suspicious_action boolean default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_row public.crowdshield_feedback%rowtype;
begin
  if p_user_id is null then
    raise exception 'Authenticated user_id is required.'
      using errcode = '22023';
  end if;

  if p_cluster_id is null then
    raise exception 'Target cluster_id is required.'
      using errcode = '22023';
  end if;

  if p_warning_helpful is null
     and p_helped_recognize_scam is null
     and p_avoided_suspicious_action is null then
    raise exception 'At least one feedback response must be provided.'
      using errcode = '22023';
  end if;

  if not exists (
    select 1 from public.crowdshield_clusters where id = p_cluster_id and status = 'active'
  ) then
    raise exception 'Target CrowdShield cluster not found or not active.'
      using errcode = 'P0002';
  end if;

  insert into public.crowdshield_feedback (
    cluster_id,
    user_id,
    warning_helpful,
    helped_recognize_scam,
    avoided_suspicious_action
  )
  values (
    p_cluster_id,
    p_user_id,
    p_warning_helpful,
    p_helped_recognize_scam,
    p_avoided_suspicious_action
  )
  on conflict (cluster_id, user_id) do update
  set
    warning_helpful = coalesce(excluded.warning_helpful, public.crowdshield_feedback.warning_helpful),
    helped_recognize_scam = coalesce(excluded.helped_recognize_scam, public.crowdshield_feedback.helped_recognize_scam),
    avoided_suspicious_action = coalesce(excluded.avoided_suspicious_action, public.crowdshield_feedback.avoided_suspicious_action),
    updated_at = now()
  returning * into v_row;

  return jsonb_build_object(
    'cluster_id', v_row.cluster_id,
    'warning_helpful', v_row.warning_helpful,
    'helped_recognize_scam', v_row.helped_recognize_scam,
    'avoided_suspicious_action', v_row.avoided_suspicious_action,
    'updated_at', v_row.updated_at
  );
end;
$$;

revoke execute on function public.upsert_crowdshield_feedback(uuid, uuid, boolean, boolean, boolean)
  from public, anon, authenticated;
grant execute on function public.upsert_crowdshield_feedback(uuid, uuid, boolean, boolean, boolean)
  to service_role;


-- 4D. Delete all CrowdShield contributions (feedback + reports) for a user.
--     The AFTER DELETE trigger recomputes affected clusters and removes empty ones.
create or replace function public.delete_user_crowdshield_contributions(p_user_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_affected_cluster_ids uuid[];
  v_feedback_deleted integer := 0;
  v_reports_deleted integer := 0;
  v_clusters_removed integer := 0;
begin
  if p_user_id is null then
    raise exception 'Authenticated user_id is required.'
      using errcode = '22023';
  end if;

  select coalesce(array_agg(distinct cluster_id), '{}'::uuid[])
  into v_affected_cluster_ids
  from public.crowdshield_reports
  where user_id = p_user_id;

  delete from public.crowdshield_feedback where user_id = p_user_id;
  get diagnostics v_feedback_deleted = row_count;

  delete from public.crowdshield_reports where user_id = p_user_id;
  get diagnostics v_reports_deleted = row_count;

  if cardinality(v_affected_cluster_ids) > 0 then
    select count(*)::integer
    into v_clusters_removed
    from unnest(v_affected_cluster_ids) as affected(cluster_id)
    where not exists (
      select 1
      from public.crowdshield_clusters c
      where c.id = affected.cluster_id
    );
  end if;

  return jsonb_build_object(
    'reports_deleted', v_reports_deleted,
    'feedback_deleted', v_feedback_deleted,
    'clusters_affected', cardinality(v_affected_cluster_ids),
    'clusters_removed', v_clusters_removed
  );
end;
$$;

revoke execute on function public.delete_user_crowdshield_contributions(uuid)
  from public, anon, authenticated;
grant execute on function public.delete_user_crowdshield_contributions(uuid)
  to service_role;


-- 4E. Compute exact Community Impact metrics with independent per-question denominators.
--     Enforces a hard minimum floor of 2 distinct users for BOTH global and individual-cluster stats.
--     Also suppresses each individual feedback metric (returning NULL counts/percentage and
--     suppressed=true) unless THAT question's own answered_count is at least 2.
create or replace function public.get_crowdshield_impact_stats(
  p_cluster_id uuid default null,
  p_min_distinct_users integer default 2
)
returns jsonb
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  with params as (
    select greatest(coalesce(p_min_distinct_users, 2), 2) as min_users
  ),
  scoped_feedback as (
    select f.warning_helpful, f.helped_recognize_scam, f.avoided_suspicious_action
    from public.crowdshield_feedback f
    join public.crowdshield_clusters c on c.id = f.cluster_id
    cross join params
    where c.status = 'active'
      and c.distinct_users >= params.min_users
      and (p_cluster_id is null or c.id = p_cluster_id)
  ),
  counts as (
    select
      count(*) filter (where warning_helpful is not null)::integer as wh_total,
      count(*) filter (where warning_helpful is true)::integer as wh_yes,
      count(*) filter (where warning_helpful is false)::integer as wh_no,
      count(*) filter (where helped_recognize_scam is not null)::integer as hrs_total,
      count(*) filter (where helped_recognize_scam is true)::integer as hrs_yes,
      count(*) filter (where helped_recognize_scam is false)::integer as hrs_no,
      count(*) filter (where avoided_suspicious_action is not null)::integer as asa_total,
      count(*) filter (where avoided_suspicious_action is true)::integer as asa_yes,
      count(*) filter (where avoided_suspicious_action is false)::integer as asa_no
    from scoped_feedback
  )
  select jsonb_build_object(
    'warning_helpful', jsonb_build_object(
      'yes_count', case when wh_total >= 2 then wh_yes else null end,
      'no_count', case when wh_total >= 2 then wh_no else null end,
      'answered_count', case when wh_total >= 2 then wh_total else null end,
      'percentage', case when wh_total >= 2 then round((wh_yes::numeric / wh_total::numeric) * 100, 1) else null end,
      'suppressed', (wh_total < 2)
    ),
    'helped_recognize_scam', jsonb_build_object(
      'yes_count', case when hrs_total >= 2 then hrs_yes else null end,
      'no_count', case when hrs_total >= 2 then hrs_no else null end,
      'answered_count', case when hrs_total >= 2 then hrs_total else null end,
      'percentage', case when hrs_total >= 2 then round((hrs_yes::numeric / hrs_total::numeric) * 100, 1) else null end,
      'suppressed', (hrs_total < 2)
    ),
    'avoided_suspicious_action', jsonb_build_object(
      'yes_count', case when asa_total >= 2 then asa_yes else null end,
      'no_count', case when asa_total >= 2 then asa_no else null end,
      'answered_count', case when asa_total >= 2 then asa_total else null end,
      'percentage', case when asa_total >= 2 then round((asa_yes::numeric / asa_total::numeric) * 100, 1) else null end,
      'suppressed', (asa_total < 2)
    )
  )
  from counts;
$$;

revoke execute on function public.get_crowdshield_impact_stats(uuid, integer)
  from public, anon, authenticated;
grant execute on function public.get_crowdshield_impact_stats(uuid, integer)
  to service_role;


-- 4F. Public aggregate dashboard stats (hard privacy floor: >= 2 distinct users across ALL stats).
create or replace function public.get_crowdshield_public_stats(
  p_min_distinct_users integer default 2
)
returns jsonb
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  with params as (
    select greatest(coalesce(p_min_distinct_users, 2), 2) as min_users
  ),
  public_clusters as (
    select c.id, c.scam_category, c.risk_level, c.tactic_signature, c.total_reports
    from public.crowdshield_clusters c
    cross join params
    where c.status = 'active' and c.distinct_users >= params.min_users
  ),
  totals as (
    select
      count(*)::integer as active_patterns,
      coalesce(sum(total_reports), 0)::integer as total_reports
    from public_clusters
  ),
  contributors as (
    select count(distinct r.user_id)::integer as distinct_contributors
    from public.crowdshield_reports r
    join public_clusters pc on pc.id = r.cluster_id
  ),
  category_counts as (
    select coalesce(
      jsonb_agg(
        jsonb_build_object('category', scam_category, 'pattern_count', cnt, 'report_count', rpts)
        order by rpts desc, scam_category asc
      ),
      '[]'::jsonb
    ) as items
    from (
      select scam_category, count(*)::integer as cnt, sum(total_reports)::integer as rpts
      from public_clusters
      group by scam_category
      order by rpts desc, scam_category asc
      limit 10
    ) s
  ),
  tactic_counts as (
    select coalesce(
      jsonb_agg(
        jsonb_build_object('tactic', tactic, 'pattern_count', cnt)
        order by cnt desc, tactic asc
      ),
      '[]'::jsonb
    ) as items
    from (
      select t.value #>> '{}' as tactic, count(*)::integer as cnt
      from public_clusters pc
      cross join lateral jsonb_array_elements(pc.tactic_signature) as t(value)
      group by t.value #>> '{}'
      order by cnt desc, tactic asc
      limit 10
    ) s
  )
  select jsonb_build_object(
    'min_distinct_users_threshold', params.min_users,
    'active_patterns', totals.active_patterns,
    'total_reports', totals.total_reports,
    'distinct_contributors', contributors.distinct_contributors,
    'top_categories', category_counts.items,
    'top_tactics', tactic_counts.items,
    'impact', public.get_crowdshield_impact_stats(null, params.min_users)
  )
  from params, totals, contributors, category_counts, tactic_counts;
$$;

revoke execute on function public.get_crowdshield_public_stats(integer)
  from public, anon, authenticated;
grant execute on function public.get_crowdshield_public_stats(integer)
  to service_role;
