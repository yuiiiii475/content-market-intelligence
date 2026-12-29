-- Unified platform migrations 001-013, consolidated for reference.
-- DO NOT execute as one paste. Follow README_DEPLOYMENT.md.
-- Migration 006 requires CSV staging import between table creation and INSERT/validation.

-- ===== supabase/migrations/202612290001_platform_identity_and_bc_grants.sql =====
-- Unified platform identity and B/C access foundation
-- Additive migration only: does not alter existing scripts, script_files, Storage objects, or domestic public data.
-- Apply to the Supabase project only after reviewing this file.

begin;

create extension if not exists pgcrypto;

create table if not exists public.platform_users (
  id uuid primary key default gen_random_uuid(),
  auth_user_id uuid unique references auth.users(id) on delete set null,
  email text not null unique,
  display_name text,
  employee_code text,
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint platform_users_email_normalized check (email = lower(btrim(email)))
);

create table if not exists public.platform_module_grants (
  id uuid primary key default gen_random_uuid(),
  platform_user_id uuid not null references public.platform_users(id) on delete restrict,
  module_code text not null check (module_code in ('B','C')),
  starts_at timestamptz not null default now(),
  ends_at timestamptz,
  revoked_at timestamptz,
  granted_by uuid references auth.users(id) on delete set null,
  grant_note text,
  created_at timestamptz not null default now(),
  constraint platform_module_grants_valid_period check (ends_at is null or ends_at > starts_at)
);

create index if not exists platform_module_grants_user_module_idx
  on public.platform_module_grants(platform_user_id, module_code);
create index if not exists platform_module_grants_active_idx
  on public.platform_module_grants(platform_user_id, starts_at, ends_at)
  where revoked_at is null;

create table if not exists public.platform_admins (
  user_id uuid not null references auth.users(id) on delete cascade,
  admin_role text not null default 'super_admin'
    check (admin_role in ('super_admin','module_admin')),
  module_code text not null default '*'
    check (module_code in ('*','B','C')),
  created_at timestamptz not null default now(),
  primary key (user_id, admin_role, module_code),
  constraint platform_admin_scope check (
    (admin_role = 'super_admin' and module_code = '*')
    or (admin_role = 'module_admin' and module_code in ('B','C'))
  )
);

insert into public.platform_users(email, display_name, is_active)
values ('yuiwen0475@gmail.com', '平台总管理员', true)
on conflict (email) do update
  set display_name = coalesce(public.platform_users.display_name, excluded.display_name),
      is_active = true,
      updated_at = now();

-- Seed the existing verified platform owner/admin account.
insert into public.platform_admins(user_id, admin_role, module_code)
values ('7b2382f9-2eba-46a5-a52d-d59ef0f7632b'::uuid, 'super_admin', '*')
on conflict (user_id, admin_role, module_code) do nothing;

create table if not exists public.platform_audit_log (
  id bigint generated always as identity primary key,
  actor_user_id uuid references auth.users(id) on delete set null,
  target_platform_user_id uuid references public.platform_users(id) on delete set null,
  module_code text check (module_code in ('A','B','C','D') or module_code is null),
  action text not null,
  target_record_id text,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists platform_audit_log_created_idx
  on public.platform_audit_log(created_at desc);
create index if not exists platform_audit_log_target_idx
  on public.platform_audit_log(target_platform_user_id, created_at desc);

create or replace function public.is_platform_super_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.platform_admins a
    where a.user_id = (select auth.uid())
      and a.admin_role = 'super_admin'
  );
$$;

create or replace function public.is_platform_module_admin(target_module text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select public.is_platform_super_admin()
    or exists (
      select 1 from public.platform_admins a
      where a.user_id = (select auth.uid())
        and a.admin_role = 'module_admin'
        and a.module_code = target_module
    );
$$;

create or replace function public.current_platform_user_id()
returns uuid
language sql
stable
security definer
set search_path = ''
as $$
  select u.id
  from public.platform_users u
  where u.auth_user_id = (select auth.uid())
    and u.is_active = true
  limit 1;
$$;

create or replace function public.has_platform_module_access(target_module text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select case
    when target_module = 'A' then true
    when target_module not in ('B','C') then false
    else exists (
      select 1
      from public.platform_users u
      join public.platform_module_grants g on g.platform_user_id = u.id
      where u.auth_user_id = (select auth.uid())
        and u.is_active = true
        and g.module_code = target_module
        and g.revoked_at is null
        and g.starts_at <= now()
        and (g.ends_at is null or g.ends_at > now())
    )
  end;
$$;

-- When an invited/allowlisted employee verifies their email for the first time,
-- attach the Supabase Auth identity to the pre-registered platform user.
create or replace function public.bind_pre_registered_platform_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  update public.platform_users
     set auth_user_id = new.id,
         updated_at = now()
   where email = lower(btrim(new.email))
     and is_active = true
     and (auth_user_id is null or auth_user_id = new.id);
  return new;
end;
$$;

drop trigger if exists on_auth_user_created_bind_platform_user on auth.users;
create trigger on_auth_user_created_bind_platform_user
after insert on auth.users
for each row execute function public.bind_pre_registered_platform_user();

alter table public.platform_users enable row level security;
alter table public.platform_module_grants enable row level security;
alter table public.platform_admins enable row level security;
alter table public.platform_audit_log enable row level security;

revoke all on public.platform_users from anon, authenticated;
revoke all on public.platform_module_grants from anon, authenticated;
revoke all on public.platform_admins from anon, authenticated;
revoke all on public.platform_audit_log from anon, authenticated;

grant select on public.platform_users to authenticated;
grant select on public.platform_module_grants to authenticated;
grant select on public.platform_admins to authenticated;
grant select on public.platform_audit_log to authenticated;

drop policy if exists "platform users read own or super admin" on public.platform_users;
create policy "platform users read own or super admin"
on public.platform_users for select to authenticated
using (auth_user_id = (select auth.uid()) or public.is_platform_super_admin());

drop policy if exists "platform grants read own or super admin" on public.platform_module_grants;
create policy "platform grants read own or super admin"
on public.platform_module_grants for select to authenticated
using (
  platform_user_id = public.current_platform_user_id()
  or public.is_platform_super_admin()
);

drop policy if exists "platform admins visible to self or super admin" on public.platform_admins;
create policy "platform admins visible to self or super admin"
on public.platform_admins for select to authenticated
using (user_id = (select auth.uid()) or public.is_platform_super_admin());

drop policy if exists "platform audit visible to super admin" on public.platform_audit_log;
create policy "platform audit visible to super admin"
on public.platform_audit_log for select to authenticated
using (public.is_platform_super_admin());

grant execute on function public.is_platform_super_admin() to authenticated;
grant execute on function public.is_platform_module_admin(text) to authenticated;
grant execute on function public.current_platform_user_id() to authenticated;
grant execute on function public.has_platform_module_access(text) to authenticated;

commit;

-- IMPORTANT:
-- 1. This migration deliberately does not create public/anonymous B or C access.
-- 2. It deliberately does not grant client-side INSERT/UPDATE/DELETE on users/grants/admins/audit.
-- 3. A remains public. B/C grants must be managed through a trusted server-side admin API/Edge Function.
-- 4. Before enabling B/C pages, existing scripts/script_files RLS and Storage policies must be updated
--    to use has_platform_module_access('C') and per-script permissions as appropriate.
-- 5. Email OTP must be configured with rate limits, allowed redirect URLs, and approved-email onboarding.


-- ===== supabase/migrations/202612290002_platform_onboarding_admin_rpcs.sql =====
-- Phase 1B: secure onboarding and central B/C grant management RPCs
-- Additive migration. Requires 202612290001_platform_identity_and_bc_grants.sql first.

begin;

create or replace function public.claim_platform_identity()
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_email text;
  v_user public.platform_users%rowtype;
begin
  if (select auth.uid()) is null then
    raise exception 'Authentication required';
  end if;
  v_email := lower(btrim(coalesce((select auth.jwt() ->> 'email'), '')));
  if v_email = '' then
    raise exception 'Verified email is required';
  end if;

  update public.platform_users
     set auth_user_id = (select auth.uid()),
         updated_at = now()
   where email = v_email
     and is_active = true
     and (auth_user_id is null or auth_user_id = (select auth.uid()));

  select * into v_user
    from public.platform_users
   where auth_user_id = (select auth.uid())
     and is_active = true
   limit 1;

  if not found then
    return jsonb_build_object('approved', false, 'message', 'This email has not been pre-registered by the platform administrator.');
  end if;

  return jsonb_build_object(
    'approved', true,
    'platform_user_id', v_user.id,
    'display_name', v_user.display_name,
    'employee_code', v_user.employee_code,
    'has_b', exists (
      select 1 from public.platform_module_grants g
      where g.platform_user_id = v_user.id and g.module_code = 'B'
        and g.revoked_at is null and g.starts_at <= now()
        and (g.ends_at is null or g.ends_at > now())
    ) or public.is_platform_module_admin('B') or public.is_platform_super_admin(),
    'has_c', exists (
      select 1 from public.platform_module_grants g
      where g.platform_user_id = v_user.id and g.module_code = 'C'
        and g.revoked_at is null and g.starts_at <= now()
        and (g.ends_at is null or g.ends_at > now())
    ) or public.is_platform_module_admin('C') or public.is_platform_super_admin()
  );
end;
$;

create or replace function public.admin_register_platform_user(
  p_email text,
  p_display_name text default null,
  p_employee_code text default null
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_id uuid;
  v_email text := lower(btrim(coalesce(p_email,'')));
begin
  if not public.is_platform_super_admin() then
    raise exception 'Super administrator permission required';
  end if;
  if v_email = '' or position('@' in v_email) < 2 then
    raise exception 'A valid email is required';
  end if;

  insert into public.platform_users(email, display_name, employee_code, is_active)
  values (v_email, nullif(btrim(p_display_name),''), nullif(btrim(p_employee_code),''), true)
  on conflict (email) do update
    set display_name = coalesce(excluded.display_name, public.platform_users.display_name),
        employee_code = coalesce(excluded.employee_code, public.platform_users.employee_code),
        is_active = true,
        updated_at = now()
  returning id into v_id;

  insert into public.platform_audit_log(actor_user_id,target_platform_user_id,action,details)
  values ((select auth.uid()),v_id,'register_user',jsonb_build_object('email',v_email,'employee_code',p_employee_code));
  return v_id;
end;
$$;

create or replace function public.admin_grant_platform_module(
  p_email text,
  p_module_code text,
  p_starts_at timestamptz default now(),
  p_ends_at timestamptz default null,
  p_note text default null
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user_id uuid;
  v_grant_id uuid;
  v_email text := lower(btrim(coalesce(p_email,'')));
begin
  if not public.is_platform_super_admin() then
    raise exception 'Super administrator permission required';
  end if;
  if p_module_code not in ('B','C') then
    raise exception 'Only B and C are permission-controlled modules; A is public';
  end if;
  if p_starts_at is null then
    p_starts_at := now();
  end if;
  if p_ends_at is not null and p_ends_at <= p_starts_at then
    raise exception 'End time must be later than start time';
  end if;

  select id into v_user_id from public.platform_users
   where email = v_email and is_active = true;
  if v_user_id is null then
    raise exception 'Register this email before granting access';
  end if;

  update public.platform_module_grants
     set revoked_at = now()
   where platform_user_id = v_user_id
     and module_code = p_module_code
     and revoked_at is null
     and (ends_at is null or ends_at > now());

  insert into public.platform_module_grants(platform_user_id,module_code,starts_at,ends_at,granted_by,grant_note)
  values (v_user_id,p_module_code,p_starts_at,p_ends_at,(select auth.uid()),nullif(btrim(p_note),''))
  returning id into v_grant_id;

  insert into public.platform_audit_log(actor_user_id,target_platform_user_id,module_code,action,target_record_id,details)
  values ((select auth.uid()),v_user_id,p_module_code,'grant_module',v_grant_id::text,
          jsonb_build_object('email',v_email,'starts_at',p_starts_at,'ends_at',p_ends_at,'note',p_note));
  return v_grant_id;
end;
$$;

create or replace function public.admin_revoke_platform_grant(p_grant_id uuid)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_grant public.platform_module_grants%rowtype;
begin
  if not public.is_platform_super_admin() then
    raise exception 'Super administrator permission required';
  end if;
  update public.platform_module_grants
     set revoked_at = now()
   where id = p_grant_id and revoked_at is null
  returning * into v_grant;
  if not found then
    return false;
  end if;
  insert into public.platform_audit_log(actor_user_id,target_platform_user_id,module_code,action,target_record_id,details)
  values ((select auth.uid()),v_grant.platform_user_id,v_grant.module_code,'revoke_module',p_grant_id::text,
          jsonb_build_object('previous_ends_at',v_grant.ends_at));
  return true;
end;
$$;

create or replace function public.admin_list_platform_users()
returns table (
  platform_user_id uuid,
  email text,
  display_name text,
  employee_code text,
  is_active boolean,
  auth_bound boolean,
  module_code text,
  grant_id uuid,
  starts_at timestamptz,
  ends_at timestamptz,
  revoked_at timestamptz
)
language plpgsql
stable
security definer
set search_path = ''
as $$
begin
  if not public.is_platform_super_admin() then
    raise exception 'Super administrator permission required';
  end if;
  return query
  select u.id,u.email,u.display_name,u.employee_code,u.is_active,
         (u.auth_user_id is not null),g.module_code,g.id,g.starts_at,g.ends_at,g.revoked_at
  from public.platform_users u
  left join public.platform_module_grants g on g.platform_user_id=u.id
  order by u.created_at desc,g.created_at desc;
end;
$$;

grant execute on function public.claim_platform_identity() to authenticated;
grant execute on function public.admin_register_platform_user(text,text,text) to authenticated;
grant execute on function public.admin_grant_platform_module(text,text,timestamptz,timestamptz,text) to authenticated;
grant execute on function public.admin_revoke_platform_grant(uuid) to authenticated;
grant execute on function public.admin_list_platform_users() to authenticated;

commit;


-- ===== supabase/migrations/202612290003_restrict_platform_rpc_execution.sql =====
-- Phase 1C: tighten RPC execution privileges
-- Apply after migrations 001 and 002. Removes default PUBLIC/anon execute grants.

begin;

revoke all on function public.is_platform_super_admin() from public, anon;
revoke all on function public.is_platform_module_admin(text) from public, anon;
revoke all on function public.current_platform_user_id() from public, anon;
revoke all on function public.has_platform_module_access(text) from public, anon;
revoke all on function public.claim_platform_identity() from public, anon;
revoke all on function public.admin_register_platform_user(text,text,text) from public, anon;
revoke all on function public.admin_grant_platform_module(text,text,timestamptz,timestamptz,text) from public, anon;
revoke all on function public.admin_revoke_platform_grant(uuid) from public, anon;
revoke all on function public.admin_list_platform_users() from public, anon;

grant execute on function public.is_platform_super_admin() to authenticated;
grant execute on function public.is_platform_module_admin(text) to authenticated;
grant execute on function public.current_platform_user_id() to authenticated;
grant execute on function public.has_platform_module_access(text) to authenticated;
grant execute on function public.claim_platform_identity() to authenticated;
grant execute on function public.admin_register_platform_user(text,text,text) to authenticated;
grant execute on function public.admin_grant_platform_module(text,text,timestamptz,timestamptz,text) to authenticated;
grant execute on function public.admin_revoke_platform_grant(uuid) to authenticated;
grant execute on function public.admin_list_platform_users() to authenticated;

commit;


-- ===== supabase/migrations/202612290004_recoverable_user_suspension.sql =====
-- Phase 1D: recoverable user suspension and restoration
-- This does not delete accounts, source records, or Word objects.

begin;

alter table public.platform_users
  add column if not exists deleted_at timestamptz,
  add column if not exists deleted_by uuid references auth.users(id) on delete set null,
  add column if not exists deletion_note text;

create or replace function public.admin_set_platform_user_active(
  p_platform_user_id uuid,
  p_is_active boolean,
  p_note text default null
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user public.platform_users%rowtype;
begin
  if not public.is_platform_super_admin() then
    raise exception 'Super administrator permission required';
  end if;
  update public.platform_users
     set is_active = p_is_active,
         deleted_at = case when p_is_active then null else coalesce(deleted_at, now()) end,
         deleted_by = case when p_is_active then null else (select auth.uid()) end,
         deletion_note = case when p_is_active then null else nullif(btrim(p_note),'') end,
         updated_at = now()
   where id = p_platform_user_id
  returning * into v_user;
  if not found then return false; end if;

  insert into public.platform_audit_log(actor_user_id,target_platform_user_id,action,details)
  values ((select auth.uid()),v_user.id,
          case when p_is_active then 'restore_user' else 'soft_disable_user' end,
          jsonb_build_object('email',v_user.email,'note',p_note));
  return true;
end;
$$;

revoke all on function public.admin_set_platform_user_active(uuid,boolean,text) from public, anon;
grant execute on function public.admin_set_platform_user_active(uuid,boolean,text) to authenticated;

commit;


-- ===== supabase/migrations/202612290005_protected_novel_library.sql =====
-- B module: protected novel/IP library
-- Apply only after unified platform foundation migrations 001-004.
-- CSV data import is delivered separately; do not put the CSV into public GitHub Pages.

begin;

create table if not exists public.novel_library (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  author text,
  audience text,
  category text,
  rating text,
  words text,
  status text,
  tags text,
  intro text,
  url text,
  channel text,
  performance text,
  copyright_end text,
  adaptation text,
  source text not null,
  source_id text,
  major_tags text[] not null default '{}',
  plot_tags text[] not null default '{}',
  copyright_status text,
  possible_duplicate boolean not null default false,
  matched_drama_major text[] not null default '{}',
  matched_drama_minor text[] not null default '{}',
  match_score numeric,
  match_level text,
  match_drama_examples text[] not null default '{}',
  adapt_score numeric,
  adapt_level text,
  conflict_score numeric,
  hook_score numeric,
  agency_score numeric,
  relationship_score numeric,
  episodic_score numeric,
  score_reason text,
  rights_review text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  deleted_at timestamptz,
  deleted_by uuid references auth.users(id) on delete set null,
  deletion_note text
);

create index if not exists novel_library_source_idx on public.novel_library(source);
create index if not exists novel_library_rating_idx on public.novel_library(rating);
create index if not exists novel_library_active_idx on public.novel_library(deleted_at) where deleted_at is null;

alter table public.novel_library enable row level security;
revoke all on public.novel_library from anon, authenticated;
grant select on public.novel_library to authenticated;

drop policy if exists "B grant users read active novel library" on public.novel_library;
create policy "B grant users read active novel library"
on public.novel_library for select to authenticated
using (deleted_at is null and (public.has_platform_module_access('B') or public.is_platform_module_admin('B')));

drop policy if exists "Platform super admins read all novel rows" on public.novel_library;
create policy "Platform super admins read all novel rows"
on public.novel_library for select to authenticated
using (public.is_platform_super_admin());

commit;

-- Direct client writes are intentionally disabled. Admin mutations must use
-- audited server-side RPCs/Edge Functions. Import the 5,381-row CSV separately.


-- ===== supabase/migrations/202612290006_novel_csv_import.sql =====
-- Safe CSV staging/import for the B novel library.
-- Run after migrations 001-004 and 005.
-- Import novel_library_import_5381.csv into public.novel_library_import_staging via Table Editor.
-- All staging columns are text to avoid CSV type-inference failures.
-- Then run the INSERT block below. It is repeat-safe for exact source/title/source_id rows.

begin;

create table if not exists public.novel_library_import_staging (
 title text, author text, audience text, category text, rating text, words text,
 status text, tags text, intro text, url text, channel text, performance text,
 copyright_end text, adaptation text, source text, source_id text,
 major_tags text, plot_tags text, copyright_status text, possible_duplicate text,
 matched_drama_major text, matched_drama_minor text, match_score text,
 match_level text, match_drama_examples text, adapt_score text, adapt_level text,
 conflict_score text, hook_score text, agency_score text, relationship_score text,
 episodic_score text, score_reason text, rights_review text
);

-- Once the CSV is imported into staging, run this block.
insert into public.novel_library (
 title,author,audience,category,rating,words,status,tags,intro,url,channel,
 performance,copyright_end,adaptation,source,source_id,major_tags,plot_tags,
 copyright_status,possible_duplicate,matched_drama_major,matched_drama_minor,
 match_score,match_level,match_drama_examples,adapt_score,adapt_level,
 conflict_score,hook_score,agency_score,relationship_score,episodic_score,
 score_reason,rights_review
)
select
 s.title,nullif(s.author,''),nullif(s.audience,''),nullif(s.category,''),
 nullif(s.rating,''),nullif(s.words,''),nullif(s.status,''),nullif(s.tags,''),
 nullif(s.intro,''),nullif(s.url,''),nullif(s.channel,''),nullif(s.performance,''),
 nullif(s.copyright_end,''),nullif(s.adaptation,''),s.source,nullif(s.source_id,''),
 coalesce(nullif(s.major_tags,'')::text[],'{}'::text[]),
 coalesce(nullif(s.plot_tags,'')::text[],'{}'::text[]),
 nullif(s.copyright_status,''),coalesce(nullif(s.possible_duplicate,'')::boolean,false),
 coalesce(nullif(s.matched_drama_major,'')::text[],'{}'::text[]),
 coalesce(nullif(s.matched_drama_minor,'')::text[],'{}'::text[]),
 nullif(s.match_score,'')::numeric,nullif(s.match_level,''),
 coalesce(nullif(s.match_drama_examples,'')::text[],'{}'::text[]),
 nullif(s.adapt_score,'')::numeric,nullif(s.adapt_level,''),
 nullif(s.conflict_score,'')::numeric,nullif(s.hook_score,'')::numeric,
 nullif(s.agency_score,'')::numeric,nullif(s.relationship_score,'')::numeric,
 nullif(s.episodic_score,'')::numeric,nullif(s.score_reason,''),
 nullif(s.rights_review,'')
from public.novel_library_import_staging s
where not exists (
 select 1 from public.novel_library n
 where n.source = s.source
   and coalesce(n.source_id,'') = coalesce(s.source_id,'')
   and n.title = s.title
   and coalesce(n.author,'') = coalesce(s.author,'')
);

commit;

-- Validation queries
select count(*) as staging_rows from public.novel_library_import_staging;
select count(*) as imported_rows from public.novel_library where deleted_at is null;
select source,count(*) as rows from public.novel_library where deleted_at is null group by source order by source;
select count(*) as rows_missing_title from public.novel_library where deleted_at is null and coalesce(title,'')='';


-- ===== supabase/migrations/202612290007_overseas_catalogue_and_analysis_views.sql =====
-- Phase 2A: expose overseas catalogue metadata to C-authorized users.
-- This does NOT grant Word file access. Original DOCX objects remain private and
-- continue to require the existing per-script permission check in Storage.

begin;

alter table public.scripts enable row level security;
alter table public.script_files enable row level security;

drop policy if exists "C grant users read overseas script catalogue" on public.scripts;
create policy "C grant users read overseas script catalogue"
on public.scripts for select to authenticated
using (public.has_platform_module_access('C') or public.is_script_admin());

drop policy if exists "C grant users read overseas file metadata" on public.script_files;
create policy "C grant users read overseas file metadata"
on public.script_files for select to authenticated
using (public.has_platform_module_access('C') or public.is_script_admin());

grant select on public.scripts to authenticated;
grant select on public.script_files to authenticated;

-- Read-only, permission-aware adapters for the cross-module analysis layer.
create or replace view public.platform_novel_analysis
with (security_invoker = true)
as
select id as source_record_id,
       'B'::text as module_code,
       title, author, source, audience, category,
       major_tags as primary_genres,
       plot_tags as selling_point_tags,
       rating, status, copyright_status,
       updated_at
from public.novel_library
where deleted_at is null;

create or replace view public.platform_overseas_analysis
with (security_invoker = true)
as
select id as source_record_id,
       'C'::text as module_code,
       title, english_title, source_platform, script_type,
       language, country_region,
       primary_genres, selling_point_tags,
       status, updated_at
from public.scripts
where status = 'active';

grant select on public.platform_novel_analysis to authenticated;
grant select on public.platform_overseas_analysis to authenticated;

commit;

-- Security note:
-- The views use security_invoker so underlying RLS policies remain effective.
-- A C grant permits catalogue metadata. Reading a Word original still requires
-- the existing per-script can_read_script permission and private Storage policy.


-- ===== supabase/migrations/202612290008_connect_c_grants_to_script_storage_access.sql =====
-- Phase 2B: make C module grants effective for catalogue and original-file access.
-- The Storage SELECT policy already delegates to can_read_script(script_id).
-- This extends that helper without weakening per-script permissions for non-C users.

begin;

create or replace function public.can_read_script(target_script_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select
    public.is_platform_super_admin()
    or public.is_platform_module_admin('C')
    or public.is_script_admin()
    or public.has_platform_module_access('C')
    or exists (
      select 1
      from public.script_permissions p
      where p.script_id = target_script_id
        and p.user_id = (select auth.uid())
        and p.can_read = true
    );
$$;

revoke all on function public.can_read_script(uuid) from public, anon;
grant execute on function public.can_read_script(uuid) to authenticated;

commit;

-- Result:
-- * A user with active C grant can read overseas catalogue and its private originals.
-- * A user without C can only read individual scripts explicitly granted in script_permissions.
-- * Platform admins retain access.
-- * No public/anon access is added.


-- ===== supabase/migrations/202612290009_module_admins_and_novel_recovery.sql =====
-- Phase 2C: module-scoped administration and recoverable novel soft deletion.

begin;

create or replace function public.is_platform_module_admin(target_module text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select public.is_platform_super_admin()
    or exists (
      select 1 from public.platform_admins a
      where a.user_id = (select auth.uid())
        and a.admin_role = 'module_admin'
        and a.module_code = target_module
    );
$$;

revoke all on function public.is_platform_module_admin(text) from public, anon;
grant execute on function public.is_platform_module_admin(text) to authenticated;

-- B module administrators can maintain novel records; ordinary B users remain read-only.
grant insert, update on public.novel_library to authenticated;

drop policy if exists "B admins insert novel library" on public.novel_library;
create policy "B admins insert novel library"
on public.novel_library for insert to authenticated
with check (public.is_platform_module_admin('B'));

drop policy if exists "B admins update novel library" on public.novel_library;
create policy "B admins update novel library"
on public.novel_library for update to authenticated
using (public.is_platform_module_admin('B'))
with check (public.is_platform_module_admin('B'));

create or replace function public.admin_soft_delete_novel(
  p_novel_id uuid,
  p_note text default null
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_row public.novel_library%rowtype;
begin
  if not public.is_platform_module_admin('B') then
    raise exception 'B module administrator permission required';
  end if;

  update public.novel_library
     set deleted_at = now(),
         deleted_by = (select auth.uid()),
         deletion_note = nullif(btrim(p_note),''),
         updated_at = now()
   where id = p_novel_id and deleted_at is null
  returning * into v_row;

  if not found then return false; end if;

  insert into public.platform_audit_log(
    actor_user_id,module_code,action,target_record_id,details
  ) values (
    (select auth.uid()),'B','soft_delete_novel',p_novel_id::text,
    jsonb_build_object('title',v_row.title,'source',v_row.source,'note',p_note)
  );
  return true;
end;
$$;

create or replace function public.admin_restore_novel(p_novel_id uuid)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_row public.novel_library%rowtype;
begin
  if not public.is_platform_module_admin('B') then
    raise exception 'B module administrator permission required';
  end if;
  update public.novel_library
     set deleted_at = null, deleted_by = null, deletion_note = null, updated_at = now()
   where id = p_novel_id and deleted_at is not null
  returning * into v_row;
  if not found then return false; end if;
  insert into public.platform_audit_log(actor_user_id,module_code,action,target_record_id,details)
  values ((select auth.uid()),'B','restore_novel',p_novel_id::text,
          jsonb_build_object('title',v_row.title,'source',v_row.source));
  return true;
end;
$$;

revoke all on function public.admin_soft_delete_novel(uuid,text) from public, anon;
revoke all on function public.admin_restore_novel(uuid) from public, anon;
grant execute on function public.admin_soft_delete_novel(uuid,text) to authenticated;
grant execute on function public.admin_restore_novel(uuid) to authenticated;

commit;


-- ===== supabase/migrations/202612290010_module_admin_assignment_and_audit_read.sql =====
-- Phase 2D: central administration for module admins and audit history.

begin;

create or replace function public.admin_set_module_admin(
  p_user_id uuid,
  p_module_code text,
  p_enabled boolean
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not public.is_platform_super_admin() then
    raise exception 'Super administrator permission required';
  end if;
  if p_module_code not in ('B','C') then
    raise exception 'Only B and C have restricted module administrators';
  end if;
  if p_enabled then
    insert into public.platform_admins(user_id,admin_role,module_code)
    values (p_user_id,'module_admin',p_module_code)
    on conflict (user_id,admin_role,module_code) do nothing;
    insert into public.platform_audit_log(actor_user_id,module_code,action,target_record_id,details)
    values ((select auth.uid()),p_module_code,'assign_module_admin',p_user_id::text,
            jsonb_build_object('module_code',p_module_code));
  else
    delete from public.platform_admins
     where user_id=p_user_id
       and admin_role='module_admin'
       and module_code=p_module_code;
    insert into public.platform_audit_log(actor_user_id,module_code,action,target_record_id,details)
    values ((select auth.uid()),p_module_code,'remove_module_admin',p_user_id::text,
            jsonb_build_object('module_code',p_module_code));
  end if;
  return true;
end;
$$;

create or replace function public.admin_read_platform_audit(p_limit integer default 200)
returns table (
  audit_id bigint,
  occurred_at timestamptz,
  actor_user_id uuid,
  target_platform_user_id uuid,
  module_code text,
  action text,
  target_record_id text,
  details jsonb
)
language plpgsql
stable
security definer
set search_path = ''
as $$
begin
  if not public.is_platform_super_admin() then
    raise exception 'Super administrator permission required';
  end if;
  return query
  select l.id,l.created_at,l.actor_user_id,l.target_platform_user_id,
         l.module_code,l.action,l.target_record_id,l.details
  from public.platform_audit_log l
  order by l.created_at desc
  limit greatest(1,least(coalesce(p_limit,200),1000));
end;
$$;

revoke all on function public.admin_set_module_admin(uuid,text,boolean) from public, anon;
revoke all on function public.admin_read_platform_audit(integer) from public, anon;
grant execute on function public.admin_set_module_admin(uuid,text,boolean) to authenticated;
grant execute on function public.admin_read_platform_audit(integer) to authenticated;

commit;


-- ===== supabase/migrations/202612290011_unify_overseas_module_admin.sql =====
-- Phase 2E: connect unified C module-admin role to existing overseas admin checks.
-- Keeps the legacy script_admins row working during transition.

begin;

create or replace function public.is_script_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.script_admins a
    where a.user_id = (select auth.uid())
  )
  or public.is_platform_module_admin('C');
$$;

revoke all on function public.is_script_admin() from public, anon;
grant execute on function public.is_script_admin() to authenticated;

commit;


-- ===== supabase/migrations/202612290012_audit_novel_changes.sql =====
-- Phase 2F: audit novel metadata writes.
begin;
create or replace function public.audit_novel_library_change()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.platform_audit_log(actor_user_id,module_code,action,target_record_id,details)
  values ((select auth.uid()),'B',
          case when tg_op='INSERT' then 'create_novel' else 'update_novel' end,
          coalesce(new.id::text,old.id::text),
          jsonb_build_object('title',coalesce(new.title,old.title),'source',coalesce(new.source,old.source),'operation',tg_op));
  return coalesce(new,old);
end;
$$;
drop trigger if exists audit_novel_library_change on public.novel_library;
create trigger audit_novel_library_change
after insert or update on public.novel_library
for each row execute function public.audit_novel_library_change();
commit;


-- ===== supabase/migrations/202612290013_novel_admin_archive_visibility.sql =====
-- Phase 2G: B module admins can view archived rows for recovery.
begin;
drop policy if exists "B admins read all novel rows including archived" on public.novel_library;
create policy "B admins read all novel rows including archived"
on public.novel_library for select to authenticated
using (public.is_platform_module_admin('B') or public.is_platform_super_admin());
commit;
