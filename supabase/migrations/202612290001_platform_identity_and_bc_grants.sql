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
