-- PHASE 1B: trusted admin RPCs, employee identity claim, B/C grants, account recovery, module admins and audit.
-- Run after PHASE 1, PHASE 2, and novel_library table creation.
-- Does not change existing 399 overseas scripts or Word objects.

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
$$;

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
