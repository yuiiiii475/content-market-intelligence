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
