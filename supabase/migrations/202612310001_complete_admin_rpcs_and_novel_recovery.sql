-- Phase 2A: complete admin RPCs referenced by the deployed admin pages.
-- Additive only. Apply after the platform identity/grant foundation (Phase 1).
begin;

-- The novel admin UI already expects recoverable soft-delete fields.
alter table if exists public.novel_library
  add column if not exists deleted_at timestamptz,
  add column if not exists deleted_by uuid references auth.users(id) on delete set null,
  add column if not exists deletion_note text;

-- Set or remove a B/C module administrator using the platform user ID shown in the admin UI.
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
declare
  v_auth_user_id uuid;
begin
  if not public.is_platform_super_admin() then
    raise exception 'Super administrator permission required';
  end if;
  if p_module_code not in ('B','C') then
    raise exception 'Module must be B or C';
  end if;

  select auth_user_id into v_auth_user_id
    from public.platform_users
   where id = p_user_id and is_active = true;

  if v_auth_user_id is null then
    raise exception 'Employee has not completed first login; module administrator must have a bound account';
  end if;

  if p_enabled then
    insert into public.platform_admins(user_id,admin_role,module_code)
    values (v_auth_user_id,'module_admin',p_module_code)
    on conflict (user_id,admin_role,module_code) do nothing;
  else
    delete from public.platform_admins
     where user_id = v_auth_user_id
       and admin_role = 'module_admin'
       and module_code = p_module_code;
  end if;

  insert into public.platform_audit_log(actor_user_id,target_platform_user_id,module_code,action,details)
  values ((select auth.uid()),p_user_id,p_module_code,
          case when p_enabled then 'set_module_admin' else 'remove_module_admin' end,
          jsonb_build_object('enabled',p_enabled));
  return true;
end;
$$;

-- Soft-delete and restore novel records; no source row is physically deleted.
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
  v_title text;
begin
  if not public.is_platform_module_admin('B') then
    raise exception 'B module administrator permission required';
  end if;

  update public.novel_library
     set deleted_at = coalesce(deleted_at,now()),
         deleted_by = (select auth.uid()),
         deletion_note = nullif(btrim(p_note),'')
   where id = p_novel_id
     and deleted_at is null
  returning title into v_title;

  if not found then
    return false;
  end if;

  insert into public.platform_audit_log(actor_user_id,module_code,action,target_record_id,details)
  values ((select auth.uid()),'B','soft_delete_novel',p_novel_id::text,
          jsonb_build_object('title',v_title,'note',p_note));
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
  v_title text;
begin
  if not public.is_platform_module_admin('B') then
    raise exception 'B module administrator permission required';
  end if;

  update public.novel_library
     set deleted_at = null,
         deleted_by = null,
         deletion_note = null
   where id = p_novel_id
     and deleted_at is not null
  returning title into v_title;

  if not found then
    return false;
  end if;

  insert into public.platform_audit_log(actor_user_id,module_code,action,target_record_id,details)
  values ((select auth.uid()),'B','restore_novel',p_novel_id::text,
          jsonb_build_object('title',v_title));
  return true;
end;
$$;

-- Audit reader used by the platform super-admin console.
create or replace function public.admin_read_platform_audit(p_limit integer default 200)
returns table (
  occurred_at timestamptz,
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
  select l.created_at,l.module_code,l.action,l.target_record_id,l.details
    from public.platform_audit_log l
   order by l.created_at desc
   limit greatest(1,least(coalesce(p_limit,200),1000));
end;
$$;

revoke all on function public.admin_set_module_admin(uuid,text,boolean) from public, anon;
revoke all on function public.admin_soft_delete_novel(uuid,text) from public, anon;
revoke all on function public.admin_restore_novel(uuid) from public, anon;
revoke all on function public.admin_read_platform_audit(integer) from public, anon;

grant execute on function public.admin_set_module_admin(uuid,text,boolean) to authenticated;
grant execute on function public.admin_soft_delete_novel(uuid,text) to authenticated;
grant execute on function public.admin_restore_novel(uuid) to authenticated;
grant execute on function public.admin_read_platform_audit(integer) to authenticated;

commit;
