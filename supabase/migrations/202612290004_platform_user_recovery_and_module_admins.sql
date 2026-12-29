-- Phase 1D: recoverable user deactivation and module-admin role assignment.
-- Requires foundation migrations 001-003.

begin;

create or replace function public.admin_set_platform_user_active(p_platform_user_id uuid,p_is_active boolean)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare v_email text;
begin
  if not public.is_platform_super_admin() then
    raise exception 'Super administrator permission required';
  end if;
  update public.platform_users
     set is_active=p_is_active, updated_at=now()
   where id=p_platform_user_id
   returning email into v_email;
  if not found then return false; end if;
  insert into public.platform_audit_log(actor_user_id,target_platform_user_id,action,details)
  values((select auth.uid()),p_platform_user_id,
         case when p_is_active then 'restore_user' else 'soft_deactivate_user' end,
         jsonb_build_object('email',v_email,'is_active',p_is_active));
  return true;
end;
$$;

create or replace function public.admin_set_module_admin(p_auth_user_id uuid,p_module_code text,p_is_admin boolean)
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
    raise exception 'Only B/C module administrators can be assigned';
  end if;
  if p_is_admin then
    insert into public.platform_admins(user_id,admin_role,module_code)
    values(p_auth_user_id,'module_admin',p_module_code)
    on conflict(user_id) do update
      set admin_role='module_admin',module_code=excluded.module_code;
  else
    delete from public.platform_admins
     where user_id=p_auth_user_id
       and admin_role='module_admin'
       and module_code=p_module_code;
  end if;
  insert into public.platform_audit_log(actor_user_id,module_code,action,target_record_id,details)
  values((select auth.uid()),p_module_code,
         case when p_is_admin then 'assign_module_admin' else 'remove_module_admin' end,
         p_auth_user_id::text,jsonb_build_object('auth_user_id',p_auth_user_id));
  return true;
end;
$$;

revoke all on function public.admin_set_platform_user_active(uuid,boolean) from public,anon;
revoke all on function public.admin_set_module_admin(uuid,text,boolean) from public,anon;
grant execute on function public.admin_set_platform_user_active(uuid,boolean) to authenticated;
grant execute on function public.admin_set_module_admin(uuid,text,boolean) to authenticated;

commit;
