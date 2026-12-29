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
    on conflict (user_id) do update
      set admin_role='module_admin',module_code=excluded.module_code;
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
