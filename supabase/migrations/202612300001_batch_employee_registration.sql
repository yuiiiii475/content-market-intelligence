-- Batch employee registration for the unified platform admin console.
-- Run after PHASE1_IDENTITY_ACCESS.sql. Only super admins can execute it.
begin;

create or replace function public.admin_register_platform_users_batch(p_users jsonb)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_item jsonb;
  v_email text;
  v_name text;
  v_code text;
  v_id uuid;
  v_ok integer := 0;
  v_failed integer := 0;
  v_results jsonb := '[]'::jsonb;
begin
  if not public.is_platform_super_admin() then
    raise exception 'Super administrator permission required';
  end if;
  if jsonb_typeof(p_users) <> 'array' then
    raise exception 'Input must be a JSON array';
  end if;
  if jsonb_array_length(p_users) > 500 then
    raise exception 'A batch may contain at most 500 employees';
  end if;

  for v_item in select value from jsonb_array_elements(p_users)
  loop
    v_email := lower(btrim(coalesce(v_item->>'email','')));
    v_name := nullif(btrim(coalesce(v_item->>'display_name','')),'');
    v_code := nullif(btrim(coalesce(v_item->>'employee_code','')),'');
    if v_email = '' or position('@' in v_email) < 2 or position('.' in split_part(v_email,'@',2)) < 2 then
      v_failed := v_failed + 1;
      v_results := v_results || jsonb_build_array(jsonb_build_object('email',v_email,'success',false,'message','邮箱格式无效'));
      continue;
    end if;

    insert into public.platform_users(email,display_name,employee_code,is_active)
    values(v_email,v_name,v_code,true)
    on conflict(email) do update
      set display_name=coalesce(excluded.display_name,public.platform_users.display_name),
          employee_code=coalesce(excluded.employee_code,public.platform_users.employee_code),
          is_active=true,updated_at=now()
    returning id into v_id;

    insert into public.platform_audit_log(actor_user_id,target_platform_user_id,action,details)
    values((select auth.uid()),v_id,'register_user_batch',
      jsonb_build_object('email',v_email,'employee_code',v_code));
    v_ok := v_ok + 1;
    v_results := v_results || jsonb_build_array(jsonb_build_object('email',v_email,'success',true,'platform_user_id',v_id));
  end loop;

  return jsonb_build_object('success_count',v_ok,'failed_count',v_failed,'results',v_results);
end;
$$;

revoke all on function public.admin_register_platform_users_batch(jsonb) from public, anon;
grant execute on function public.admin_register_platform_users_batch(jsonb) to authenticated;

commit;
