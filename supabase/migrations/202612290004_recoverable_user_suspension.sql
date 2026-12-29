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
