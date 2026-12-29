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
