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
