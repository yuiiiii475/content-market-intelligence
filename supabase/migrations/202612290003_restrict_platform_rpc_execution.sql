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
