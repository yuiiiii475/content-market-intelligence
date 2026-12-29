-- Phase 2G: B module admins can view archived rows for recovery.
begin;
drop policy if exists "B admins read all novel rows including archived" on public.novel_library;
create policy "B admins read all novel rows including archived"
on public.novel_library for select to authenticated
using (public.is_platform_module_admin('B') or public.is_platform_super_admin());
commit;
