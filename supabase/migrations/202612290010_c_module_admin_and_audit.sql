-- Phase 2D: module-scoped C administration and audited metadata changes.
-- Adds module-admin access without granting access to unrelated modules.

begin;

-- C module admins may maintain catalogue metadata and file-version rows.
grant insert, update on public.scripts to authenticated;
grant insert, update on public.script_files to authenticated;

drop policy if exists "C admins insert overseas scripts" on public.scripts;
create policy "C admins insert overseas scripts"
on public.scripts for insert to authenticated
with check (public.is_platform_module_admin('C') or public.is_platform_super_admin());

drop policy if exists "C admins update overseas scripts" on public.scripts;
create policy "C admins update overseas scripts"
on public.scripts for update to authenticated
using (public.is_platform_module_admin('C') or public.is_platform_super_admin())
with check (public.is_platform_module_admin('C') or public.is_platform_super_admin());

drop policy if exists "C admins insert overseas file metadata" on public.script_files;
create policy "C admins insert overseas file metadata"
on public.script_files for insert to authenticated
with check (public.is_platform_module_admin('C') or public.is_platform_super_admin());

drop policy if exists "C admins update overseas file metadata" on public.script_files;
create policy "C admins update overseas file metadata"
on public.script_files for update to authenticated
using (public.is_platform_module_admin('C') or public.is_platform_super_admin())
with check (public.is_platform_module_admin('C') or public.is_platform_super_admin());

-- Storage policies: existing per-script read policy remains unchanged.
-- C module admins can upload, replace, and delete files only in the dedicated bucket.
drop policy if exists "C admins upload script originals" on storage.objects;
create policy "C admins upload script originals"
on storage.objects for insert to authenticated
with check (
  bucket_id = 'script-originals'
  and (public.is_platform_module_admin('C') or public.is_platform_super_admin())
);

drop policy if exists "C admins update script originals" on storage.objects;
create policy "C admins update script originals"
on storage.objects for update to authenticated
using (
  bucket_id = 'script-originals'
  and (public.is_platform_module_admin('C') or public.is_platform_super_admin())
)
with check (
  bucket_id = 'script-originals'
  and (public.is_platform_module_admin('C') or public.is_platform_super_admin())
);

drop policy if exists "C admins delete script originals" on storage.objects;
create policy "C admins delete script originals"
on storage.objects for delete to authenticated
using (
  bucket_id = 'script-originals'
  and (public.is_platform_module_admin('C') or public.is_platform_super_admin())
);

-- Audit every metadata insert/update, including changes made by module admins.
create or replace function public.audit_overseas_script_change()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.platform_audit_log(
    actor_user_id,module_code,action,target_record_id,details
  ) values (
    (select auth.uid()),
    'C',
    case when tg_op = 'INSERT' then 'create_script' else 'update_script' end,
    coalesce(new.id::text, old.id::text),
    jsonb_build_object(
      'title', coalesce(new.title, old.title),
      'operation', tg_op
    )
  );
  return coalesce(new,old);
end;
$$;

drop trigger if exists audit_overseas_script_change on public.scripts;
create trigger audit_overseas_script_change
after insert or update on public.scripts
for each row execute function public.audit_overseas_script_change();

commit;
