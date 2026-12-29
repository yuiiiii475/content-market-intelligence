-- Phase 2C: module-scoped administration and recoverable novel soft deletion.

begin;

create or replace function public.is_platform_module_admin(target_module text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select public.is_platform_super_admin()
    or exists (
      select 1 from public.platform_admins a
      where a.user_id = (select auth.uid())
        and a.admin_role = 'module_admin'
        and a.module_code = target_module
    );
$$;

revoke all on function public.is_platform_module_admin(text) from public, anon;
grant execute on function public.is_platform_module_admin(text) to authenticated;

-- B module administrators can maintain novel records; ordinary B users remain read-only.
grant insert, update on public.novel_library to authenticated;

drop policy if exists "B admins insert novel library" on public.novel_library;
create policy "B admins insert novel library"
on public.novel_library for insert to authenticated
with check (public.is_platform_module_admin('B'));

drop policy if exists "B admins update novel library" on public.novel_library;
create policy "B admins update novel library"
on public.novel_library for update to authenticated
using (public.is_platform_module_admin('B'))
with check (public.is_platform_module_admin('B'));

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
  v_row public.novel_library%rowtype;
begin
  if not public.is_platform_module_admin('B') then
    raise exception 'B module administrator permission required';
  end if;

  update public.novel_library
     set deleted_at = now(),
         deleted_by = (select auth.uid()),
         deletion_note = nullif(btrim(p_note),''),
         updated_at = now()
   where id = p_novel_id and deleted_at is null
  returning * into v_row;

  if not found then return false; end if;

  insert into public.platform_audit_log(
    actor_user_id,module_code,action,target_record_id,details
  ) values (
    (select auth.uid()),'B','soft_delete_novel',p_novel_id::text,
    jsonb_build_object('title',v_row.title,'source',v_row.source,'note',p_note)
  );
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
  v_row public.novel_library%rowtype;
begin
  if not public.is_platform_module_admin('B') then
    raise exception 'B module administrator permission required';
  end if;
  update public.novel_library
     set deleted_at = null, deleted_by = null, deletion_note = null, updated_at = now()
   where id = p_novel_id and deleted_at is not null
  returning * into v_row;
  if not found then return false; end if;
  insert into public.platform_audit_log(actor_user_id,module_code,action,target_record_id,details)
  values ((select auth.uid()),'B','restore_novel',p_novel_id::text,
          jsonb_build_object('title',v_row.title,'source',v_row.source));
  return true;
end;
$$;

revoke all on function public.admin_soft_delete_novel(uuid,text) from public, anon;
revoke all on function public.admin_restore_novel(uuid) from public, anon;
grant execute on function public.admin_soft_delete_novel(uuid,text) to authenticated;
grant execute on function public.admin_restore_novel(uuid) to authenticated;

commit;
