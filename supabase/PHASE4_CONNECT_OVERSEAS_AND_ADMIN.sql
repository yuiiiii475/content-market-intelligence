-- PHASE 4: connect the overseas script library and module administration to unified B/C access.
-- Run only after PHASE 1, PHASE 2, and PHASE 3B novel import have succeeded.
-- This changes RLS policies/functions, not the 399 script records or Word objects.
-- Review carefully before execution; run in one SQL Editor query.

-- ===== supabase/migrations/202612290007_overseas_catalogue_and_analysis_views.sql =====
-- Phase 2A: expose overseas catalogue metadata to C-authorized users.
-- This does NOT grant Word file access. Original DOCX objects remain private and
-- continue to require the existing per-script permission check in Storage.

begin;

alter table public.scripts enable row level security;
alter table public.script_files enable row level security;

drop policy if exists "C grant users read overseas script catalogue" on public.scripts;
create policy "C grant users read overseas script catalogue"
on public.scripts for select to authenticated
using (public.has_platform_module_access('C') or public.is_script_admin());

drop policy if exists "C grant users read overseas file metadata" on public.script_files;
create policy "C grant users read overseas file metadata"
on public.script_files for select to authenticated
using (public.has_platform_module_access('C') or public.is_script_admin());

grant select on public.scripts to authenticated;
grant select on public.script_files to authenticated;

-- Read-only, permission-aware adapters for the cross-module analysis layer.
create or replace view public.platform_novel_analysis
with (security_invoker = true)
as
select id as source_record_id,
       'B'::text as module_code,
       title, author, source, audience, category,
       major_tags as primary_genres,
       plot_tags as selling_point_tags,
       rating, status, copyright_status,
       updated_at
from public.novel_library
where deleted_at is null;

create or replace view public.platform_overseas_analysis
with (security_invoker = true)
as
select id as source_record_id,
       'C'::text as module_code,
       title, english_title, source_platform, script_type,
       language, country_region,
       primary_genres, selling_point_tags,
       status, updated_at
from public.scripts
where status = 'active';

grant select on public.platform_novel_analysis to authenticated;
grant select on public.platform_overseas_analysis to authenticated;

commit;

-- Security note:
-- The views use security_invoker so underlying RLS policies remain effective.
-- A C grant permits catalogue metadata. Reading a Word original still requires
-- the existing per-script can_read_script permission and private Storage policy.


-- ===== supabase/migrations/202612290008_connect_c_grants_to_script_storage_access.sql =====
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


-- ===== supabase/migrations/202612290009_module_admins_and_novel_recovery.sql =====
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


-- ===== supabase/migrations/202612290010_module_admin_assignment_and_audit_read.sql =====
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
    on conflict (user_id,admin_role,module_code) do nothing;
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


-- ===== supabase/migrations/202612290011_unify_overseas_module_admin.sql =====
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


-- ===== supabase/migrations/202612290012_audit_novel_changes.sql =====
-- Phase 2F: audit novel metadata writes.
begin;
create or replace function public.audit_novel_library_change()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.platform_audit_log(actor_user_id,module_code,action,target_record_id,details)
  values ((select auth.uid()),'B',
          case when tg_op='INSERT' then 'create_novel' else 'update_novel' end,
          coalesce(new.id::text,old.id::text),
          jsonb_build_object('title',coalesce(new.title,old.title),'source',coalesce(new.source,old.source),'operation',tg_op));
  return coalesce(new,old);
end;
$$;
drop trigger if exists audit_novel_library_change on public.novel_library;
create trigger audit_novel_library_change
after insert or update on public.novel_library
for each row execute function public.audit_novel_library_change();
commit;


-- ===== supabase/migrations/202612290013_novel_admin_archive_visibility.sql =====
-- Phase 2G: B module admins can view archived rows for recovery.
begin;
drop policy if exists "B admins read all novel rows including archived" on public.novel_library;
create policy "B admins read all novel rows including archived"
on public.novel_library for select to authenticated
using (public.is_platform_module_admin('B') or public.is_platform_super_admin());
commit;
