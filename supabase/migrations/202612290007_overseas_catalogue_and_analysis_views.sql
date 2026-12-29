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
