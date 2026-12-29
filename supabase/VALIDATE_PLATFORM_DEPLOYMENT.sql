-- Read-only preflight and post-import validation for the unified platform.
-- Safe to run in Supabase SQL Editor after the relevant migrations.
-- This script does not modify data.

-- 1. Core table presence
select table_name
from information_schema.tables
where table_schema='public'
  and table_name in (
    'platform_users','platform_module_grants','platform_admins','platform_audit_log',
    'novel_library','novel_library_import_staging','scripts','script_files','script_permissions'
  )
order by table_name;

-- 2. Existing overseas data integrity (must remain 399 / 399 / 0)
select
  (select count(*) from public.scripts) as total_scripts,
  (select count(*) from public.script_files) as total_file_versions,
  (select count(*) from public.script_files where is_current=true) as current_files,
  (select count(*) from public.scripts s
    where not exists (
      select 1 from public.script_files f
      where f.script_id=s.id and f.is_current=true
    )) as scripts_without_current_file;

-- 3. Current novel import counts by source
select source,count(*) as rows,
       count(*) filter (where coalesce(title,'')='') as blank_titles
from public.novel_library
where deleted_at is null
group by source
order by source;

-- 4. Staging table counts (after CSV import)
select count(*) as staging_rows,
       count(*) filter (where coalesce(title,'')='') as blank_titles
from public.novel_library_import_staging;

-- 5. Novel records total and duplicate source/title/author tuples
select count(*) as novel_rows,
       count(*) filter (where coalesce(title,'')='') as blank_titles
from public.novel_library
where deleted_at is null;

select source,source_id,title,coalesce(author,'') as author,count(*) as duplicate_count
from public.novel_library
where deleted_at is null
group by source,source_id,title,coalesce(author,'')
having count(*)>1;

-- 6. Owner account and super-admin binding
select u.email,u.auth_user_id,u.is_active,
       exists(select 1 from public.platform_admins a
              where a.user_id=u.auth_user_id and a.admin_role='super_admin') as is_super_admin
from public.platform_users u
where u.email='yuiwen0475@gmail.com';

-- 7. Active B/C grants (no secrets)
select u.email,g.module_code,g.starts_at,g.ends_at,g.revoked_at
from public.platform_module_grants g
join public.platform_users u on u.id=g.platform_user_id
where g.revoked_at is null
  and g.starts_at<=now()
  and (g.ends_at is null or g.ends_at>now())
order by u.email,g.module_code;

-- 8. RLS status
select schemaname,tablename,rowsecurity
from pg_tables
where schemaname='public'
  and tablename in ('platform_users','platform_module_grants','platform_admins',
                    'platform_audit_log','novel_library','scripts','script_files')
order by tablename;
