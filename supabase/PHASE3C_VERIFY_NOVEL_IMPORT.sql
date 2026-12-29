-- PHASE 3C: final read-only verification after importing the novel library.
-- This script performs SELECTs only.

select
  count(*) as total_novels,
  count(distinct title) as unique_titles,
  count(distinct source) as source_count,
  count(*) filter (where title is null or btrim(title)='') as empty_titles,
  count(*) filter (where major_tags is null) as null_major_tags,
  count(*) filter (where plot_tags is null) as null_plot_tags,
  count(*) filter (where match_score is not null) as rows_with_match_score,
  count(*) filter (where adapt_score is not null) as rows_with_adapt_score
from public.novel_library
where deleted_at is null;

select source,count(*) as total
from public.novel_library
where deleted_at is null
group by source
order by source;

select
  (select count(*) from public.scripts) as overseas_scripts,
  (select count(*) from public.script_files where is_current = true) as current_word_files,
  (select count(*) from public.script_permissions) as individual_script_permissions,
  (select count(*) from public.script_admins) as legacy_script_admins;
