-- PHASE 3A: create private staging table for the 5,381-row novel CSV.
-- Run only after PHASE 2 created public.novel_library.
-- Import the CSV through Table Editor using Role postgres.
-- This script creates no public access and does not import into the live novel table.

begin;

create table if not exists public.novel_library_import_staging (
 title text, author text, audience text, category text, rating text, words text,
 status text, tags text, intro text, url text, channel text, performance text,
 copyright_end text, adaptation text, source text, source_id text,
 major_tags text, plot_tags text, copyright_status text, possible_duplicate text,
 matched_drama_major text, matched_drama_minor text, match_score text,
 match_level text, match_drama_examples text, adapt_score text, adapt_level text,
 conflict_score text, hook_score text, agency_score text, relationship_score text,
 episodic_score text, score_reason text, rights_review text
);

alter table public.novel_library_import_staging enable row level security;
revoke all on public.novel_library_import_staging from anon, authenticated;

commit;

select
  (select count(*) from information_schema.columns
   where table_schema='public' and table_name='novel_library_import_staging') as staging_columns,
  (select count(*) from public.novel_library_import_staging) as staging_rows;
