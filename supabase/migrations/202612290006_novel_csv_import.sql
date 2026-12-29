-- Safe CSV staging/import for the B novel library.
-- Run after migrations 001-004 and 005.
-- Import novel_library_import_5381.csv into public.novel_library_import_staging via Table Editor.
-- All staging columns are text to avoid CSV type-inference failures.
-- Then run the INSERT block below. It is repeat-safe for exact source/title/source_id rows.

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

-- Once the CSV is imported into staging, run this block.
insert into public.novel_library (
 title,author,audience,category,rating,words,status,tags,intro,url,channel,
 performance,copyright_end,adaptation,source,source_id,major_tags,plot_tags,
 copyright_status,possible_duplicate,matched_drama_major,matched_drama_minor,
 match_score,match_level,match_drama_examples,adapt_score,adapt_level,
 conflict_score,hook_score,agency_score,relationship_score,episodic_score,
 score_reason,rights_review
)
select
 s.title,nullif(s.author,''),nullif(s.audience,''),nullif(s.category,''),
 nullif(s.rating,''),nullif(s.words,''),nullif(s.status,''),nullif(s.tags,''),
 nullif(s.intro,''),nullif(s.url,''),nullif(s.channel,''),nullif(s.performance,''),
 nullif(s.copyright_end,''),nullif(s.adaptation,''),s.source,nullif(s.source_id,''),
 coalesce(nullif(s.major_tags,'')::text[],'{}'::text[]),
 coalesce(nullif(s.plot_tags,'')::text[],'{}'::text[]),
 nullif(s.copyright_status,''),coalesce(nullif(s.possible_duplicate,'')::boolean,false),
 coalesce(nullif(s.matched_drama_major,'')::text[],'{}'::text[]),
 coalesce(nullif(s.matched_drama_minor,'')::text[],'{}'::text[]),
 nullif(s.match_score,'')::numeric,nullif(s.match_level,''),
 coalesce(nullif(s.match_drama_examples,'')::text[],'{}'::text[]),
 nullif(s.adapt_score,'')::numeric,nullif(s.adapt_level,''),
 nullif(s.conflict_score,'')::numeric,nullif(s.hook_score,'')::numeric,
 nullif(s.agency_score,'')::numeric,nullif(s.relationship_score,'')::numeric,
 nullif(s.episodic_score,'')::numeric,nullif(s.score_reason,''),
 nullif(s.rights_review,'')
from public.novel_library_import_staging s
where not exists (
 select 1 from public.novel_library n
 where n.source = s.source
   and coalesce(n.source_id,'') = coalesce(s.source_id,'')
   and n.title = s.title
   and coalesce(n.author,'') = coalesce(s.author,'')
);

commit;

-- Validation queries
select count(*) as staging_rows from public.novel_library_import_staging;
select count(*) as imported_rows from public.novel_library where deleted_at is null;
select source,count(*) as rows from public.novel_library where deleted_at is null group by source order by source;
select count(*) as rows_missing_title from public.novel_library where deleted_at is null and coalesce(title,'')='';
