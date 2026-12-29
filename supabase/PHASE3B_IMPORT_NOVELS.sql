-- PHASE 3B: validate and import the 5,381 staged novel records.
-- Preconditions:
-- 1) PHASE 2 created public.novel_library.
-- 2) PHASE 3A created staging and CSV import completed.
-- 3) Staging checks returned 5,381 rows, zero blank titles, source counts 27/40/5314.
-- Run once in Supabase SQL Editor as postgres. The transaction rolls back if validation fails.

begin;

do $$
declare
  v_total integer;
  v_fenwu integer;
  v_luochen integer;
  v_pingzhi integer;
  v_empty integer;
  v_existing integer;
begin
  select count(*) into v_total from public.novel_library_import_staging;
  select count(*) into v_fenwu from public.novel_library_import_staging where source='粉雾书单';
  select count(*) into v_luochen from public.novel_library_import_staging where source='落尘书单';
  select count(*) into v_pingzhi from public.novel_library_import_staging where source='平治文学海外版权书单';
  select count(*) into v_empty from public.novel_library_import_staging where title is null or btrim(title)='';
  select count(*) into v_existing from public.novel_library;

  if v_total <> 5381 then raise exception 'Expected 5381 staging rows, found %', v_total; end if;
  if v_fenwu <> 27 or v_luochen <> 40 or v_pingzhi <> 5314 then
    raise exception 'Source counts mismatch: 粉雾 %, 落尘 %, 平治 %', v_fenwu, v_luochen, v_pingzhi;
  end if;
  if v_empty <> 0 then raise exception 'Found % blank titles', v_empty; end if;
  if v_existing <> 0 then raise exception 'Target novel_library is not empty (% rows). Stop and reconcile before import.', v_existing; end if;
end;
$$;

-- Cast-check array and numeric values before inserting.
do $$
begin
  perform major_tags::text[] from public.novel_library_import_staging;
  perform plot_tags::text[] from public.novel_library_import_staging;
  perform matched_drama_major::text[] from public.novel_library_import_staging;
  perform matched_drama_minor::text[] from public.novel_library_import_staging;
  perform match_drama_examples::text[] from public.novel_library_import_staging;
  perform nullif(match_score,'')::numeric from public.novel_library_import_staging;
  perform nullif(adapt_score,'')::numeric from public.novel_library_import_staging;
  perform nullif(conflict_score,'')::numeric from public.novel_library_import_staging;
  perform nullif(hook_score,'')::numeric from public.novel_library_import_staging;
  perform nullif(agency_score,'')::numeric from public.novel_library_import_staging;
  perform nullif(relationship_score,'')::numeric from public.novel_library_import_staging;
  perform nullif(episodic_score,'')::numeric from public.novel_library_import_staging;
end;
$$;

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
from public.novel_library_import_staging s;

do $$
declare v_count integer;
begin
  select count(*) into v_count from public.novel_library;
  if v_count <> 5381 then raise exception 'Post-import count mismatch: expected 5381, found %', v_count; end if;
end;
$$;

commit;

-- Post-import verification
select count(*) as imported_total from public.novel_library where deleted_at is null;
select source,count(*) as records from public.novel_library where deleted_at is null group by source order by source;
select
 count(*) filter (where title is null or btrim(title)='') as empty_titles,
 count(*) filter (where major_tags is null) as null_major_tags,
 count(*) filter (where plot_tags is null) as null_plot_tags,
 count(*) filter (where match_score is not null) as rows_with_match_score,
 count(*) filter (where adapt_score is not null) as rows_with_adapt_score
from public.novel_library where deleted_at is null;
