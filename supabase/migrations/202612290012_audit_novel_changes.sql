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
