-- PHASE 2: create protected B-module novel library table.
-- Safe to run after PHASE1_IDENTITY_ACCESS.sql completed successfully.
-- Creates a new empty table; does not import, update, or delete any existing data.

-- B module: protected novel/IP library
-- Apply only after unified platform foundation migrations 001-004.
-- CSV data import is delivered separately; do not put the CSV into public GitHub Pages.

begin;

create table if not exists public.novel_library (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  author text,
  audience text,
  category text,
  rating text,
  words text,
  status text,
  tags text,
  intro text,
  url text,
  channel text,
  performance text,
  copyright_end text,
  adaptation text,
  source text not null,
  source_id text,
  major_tags text[] not null default '{}',
  plot_tags text[] not null default '{}',
  copyright_status text,
  possible_duplicate boolean not null default false,
  matched_drama_major text[] not null default '{}',
  matched_drama_minor text[] not null default '{}',
  match_score numeric,
  match_level text,
  match_drama_examples text[] not null default '{}',
  adapt_score numeric,
  adapt_level text,
  conflict_score numeric,
  hook_score numeric,
  agency_score numeric,
  relationship_score numeric,
  episodic_score numeric,
  score_reason text,
  rights_review text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  deleted_at timestamptz,
  deleted_by uuid references auth.users(id) on delete set null,
  deletion_note text
);

create index if not exists novel_library_source_idx on public.novel_library(source);
create index if not exists novel_library_rating_idx on public.novel_library(rating);
create index if not exists novel_library_active_idx on public.novel_library(deleted_at) where deleted_at is null;

alter table public.novel_library enable row level security;
revoke all on public.novel_library from anon, authenticated;
grant select on public.novel_library to authenticated;

drop policy if exists "B grant users read active novel library" on public.novel_library;
create policy "B grant users read active novel library"
on public.novel_library for select to authenticated
using (deleted_at is null and (public.has_platform_module_access('B') or public.is_platform_module_admin('B')));

drop policy if exists "Platform super admins read all novel rows" on public.novel_library;
create policy "Platform super admins read all novel rows"
on public.novel_library for select to authenticated
using (public.is_platform_super_admin());

commit;

-- Direct client writes are intentionally disabled. Admin mutations must use
-- audited server-side RPCs/Edge Functions. Import the 5,381-row CSV separately.
