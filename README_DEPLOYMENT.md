# Unified platform deployment and acceptance checklist

## Production safety
- Domestic rankings (A) remain fully public.
- Novel booklists (B) and overseas scripts (C) are protected modules.
- Overseas script catalogue and Word originals remain private; existing 399 scripts and 399 linked originals must remain unchanged.
- Never put B/C CSVs, source records, invitation codes, or secrets in public GitHub Pages assets.
- Deploy only after backup and successful staging tests.

## Supabase deployment order
1. Back up the target Supabase project and record current scripts, script_files and Storage object counts.
2. Apply migration 001 (platform users, grants, admins, helper functions).
3. Apply migrations 002-004 (identity claim, admin RPCs, RPC grants, recoverable account suspension).
4. Apply migration 005 (protected novel table).
5. Apply migration 006 once to create the staging table.
6. Import novel_library_import_5381_supabase.csv into public.novel_library_import_staging, mapping all 34 columns by header.
7. Run the INSERT and validation queries from migration 006. Expected source counts: 粉雾书单 27; 落尘书单 40; 平治文学海外版权书单 5,314; total 5,381; no blank titles.
8. Apply migrations 007-013 (analysis views, C catalogue and Word authorization, module admin roles, audit readers, legacy C admin bridge, novel audit, archived-row recovery visibility).
9. Configure Supabase email OTP template to include {{ .Token }}, allowed redirect URLs, rate limits and resend throttling.

Do not run the concatenated SQL bundle blindly: migration 006 requires the CSV import pause between staging table creation and INSERT/validation.

## Current platform modules
- A: public domestic dashboard and public domestic-only analysis.
- B: independent novel catalogue page, requires active B grant.
- C: overseas script catalogue and Word reader, requires active C grant. Original DOCX access is private and uses signed links.
- D: cross-module intelligence. Anonymous users get A-only; B users get A+B; C users get A+C; B+C users get A+B+C.

## Acceptance tests
- Anonymous access to domestic dashboard and A-only analytics.
- Registered but ungranted user cannot read B or C tables/views.
- B-only can read novel catalogue, not overseas catalogue.
- C-only can read overseas catalogue and permitted Word originals, not novel catalogue.
- B+C can read both catalogues and cross-analysis.
- Expired/revoked B/C grants are denied on direct REST/RPC/Storage requests.
- B/C module admins can administer only their module.
- Super admin can register users, grant/revoke B/C, suspend/restore users, assign module admins and read audit.
- Soft-deleted novel rows are hidden to normal readers and restorable by authorized B admin.
- Existing 399 script rows, 399 current file links and private Storage policies remain unchanged.
- CSV staging count 5,381; imported source counts match; no blank titles; source IDs/title/author uniqueness verified.
- Regression-test domestic dashboard, novel page, overseas preview, overseas admin, unified portal and cross-module intelligence.

## Current limitations before production
- Supabase migrations and CSV import have not been executed in the live project from this workflow.
- Real email OTP delivery and redirect flow have not been tested.
- Live B/C RLS and Storage tests have not been run.
- Existing domestic dashboard still contains its historical embedded novel/IP module; keep it until independent B data parity and feature parity are verified.
- Novel editing currently uses direct client updates under RLS; add audited server-side write RPCs before delegating B module admin access broadly.
- C catalogue read is grant-based; confirm per-script grants and private Word signed URLs using separate test accounts.
- Merge the draft PR and switch production Pages only after all acceptance checks pass.
