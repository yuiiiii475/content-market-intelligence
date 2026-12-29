# Deployment and acceptance checklist

This is a staged deployment guide for the unified content market intelligence platform. Production is not switched by these files alone.

## Current production safeguards

- The existing domestic dashboard remains public and unchanged.
- The existing overseas library and its 399 script records / 399 Word objects remain unchanged.
- The novel library CSV is a separate import artifact. Do not publish it under GitHub Pages or any public static directory.
- Apply database migrations only to the intended Supabase project after reviewing the SQL.

## Safe database deployment order

1. Back up the Supabase database and record the current overseas Storage object count.
2. Apply migrations 001-004 (identity, B/C grants, RPCs, recoverable user suspension).
3. Apply migration 005 (protected novel library table).
4. Apply migration 006 once to create the staging table.
5. Import the supplied 5,381-row CSV into public.novel_library_import_staging using Supabase Table Editor. Confirm the CSV header maps to the 34 staging columns.
6. Run the INSERT and validation statements in migration 006. Confirm staging_rows equals 5,381, imported_rows equals the expected source count, and the per-source counts reconcile to the source CSV.
7. Apply migrations 007-011 (analysis views, C catalogue/storage access, module admins, audit reader, unified C admin check).
8. Run the security and regression tests below before giving any B/C access to employees.

Do not run the full concatenated INSTALL_PLATFORM_FOUNDATION.sql as a single blind paste before the staging CSV import. It is a reference bundle of ordered migrations; migration 006 needs the CSV import between table creation and its INSERT/validation block.

## First-time platform owner checks

- Confirm the pre-seeded super-admin auth UUID is still the intended owner account in Supabase Auth.
- Confirm platform owner email is pre-registered in public.platform_users with the same lowercase email.
- Confirm Supabase Auth email OTP delivery, rate limits, and allowed redirect URLs for:
  - https://yuiiiii475.github.io/content-market-intelligence/platform-admin.html
  - https://yuiiiii475.github.io/content-market-intelligence/novel-library.html
  - https://yuiiiii475.github.io/content-market-intelligence/cross-module-intelligence.html
  - https://yuiiiii475.github.io/content-market-intelligence/overseas-library-preview.html

## Acceptance matrix

| Scenario | Expected result |
|---|---|
| Anonymous visitor | Domestic dashboard and A-only analysis work |
| Registered user without B/C | Public A only; no novel or overseas metadata |
| B grant active | Novel catalogue readable; no overseas metadata |
| C grant active | Overseas catalogue readable; no novel metadata |
| B+C grants active | Both catalogues readable; full cross-module comparison |
| B expired/revoked | Novel access denied on the next server-side request |
| C expired/revoked | Overseas catalogue and private Word access denied |
| Individual script permission without C | Only explicitly permitted script may be read |
| Non-admin B user | Cannot write, archive, restore, or manage novel rows |
| Super admin | Can register users, grant/revoke B/C, suspend/restore users, read audit log |
| Module admin B/C | Can manage only their assigned module |
| Soft-deleted novel | Hidden from ordinary B users; recoverable by authorized module admin |
| Direct REST/Storage requests | Same authorization as UI; no frontend-only security |

## Data integrity checks

- Novel source counts and total count match the imported CSV.
- No blank titles.
- Preserve source, rating, rights fields, major tags, plot tags, match fields and adaptation assessment fields.
- Do not deduplicate rows unless source ID/title/author comparison confirms they are true duplicates.
- Overseas scripts remain 399 and linked current files remain 399.
- Existing private Storage object paths and policies remain intact.
- Domestic public dashboard and its public data file remain available.

## Known remaining work before production

- Execute staged database migration and CSV import in Supabase.
- Verify actual owner/admin identity and email OTP flow.
- Verify B/C RLS and Storage policies with real test accounts.
- Add server-side audit events for novel/overseas content reads and signed URL issuance.
- Move B/C module management writes behind audited RPCs/Edge Functions; do not rely on browser-side GRANT alone.
- Complete regression tests for domestic dashboard, novel module, overseas module and unified navigation.
- Review and merge the feature branch only after acceptance checks pass.
