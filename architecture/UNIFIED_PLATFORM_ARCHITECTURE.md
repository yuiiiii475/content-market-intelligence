# Unified Content Market Intelligence Platform

## Confirmed product decision (2026-12-28)

- Three business modules remain independently operated: A — Domestic rankings and market intelligence; B — Novel booklists and IP resources; C — Overseas script library.
- A fourth, independent Cross-Module Intelligence Center is added.
- The Cross-Module Intelligence Center is also callable from within each business module.
- Cross-module analysis is derived automatically from the caller's active A/B/C grants. It must never read a module for which the user has no active grant.
- There is one identity/session and one permission centre. A user may hold any combination of A, B and C.
- Module-specific data stores and update processes remain independent. The integration layer maps common fields and exposes read-only analysis datasets; it does not merge or overwrite source records.

## Target navigation

1. Domestic Rankings
2. Novel Booklists
3. Overseas Script Library
4. Cross-Module Intelligence

The first three modules retain their own search, filters, detail pages, operational workflows and data owners. Cross-Module Intelligence is a separate destination and an embedded action/entry point within each module.

## Shared data contract

The integration layer should expose normalized, read-only records with: module_code (A/B/C), source_record_id (original source identifier), title, language, country_region, primary_genres[], selling_point_tags[], source_platform, script_type (where applicable), observed_at / updated_at, and source_url (only when valid). Original source values remain intact. Normalized values are additional mapped fields, not replacements. Do not infer missing countries, languages, popularity or rights data.

## Cross-analysis permission rule

- A user with only A sees A-only analysis.
- A+B can compare domestic ranking records with novel/IP records.
- A+C can compare domestic ranking records with overseas scripts.
- B+C can compare novel/IP records with overseas scripts.
- A+B+C can use all pairwise and three-way comparisons.
- A single module grant never unlocks another module's source records.
- Available comparison dimensions are recalculated from active, unexpired grants on every server-side request.
- The frontend is not the security boundary. All source reads and signed file access must be protected by backend authorization/RLS.

## Important implementation constraint discovered

The current domestic dashboard is a large static HTML page and includes data snapshots in the repository; the domestic rankings JSON is also a public static asset. The novel/IP section is embedded in the domestic dashboard. A visual login gate around these public files would not secure their underlying data. Before claiming A/B/C data isolation, restricted domestic and novel data must be moved behind an authenticated backend/API (or explicitly classified as public). The existing domestic dashboard must remain intact during this migration.

## Rollout sequence

1. Keep the current domestic dashboard and overseas library working. Create a feature branch and a pre-integration backup.
2. Add shared identity/grant/audit schema and server-side permission functions. Do not activate module codes until the owner configures code hashes and expiry policy.
3. Migrate novel/IP data into its own protected source and expose a separate B module.
4. Decide whether domestic ranking data is restricted. If yes, migrate it out of public GitHub static assets before enabling A restrictions.
5. Build the unified shell and independent module routes.
6. Build Cross-Module Intelligence using only authorized normalized read views.
7. Test A, B, C, AB, AC, BC and ABC accounts, expiry, revocation, direct API access, signed Word links, and audit events.
8. Merge to production only after all tests pass.

## Non-goals / safeguards

- Do not put A/B/C codes, Supabase secret/service-role keys, or admin credentials in frontend code.
- Do not expose Word objects or long-lived signed URLs.
- Do not change the existing 399 script records or original files as part of platform integration.
- Do not make the existing public GitHub Pages site look access-controlled while leaving restricted source data publicly downloadable.
