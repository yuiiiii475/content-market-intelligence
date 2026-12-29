# Unified Content Market Intelligence Platform

## Confirmed product decisions (2026-12-28)

- Three business modules remain independently operated: Domestic Rankings (A), Novel Booklists (B), and Overseas Script Library (C).
- Domestic Rankings (A) is fully public. It does not require login, an A invitation code, or an A grant. Existing public access and the domestic data publication workflow remain available.
- Novel Booklists (B) and Overseas Script Library (C) require authenticated access and explicit, active authorization.
- A fourth, independent Cross-Module Intelligence Center is added. It is also callable from within each business module.
- There is one identity/session and one central administration console. The console manages B/C grants and module-specific administrators. Domestic A remains public and is not part of the access-control gate.
- Module-specific data stores and update processes remain independent. The integration layer maps common fields and exposes read-only analysis datasets; it does not merge or overwrite source records.
- Data removal uses soft delete/archive by default, with recoverability. Permanent deletion is a separate, restricted administrative operation with safeguards and audit trail.

## Target navigation

1. Domestic Rankings (public)
2. Novel Booklists (B authorization)
3. Overseas Script Library (C authorization)
4. Cross-Module Intelligence (available data is determined by active B/C grants, while public A data is always available)

The first three modules retain their own search, filters, detail pages, operational workflows and data owners. Cross-Module Intelligence is a separate destination and an embedded action/entry point within each module.

## Shared data contract

The integration layer should expose normalized, read-only records with: module_code (A/B/C), source_record_id (original source identifier), title, language, country_region, primary_genres[], selling_point_tags[], source_platform, script_type (where applicable), observed_at / updated_at, and source_url (only when valid). Original source values remain intact. Normalized values are additional mapped fields, not replacements. Do not infer missing countries, languages, popularity or rights data.

## Cross-analysis access matrix

- Public visitor (no B/C grant): A-only analysis using public domestic data.
- B only: A+B analysis, because A is public and B is authorized.
- C only: A+C analysis, because A is public and C is authorized.
- B+C: A+B+C analysis, including B-vs-C comparisons.
- There is no A invitation code or A grant. Never treat A as a protected module.
- A user's B/C entitlements are recalculated from active, unexpired grants on every server-side request. Revocation and expiry take effect without relying on frontend state.
- B/C source data and private Word objects must never be exposed merely because A is public.
- The frontend is not the security boundary. All B/C source reads, management operations and signed file access must be protected by backend authorization/RLS.

## Important implementation constraints

- The existing domestic dashboard and domestic rankings JSON are intentionally public, consistent with the owner's decision. Do not add an A login gate or migrate public A data solely to restrict it.
- The novel/IP section is currently embedded in the domestic dashboard. It must be separated into its own B module and protected before the platform claims B-level isolation. Take a complete backup and verify data parity before removing the embedded copy.
- The current domestic dashboard is a large static HTML file. Preserve it during migration; use a separate integration branch and regression tests.
- The overseas library contains 399 script records and 399 linked private Word originals. Do not alter these records or objects during platform integration.

## Rollout sequence

1. Preserve the current public domestic dashboard and overseas library. Keep the pre-integration backup branch.
2. Design the central admin console and B/C grant model (identity, invite-code redemption, expiry, revocation, module-admin roles, audit log). Do not add A as a grant.
3. Migrate novel/IP data and workflows into the separate protected B module, checking record counts, fields, ratings, rights metadata and existing analysis behaviour.
4. Keep A public and connect its public data through a read-only normalized adapter.
5. Connect C through a protected read-only adapter; preserve private Storage and per-script access checks for Word originals.
6. Build the unified shell with four navigation destinations and independent module routes.
7. Build Cross-Module Intelligence using only A public data plus B/C data for which the current user has active grants. Public visitors get A-only analysis; B users get A+B; C users get A+C; B+C users get all three.
8. Test public A access; B-only, C-only and B+C users; expiry, revocation, direct API access, signed Word links, soft-delete recovery and audit events.
9. Merge to production only after data parity, permission and regression tests pass.

## Public domestic-only analysis clarification (confirmed 2026-12-28)

- Any analysis that uses only public domestic ranking data (A) is fully public and requires no login or permission, including market overview, ranking movement, platform comparison, genre trends, popularity statistics, and other domestic-only charts/reports.
- Authentication is required only when a requested page, query, comparison, or report accesses protected novel/IP data (B) or overseas script data (C), including derived facts that reveal those protected records.
- Therefore the Cross-Module Intelligence Center has a public A-only mode. When a user is not logged in, it must still provide all domestic-only analysis rather than hide the entire analysis centre.
- A logged-in user with B may additionally access A+B analysis; with C, A+C; with both B and C, A+B+C.
- If a user lacks B or C, controls and results that depend on those sources must be unavailable and must not leak counts, titles, tags, snippets, embeddings, or inferred information from those protected sources.
- Domestic-only analysis must not be gated behind an A permission or an A invitation code. There is no A code.

## Confirmed login and onboarding flow (2026-12-29; initial version, revisable)

- Use company-email one-time verification code as the initial sign-in method for B/C protected areas.
- Domestic A remains fully public and can be used without signing in.
- The platform owner or central administrator pre-registers approved employee email addresses and assigns B and/or C grants with start/end dates. Users do not self-assign protected permissions.
- On first access to B/C, the employee enters their company email and verifies the one-time code. The authenticated identity is associated with the pre-registered user record and active grants.
- After successful verification, keep a secure session so routine visits do not require a new code each time. Re-authenticate on a new device, explicit sign-out, expired session, or configured sensitive actions.
- B/C expiry or revocation removes the corresponding access server-side even if the user still has an active login session.
- The login flow is an initial product decision and may be revised after real team usage and feedback; implement it behind replaceable authentication/authorization interfaces to avoid coupling module business logic to one provider.
- Before production, verify company mail delivery, code expiry, resend throttling, rate limits, session lifetime, logout, account recovery, and audit logging. Do not promise a fixed login duration until configured and tested.

## Central admin console

- One central console, visible only to the platform owner/super-admin.
- Manage users, identity, B/C invitation codes, B/C grants, expiry, revocation, module administrators and audit logs.
- Module administrators may manage only their own module, subject to explicit role assignment.
- Domestic A is public and does not require permission administration.

## Non-goals / safeguards

- Do not put B/C invitation codes, Supabase secret/service-role keys, or admin credentials in frontend code.
- Do not expose Word objects or long-lived signed URLs.
- Do not make B/C content public by placing it in GitHub Pages static assets.
- Do not change the existing 399 script records or original files as part of platform integration.
- Default to soft delete/archive; log changes and provide restore. Permanent deletion requires explicit confirmation and audit.
