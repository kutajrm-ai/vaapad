# Complete starting checklist

These 110 original checks are a starting list. They are not all executed by
the local scanner, an exhaustive assessment, or a certification.

For every applicable item record status, redacted evidence, verification,
owner, remediation and remaining risk. Unknown items remain open.

## Security

- **SECURITY-01 — Server-only secrets**: Inspect compiled browser bundles and public env prefixes; server credentials must never ship to clients.
- **SECURITY-02 — Tenant and record authorization**: With synthetic users A and B, verify list/read/create/update/delete/export cannot cross ownership boundaries, including nested routes.
- **SECURITY-03 — Admin and service authorization**: Call protected routes without a session, with a normal account and with an admin; enforce roles on the server and workload identity for services.
- **SECURITY-04 — Secure password storage**: Use a maintained auth provider or established password hashing library with current recommended settings; reject plaintext storage and reversible password encryption.
- **SECURITY-05 — Secure sessions**: Check HttpOnly, Secure and appropriate SameSite cookie flags, session rotation, logout revocation, expiry and CSRF defenses; assess native secure storage separately.
- **SECURITY-06 — Email and password reset lifecycle**: Check email verification, enumeration resistance, single-use expiring reset links and revocation of affected sessions.
- **SECURITY-07 — Authentication throttling and bot controls**: Test distributed IP/account limits on login/reset/signup and expensive routes; verify proxy trust and accessible abuse challenges where justified.
- **SECURITY-08 — Server input validation**: Validate schemas, sizes, enum values and authorization-sensitive fields on all writes; reject unknown privileged fields and mass assignment.
- **SECURITY-09 — Parameterized data access**: Trace untrusted input into SQL and document queries; bind values and allowlist dynamic identifiers.
- **SECURITY-10 — Contextual output encoding**: Escape untrusted output by context and sanitize permitted rich HTML; verify stored and reflected content without executing destructive payloads.
- **SECURITY-11 — CSRF defenses**: Test state changes using a missing/invalid session-bound token or untrusted origin; SameSite alone is insufficient.
- **SECURITY-12 — Upload constraints**: Enforce proxy and server byte limits, content type from bytes, decoding limits, randomized names, authorization and non-executable storage outside the web root.
- **SECURITY-13 — Server-authoritative prices and payments**: Calculate product/discount/tax totals on the server; validate payment state, currency, amount, order ownership and idempotency.
- **SECURITY-14 — Signed webhooks**: Verify raw-body signatures with maintained provider libraries, timestamp tolerance and replay resistance before processing.
- **SECURITY-15 — TLS and HTTPS**: Verify full HTTPS including assets and API, trusted proxy scheme handling, redirects and appropriate HSTS after deployment validation.
- **SECURITY-16 — CORS allowlist**: Test allowed and hostile origins plus credentialed preflights; avoid wildcard or reflected-origin trust.
- **SECURITY-17 — Security headers**: Validate CSP with nonces/hashes where needed, nosniff, frame protection, referrer and permissions policies without breaking integrations.
- **SECURITY-18 — Production error handling**: Ensure debug/reload/test flags are off in deployed configuration and public errors reveal no stack, query or secret.
- **SECURITY-19 — Sensitive logging**: Check logs, traces and analytics for tokens/passwords/PII; redact centrally, restrict access and set retention.
- **SECURITY-20 — Secret and configuration exposure**: Check web roots, source maps, backups, directory indexes and .env handling; ensure server deny rules and no publicly exposed secret files.
- **SECURITY-21 — Repository secret history**: Use a maintained secret scanner on working tree and history with redaction; rotate confirmed compromised credentials before considering history cleanup.
- **SECURITY-22 — Least privilege responses**: Select necessary fields only; ensure endpoints do not return password hashes, internal roles, private tokens or other users' data.
- **SECURITY-23 — Dependency supply chain**: Audit locked dependencies and CI actions, review provenance and licenses, remove unused packages and test supported upgrades.
- **SECURITY-24 — API abuse and resource budgets**: Bound pagination, body sizes, query complexity, retries, recursion, concurrency, tokens and external spend; implement enforceable circuit breakers.
- **SECURITY-25 — SSRF and outbound access**: Validate URL schemes and destinations, redirects and resolved addresses; block metadata/private networks where untrusted remote fetches exist.
- **SECURITY-26 — External API timeouts**: Set connect/read/overall deadlines, cancellation and bounded idempotent retries with backoff.
- **SECURITY-27 — Security event monitoring**: Record redacted auth failures, admin actions, access anomalies and field tampering; group incidents, rate limit alerts and test escalation.
- **SECURITY-28 — Encryption and key lifecycle**: Use established TLS/storage encryption, managed keys and least privilege; verify backup protection and rotation procedures without cryptanalytic work.

## Database

- **DATABASE-01 — Row-level security and storage policies**: Inspect effective roles, RLS, policies and grants; test anonymous, A, B and server roles for every operation including insert/update WITH CHECK and storage objects.
- **DATABASE-02 — Privileged database credentials**: Keep service-role and migration credentials server-side; validate least-privilege app roles and role/column escalation barriers.
- **DATABASE-03 — Query plans and indexes**: Measure representative slow queries with safe plans; fix N+1 behavior and index actual filter/join/order paths with write-cost awareness.
- **DATABASE-04 — Pagination and projection**: Bound result size and cursor complexity; paginate large lists with stable ordering and select only required columns.
- **DATABASE-05 — Connection pooling and placement**: Check pool limits, transaction semantics and connection budget; compare database and application regions using measured latency.
- **DATABASE-06 — Data integrity**: Review keys, constraints, uniqueness, transactions, concurrency, retention and deletion behavior with synthetic data.
- **DATABASE-07 — Migration safety**: Prepare expand/contract migrations, backup and rollback; test against staging without locking or dropping production data.
- **DATABASE-08 — Backup and restore**: Verify encrypted backups, isolation, retention, point-in-time recovery where needed and an observed restore drill.
- **DATABASE-09 — Audit access and schema drift**: Track privileged schema and sensitive record access without storing record contents; compare intended permissions to deployed state.

## Ux

- **UX-01 — Semantic layout and hierarchy**: Use landmarks, logical headings and meaningful reading order; reduce competing alignment lines and emphasize the primary user goal.
- **UX-02 — Keyboard and focus**: Complete all flows using keyboard only; preserve visible focus, skip links, logical tab order and correct dialog focus restoration.
- **UX-03 — Text and non-text contrast**: Measure WCAG 2.2 AA text contrast 4.5:1 or 3:1 for large text and applicable UI contrast 3:1 across every state.
- **UX-04 — Accessible names and alternatives**: Give controls accurate names, meaningful images useful alt text and decorative images empty alt; verify in the accessibility tree.
- **UX-05 — Accessible forms and recovery**: Use associated labels, instructions, autocomplete, inline errors and announcements; retain safe input and allow password managers/paste.
- **UX-06 — Responsive layout and zoom**: Check 320 CSS-pixel reflow, zoom, orientation, long/localized text, dynamic viewport and safe-area behavior without accidental horizontal scrolling.
- **UX-07 — Loading empty and error states**: Provide stable skeletons with aria-busy, useful empty/error states, retries and announcements; reserve media space to prevent layout shifts.
- **UX-08 — Motion and sensory cues**: Honor reduced motion; measure animation on target devices, avoid flashes, communicate urgency in words and never rely on color alone.
- **UX-09 — Touch and pointer usability**: Meet applicable WCAG target size requirements including exceptions; use generous platform-appropriate touch targets and test adjacent actions.
- **UX-10 — Consistent components and tokens**: Use the app's spacing/type/color system, coherent states and responsive buttons; do not hide overflow or truncate critical actions just to stop wrapping.
- **UX-11 — Assistive technology testing**: Manually test screen reader flows, dialogs, live regions, authentication, zoom and high contrast; automated scans cannot establish full conformance.
- **UX-12 — Interaction design**: Use familiar patterns, proximity, progressive disclosure and recognition over recall; test task completion rather than treating usability laws as guarantees.
- **UX-13 — Honest content and claims**: Remove fabricated testimonials, fake urgency and unsupported performance/legal/security claims; retain evidence for published assertions.
- **UX-14 — Media and typography**: Use licensed, readable fonts with appropriate fallbacks, few weights, tabular/slashed numerals where useful and readable small text.
- **UX-15 — Clear actions and feedback**: Give each page a clear primary goal, meaningful link text and success feedback; optimistic updates need rollback and error handling.

## Performance

- **PERFORMANCE-01 — Baseline and real user measurement**: Capture lab and field LCP, INP and CLS with device/network/environment; target p75 LCP <=2.5s, INP <=200ms, CLS <=0.1 where applicable.
- **PERFORMANCE-02 — Modern appropriately sized images**: Prefer AVIF/WebP with compatible fallback where suitable, responsive sizes and dimensions; preserve vectors/transparency and assess quality.
- **PERFORMANCE-03 — Image loading priority**: Lazy load below-fold media; prioritize the actual LCP image and do not lazy load it.
- **PERFORMANCE-04 — Compression and browser caching**: Verify Brotli/gzip and immutable fingerprinted assets; never publicly cache personalized or authenticated responses.
- **PERFORMANCE-05 — CDN and bandwidth limits**: Use appropriate edge caching, hotlink/abuse controls, request/egress budgets and enforceable spend limits supported by the host.
- **PERFORMANCE-06 — Rendering and JavaScript budgets**: Use SSR/SSG where appropriate, per-page splitting and defer third-party scripts; measure bundle size and hydration costs.
- **PERFORMANCE-07 — Background jobs**: Move measured slow work into durable queues with idempotency, retry limits, dead letters and status; do not use fire-and-forget promises.
- **PERFORMANCE-08 — Data cache safety**: Cache measured hot reads with bounded TTL/invalidation and tenant-scoped keys; assess whether Redis is warranted and prevent stale permission leaks.
- **PERFORMANCE-09 — Concurrency and streaming**: Parallelize independent bounded requests; stream AI responses when supported with disconnect cancellation, backpressure and output limits.
- **PERFORMANCE-10 — List and render performance**: Paginate or virtualize long lists accessibly; profile and remove costly rerenders instead of speculative memoization.
- **PERFORMANCE-11 — Fonts and connections**: Self-host fonts only when licensed and beneficial; subset weights, choose font-display and test layout stability.
- **PERFORMANCE-12 — Slow device and load testing**: Test realistic slow phones/networks and bounded staging load; record budgets, saturation and degradation without attacking production.

## Infrastructure

- **INFRASTRUCTURE-01 — Production configuration**: Validate required environment variables without logging values; disable debug/test identities and unsafe defaults using deployment-specific checks.
- **INFRASTRUCTURE-02 — Least privilege infrastructure**: Review IAM, network ingress/egress, database exposure, storage permissions and workload identity; separate environments.
- **INFRASTRUCTURE-03 — Deployment pipeline**: Use reproducible locked builds, protected releases, scoped CI permissions and staged rollout/rollback with health checks.
- **INFRASTRUCTURE-04 — Observability and incident response**: Use appropriate tracing such as OpenTelemetry, redacted logs and actionable grouped alerts; document owners and rehearse incident response.
- **INFRASTRUCTURE-05 — Capacity and failure limits**: Set request/job deadlines, concurrency quotas, resource limits and circuit breakers; alerts alone do not stop spend or runaway work.
- **INFRASTRUCTURE-06 — Scaling and locality**: Measure before adding instances/load balancers; test shared sessions/rate limits/queues, health checks and database region latency.
- **INFRASTRUCTURE-07 — Static hosting controls**: Disable directory listing, protect dotfiles/backups, validate headers, TLS, compression and cache policy at the actual edge.
- **INFRASTRUCTURE-08 — Disaster recovery**: Document RPO/RTO, restore verification and rollback; test with staging data and track the observed result.

## Legal

- **LEGAL-01 — Business and jurisdiction intake**: Record legal entity, address/contact, operating and customer countries, industry, age groups, processors and data flows; mark unknowns before assessing applicable law.
- **LEGAL-02 — Privacy notice**: Draft accurate purpose, lawful basis, categories, sharing, retention, rights, transfers and contact details from actual processing; obtain qualified review for the relevant jurisdictions.
- **LEGAL-03 — Terms and company details**: Draft accurate service rules, entity/contact, billing, governing law and dispute terms appropriate to jurisdiction; do not invent clauses or publish unreviewed promises.
- **LEGAL-04 — Cookie inventory and consent**: Inventory cookies, storage and SDKs by purpose; research current local rules, exemptions and consent requirements; where required block nonessential tracking until granular choice and allow withdrawal.
- **LEGAL-05 — Refunds cancellations and subscriptions**: Document actual payment/refund/cancellation/renewal behavior and applicable consumer rights; verify UI, backend and policy agree.
- **LEGAL-06 — Forms and marketing permission**: Provide contextual privacy information and identify lawful basis; separate optional email/SMS marketing consent, record version/time/source and honor unsubscribe; do not require blanket consent on every form.
- **LEGAL-07 — Content and image rights**: Inventory asset provenance, license, attribution, releases and allowed use including fonts/icons/AI media; mark unknown rights open and never infer a license from an image URL.
- **LEGAL-08 — Accessibility obligations**: Map applicable jurisdictions and product scope using current authoritative sources; track technical testing separately from any legal compliance conclusion.
- **LEGAL-09 — Data subject and account lifecycle**: Verify export, correction, deletion, retention and support process; disclose lawful exceptions and dependencies.
- **LEGAL-10 — Children and regulated data**: Identify age and sensitive/financial/health processing requirements; require domain-specific qualified review where applicable.
- **LEGAL-11 — Branding and intellectual property**: Review product name and marks before commercial release; VAAPAD is independently developed and has no Star Wars, Lucasfilm, Disney, Apple or Google endorsement.

## Seo

- **SEO-01 — Page metadata and sharing**: Give each indexable public route a descriptive unique title, useful description, canonical URL and licensed social preview asset.
- **SEO-02 — Crawlability and rendered content**: Expose meaningful text and real links in renderable HTML; verify mobile parity, route status codes and no accidental production noindex.
- **SEO-03 — Sitemap and robots**: Generate accurate public canonical sitemap and robots rules; exclude private paths from the sitemap and do not treat robots.txt as access control.
- **SEO-04 — Errors redirects and broken links**: Serve real 404s with useful recovery, validate internal links and redirect chains and preserve canonical URLs.
- **SEO-05 — Structured data and accuracy**: Use truthful applicable schema matching visible content; validate it and fact-check AI content without fabricating ratings/reviews.
- **SEO-06 — Search and business ownership**: Provide manual steps for domain verification in Search Console and sitemap submission; business profiles only for eligible real businesses.
- **SEO-07 — Privacy-aware analytics**: Identify a justified measurement need and lawful configuration before adding analytics; verify consent behavior and data minimization.

## Mobile

- **MOBILE-01 — Native credential storage**: Review Keychain/Keystore usage, backup behavior, deep links and session expiration without embedding server secrets in the app.
- **MOBILE-02 — Permissions and deep links**: Request minimal permissions in context, validate app/universal links and sanitize untrusted intent data.
- **MOBILE-03 — Platform privacy and store readiness**: Check current store rules, privacy disclosures, SDK declarations, account deletion and purchase restoration when relevant; no store approval guarantee.
- **MOBILE-04 — Mobile network and offline behavior**: Test poor connectivity, retry/cancel, offline/conflict recovery and background lifecycle without duplicate writes.
- **MOBILE-05 — Native accessibility**: Test VoiceOver/TalkBack, dynamic type, keyboard/switch navigation, touch targets and orientation on representative devices.

## Product

- **PRODUCT-01 — Product discovery and evidence**: Document users, jobs, goals, existing features, assumptions and evidence; label inferred requirements.
- **PRODUCT-02 — Requirements and acceptance criteria**: Create scope, non-goals, user stories and observable Given/When/Then acceptance criteria with security, accessibility and privacy requirements.
- **PRODUCT-03 — Roadmap and backlog**: Prioritize measurable outcomes, risks and dependencies; give stories owners, estimates as assumptions and release milestones.
- **PRODUCT-04 — Documentation and architecture map**: Produce route/feature/data/integration maps, setup, user/admin docs, support runbook and architecture decisions from the actual app.
- **PRODUCT-05 — Scrum working agreements**: Define Definition of Ready/Done, sprint goal, review/retro cadence, blockers and capacity with explicit team assumptions; do not fabricate velocity.
- **PRODUCT-06 — Risk and release management**: Track threat/business/privacy risks, mitigations and owners; gate release on evidence and unresolved blockers rather than a single score.

## Quality

- **QUALITY-01 — Risk-based test plan**: Map critical user journeys and acceptance criteria to unit/integration/end-to-end tests, browser/device coverage and test data ownership.
- **QUALITY-02 — Authorization regression tests**: Use anonymous plus two synthetic users and an admin; exercise API and database policies directly for all sensitive operations.
- **QUALITY-03 — Payment and integration tests**: Test tampered prices, invalid webhook signatures, duplicate/reordered events, failure/cancellation and expired sessions in sandbox.
- **QUALITY-04 — Accessibility and visual tests**: Combine semantic automation, viewport screenshots and manual keyboard/assistive technology tests; record tooling limitations.
- **QUALITY-05 — Resilience and rollback tests**: Test timeouts, outages, resource limits, queue failures, restore and migration rollback with bounded staging experiments.
- **QUALITY-06 — Release evidence**: Record exact commands, versions, scope, commit, expected and actual results; preserve failures and mark unexecuted checks not_checked.

## Architecture

- **ARCHITECTURE-01 — System and trust boundaries**: Map components, identities, sensitive data flows and deployment topology; identify attack surfaces and high-value paths.
- **ARCHITECTURE-02 — Threat modeling**: Evaluate authorization, data exposure, abuse, supply chain and availability threats and document mitigations and residual risk.
- **ARCHITECTURE-03 — Architecture fitness**: Assess modularity, maintainability, integration contracts, single points of failure, tenant isolation and operational complexity against product needs.
