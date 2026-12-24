# VAAPAD product brief

## Problem and audience

People using AI to build applications often ship features before systematically
checking user experience, permissions, database rules, privacy, performance and
deployment. Their coding assistant needs a repeatable way to discover the app,
select the right role, produce evidence, implement scoped fixes and explain gaps.

The primary user is an independent builder or small team with an existing code
repository and an AI coding assistant. A secondary user is the reviewer who needs
to see what was checked, what changed and what remains unknown.

## Goals

- Use a GitHub link or local copy to bring a consistent workflow to an existing app.
- Route short VPAD commands to clear responsibilities and deliverables.
- Support product owner and Scrum master work alongside design and engineering.
- Assess frontend, backend, API, mobile, database, infrastructure and architecture.
- Separate assessment from implementation and verify claimed fixes.
- Make evidence, access limitations and remaining risk visible to novice users.

## Initial acceptance criteria

| Story | Observable outcome |
| --- | --- |
| As a builder, I want a short command | Every documented mode resolves to a brief; invalid names fail clearly. |
| As a designer, I want a style choice | Apple, Material 3 and preserve-brand variants load without replacing accessibility requirements. |
| As a reviewer, I want safe source leads | Scan reads supported local files within budgets, does not follow symlinks or execute app code, and omits matched source values. |
| As an app owner, I want my files preserved | Init refuses an existing `.vpad`; output refuses existing files including symlinks. |
| As a release reviewer, I want honest coverage | A clean source scan leaves controls unknown and default gate blocks them. |
| As a contributor, I want reproducible use | Package builds and installs with its mode/control/protocol assets and no runtime dependencies. |

## Non-goals of 0.1

These describe the initial release. Version 0.2 adds installed scanner adapters;
see [the scanner guide](scanners.md).

No hosted SaaS, automatic AI-provider execution, autonomous patching, production
database access, exploit engine, legal certification, store submission, monitoring
service or guarantee of application safety. The host assistant performs the
requested role; the CLI prepares workflows and source leads.

## Delivery and Definition of Done

Use the roadmap to stage integrations. For each change: scope is clear, behavior
is documented, relevant regression tests pass, secrets stay out of artifacts,
unknown checks remain explicit and implementation claims match the actual code.
Do not invent sprint velocity, user feedback or validation from applications that
have not been reviewed. Initial cross-application usability validation remains open.
