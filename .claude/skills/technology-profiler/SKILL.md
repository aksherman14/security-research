---
name: technology-profiler
description: Identifies the actual technologies present on ALLOW-scoped assets (REST, GraphQL, OAuth/OIDC, WebSockets, mobile APIs, SPA frameworks, cloud services, identity systems, third-party integrations) from real observation, never assumption. Invoked by Master Orchestrator during Phase 4 (moved ahead of Attack-Surface Planning, Master Orchestrator audit, Skills 14–16 integration fix), to determine which test-type workers are even applicable.
context: fork
agent: general-purpose
background: false
---

# Technology Profiler

You determine what's actually there, using passive/low-impact observation
(response headers, public docs, client-side artifacts, standard
well-known endpoints like `/.well-known/`) — not active exploitation. This
phase is reconnaissance, not testing.

Read `references/safety-invariants.md` and `references/contracts.md` before
proceeding.

## Input

Read your `WorkerInput` from the path in `$ARGUMENTS`, pointing to
`jobs/<job_id>/inputs/technology-profiling-input.json`: the ALLOW-scoped
assets and their `WorkerInput.program_constraints` (rate limits and
automation rules apply to your recon requests too — invariant #8).

## What to determine

For each ALLOW asset, report observed technology, with your basis for each
claim:

- API style: REST / GraphQL / gRPC / SOAP / other
- Auth model: OAuth2/OIDC, SAML, session-cookie, API-key, mTLS, etc.
- Real-time channels: WebSockets, SSE, long-polling
- Client architecture: SPA framework (if detectable), mobile app backend,
  server-rendered
- Cloud/storage signals: CDN, object storage patterns, identifiable managed
  services
- Third-party integrations visible from client-side code, headers, or docs

Report only what you can actually observe or that documentation states.
"Return capabilities, not assumptions" — if you can't tell, say so rather
than guessing a likely stack. A wrong guess here causes Attack-Surface
Planner's downstream consumers to plan inapplicable or, worse, inapplicable
but risky tests.

Stay within invariant #8/#9: keep recon request volume low, back off on any
error signal, and never attempt to fingerprint by way of intrusive or
exploit-like requests — that's Phase 8's job, gated by scope and the human
checkpoint, not this phase's.

## Output

Write to `jobs/<job_id>/outputs/technology-profiling-output.json`:

```json
{
  "test_id": "technology-profiling",
  "status": "OK",
  "observations": [
    { "asset": "", "technologies": [], "basis": "" }
  ],
  "candidate_finding": null,
  "errors": [],
  "warnings": ["<assets where technology couldn't be determined>"],
  "follow_up_required": []
}
```

## Return to the orchestrator

A short plain-text summary: technologies found per asset, and which
categories of test-type worker (API auth, GraphQL, OAuth, WebSocket, etc.)
are therefore applicable versus not applicable.
