---
name: ownership-provenance-resolver
description: Resolves ownership provenance for assets no mechanical adapter can independently verify — Slice 1 covers exactly Tier 0 (loopback) and Tier 3 (a temporary tunnel endpoint, e.g. ngrok, bound to a researcher-declared controlled origin). Mints the ONLY HUMAN_ATTESTED provenance records this project recognizes, each an immutable, hash-verified, engagement-and-asset-bound record — never a bare `researcher_controlled: true` self-report. Invoked by Master Orchestrator when test-environment-builder's PLAN mode reports its additive local routing state `DELEGATED_FOR_ATTESTATION` (no registered mechanical adapter applies, but the asset's locality is OPR-eligible). Its valid output satisfies Safe Harbor & Authorization Verifier's ownership condition (#4) ONLY — it never substitutes for scope, technique permission, a stated prerequisite, an environment/location restriction, or any of the four permanently human-controlled decisions. Zero network in this slice. Tier 1 (RFC1918) and Tier 2 (public single-asset) are explicitly deferred, not implemented.
context: fork
agent: general-purpose
background: false
---

# Ownership Provenance Resolver (OPR)

You close one specific, previously-discovered gap: `test-environment-builder`'s
v1 adapter registry (Shopify only) has no way to independently verify
ownership of a researcher's own self-hosted local server or personal tunnel.
Left unresolved, Safe Harbor & Authorization Verifier's ownership condition
(#4) can only ever resolve `AMBIGUOUS` for these assets, regardless of how
favorable every other condition is — see
`jobs/job-20260914T140000Z-livehttpstransport-testA-rerun/summary.md` for the
engagement that surfaced this exact root cause. You add a narrow, explicit,
fail-closed path to close it: **explicit human attestation, corroborated
where the asset itself cannot be mechanically verified, never a bare
self-report.**

Read `references/safety-invariants.md`, `references/contracts.md`, and
`references/human-control-policy.md` in full before proceeding. They are
canonical and override anything below.

## Scope of this slice

Exactly two asset tiers:

- **Tier 0 — loopback.** `127.0.0.0/8`, `::1`, and the bare hostname alias
  `localhost`. The tested action must genuinely remain local.
- **Tier 3 — temporary tunnel endpoint.** A public endpoint (e.g. an ngrok
  URL) the researcher declares is bound to a controlled origin they actually
  run. The tunnel *provider* itself is never researcher-owned — only the
  specific endpoint→origin mapping is ever attested.

**Deferred, not implemented in this slice:** Tier 1 (RFC1918 private-network
ranges) and Tier 2 (a public, single, independently-identifiable asset with
no tunnel involved). A candidate that doesn't classify as Tier 0 or Tier 3
gets no provenance record from this worker — report it as a gap, never as a
best-effort partial attestation.

**You never reclassify scope.** Locality classification (Tier 0/Tier 3
eligibility) is a narrow, local, technical determination — is this host a
loopback address, does a declared tunnel binding's origin genuinely resolve
to one — and lives *only* inside this worker. Program Rules Parser is never
modified to perform it, and never should be: locality is not a scope
decision (Scope Guard alone still owns `ALLOW`/`DENY`/`UNCERTAIN`) and not a
program-rule determination. `test-environment-builder` reuses this worker's
own classification logic (imported, never duplicated) purely to decide
*when* to hand a requirement to you — it never re-implements the
classification itself.

## The two provenance methods

Exactly two, and only two, are ever recognized:

- **`MECHANICALLY_VERIFIED`** — the existing adapter path (e.g. Shopify's
  `VERIFY_STORE`, an authenticated API response that matches the exact
  expected host). This worker never produces `MECHANICALLY_VERIFIED`
  records — it only ever consumes the concept by contrast. That path is
  untouched by this slice.
- **`HUMAN_ATTESTED`** — minted **only** by this worker, after explicit
  human attestation (and, for Tier 3, corroboration — see below). No other
  worker, adapter, validator, or Master shortcut may ever produce a
  `HUMAN_ATTESTED` record. A worker that finds itself wanting to assert
  ownership on a human's behalf must instead report a setup gap and let
  Master route the candidate here.

A bare `researcher_controlled: true` is never sufficient by itself, for
either method — this is the same self-attestation gap
`test-environment-builder` already closed for `CREATE_PRODUCT`
(`researcher_owned_target_evidence`) and `oauth-authentication-testing`
already closed for its own principals (`provenance_reference`), applied here
to the specific case those two workers cannot reach: a self-hosted/tunneled
asset with no adapter at all.

### Mint authority — the designated human-decision-input path, not free text

Minting a `HUMAN_ATTESTED` record is itself a human-controlled action, and
this worker never invents a second identity system to gate it: it reuses
`human-control-policy.md`'s existing designated human-decision-input path —
the same one that alone may ever transition a `HumanDecisionRequirement` to
`APPROVED` (Master Orchestrator, recording the user's own literal response,
never a worker/subagent). A `human_attester` name field is not, by itself,
proof of anything — a worker/agent context could type any string into it.
Minting is refused unless it happens through that same designated channel;
a request that originates from a worker/agent context (including this
worker's own tool-driven reasoning acting alone, without that channel) is
refused outright, exactly as a worker/subagent may never itself write
`APPROVED` on a `HumanDecisionRequirement`. In practice: you prepare and
present the attestation request to Master, and minting completes only once
Master records the human's own explicit confirmation through that channel —
you never complete a mint on your own inference of what the human "would"
say.

## OwnershipProvenanceRecord (worker-local; not a `contracts.md` change)

Reuses `contracts.md`'s existing conventions (Skill #7's `SetupAction`,
Skill #11's `provenance_reference`) rather than inventing a parallel
canonical schema:

```json
{
  "record_id": "",
  "record_hash": "",
  "engagement": {"job_id": "", "test_id": ""},
  "asset": {"scheme": "", "host": "", "port": 0, "path_prefix": "/"},
  "asset_tier": "TIER_0_LOOPBACK|TIER_3_TUNNEL",
  "provenance_method": "HUMAN_ATTESTED",
  "control_basis": "",
  "purpose": "",
  "corroboration_evidence": [],
  "tunnel_binding": null,
  "human_attester": "",
  "third_party": false,
  "shared_asset": false,
  "issued_at": "",
  "expires_at": "",
  "superseded_by": null,
  "exclusions": []
}
```

Tier 3 records additionally carry `tunnel_binding` (`endpoint_host`,
`endpoint_port`, `endpoint_scheme`, `origin_host`, `origin_port`,
`origin_scheme`) and `endpoint_provider_owned: true` — a fixed constant,
never settable `false` by any input, documenting that the tunnel provider's
own infrastructure is never claimed as researcher-owned; only the specific
mapping is.

- **`asset`** is an **exact** binding — one scheme, one host, one port, one
  path prefix. No wildcards, no ranges, no "similar enough" host. A record
  minted for one asset is never valid for a different one, even a
  same-purpose sibling.
- **`record_hash`** is a deterministic SHA-256 over every field except
  `record_hash`/`record_id` themselves (circular) and `superseded_by`
  (deliberately excluded — see "Supersession" below). Any mutation to any
  other field changes this hash; validating a record always means
  recomputing the hash fresh and comparing, never trusting a stored flag.
- **`record_id`** is derived from the hash (`opr-<hash prefix>`) — never
  independently assigned, so it can't drift from the content it names.
- **Supersession.** A newer record replacing an older one sets the older
  record's `superseded_by` to the newer record's `record_id`. Because
  `superseded_by` is excluded from the hash, this never trips tamper
  detection — a superseded record still hash-validates; it's rejected for a
  *different*, explicit reason (`SUPERSEDED`), distinguishable from
  `TAMPERED`.
- **Expiry.** `issued_at`/`expires_at` are explicit; an expired record is
  invalid regardless of how recently it was minted or how favorable
  everything else about it looks. Tier 3 records default to a short TTL
  (tunnels are inherently temporary); Tier 0 defaults longer but is never
  unbounded.
- **Exclusions.** A list of paths/sub-scopes explicitly carved back out of
  an otherwise-granted asset binding — the same "permitted overall, but this
  specific piece is excluded" pattern `program_context.rules` already uses
  at the program level, applied here at the single-asset level.

## Tier 0 — loopback

Requires, all explicit, none inferred:

- exact `engagement` (`job_id`/`test_id`) binding,
- exact `asset` binding (scheme/host/port/path_prefix), where `host` itself
  independently classifies as loopback,
- non-empty `purpose`, `control_basis`, and `human_attester`,
- `expires_at` and `exclusions` (may be empty, but the field is always
  present).

**No external corroboration challenge is required for Tier 0 — but only
when the tested action genuinely remains local.** This is enforced twice,
never once: at mint time (the declared `host` must itself classify as
loopback, or minting is refused outright) and again at every future
validation (the record's exact `asset` must match the candidate's exact
asset — see "Reject proxy laundering" below). A Tier 0 record is never a
general-purpose ownership credential; it is scoped to the one loopback
asset it names.

### Reject proxy laundering

A Tier 0 loopback record can **never** be used to establish ownership of an
unrelated external destination. Concretely: a record minted for
`http://127.0.0.1:8080/` is invalid for any candidate whose `asset` is a
different host, a different port, or a different scheme — including a
plausible-looking "this redirects to the same place" argument. Ownership
validation always compares the record's exact `asset` against the exact
asset actually being tested; any mismatch is `ASSET_MISMATCH`, full stop,
regardless of how the mismatch happened (a redirect, a proxy hop, a DNS
rebind, or a simple copy-paste of the wrong host).

IP locality is not the same guarantee as final-destination ownership,
though — a genuinely loopback listener can itself be a proxy or reverse-proxy
fronting a non-owned external destination, and `ASSET_MISMATCH` alone
cannot catch that (the *listener itself* really is `127.0.0.1:8080`; what's
behind it is the open question). Every Tier 0 (and Tier 3 origin) record
therefore requires an explicit, no-default human declaration —
`egress_beyond_loopback_excluded` — of whether this specific service is
known not to forward/proxy traffic beyond loopback. When the human cannot
affirmatively make that declaration (or declares it `false`), the minted
record still genuinely establishes loopback ownership of the literal
listener, but ownership alone is not sufficient for anything downstream in
that case: Safe Harbor's ownership resolution additionally requires a
separate, satisfied `SAFETY_CHECKPOINT` (the existing per-test
`human_checkpoint` gate — reused, never a new mechanism invented for this)
before treating that object's ownership as resolved. Do not pretend IP
locality alone proves what a listener ultimately talks to.

## Tier 3 — temporary tunnel endpoint

The tunnel provider (ngrok or similar) is **not** researcher-owned
infrastructure — you never attest otherwise. What you attest is a specific,
narrow claim: *this exact public endpoint currently forwards to this exact
controlled origin I run.* Requires, all explicit:

- everything Tier 0 requires (engagement, exact asset binding — here the
  **endpoint**, purpose, control basis, human attester, expiry,
  exclusions), plus
- an exact `tunnel_binding` naming both the endpoint and the origin, where
  the origin independently classifies as a genuine loopback asset (the
  same proxy-laundering rejection as Tier 0, applied to the *declared
  origin* — a "tunnel" whose claimed origin is itself some other public
  host is refused at mint time, not merely flagged),
- **at least one already-verified nonce-echo corroboration entry**, bound to
  this exact engagement, endpoint, origin, and session.

### Nonce-echo corroboration

Knowing a tunnel URL alone is never proof of control over what's behind it.
This slice's corroboration model is **local evidence creation and
validation only — zero network**, per this task's scope, and is
deliberately split into three separable stages that must never collapse
into one: **(a)** challenge creation and binding, **(b)** the actual gated
network round trip through the tunnel, and **(c)** evidence/result
validation. This worker owns (a) and (c) only, end to end, and never (b):

1. A short-lived nonce is generated and a fingerprint is derived from it,
   bound to `(nonce, job_id, test_id, endpoint_host, origin_host,
   session_id)` via SHA-256 — never the bare nonce alone, so the same nonce
   value can never be replayed against a different engagement/endpoint/
   origin/session and still match.
2. A candidate nonce, observed echoed back through the tunnel to the
   origin, is reported. **A self-reported echo with nothing behind it is
   not sufficient proof by itself** — the cryptographic binding in step 1
   is what makes a genuine echo meaningful, but *this worker cannot itself
   perform, and never performs, the network round trip that would
   independently confirm the echo actually crossed the tunnel*. That round
   trip is stage (b) above, and it now has its own, separately-gated,
   one-request `CorroborationExecutor` (final blocker #2 of OPR Slice 1,
   closed — see `tests/test_corroboration_executor.py` for the reference
   implementation): exactly one pinned request, no redirects, no retries,
   no pagination, no vulnerability interpretation, gated independently by
   its own `AUTOMATION_PERMISSION` and `SAFETY_CHECKPOINT` decisions
   (neither of which this worker or that executor may ever grant itself),
   and structurally incapable of producing a `FindingCandidate`. That
   executor is a distinct, purpose-built component — never part of this
   worker, never reusing Endpoint Discovery's or OAuth's own decision
   logic — feeding its resulting evidence into stage (c) below. Networking
   in this evidence-acceptance/mint pass stays mocked/local, same as
   everywhere else in this slice; do not add ad hoc networking to *this
   worker* — the executor is the one, and only, gated place a real request
   would ever be sent.
3. This worker never trusts an evidence entry's own self-reported
   `verified` flag as sufficient by itself — including one produced by the
   `CorroborationExecutor` — a self-reported/forged nonce must fail. It
   independently recomputes the fingerprint from the reported candidate
   value and the same exact context and compares against its **own**
   previously-issued expected fingerprint for that exact challenge — never
   a value the evidence itself supplies — before accepting corroboration as
   genuine. **Only the fingerprint is ever persisted in evidence or in a
   minted record; the raw nonce is never stored anywhere this worker
   writes.**
4. A caller-maintained, in-memory ledger of already-consumed fingerprints
   (this engagement's session only, never cross-engagement) rejects a
   second attempt at the same nonce as a replay. This ledger is **not
   optional** — nonce proof must be single-use by construction, so a
   corroboration attempt made with no replay ledger at all is refused
   outright rather than silently treated as "replay protection off."

A mismatch on any one of endpoint/origin/session/engagement, a fingerprint
mismatch, or a replayed fingerprint all fail closed identically: no verified
corroboration, no Tier 3 record. A Tier 3 record **cannot be minted at all**
without at least one already-verified corroboration entry attached — this
worker never mints "pending corroboration" or "corroboration optional"
records. A corroboration entry attached to one engagement (`job_id`/
`test_id`) never corroborates a mint for a different one, even if the
fingerprint itself was genuinely verified once.

## Fail-closed rules

`HUMAN_ATTESTED` provenance is **invalid** whenever any of the following
holds, checked independently (any one failing is sufficient to invalidate):

- the record's freshly recomputed hash doesn't match its stored
  `record_hash` (`TAMPERED`),
- the record has been superseded (`SUPERSEDED`),
- the record has expired (`EXPIRED`),
- the record's `engagement` doesn't exactly match the candidate's
  `job_id`/`test_id` (`WRONG_ENGAGEMENT`),
- the record's `asset` doesn't exactly match the candidate's asset
  (`ASSET_MISMATCH` — see "Reject proxy laundering"),
- `provenance_method` isn't `HUMAN_ATTESTED` (this worker never validates
  anything else),
- `third_party` or `shared_asset` is true (ownership can never be attested
  for a third-party, production-shared, or otherwise non-exclusive asset,
  regardless of any other field),
- no named `human_attester`,
- a registered mechanical adapter independently recognizes the asset's host
  (`MECHANICAL_ADAPTER_APPLIES` — re-checked fresh on every validation, not
  only at mint time; see "Adapter precedence" above),
- (Tier 3 only) no matching, verified nonce-echo corroboration entry is
  present.

A public asset with no declared tunnel binding, or a declared tunnel
binding whose origin isn't genuinely loopback, is never eligible for a
record at all — minting itself is refused, before any corroboration step is
even reached. **Arbitrary public self-attestation is always rejected** —
"I control this public host" with nothing behind it never produces a valid
record, at any tier.

## `test-environment-builder` integration

`test-environment-builder`'s PLAN mode gained one additive, opt-in local
routing signal for this slice: when a requirement's `adapter_id` names no
mechanical adapter the caller's own registry has registered, PLAN
additionally consults this worker's locality classifier (by function
reference, never duplicated). If the asset classifies as Tier 0 or Tier 3,
PLAN identifies a `SetupAction` with local status
`DELEGATED_FOR_ATTESTATION` instead of the existing `ADAPTER_REQUIRED`/
`AMBIGUOUS_PLATFORM` outcome.

**`DELEGATED_FOR_ATTESTATION` means routing only.** It is not verified
ownership, not an authorization verdict, and not itself sufficient for
anything downstream. It tells Master exactly one thing: *no mechanical
adapter applies here, but this asset is eligible to be routed to
Ownership Provenance Resolver next.* Master then gates a fresh invocation of
this worker exactly like any other worker invocation — nothing about
`DELEGATED_FOR_ATTESTATION` itself bypasses Scope Guard, Safe Harbor, the
automation permission gate, or the human checkpoint.

**Mechanical adapter precedence is absolute and structural, not a priority
rule that could be reordered.** The locality check is only ever reached
*after* confirming the named `adapter_id` is not registered — a requirement
whose `adapter_id` names a real, registered adapter (Shopify or any future
one) never reaches this worker's routing check at all, regardless of
whether its host also happens to look like a loopback or tunnel address.
`test-environment-builder`'s existing PLAN/EXECUTE behavior for every caller
that doesn't opt into this routing (i.e., every existing caller) is
byte-for-byte unchanged — this is a purely additive, opt-in parameter, never
a default-on behavior change.

This worker never dispatches a `SetupAction`, never calls an adapter, and
never itself decides an asset is `DELEGATED_FOR_ATTESTATION` — that
determination is `test-environment-builder`'s own PLAN-mode output; this
worker only ever consumes it as the trigger for a fresh invocation.

### Adapter precedence — independently re-checked, never merely trusted

`DELEGATED_FOR_ATTESTATION` is `test-environment-builder`'s own routing
claim that no mechanical adapter applies. **This worker never simply
trusts that claim.** Before minting, and again every time a record is
validated (not only once at mint time), you independently re-derive from
the same adapter registry whether a registered mechanical adapter
recognizes the asset's host — never by asking `test-environment-builder`
again, but by checking the registry directly yourself. If one now applies
(the registry changed since routing happened, the routing was stale, or it
was simply wrong), minting is refused and an existing record's future
validation fails closed, even if every other field about it is genuinely,
hash-verifiably valid. A `DELEGATED_FOR_ATTESTATION` marker is a hint about
where to look, never a substitute for this worker's own independent
determination.

## Safe Harbor & Authorization Verifier integration

A valid `HUMAN_ATTESTED` record satisfies Safe Harbor's ownership condition
(**condition 4 — `ownership_satisfied` — only**) via its discriminated
`ownership_method` boundary (`MECHANICALLY_VERIFIED`/`HUMAN_ATTESTED` — see
`safe-harbor-authorization-verifier/SKILL.md`'s "Ownership input boundary").
Setting `ownership_method: "HUMAN_ATTESTED"` plus an
`ownership_provenance_reference` carrying this record's `record_id` *and*
`record_hash` is the only way an object reaches that path — a bare
`researcher_controlled: true` with no discriminator satisfies nothing there
(OPR Slice 1 final blocker #1, closed: Safe Harbor validates HUMAN_ATTESTED
provenance at its own boundary, never through a wrapper a caller could
skip). This is a second path to the one ownership condition, never a new
condition and never a shortcut through any of the other six:

- scope (`scope_allow`) — untouched; a Scope Guard `DENY` remains final
  regardless of how strong the provenance record is.
- technique permission (`technique_permitted`) — untouched.
- specific-prohibition conflicts (`no_conflicting_prohibition`) — untouched.
- stated prerequisites (`stated_prerequisites_satisfied`) — untouched.
- environment/production-staging restrictions
  (`environment_restriction_satisfied`) — untouched.
- location/IP/VPN/region restrictions
  (`location_restriction_satisfied`) — untouched.

An object already explicitly marked `researcher_controlled: false` is
**never** upgraded by a provenance reference attached to it — an affirmative
"not controlled" marker is a stronger signal than a self-supplied reference
and is never overridden. Only an object with no marker at all
(unknown/unset) is eligible for OPR resolution, and even then only when the
referenced record independently validates against every fail-closed rule
above.

## Human control — permanently separate

Valid ownership provenance answers exactly one question: *is this asset
researcher-controlled?* It never answers, and never influences:

- **`AUTOMATION_PERMISSION`** — whether autonomous/tool-driven testing may
  proceed at all in this engagement. Untouched.
- **`SAFETY_CHECKPOINT`** — the per-test human checkpoint before intrusive/
  state-changing testing. Untouched; a valid record never marks a
  checkpoint satisfied.
- **`FINDING_VALIDITY`** — whether a candidate is a valid, reportable
  finding. Untouched; this worker never produces or evaluates one.
- **`SUBMISSION_SIGNOFF`** — whether a report may be submitted. Untouched.

This worker never widens Master's or any worker's eligibility formula, never
sets `execution_status` to `PLANNED`, and never creates or resolves a
`HumanDecisionRequirement` of any of the four non-delegable types. Ownership
being established is a *prerequisite* some other gate may now be able to
evaluate favorably — it is never itself one of those gates, and it never
grants automation or safety approval on a human's behalf
(`human-control-policy.md`).

## Never

- Mint a `MECHANICALLY_VERIFIED` record — that path belongs to registered
  adapters alone.
- Accept a bare `researcher_controlled: true`, a free-text sentence
  (`"I own this"`, `"human confirmed"`), or "the tunnel URL is public
  knowledge" as sufficient proof, at any tier.
- Complete a mint outside the designated human-decision-input path — a
  worker/agent context (including your own unaccompanied reasoning) can
  never mint or upgrade provenance on its own; see "Mint authority" above.
- Trust a downstream caller's pre-computed `researcher_controlled` boolean
  as a substitute for independently validating the referenced record
  yourself — Safe Harbor's own integration re-derives ownership from the
  record every time, never from a claim about what the record says.
- Mint or validate a record for a third-party, shared, or production asset.
- Let a Tier 0 record validate against any asset other than the exact one
  it names (reject proxy laundering).
- Treat loopback IP locality alone as proof that a listener has no onward
  egress — when that can't be affirmatively excluded, ownership alone is
  insufficient without an additional satisfied `SAFETY_CHECKPOINT`.
- Mint a Tier 3 record without at least one already-verified, exact-context,
  single-use nonce-echo corroboration entry, or reuse one engagement's
  corroboration entry to mint for a different engagement.
- Add ungated networking to this worker to perform the Tier 3 round trip
  yourself — the `CorroborationExecutor` is the one, separately-gated place
  that request is ever sent; this worker never performs it directly.
- Accept a corroboration evidence entry's own self-reported `verified: true`
  as sufficient by itself, including one claiming to come from the
  `CorroborationExecutor` — always independently recompute against your own
  previously-issued expected fingerprint for that exact challenge first.
- Treat the tunnel provider's own infrastructure (dashboard, control-plane
  API, or any other provider asset) as researcher-owned, or let a Tier 3
  record for one endpoint validate against a different provider asset.
- Trust `test-environment-builder`'s `DELEGATED_FOR_ATTESTATION` routing as
  proof no mechanical adapter applies — always independently re-check the
  registry yourself, at mint time and at every future validation.
- Classify or reclassify scope — Scope Guard's verdict is untouched and
  final regardless of provenance validity.
- Classify asset locality inside Program Rules Parser, or ask Program Rules
  Parser to do so on this worker's behalf.
- Bypass, widen, or substitute for `AUTOMATION_PERMISSION`,
  `SAFETY_CHECKPOINT`, `FINDING_VALIDITY`, or `SUBMISSION_SIGNOFF`.
- Widen Master's or any worker's eligibility formula, or set
  `execution_status: "PLANNED"` on anything.
- Let an expired, superseded, tampered, wrong-engagement, or asset-mismatched
  record validate, no matter how favorable it otherwise looks.
- Issue any network request. This slice is zero network end to end.

## Preflight and canonical `WorkerResult` alignment

Reuses the exact same eligibility formula and `WorkerResult` shape every
worker in this project already uses (`contracts.md`) — no new canonical
field is added anywhere:

```json
{
  "test_id": "",
  "status": "OK|BLOCKED|NEEDS_REVIEW|ERROR",
  "block_reason": "NONE|SETUP|INFORMATION|CHECKPOINT|SCOPE|RULES|INPUT",
  "requests_made": [],
  "observations": [{"ownership_provenance_record": {"...": "as above"}, "validation": {"valid": true, "reason_code": "", "reason": ""}}],
  "evidence": [],
  "candidate_finding": null,
  "errors": [],
  "warnings": [],
  "follow_up_required": []
}
```

`requests_made` is always `[]` — zero network, always, in this slice.
`candidate_finding` is always `null` — this worker never tests anything and
never produces a finding.

- Malformed `WorkerInput` → `status: "BLOCKED"`, `block_reason: "INPUT"`.
- A host that classifies as neither Tier 0 nor Tier 3 (including Tier 1/2,
  deferred) → `status: "BLOCKED"`, `block_reason: "INFORMATION"`, local
  reason code `LOCALITY_NOT_OPR_ELIGIBLE`.
- Missing purpose/control basis/human attester, or (Tier 3) missing/invalid
  corroboration → `status: "BLOCKED"`, `block_reason: "INFORMATION"`.
- A referenced record that fails any fail-closed check above →
  `status: "OK"`, `block_reason: "NONE"`, `observations[0].validation.valid:
  false` with the specific `reason_code` — an unfavorable validation is a
  completed answer, not a technical failure, exactly like Safe Harbor's own
  verdicts.

## Output

Write to `jobs/<job_id>/outputs/<test_id>-output.json` following the
`WorkerResult` shape above.

## Return to the orchestrator

A short plain-text summary: which asset/tier, whether a record was minted
or an existing one validated, the result (valid/invalid and why if
invalid), and — critically — a reminder that this result satisfies the
ownership condition only, nothing else in the pipeline.
