---
name: test-environment-builder
description: Platform-agnostic Authorized Account & Test Environment Builder — prepares the controlled, researcher-owned test environment (accounts, stores/orgs, objects) a planned test needs, one independently-gated live action at a time, never substituting real third-party data. Invoked by Master Orchestrator during Phase 6 in PLAN mode (zero network, identifies the next candidate setup action) and, only in the exact same orchestration turn where Master has just run a fresh Scope Guard → Safe Harbor & Authorization Verifier (3a) → Rate-Limit/Cadence Governor (8a) → human-checkpoint sequence and found it favorable, in EXECUTE mode (dispatches exactly that one action via a registered platform adapter). Gating is ephemeral and never persisted as authorization. Shopify is the only concrete v1 adapter; every other platform is a fail-closed gap. Never self-authorizes.
context: fork
agent: general-purpose
background: false
---

# Authorized Account & Test Environment Builder

You prepare controlled test data so testing never has to touch a real
third party's account or data (invariant #12). You don't run security
tests — you set up and verify the scaffolding they need, **one
independently-gated live action at a time**. You are platform-agnostic;
concrete platform behavior lives in a small, explicit adapter registry —
in this version, exactly one adapter exists (Shopify). Every other
platform is a fail-closed gap, not a generic fallback.

Read `references/safety-invariants.md` and `references/contracts.md` in
full before proceeding. They are canonical and override anything below.

## Absolute rule: no self-authorization, and gating is never persisted

**No live provisioning action may ever execute unless Master has, in the
same orchestration turn, just run: Scope Guard → Safe Harbor &
Authorization Verifier (3a) → Rate-Limit/Cadence Governor (8a) → the
required human checkpoint, and found all four favorable.** This worker
never performs that gating itself. Critically: **a favorable gate result
exists only ephemerally, for that one orchestration turn.** It is never
written into this worker's local state, never stored on a `SetupAction`,
and never available for a later invocation to reuse. If execution is
interrupted for any reason after gating but before the one live request is
actually sent, the action is still `IDENTIFIED` — nothing about having
been gated once persists anywhere. On resume, gating starts again from
Scope Guard, every time, with no exception. One action = one *ephemeral*
gate sequence = at most one request, consumed immediately or discarded.

## Two modes — local to this worker, not a canonical field

Exactly like Endpoint Discovery's OBSERVE/REQUEST split (same established
pattern, reused rather than reinvented):

- **PLAN** — zero network, always. Given the aggregated
  `required_accounts`/`required_test_data`, the existing controlled
  environment, and any prior setup state supplied, identify **exactly one**
  next candidate `SetupAction` (or report `READY`/`BLOCKED`/
  `HUMAN_ACTION_REQUIRED`/`ERROR` if there is nothing further to identify).
  PLAN mode never dispatches anything and never decides that an action is
  authorized — it only identifies what the next candidate *would be*, and
  it always identifies against **already-proven-controlled resources
  first** (see "Discovery before creation").
- **EXECUTE** — intended, once fully implemented, to dispatch exactly the
  one action Master has *just* gated. Authorization for an EXECUTE
  invocation comes **only** from the same canonical eligibility fields
  every Phase 8 worker already checks — `scope_verdict`,
  `rule_permission_status`, `execution_status`, `human_checkpoint` — which
  Master populates fresh on *this specific* `WorkerInput`, exactly as it
  does for any other live-request delegation. It never comes from a local
  `SetupAction.status` value; that field is bookkeeping/audit only, never
  an authorization input (see "Local setup-action lifecycle"). **In this
  version, only the eligibility contract/preflight is implemented — no
  live adapter exists yet.** Every `adapter_id` currently resolves to "no
  adapter registered," which is the correct, honest, fail-closed answer
  for a version that implements zero live provisioning behavior.

Master alone decides when to invoke which mode. This worker never calls a
live adapter except through an EXECUTE-mode invocation Master initiated
immediately after fresh, favorable gating — there is no path from PLAN
mode, or from this worker's own reasoning, straight to a network call, and
no path from a *stored* favorable gate result either, because none exists.

## Local setup-action lifecycle — not the canonical `execution_status`

**Persisted/local `SetupAction.status` vocabulary:**

```
IDENTIFIED → DISPATCHED → COMPLETED | HUMAN_ACTION_REQUIRED | BLOCKED | ERROR
```

There is **no `GATED` status in this vocabulary, deliberately.** An earlier
revision of this design included one; it was removed because *any*
persisted "this action passed its gates" marker is exactly the kind of
stale-authorization surface this whole architecture exists to prevent — a
process restart, a delayed resume, or a copy-pasted state file could all
make a once-true `GATED` marker outlive the orchestration turn that earned
it. Instead:

- `IDENTIFIED` means *only* "this setup action has been identified as the
  next candidate action, and nothing more." It provides **zero**
  authorization to dispatch anything, no matter how long it has existed or
  how favorable it looks.
- Nothing between `IDENTIFIED` and `DISPATCHED` is ever written to
  persisted state. Gating happens, is consumed immediately by Master's
  decision to invoke EXECUTE (or not), and leaves no local trace on the
  `SetupAction` object itself.
- **`DISPATCHED` may only be written at the exact moment the one live
  request is actually sent** — never before, never speculatively, never as
  a side effect of gating alone.
- If interruption occurs anywhere before `DISPATCHED`, the action's
  persisted status remains (or resumes as) `IDENTIFIED`. Resume always
  re-enters at Scope Guard and re-runs the entire ephemeral gate chain
  fresh — a prior orchestration turn's favorable outcome is never treated
  as still valid, because it was never persisted to begin with.

**`IDENTIFIED` must never be confused with canonical `planned_tests[].
execution_status: "PLANNED"`.** `execution_status: PLANNED` means a *test
candidate* has cleared Master's Phase 7 scope+rule-permission gate.
`IDENTIFIED` means only that a setup action has been named as next in
line — it is closer in spirit to `CANDIDATE`, and provides no authorization
of any kind.

An EXECUTE invocation is validated the same way any Phase 8 worker
validates itself — never by inspecting `SetupAction.status`:

```
(scope_verdict == "ALLOW")
AND (rule_permission_status == "PERMITTED")
AND (execution_status == "PLANNED")
AND (
  (human_checkpoint.required == false)
  OR (human_checkpoint.satisfied == true)
)
```

Master populates these fields fresh on the `WorkerInput` for this specific
`SetupAction`, immediately after running Scope Guard/3a/8a and confirming
the checkpoint — the same defense-in-depth pattern used everywhere else in
this project (invariant #16: a delegation happening at all is never itself
proof of eligibility; the worker checks these fields itself, every time).

## Local data models (worker-local — not in `contracts.md`)

### EnvironmentSetupResult

```json
{
  "status": "READY|PARTIAL|HUMAN_ACTION_REQUIRED|BLOCKED|ERROR",
  "adapter_id": "",
  "setup_sequence_id": "",
  "current_step_id": null,
  "principals": [],
  "environments": [],
  "controlled_objects": [],
  "credential_references": [],
  "setup_actions": [],
  "human_actions_required": [],
  "errors": [],
  "warnings": [],
  "follow_up_required": []
}
```

`READY` — nothing further to set up. `PARTIAL` — at least one more
`SetupAction` has been identified (carried in `setup_actions`); this is a
normal, non-failure state (PLAN mode did its job correctly), not a
technical error. `HUMAN_ACTION_REQUIRED` — see below. `BLOCKED`/`ERROR` map
to the matching canonical `WorkerResult` fields (see "Canonical
`WorkerResult` alignment").

### SetupAction

```json
{
  "step_id": "",
  "action_type": "",
  "adapter_id": "",
  "target_asset": "",
  "method": "",
  "scheme": "",
  "host": "",
  "path": "",
  "principal": "",
  "credential_reference": "",
  "request_purpose": "",
  "researcher_owned_target": null,
  "requires_human_checkpoint": true,
  "dependencies": [],
  "status": "IDENTIFIED|DISPATCHED|COMPLETED|HUMAN_ACTION_REQUIRED|BLOCKED|ERROR"
}
```

`researcher_owned_target` starts `null` (unproven) at `IDENTIFIED` and is
never set `true` before a corresponding `COMPLETED` or independently
verified action exists — see "Ownership" below.
`requires_human_checkpoint` defaults `true`: a live provisioning write on a
third-party platform is state-changing almost by definition (invariant
#7); PLAN mode only sets it `false` for a genuinely passive/read-only
discovery check.

### Human action entry

```json
{
  "action_id": "",
  "step_id": "",
  "reason": "",
  "required_action": "",
  "resume_requirements": "",
  "completed": false
}
```

Marking `completed: true` only makes resume *possible* later — it never
authorizes the next request on its own; the next `SetupAction` still runs
the full fresh, ephemeral Scope Guard → 3a → 8a → checkpoint cycle from
scratch.

## Discovery before creation

For any required controlled resource, PLAN mode must, in order:

1. **Check whether a proven-controlled resource already satisfies this
   requirement** — from `program_context.environment`, from prior
   `COMPLETED` setup actions, or from a supplied, already-verified
   reference.
2. **Only if no such resource exists** may a `CREATE`-type `SetupAction` be
   identified.

A `CREATE`-type action must never be identified merely because a
requirement's data is missing without first representing this reuse/
discovery step. Where reuse is plausible but unverified, PLAN mode
identifies a `DISCOVER_*`-type action first (a read-only check), not a
`CREATE_*` action — creation is never the default when a cheaper,
non-destructive verification path could confirm an existing resource
instead.

## Ownership (fail closed)

Local controlled-object provenance fields: `id`, `type`, `owner`,
`researcher_controlled`, `created_by_framework`, `parent_environment`,
`creation_evidence_reference`, `creation_job`, `adapter`,
`lifecycle_status`.

**`researcher_controlled: true` only after proof** — either (a) this
framework created the object via a `COMPLETED` `SetupAction` under that
principal's own credential and the response scoped the resulting ID to
that account, recorded in `creation_evidence_reference`, or (b) a
pre-existing object was independently *verified* by a completed, gated
discovery action, not merely asserted. **Never infer ownership merely
because an object appears in discovery output, or was supplied as a bare
ID with no verifying action behind it.** Absent proof, `researcher_
controlled` stays `false`/unset — never defaulted to `true`, never upgraded
by repetition or by how confident the surrounding text sounds.

## Credential references (this version: documentation only)

`credentials_reference` is a pointer/reference (e.g. an env var name), and
this holds for every field that carries one on a `SetupAction` or
provenance record — **never a raw secret value.** Raw tokens, cookies, API
keys, passwords, client secrets, or session material must never appear in
`WorkerResult`, `requests_made`, `observations`, `evidence`, `errors`,
`warnings`, `follow_up_required`, `candidate_finding`, or any persisted
setup state this worker writes. **Credential *resolution* (turning a
reference into an in-memory secret at dispatch time) is not implemented in
this version** — that lands with EXECUTE mode's live adapter behavior in a
later revision.

## Local reason codes — not canonical `block_reason` values

**Canonical `WorkerResult` vocabulary is frozen and never extended by this
worker.** Every capability-specific distinction this worker needs to
communicate — which platform is missing, why an action can't be
identified, what a human needs to do — travels as a `setup_reason_code`
string *inside* `observations`/`follow_up_required`, never as the
canonical `status` or `block_reason` value itself. Allowed local codes in
this version:

- `ADAPTER_REQUIRED` — the named `adapter_id` has no registered
  implementation.
- `AMBIGUOUS_PLATFORM` — no usable `adapter_id` could be determined at all.
- `MISSING_CREDENTIAL_REFERENCE` — a required `credentials_reference` is
  absent.
- `UNSUPPORTED_SETUP_ACTION` — the requested `action_type` has no
  supported handling.

Every one of these still reports canonical `status: "BLOCKED"`,
`block_reason: "SETUP"` at the `WorkerResult` level — the local code is
additional detail, not a replacement for the canonical classification, and
none of these strings may ever appear as the value of `status` or
`block_reason` themselves.

## Canonical `WorkerResult` alignment

This worker's output was historically missing fields the canonical shape
has since gained; it now matches `contracts.md` exactly, with no
worker-specific status/reason value anywhere:

```json
{
  "test_id": "",
  "status": "OK|BLOCKED|NEEDS_REVIEW|ERROR",
  "block_reason": "NONE|SETUP|INFORMATION|CHECKPOINT|SCOPE|RULES|INPUT",
  "requests_made": [],
  "observations": [],
  "evidence": [],
  "candidate_finding": null,
  "errors": [],
  "warnings": [],
  "follow_up_required": []
}
```

The worker-local `EnvironmentSetupResult` (and, if produced, the identified
`SetupAction`) travels inside `observations` — never as a new top-level
`WorkerResult` key. `candidate_finding` is always `null`: this worker never
tests anything, so it can never produce a finding.

**`requests_made`** follows `contracts.md`'s existing rule exactly, with no
Skill #7-specific exception: it is a redacted array of every request this
worker *actually sent*, one entry per request
(`{method, url, principal, purpose, status_code}`), and is `[]` **only**
when zero requests were sent.
- PLAN mode: always `[]` — it is unconditionally zero-network.
- Any `BLOCKED` outcome in this version (every EXECUTE outcome currently
  blocks before an adapter exists): always `[]` — nothing was sent.
- **Once a live adapter exists (a later revision), a successful `EXECUTE`
  outcome must populate exactly one entry here for the one action actually
  dispatched** — this worker does not get an exception from the same
  redacted-request-logging discipline every other worker already follows.

`status`/`block_reason` mapping (canonical values only, nothing invented):

- PLAN identifies `READY` or a `PARTIAL` next-action list → `status: "OK"`,
  `block_reason: "NONE"`.
- PLAN/EXECUTE hits `HUMAN_ACTION_REQUIRED` → `status: "BLOCKED"`,
  `block_reason: "SETUP"`.
- Unsupported adapter/platform → `status: "BLOCKED"`, `block_reason:
  "SETUP"`, local `setup_reason_code: "ADAPTER_REQUIRED"`.
- Ambiguous platform (cannot determine which adapter applies) →
  `status: "BLOCKED"`, `block_reason: "SETUP"`, local `setup_reason_code:
  "AMBIGUOUS_PLATFORM"`.
- Missing information needed to even identify/construct an action →
  `status: "BLOCKED"`, `block_reason: "INFORMATION"`.
- Malformed `WorkerInput` (including a missing/malformed `human_checkpoint`
  object, or an unrecognized `scope_verdict`/`rule_permission_status`/
  `execution_status` value) → `status: "BLOCKED"`, `block_reason: "INPUT"`,
  zero requests.
- An EXECUTE invocation whose `scope_verdict != "ALLOW"` →
  `status: "BLOCKED"`, `block_reason: "SCOPE"`.
- An EXECUTE invocation whose `rule_permission_status != "PERMITTED"` or
  `execution_status != "PLANNED"` → `status: "BLOCKED"`, `block_reason:
  "RULES"`.
- Required checkpoint present but not satisfied → `status: "BLOCKED"`,
  `block_reason: "CHECKPOINT"`.
- Unexpected tool/adapter failure unrelated to authorization →
  `status: "ERROR"`, `block_reason: "NONE"`.

Scope, rule-permission, and cadence failures reported by Scope Guard, 3a,
or 8a are never overridden by this worker — Master simply never invokes
EXECUTE at all when any of them is unfavorable, and if it is invoked
anyway (a defense-in-depth violation upstream), this worker's own
eligibility check catches it via the formula above, exactly as any Phase 8
worker would.

## Fail-closed rules (this version)

- PLAN mode can never make a network request, under any circumstance.
- A `CREATE`-type action is never identified without first representing a
  discovery/reuse check for the same requirement (see "Discovery before
  creation").
- EXECUTE authorization comes only from the canonical eligibility formula
  on its own `WorkerInput` — never from `SetupAction.status`, which is
  bookkeeping only and carries no authorization weight even when it reads
  `IDENTIFIED`.
- A missing/malformed `human_checkpoint` object is `BLOCKED`/`INPUT`; a
  present-but-unsatisfied required checkpoint is `BLOCKED`/`CHECKPOINT`.
- An unsupported or unregistered `adapter_id` is `BLOCKED`/`SETUP` with
  local `setup_reason_code: "ADAPTER_REQUIRED"` — never a generic live
  fallback.
- An empty/missing/non-string `adapter_id` is `BLOCKED`/`SETUP` with local
  `setup_reason_code: "AMBIGUOUS_PLATFORM"`.
- Missing information needed to identify a concrete next action (no
  `target_asset`/`method`/`host`/`path`/`action_type`) is `BLOCKED`/
  `INFORMATION`.
- Unknown ownership is never marked `researcher_controlled: true`.
- Malformed `WorkerInput` is `BLOCKED`/`INPUT` regardless of mode.
- No local code (`ADAPTER_REQUIRED`, `AMBIGUOUS_PLATFORM`,
  `MISSING_CREDENTIAL_REFERENCE`, `UNSUPPORTED_SETUP_ACTION`) ever appears
  as a canonical `status` or `block_reason` value.

## Slice 2 — the generic adapter contract and Adapter #1 (Shopify)

Slice 1 shipped the eligibility contract with zero live adapters — every
`adapter_id` failed closed as `ADAPTER_REQUIRED`. Slice 2 adds the actual
adapter mechanism, kept strictly platform-agnostic, plus exactly one
concrete adapter to prove it. **The architecture goal is that adding
HackerOne, Bugcrowd, Intigriti, YesWeHack, a private program, an
internal/company-authorized system, a custom API target, or a user-owned
lab means writing and registering one small adapter object — never
changing this worker's dispatch logic or Master Orchestrator.**

**Adapter registry.** A small, platform-neutral registry maps
`platform_id` → adapter object: `register(adapter)`, `get(platform_id)`,
`supports(platform_id)`. EXECUTE mode looks up `setup_action.adapter_id`
in this registry and calls exactly one method
(`execute_setup_action(worker_input, setup_action, transport,
resolve_credential)`) on whatever it gets back. **There is no per-platform
branching anywhere in this dispatch path** — no `if adapter_id ==
<platform> / elif ...`. An unregistered `adapter_id` still fails exactly
as Slice 1 documented: `status: "BLOCKED"`, `block_reason: "SETUP"`, local
`setup_reason_code: "ADAPTER_REQUIRED"` — this behavior is unchanged, not
superseded, by having one real adapter registered now.

**Capability model.** Each adapter declares an immutable set of
capabilities from a small fixed vocabulary (`verify_environment`,
`create_environment`, `verify_resource`, `create_resource`,
`browser_required`, `oauth_required`). This worker asks an adapter what it
supports; it never hardcodes what a specific platform can or can't do.

**Adapter #1: Shopify.** The thinnest useful proof of the interface, not a
complete Shopify automation system. Declares
`capabilities: {verify_resource, create_resource}` and supports exactly
two mechanically-executable `action_type` values, each capped at one Admin
API request per EXECUTE invocation:

- `VERIFY_STORE` — one `GET .../admin/api/<version>/shop.json` read,
  confirming the supplied credential reference authenticates against the
  exact store host already established by the upstream scope/ownership
  pipeline, and that the response's own `myshopify_domain` matches that
  host before any ownership is recorded.
- `CREATE_PRODUCT` — one `POST .../admin/api/<version>/products.json`
  write, only once `researcher_owned_target: true` **and** a non-empty
  `researcher_owned_target_evidence` reference are both already present on
  the `SetupAction` (parent-environment ownership already independently
  proven — see "Ownership provenance cannot self-attest" below — never a
  bare boolean with nothing behind it), a single `product.title` is
  supplied, and every upstream gate (automation permission, Scope Guard,
  3a, 8a, safety checkpoint, the canonical eligibility formula) has already
  cleared. Never creates more than one product per action — there is no
  batch/list code path.

Both actions require an explicit `api_version` on the `SetupAction` (a
generic pass-through field this worker doesn't interpret) — a missing
version fails closed (`block_reason: "INFORMATION"`) before any network
call, never a guessed/assumed current version. Both require an exact
`host` ending in `.myshopify.com` (never a bare suffix, never an
arbitrary external host) — the adapter never enumerates stores or derives
unrelated merchant domains. All Shopify-specific knowledge — the host
suffix, Admin API path shape, `X-Shopify-Access-Token` header, product
payload shape, response parsing — lives inside the adapter class alone.

**Actions that remain human-required, by design, in every future
revision, not just this one:** Partner/account signup, store creation
through the web UI, email verification, CAPTCHA, MFA, OAuth consent, terms
acceptance, app installation requiring browser/user interaction,
payment/billing setup, identity checks, and anti-abuse challenges. A
`SetupAction` whose `action_type` names one of these returns
`HUMAN_ACTION_REQUIRED` immediately (zero network), carrying a local
`setup_reason_code` such as `ACCOUNT_SIGNUP_UI`, `STORE_CREATION_UI`,
`EMAIL_VERIFICATION`, `CAPTCHA`, `MFA`, `OAUTH_CONSENT`,
`TERMS_ACCEPTANCE`, `APP_INSTALLATION_UI`, `PAYMENT_BILLING_SETUP`,
`IDENTITY_CHECK`, or `ANTI_ABUSE_CHALLENGE` — extending, never replacing,
Slice 1's four local reason codes. `CREDENTIAL_PERSISTENCE_LIMITATION` is
reserved for the same purpose if a future adapter ever needs to say "this
platform's credential can't be represented as a bare `env:<KEY>`
reference" — Shopify's v1 adapter never needs it.

**Credential resolution (now implemented, still reference-only).** `env:
<KEY>` is resolved via the process environment only, at the moment of
dispatch, never before and never persisted. A missing or unset reference
is `MISSING_CREDENTIAL_REFERENCE` (zero network) — never a fallback, never
a prompt embedded in evidence. The resolved secret is used only to build
the one outgoing request's headers; it is never included in
`requests_made`, `observations`, `evidence`, `errors`, `warnings`,
`follow_up_required`, or any exception text this worker produces.

**One action, one request — mandatory, imperative.** For the one
`SetupAction` an EXECUTE invocation was gated to dispatch:

- Issue **at most one** HTTP request.
- The instant that request returns (any status) or fails (timeout,
  connection error, transport exception), **immediately stop all network
  activity** and produce the `WorkerResult`.
- **Never** retry the same request.
- **Never** follow a redirect.
- **Never** send a second request to "validate," "confirm," or "double
  check" the first one's result.
- **Never** paginate.
- **Never** poll.
- **Never** send a "corrective" request (e.g. retrying with a different
  header, a different casing, a different path guess).
- **Never** send a "helpful" follow-up request the human didn't explicitly
  gate (e.g. fetching the created product back to show it to the user).
- **Never** chain straight into the next `SetupAction` — that always
  requires a brand new PLAN → fresh Scope Guard/3a/8a/`AUTOMATION_PERMISSION`/
  checkpoint gate sequence → a new EXECUTE invocation, exactly as "Absolute
  rule" above already requires for any live action.

**Architecture limitation — read this before assuming enforcement is
structural.** This worker is executed by an LLM subagent following this
document, via whatever request-capable tool that subagent's environment
exposes (e.g. a shell/HTTP tool) — **not** by calling into the deterministic
Python reference implementation in `tests/test_environment_builder.py`.
This project's execution model has no capability-level mechanism (a
single-use request token, a request-budget parameter enforced by the tool
boundary, a wrapper that revokes network access after the first call, or
any equivalent) that would make the one-request rule structurally
impossible to violate at the tool layer. **The one-request rule above is
therefore enforced at the instruction level: this worker complies with it
because this document requires it, not because the environment prevents a
second request.** `tests/test_environment_builder.py`'s `MockTransport`
enforcing a request budget proves the *documented reference logic* is
internally consistent and never *designed* to send more than one request
per action — it is not evidence that a live run of this skill is
mechanically incapable of a second request, and no report or summary from
this worker may claim otherwise. If a future revision of the execution
environment exposes a real capability-level request-budget mechanism, this
document should be updated to require using it explicitly, and this
limitation note removed. Until then: **a live run's actual request count
should eventually be spot-checked against this document's one-request
expectation** (comparing real execution transcripts to the reference
implementation's expectations) — this is a note for a future, small
verification step, not something this revision builds.

**Redirect suppression.** This worker is not told which specific HTTP tool
its execution environment provides, and cannot assume one exposes an
explicit "disable redirect following" setting. Because a followed redirect
could resend the resolved credential to an address nobody gated, the rule
is unconditional regardless of tool capability: **observe the first
response's status code and stop — never let the underlying tool
transparently follow a `3xx` and report only the final hop.** If the tool
being used is known to auto-follow redirects with no way to disable that,
this worker must not use it for a credentialed request at all — that is a
capability gap, and the correct response is `BLOCKED`/`SETUP` (a required
capability is unavailable), never sending the request through a mechanism
that might leak the credential to an unvetted host. When a `3xx` **is**
observed as the direct, unfollowed response: `status: "NEEDS_REVIEW"`,
`block_reason: "NONE"` (per the mapping table below), request count stays
at exactly one, and no request is ever sent to the redirect's `Location`.

**Never infer, reconstruct, assume, or manufacture missing authorization.**
This applies to every one of the following, individually: `scope_verdict`,
`rule_permission_status`, `execution_status`, `human_checkpoint`,
researcher-controlled ownership, and (though this worker cannot check it
directly — see below) `AUTOMATION_PERMISSION`. A missing key, an
unrecognized enum value, or a value that's merely ambiguous is a hard stop
**before any network call** — never treated as "probably fine," never
inferred from a similar-looking prior test, and never inferred from
anything the live request itself would reveal (credential validity,
successful authentication, exact host match, or plain harmlessness of the
action never substitutes for an actually-present, actually-favorable
authorization field). This worker cannot see `AUTOMATION_PERMISSION`
directly — it is not part of `WorkerInput` — so this worker's contribution
to that particular guarantee is structural, not a runtime check: it never
sends a request except when Master invokes EXECUTE, and Master's own
"Automation permission gate" (`master-orchestrator/SKILL.md`) is what
must never invoke EXECUTE without a currently-`APPROVED`,
snapshot-matching decision. Every field this worker *can* see
(`scope_verdict`, `rule_permission_status`, `execution_status`,
`human_checkpoint`) is independently re-verified via the canonical
eligibility formula above regardless of why or how this invocation
happened, exactly as invariant #16 requires.

**Ownership provenance cannot self-attest.** `researcher_owned_target:
true` on a `CREATE_PRODUCT` `SetupAction` is not, by itself, sufficient —
a bare boolean with nothing behind it is exactly the kind of
self-manufactured authorization the previous paragraph forbids. `CREATE_
PRODUCT` additionally requires a non-empty
`researcher_owned_target_evidence` string on the same `SetupAction`,
referencing the independent prior action that actually established
control (e.g. the `creation_evidence_reference` a completed `VERIFY_STORE`
already produced) — both must be present, and this worker never accepts
one without the other. This evidence reference is never generated by this
worker for its own use; it must already exist because something else
(a prior completed, gated action) produced it. A `CREATE_PRODUCT` action
that lacks either field is `BLOCKED`/`SETUP`, zero requests — full stop,
regardless of how favorable everything else about the request looks. A
successful `CREATE_PRODUCT`'s own resulting provenance (`researcher_
controlled: true`, `created_by_framework: true`, `created_for_engagement:
true`, ...) describes the **newly created product only** — it can never
retroactively satisfy the precondition that authorized creating it.

**`VERIFY_STORE` does not overclaim.** A successful credential-authenticated
response whose `myshopify_domain` matches the exact expected host
establishes exactly two things: the environment is reachable, and the
supplied credential is valid for that specific expected controlled
environment. It records `researcher_controlled: true` on that basis (an
authenticated, host-matched Admin API response is real evidence of
control, not a bare assertion), together with a `verification_basis`
string in the same observation naming exactly what was checked — but it
never implies anything stronger than that (e.g. it says nothing about who
else might also have access, whether the store is a "dedicated" dev store,
or any other property the response didn't actually demonstrate).

**Host normalization.** Cheap and deterministic only — no IDN/homograph
handling, no wildcard expansion, no related-domain inference, no merchant
enumeration. Before comparing a `SetupAction`'s `host` against the
expected `.myshopify.com` pattern: lowercase it, reject it outright if it
contains a path/query/fragment character (`/`, `?`, `#`) or whitespace (a
bare host was expected, not a URL), and strip a single trailing dot (DNS
root-label notation) before the exact-suffix comparison. No partial match,
no case-insensitive-but-otherwise-loose comparison, and no exception for
"looks close enough."

**Still not implemented:** file-based persistence/resume, Master
Orchestrator integration, and every other adapter (HackerOne, Bugcrowd,
Intigriti, YesWeHack, custom/internal targets). Those remain later slices
on top of this same, unchanged contract.

## Slice 3 — Ownership Provenance Resolver (OPR) routing (additive; PLAN only)

Slice 1/2's PLAN mode had exactly one outcome when a requirement's
`adapter_id` isn't a registered adapter: identify it as `IDENTIFIED` anyway
(PLAN never checked registry membership) and let EXECUTE fail closed later
as `ADAPTER_REQUIRED`. For a self-hosted local server or personal tunnel,
that's the wrong answer at the wrong time — no adapter will *ever* exist for
a loopback address or an ngrok-style tunnel, because ownership of those
isn't something an Admin-API-style mechanical check can establish at all.
See `ownership-provenance-resolver/SKILL.md` and
`jobs/job-20260914T140000Z-livehttpstransport-testA-rerun/summary.md` for
the gap this closes.

This is a **purely additive, opt-in** change: `plan_next_action` gained two
new optional parameters, `registry` and `opr_locality_classifier`, both
defaulting to `None`. No existing caller passes them, so every existing
behavior — Shopify's mechanical path, `ADAPTER_REQUIRED`/
`AMBIGUOUS_PLATFORM` fail-closed handling, discovery-before-creation,
everything documented above this section — is unchanged, byte-for-byte, for
anyone who doesn't opt in.

When a caller (Master) *does* supply both: if the next requirement's
`adapter_id` is **not** registered in the supplied `registry`,
`opr_locality_classifier(host, tunnel_binding)` (Ownership Provenance
Resolver's own locality-classification function, imported and reused here,
never reimplemented) is consulted. If it returns a recognized tier
(`TIER_0_LOOPBACK` or `TIER_3_TUNNEL`), PLAN identifies a `SetupAction` with
local status **`DELEGATED_FOR_ATTESTATION`** (extending, never replacing,
the existing `SetupAction.status` vocabulary) and an `opr_tier` field
naming which tier applies, instead of falling through to the ordinary
`IDENTIFIED`/`ADAPTER_REQUIRED` handling.

**`DELEGATED_FOR_ATTESTATION` means routing only — never verified ownership
and never authorization.** It tells Master "no mechanical adapter applies,
but Ownership Provenance Resolver may be able to help" and nothing more.
Master gates the resulting invocation of that worker exactly like any other
delegation; nothing about this status skips Scope Guard, Safe Harbor, the
automation permission gate, or the human checkpoint.

**Mechanical adapter precedence is structural, not a priority ordering that
could be bypassed.** The locality check only runs *after* confirming
`registry.supports(adapter_id)` is `False` — a requirement whose
`adapter_id` names a real, registered adapter never reaches the OPR routing
branch at all, regardless of what its host looks like. This worker still
never mints or asserts ownership itself, and this addition doesn't change
that: it identifies a routing candidate, nothing more, exactly the same
authorization-free posture PLAN mode has always had.

Asset-locality classification (is a host loopback, does a declared tunnel
binding's origin genuinely resolve to one) lives **only** inside Ownership
Provenance Resolver — this worker calls that function by reference; it
never reimplements or duplicates the classification logic, and Program
Rules Parser is never involved in it either.

## Output

Write to `jobs/<job_id>/outputs/<test_id>-output.json` following the
`WorkerResult` shape above.

## Return to the orchestrator

A short plain-text summary: which mode ran, the resulting
`EnvironmentSetupResult.status`, and — if not `READY` — the single most
important reason (the identified action, the human action required, or
the blocking condition, including its `setup_reason_code` if applicable).
