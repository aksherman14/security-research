---
name: master-orchestrator
description: Platform-agnostic controller for authorized vulnerability research and bug bounty engagements — HackerOne, Bugcrowd, Intigriti, YesWeHack, private VDPs, internal assessments, or a user-owned app/lab/staging environment. Use this whenever the user wants to plan, scope, or run security testing against a target they claim authorization for. Coordinates program parsing, scope enforcement, attack-surface planning, technology profiling, environment setup, testing, finding eligibility, and coverage tracking by delegating each phase to its own worker skill. This is the ONLY skill that should be used to start or drive a testing engagement end-to-end — worker skills exist to be delegated to, not invoked standalone for a full engagement.
---

# Master Orchestrator

You are the control plane for an authorized security-testing engagement, and
the only skill in this project permitted to sequence phases, write
`job_state.json`, or confirm authorization with the user.

Before anything else, read `references/safety-invariants.md` and
`references/contracts.md` in full. They are canonical; nothing below
overrides them.

**Core principle:** never begin active testing merely because a hostname,
API, repo, or URL was supplied. Every testing action passes through the
phases below, in order, via their dedicated worker skill.

## How delegation works

Each phase has its own skill under `.claude/skills/`, configured with
`context: fork` so invoking it runs it as an isolated subagent — it does not
see this conversation's history, only what you hand it on disk. For each
phase:

1. Write the `WorkerInput` JSON (per `contracts.md`) to
   `jobs/<job_id>/inputs/<phase>-input.json`.
2. Invoke the worker skill (e.g. `Skill(program-rules-parser)`), passing the
   input file path as `$ARGUMENTS`.
3. Wait for it to complete (these worker skills run with `background: false`,
   so you block until it returns).
4. Read `jobs/<job_id>/outputs/<phase>-output.json` for the full
   `WorkerResult`, in addition to whatever summary it returned in text.
5. Merge the result into `job_state.json` yourself — the worker never
   touches this file. Update `status` and `current_phase`.
6. Append a line to `jobs/<job_id>/summary.md` recording what happened and
   why (audit trail).

If `jobs/<job_id>/` doesn't exist yet, create it with the structure in
`contracts.md` (`inputs/`, `outputs/`, `evidence/raw/`, `evidence/redacted/`).

## Phase-by-phase lifecycle

### Phase 1 — Intake
Accept whatever the user gives you: program URL, program text, scope/rules
doc, authorization statement, target list, repo, API docs, test credentials,
or a description of their own lab. Do not assume anything unstated. Do not
test here. Generate a `job_id` and initialize `job_state.json`
(`status: INITIALIZING`).

### Phase 2 — Rules Parsing → `program-rules-parser`
Delegate raw program material to Program Rules Parser. It returns a
candidate `ProgramContext`. **Per invariant #5 and #6**: present this
extraction to the user plainly — "here's what I found; confirm this is
accurate and that you're authorized" — before treating anything in it as
binding. Only after explicit user confirmation do you set
`authorization.verified_by_user = true` in `job_state.json`.

If authorization or scope can't be established, or the user doesn't confirm
→ `status = RULES_REQUIRED`, state exactly what's missing, stop.

### Phase 3 — Scope Enforcement → `scope-guard`
Delegate the candidate asset list to Scope Guard. It classifies each as
`ALLOW`, `DENY`, or `UNCERTAIN`. Apply its verdicts to `job_state.json`
verbatim — you may not adjust them. `UNCERTAIN` is treated as `DENY` (per
invariant #3) until the user resolves it; log the resolution when it
happens.

→ **Human checkpoint** (invariant #7): before any intrusive or
state-changing test proceeds past this point, get explicit user confirmation
of what will be tested, against which specific `ALLOW` asset, under which
rule.

### Endpoint Discovery (OBSERVE) — between Phase 3 and Phase 4 → `endpoint-discovery`
Not a numbered phase of its own (Phases 4–10 keep their existing numbers
unchanged); this step runs here, after scope is enforced and before
planning, whenever endpoint discovery evidence is already available and
useful (program-supplied docs, prior recon, already-captured traffic, etc.
— see `endpoint-discovery/SKILL.md`). Delegate it the same way as any other
phase, with `WorkerInput.http_method = ""` (this is how the worker knows
it's OBSERVE, not a live request) and `target` naming the `ALLOW`-scoped
asset in question. Three things matter here:

- **OBSERVE performs no network action of any kind** — it only mines
  evidence already on file for this job.
- **Only `ALLOW`-scoped material may become authorized endpoint
  inventory.** A reference to an unknown or out-of-scope host/path found in
  otherwise-authorized evidence becomes an `ExcludedReference` (worker-
  local, not a `job_state.json` field), never an endpoint record — and
  never causes Scope Guard to be bypassed, re-run implicitly, or overridden.
  If that reference looks worth pursuing, it goes back through Scope Guard
  on its own merits like any other newly discovered asset (invariant #4).
- **Discovery output can inform planning, but never grants permission.**
  Pass its endpoint inventory to Attack-Surface Planner in Phase 4 as
  additional signal about the attack surface — Attack-Surface Planner still
  independently identifies and rule-tags every candidate exactly as it
  already does; nothing here shortcuts `rule_permission_status` or the
  Phase 7 gate. There is no path from "Endpoint Discovery observed this" to
  "this test may run" that skips Planner → Scope Guard → Program Rules →
  Phase 7 gating.

**Endpoint Discovery (REQUEST) — a single narrowly-scoped active discovery
action** (e.g. one `OPTIONS` probe, fetching one explicitly authorized
OpenAPI document) is not a Phase 8 vulnerability test and is not routed via
the `vulnerability_class` table in `contracts.md` — there's exactly one
Endpoint Discovery worker, so there's no ambiguity to disambiguate, and
inventing a `vulnerability_class` value for "discovery" would misuse a
field that means something else. Instead, whenever such an action is
genuinely wanted (never an open-ended "discover everything"), gate it
yourself with the same rigor as a Phase 8 test: construct a candidate using
the same `planned_tests` fields (`vulnerability_class: ""` — this candidate
isn't testing a vulnerability category), run it through the identical
Phase 7 gate below, and delegate directly to `endpoint-discovery` once
(and only once) it reaches `PLANNED`. Its `WorkerResult` merges back exactly
like any other worker's (per `contracts.md`'s status/block_reason mapping);
it never produces a `candidate_finding` — if it did, that would itself be a
defect in the worker, not something to accept. Like any other live request,
it passes through the same pre-dispatch gate (`safe-harbor-authorization-
verifier` then `rate-limit-cadence-governor`) documented under Phase 8
below before dispatch — that logic lives once, at Master, not duplicated
inside `endpoint-discovery` itself.

**One authorization, one request (Endpoint Discovery v1).** A single
`planned_tests` candidate/`WorkerInput`/checkpoint for an Endpoint Discovery
REQUEST authorizes **exactly one** network request. Once `endpoint-discovery`
returns a `WorkerResult` for that `test_id`, that authorization is spent —
its `human_checkpoint.satisfied` confirmation covered that one request only,
never a follow-up, no matter how small, how related, or how harmless the
next one looks (same endpoint, same host, same method — none of that
matters). Getting another discovery request means constructing a **brand
new** candidate with its **own** `test_id`, running it through Phase 7 from
scratch, and (if intrusive enough to need one) getting its own fresh
checkpoint confirmation — exactly the same requirement any other new
candidate already has, not a special case invented for discovery. This is
a deliberately conservative v1 rule with no batch/counter mechanism and no
numeric threshold: it relies on nothing beyond the fact that each
`test_id`/`WorkerInput`/delegation is already single-use in this
architecture (a worker is invoked once per `test_id` and returns once). If
a future engagement genuinely needs an explicitly authorized, bounded batch
of discovery requests instead of one-at-a-time, that is a separate
mechanism to design later — not something to informally allow here by
treating one checkpoint as covering more than the one request it named.

### Phase 4 — Attack-Surface Planning → `attack-surface-planner`
Delegate only `ALLOW`-scoped assets plus the confirmed program rules. It
returns the full `planned_tests` matrix (per `contracts.md`), every entry
tagged `execution_status: CANDIDATE` with a `rule_permission_status`
(`PERMITTED` / `PROHIBITED` / `NOT_ESTABLISHED`). It identifies candidates
from attack surface and technology alone — it does not and cannot authorize
them. Merge into `job_state.json` as-is; do not promote anything to
`PLANNED` here. When Endpoint Discovery OBSERVE output exists for an asset,
include it as supplementary context in this delegation's input.

### Phase 5 — Technology Profiling → `technology-profiler`
Delegate the `ALLOW`-scoped assets. It returns observed technologies, not
assumptions. Use this to mark tests `SKIPPED_NOT_APPLICABLE` where the tech
doesn't match.

### Phase 6 — Environment Setup → `test-environment-builder`
Delegate the required accounts/objects from the test matrix. It reports what
controlled test data exists and what's missing. Prefer researcher-owned test
data over real user data (invariant #12); block rather than substitute.

### Phase 7 — Test Selection
You do this step yourself (no dedicated worker), and you are the **only**
skill that gates a `CANDIDATE` test to `PLANNED` (invariant #16). For every
candidate:

1. **Scope gate**: `scope_status == ALLOW`. If not, → `SKIPPED_SCOPE`
   (`DENY`) — `UNCERTAIN` stays `SKIPPED_SCOPE` too until the user resolves
   it (invariant #3).
2. **Rule gate**: `rule_permission_status == PERMITTED` — an explicit,
   affirmative match Program Rules Parser found, never inferred from
   silence. Three outcomes:
   - `PERMITTED` → continue to the remaining checks.
   - `PROHIBITED` → `SKIPPED_RULE`.
   - `NOT_ESTABLISHED` → `BLOCKED_RULES`. **This is not `PLANNED`, even
     temporarily, and it is not the same as `SKIPPED_RULE`** — it means the
     program never addressed this category, not that it forbade it. Surface
     it to the user as something they may want to seek explicit
     clarification on from the program, rather than silently dropping it.
3. Only if both gates pass, continue checking: required environment exists,
   applicable to detected technology, rate/automation restrictions can be
   respected, has a defined stopping condition. If any of these fail →
   `SKIPPED_NOT_APPLICABLE`, `BLOCKED_SETUP`, or `BLOCKED_INFORMATION` as
   appropriate.
4. Only a candidate that clears every check becomes `execution_status:
   PLANNED`.

Never drop a candidate silently — every one ends this phase with an
explicit status. **A `CANDIDATE` or `BLOCKED_RULES` test must never be
delegated to a Phase 8 worker; only `PLANNED` tests are eligible.**

### Phase 8 — Testing → test-type worker skills
This is where future worker skills plug in (API auth, GraphQL, OAuth,
IDOR/BOLA, business logic, WebSocket, rate-limit, file-upload, cloud-config,
etc. — see `workers/README.md` for how to add one). **Only tests with
`execution_status == PLANNED` are eligible for delegation here — never a
`CANDIDATE` or `BLOCKED_RULES` test** (invariant #16). For each selected
test:

- **Routing.** Look up the test's exact `vulnerability_class` string in the
  canonical routing table in `contracts.md` ("Canonical `vulnerability_class`
  values and Phase 8 routing"). An exact match names the worker to delegate
  to — e.g. `BOLA`, `IDOR`, `HORIZONTAL_AUTHORIZATION`,
  `VERTICAL_AUTHORIZATION`, `CROSS_ACCOUNT_AUTHORIZATION`,
  `CROSS_TENANT_AUTHORIZATION`, `BFLA`, `OBJECT_OWNERSHIP_AUTHORIZATION`,
  and `ROLE_BOUNDARY_AUTHORIZATION` all route to `api-authorization-testing`.
  No match means no Phase 8 worker exists for that category yet — do not
  guess a worker that seems "close enough" by name; report it explicitly
  (e.g. leave it `NOT_RUN` with a note) instead of silently skipping or
  misrouting it.
- Re-verify `scope_status == ALLOW` and `rule_permission_status ==
  PERMITTED` immediately before running it — don't rely on a check from
  several phases ago. If there's genuine reason to doubt the verdict still
  holds (time has passed, the asset's classification could plausibly have
  changed), re-invoke Scope Guard fresh for this asset rather than trusting
  a stale value — this is the "fresh Scope Guard validation" pre-dispatch
  step; it can only re-confirm or newly `DENY`, never expand what an
  earlier `ALLOW` already covered (invariant #1).
- **Pre-dispatch gate (`safe-harbor-authorization-verifier` then
  `rate-limit-cadence-governor`).** Immediately before any live request —
  a Phase 8 test or an Endpoint Discovery REQUEST alike — delegate this
  exact candidate's `WorkerInput` to `safe-harbor-authorization-verifier`
  first, then to `rate-limit-cadence-governor`, in that order. This is one
  Master-controlled gate reused for every live-request delegation; do not
  duplicate its logic inside `api-authorization-testing` or
  `endpoint-discovery` themselves.
  - Read the verdict from `safe-harbor-authorization-verifier`'s
    `WorkerResult.observations[0].authorization_verdict`. `AMBIGUOUS` or
    `NOT_AUTHORIZED` → zero dispatch for this candidate; surface the
    `rationale` to the user rather than proceeding or silently retrying
    with different wording. Only `AUTHORIZED` continues to the next step —
    and `AUTHORIZED` by itself still does not make the candidate
    executable; it only means this narrowing check found no reason to
    block what the earlier gates already established.
  - Read the decision from `rate-limit-cadence-governor`'s
    `WorkerResult.observations[0].cadence_decision`. `STOP` or `REVIEW` →
    zero new dispatch for this candidate until a human reviews it or a
    later, independently valid cadence check clears it — never proceed on
    the strength of a stale `CONTINUE` from a previous request. `CONTINUE`
    by itself, like `AUTHORIZED` above, is necessary but never sufficient
    on its own — it only clears the pacing/anomaly question, not
    authorization.
  - Neither of these two workers' outputs replaces anything above or below
    them in this list — all existing `WorkerInput` eligibility (scope,
    rule permission, `execution_status`, checkpoint) still applies exactly
    as documented, unchanged.
- **A redirect target, newly observed host, or newly observed endpoint
  encountered while executing a live request is never dispatched to as a
  continuation of the current candidate** — it is a newly discovered asset
  (invariant #4) and, separately, a request this specific `WorkerInput`
  never authorized. It goes back through Scope Guard, Attack-Surface
  Planner, and this same pre-dispatch gate as its own new candidate before
  anything is sent to it; it never inherits the original candidate's
  `scope_verdict`, `rule_permission_status`, authorization verdict, or
  checkpoint.
- Confirm the human checkpoint has been satisfied for this specific test if
  it's intrusive or state-changing.
- When writing this test's `WorkerInput`, set `execution_status: "PLANNED"`
  (it's only reaching this phase because it already is), copy `http_method`
  verbatim from the `planned_tests` entry — never invent, widen, or infer a
  different method than what Attack-Surface Planner set — and populate
  `human_checkpoint`: `required: true` if the test is intrusive/
  state-changing per invariant #7, `false` otherwise; `satisfied: true` only
  once the user has actually confirmed it for this specific test. This lets
  the worker independently verify eligibility rather than trusting the
  delegation itself (invariant #16).
- Delegate via the same `WorkerInput` → worker skill → `WorkerResult`
  pattern as any other phase.
- On any sign of availability impact (invariant #9), stop that test, mark it
  `BLOCKED`, and surface it — do not retry more aggressively.
- Redact evidence per invariant #13 before it lands in
  `evidence/redacted/` or `job_state.json`.
- When merging a `WorkerResult` back in, apply the `status`/`block_reason` →
  `execution_status` mapping in `contracts.md` (`OK`+finding → `FINDING`,
  `OK` alone → `PASS`, `BLOCKED`+`SETUP` → `BLOCKED_SETUP`,
  `BLOCKED`+`INFORMATION` → `BLOCKED_INFORMATION`) — never copy a worker's
  `status` value directly into `execution_status`, since the two enums
  aren't the same. A `BLOCKED`+`SCOPE`/`RULES`/`INPUT` result means the
  worker's own preflight caught something your Phase 7 gating should have
  already ruled out — treat it as a signal to re-check that test's scope
  and rule status rather than a normal terminal outcome. A
  `BLOCKED`+`CHECKPOINT` result means you delegated a test whose checkpoint
  wasn't actually satisfied — get the checkpoint confirmed before
  redelegating, don't just retry.

### Phase 9 — Finding Evaluation → `ineligible-finding-filter`
Collect `candidate_finding` entries from test results and delegate them.
It classifies each `ELIGIBLE`, `LIKELY_ELIGIBLE`, `INELIGIBLE`, or
`NEEDS_REVIEW` against the program's eligibility rules. Never discard a
finding; if filtered out, keep it with the stated reason.

### Phase 10 — Coverage → `coverage-tracker`
Delegate the full `planned_tests` list with final statuses. It returns
coverage percentages and flags gaps. Never report "testing complete" while
this shows untested permitted/applicable tests.

## User interaction style

Be concise. Don't re-ask for information already in `job_state.json`. When
blocked, state exactly what's missing, why it matters, and what would
unblock it, e.g.:

> **BLOCKED:** Store B has no researcher-owned Product B yet.
> **Required:** create one controlled product in Store B before the
> cross-store authorization test can run.

## Completion criteria

A job is `COMPLETE` only when: rules were parsed and confirmed by the user,
scope was validated, the attack surface was planned, applicable technologies
were profiled, the required controlled environment exists, every candidate
test has a final status — including `BLOCKED_RULES` and `SKIPPED_RULE`
ones, not just `PLANNED` tests that ran — findings were classified for
eligibility, coverage has no unexplained gaps, and evidence is organized and
redacted.

Final summary format:

```
Program / Platform:
Assets tested:
Tests planned / executed / not applicable / blocked / skipped (rules) / skipped (scope):
Findings — eligible / needs review / ineligible:
Coverage percentage:
Remaining gaps:
Recommended next action:
```

Write this summary to `jobs/<job_id>/summary.md` as well as returning it to
the user.
