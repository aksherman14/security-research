# Shared Contracts

Canonical schemas for the vulnerability-research-orchestrator skill set. Every
skill in `.claude/skills/` reads this file before doing structured work.
Nothing downstream should invent its own shape for these objects — if a field
is missing, add it here first, don't improvise locally.

## File-based handoff convention

Skills communicate through files under `jobs/<job_id>/`, not through shell
argument strings (program rules, scope lists, and evidence can all be too
large or too special-character-heavy to pass safely as `$ARGUMENTS`).

```
jobs/<job_id>/
  job_state.json          # canonical live state — written ONLY by Master Orchestrator
  inputs/
    <phase>-input.json     # WorkerInput written by the orchestrator before delegating
  outputs/
    <phase>-output.json    # WorkerResult written by the worker skill
  evidence/
    raw/                   # unredacted evidence — gitignored, never committed
    redacted/              # redacted evidence safe to commit
  summary.md               # human-readable running log, appended each phase
```

The Master Orchestrator is the only skill that reads or writes `job_state.json`.
A worker skill:
1. reads its own `inputs/<phase>-input.json`,
2. does its phase's work,
3. writes `outputs/<phase>-output.json` following the `WorkerResult` shape below,
4. returns a short plain-text summary as its final answer (this is what the
   orchestrator sees immediately when the forked subagent completes).

A worker never edits `job_state.json` directly and never widens
`program_context.scope` — see `safety-invariants.md`.

## ProgramContext

Normalized representation of a program/engagement, regardless of source
(HackerOne, Bugcrowd, Intigriti, YesWeHack, a private VDP, an internal
assessment, a user-owned lab, or a plain authorization email). No worker
skill should need to know the original platform once this exists.

```json
{
  "platform": { "type": "", "program_name": "", "program_url": "", "source": "" },
  "authorization": {
    "authorized": false,
    "authorization_source": "",
    "researcher_identity": "",
    "special_requirements": [],
    "verified_by_user": false
  },
  "scope": {
    "in_scope_assets": [],
    "out_of_scope_assets": [],
    "asset_types": [],
    "wildcard_rules": []
  },
  "rules": {
    "permitted_testing": [],
    "prohibited_testing": [],
    "rate_limits": "",
    "automation_rules": "",
    "account_rules": "",
    "data_handling_rules": "",
    "testing_hours": "",
    "special_conditions": []
  },
  "eligibility": {
    "eligible_vulnerabilities": [],
    "ineligible_vulnerabilities": [],
    "duplicate_policy": "",
    "severity_requirements": ""
  },
  "environment": {
    "test_accounts": [],
    "test_organizations": [],
    "test_resources": []
  },
  "metadata": { "parsed_at": "", "rules_last_verified": "", "notes": [] }
}
```

`authorization.verified_by_user` starts `false` and may only flip to `true`
by the Master Orchestrator, after the user explicitly confirms the parsed
authorization/scope is accurate (see safety-invariants.md, "untrusted
program content"). No worker skill sets this field.

`rules.permitted_testing` and `rules.prohibited_testing` each hold only
what the program **affirmatively states**. A testing category absent from
both lists is neither permitted nor prohibited — it is *unaddressed*, and
belongs in `metadata.notes` as such, never folded into `permitted_testing`
by inference. See safety-invariants.md invariant #16: absence of a
prohibition is not permission.

## JobState

Owned exclusively by Master Orchestrator; lives at `jobs/<job_id>/job_state.json`.

```json
{
  "job_id": "",
  "status": "INITIALIZING",
  "current_phase": "",
  "program_context": { "...": "ProgramContext" },
  "discovered_assets": [],
  "technologies": [],
  "test_environment": {},
  "planned_tests": [
    {
      "test_id": "",
      "asset": "",
      "component": "",
      "vulnerability_class": "",
      "http_method": "",
      "prerequisites": [],
      "required_accounts": [],
      "required_test_data": [],
      "risk_level": "low|medium|high",
      "rule_reference": "",
      "rule_permission_status": "PERMITTED|PROHIBITED|NOT_ESTABLISHED",
      "scope_status": "ALLOW|DENY|UNCERTAIN",
      "execution_status": "CANDIDATE|PLANNED|RUNNING|PASS|FAIL|FINDING|SKIPPED_RULE|SKIPPED_SCOPE|SKIPPED_NOT_APPLICABLE|BLOCKED_SETUP|BLOCKED_INFORMATION|BLOCKED_RULES|NOT_RUN"
    }
  ],
  "test_results": [],
  "findings": [],
  "filtered_findings": [],
  "coverage": {},
  "evidence": [],
  "blockers": [],
  "warnings": [],
  "next_actions": [],
  "human_checkpoints": [
    { "phase": "", "description": "", "confirmed": false, "confirmed_at": "" }
  ]
}
```

`status` values: `INITIALIZING | RULES_REQUIRED | SCOPE_VALIDATION | PLANNING |
PROFILING | ENVIRONMENT_SETUP | READY_TO_TEST | TESTING | FINDING_REVIEW |
COVERAGE_REVIEW | COMPLETE | BLOCKED`.

**The CANDIDATE → PLANNED gate.** Attack-Surface Planner identifies tests as
`CANDIDATE` from attack surface and technology alone — it does not and
cannot authorize them. A candidate becomes `PLANNED` (and only then eligible
for delegation to a Phase 8 testing worker) only when **both**:

1. `scope_status == ALLOW` (Scope Guard's verdict), and
2. `rule_permission_status == PERMITTED` (an explicit, affirmative match in
   `rules.permitted_testing` — never inferred from the category's absence
   from `rules.prohibited_testing`).

If `rule_permission_status == PROHIBITED`, the test becomes `SKIPPED_RULE`.
If it's `NOT_ESTABLISHED` — the rules simply don't address this category —
the test becomes `BLOCKED_RULES`, never `PLANNED`. Master Orchestrator is
the only skill that performs this gate (see safety-invariants.md).

`http_method` is `""` (not tied to one specific HTTP request) or exactly one
of `GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE` — the single method this
candidate would use, if it's a specific request-level test. Attack-Surface
Planner sets it when it creates the candidate; it is never widened,
narrowed, or guessed later by Master Orchestrator or by a Phase 8 worker. A
worker whose test procedure sends a specific HTTP request must treat a
missing/empty/unrecognized `http_method` on the `WorkerInput` it receives
(below) as ineligible to execute — never infer the method from `objective`
or `target` prose.

`HEAD` and `OPTIONS` were added to this enum specifically for discovery-type
workers (e.g. `endpoint-discovery`'s REQUEST mode), which are read-only by
design and never send a state-changing method. A given worker's own
`SKILL.md` states which subset of this enum it actually supports —
`api-authorization-testing`, for instance, continues to support only
`GET|POST|PUT|PATCH|DELETE` per its own document; this enum is the outer
bound the contract allows, not a claim that every worker supports every
value in it.

## Canonical `vulnerability_class` values and Phase 8 routing

`vulnerability_class` is free text for categories that don't yet have a
dedicated Phase 8 worker (see `workers/README.md`). For a category that
*does* have a worker, Attack-Surface Planner must emit one of that worker's
canonical values verbatim — never a paraphrase — so Master Orchestrator's
routing below is a deterministic string match, not a semantic guess.

Authorization-boundary categories, routed to `api-authorization-testing`:

- `BOLA`
- `IDOR`
- `HORIZONTAL_AUTHORIZATION`
- `VERTICAL_AUTHORIZATION`
- `CROSS_ACCOUNT_AUTHORIZATION`
- `CROSS_TENANT_AUTHORIZATION`
- `BFLA`
- `OBJECT_OWNERSHIP_AUTHORIZATION`
- `ROLE_BOUNDARY_AUTHORIZATION`

| `vulnerability_class` (exact string) | Phase 8 worker |
|---|---|
| `BOLA` | `api-authorization-testing` |
| `IDOR` | `api-authorization-testing` |
| `HORIZONTAL_AUTHORIZATION` | `api-authorization-testing` |
| `VERTICAL_AUTHORIZATION` | `api-authorization-testing` |
| `CROSS_ACCOUNT_AUTHORIZATION` | `api-authorization-testing` |
| `CROSS_TENANT_AUTHORIZATION` | `api-authorization-testing` |
| `BFLA` | `api-authorization-testing` |
| `OBJECT_OWNERSHIP_AUTHORIZATION` | `api-authorization-testing` |
| `ROLE_BOUNDARY_AUTHORIZATION` | `api-authorization-testing` |

This table is the single source of truth for Phase 8 delegation and is
meant to grow: a new worker added per `workers/README.md` adds its own
canonical values and one row per value here, rather than maintaining a
separate mapping elsewhere. Master Orchestrator looks up a `PLANNED` test's
exact `vulnerability_class` string in this table:

- an exact match → delegate to the mapped worker.
- no match (the category has no worker yet, or a value outside this table
  was used) → there is no Phase 8 worker for this test. Do not guess or
  route it to a worker that seems "close enough" by name — report it
  plainly (e.g. `BLOCKED_INFORMATION` with a note naming the unmatched
  `vulnerability_class`) rather than silently dropping or misrouting it.

This table exists to disambiguate among *multiple candidate Phase 8
vulnerability-testing workers* for a given `vulnerability_class` — it is
not a general worker registry. A uniquely-named, single-purpose worker that
isn't testing a vulnerability category at all (e.g. Program Rules Parser,
Scope Guard, Technology Profiler, Coverage Tracker, or a discovery/inventory
worker like `endpoint-discovery`) is invoked by Master Orchestrator directly
by name, the same way those existing phase workers already are, and never
needs a row here. Never invent a `vulnerability_class` value to represent a
non-vulnerability action (e.g. "discovery") just to force such a worker
into this table.

## WorkerInput

What the Master Orchestrator writes to `jobs/<job_id>/inputs/<phase>-input.json`
before delegating to a worker skill.

```json
{
  "job_id": "",
  "test_id": "",
  "target": "",
  "http_method": "",
  "scope_verdict": "ALLOW|DENY|UNCERTAIN",
  "rule_permission_status": "PERMITTED|PROHIBITED|NOT_ESTABLISHED",
  "execution_status": "CANDIDATE|PLANNED|RUNNING|PASS|FAIL|FINDING|SKIPPED_RULE|SKIPPED_SCOPE|SKIPPED_NOT_APPLICABLE|BLOCKED_SETUP|BLOCKED_INFORMATION|BLOCKED_RULES|NOT_RUN",
  "human_checkpoint": {
    "required": false,
    "satisfied": false
  },
  "program_constraints": {
    "permitted": [],
    "prohibited": [],
    "rate_limit": "",
    "automation_rules": ""
  },
  "environment": {
    "controlled_accounts": [],
    "controlled_objects": [],
    "credentials_reference": ""
  },
  "objective": "",
  "stopping_condition": ""
}
```

`credentials_reference` is a pointer (e.g. an env var name or secrets-manager
key), never a raw secret value — see the redaction rule in
`safety-invariants.md`.

Each entry in `environment.controlled_objects` must include
`researcher_controlled: true` (boolean) before any worker may use it on
either side of a cross-boundary test. A missing field, or
`researcher_controlled: false`, means the object must be treated as **not**
researcher-controlled — fail closed — never inferred as controlled merely
from appearing in this array or from how it's labeled.

`http_method` here is copied verbatim from the `planned_tests` entry (see
`JobState` above) that this `WorkerInput` was generated from — Master
Orchestrator never sets a different value than what Attack-Surface Planner
planned.

`scope_verdict`, `rule_permission_status`, `execution_status`, and
`human_checkpoint` are all echoed here for defense-in-depth: Master
Orchestrator only ever delegates a test it has already gated to `PLANNED`
(meaning `scope_verdict == ALLOW` and `rule_permission_status == PERMITTED`
already held, and — if the test is intrusive or state-changing — the human
checkpoint was already satisfied). But a worker skill must still check every
one of these fields itself before acting, and must refuse to proceed unless
**all** of the following hold — parenthesized so there is no
boolean-precedence ambiguity:

```
(scope_verdict == "ALLOW")
AND (rule_permission_status == "PERMITTED")
AND (execution_status == "PLANNED")
AND (
  (human_checkpoint.required == false)
  OR (human_checkpoint.satisfied == true)
)
```

A delegation happening at all never by itself implies authorization —
never assume any of these fields from the fact that a worker was invoked;
read and check each one (invariant #16, and the human-checkpoint
requirement in invariant #7).

`human_checkpoint.required` reflects whether Master Orchestrator determined
this specific test is intrusive or state-changing and therefore needed the
checkpoint at all (invariant #7); `human_checkpoint.satisfied` reflects
whether the user actually confirmed it for this specific test. Both default
to `false` — a worker must never treat a missing/absent `human_checkpoint`
object as equivalent to `required: false`; treat it as ineligible until the
field is explicitly present and passes the formula above.

When a worker's own preflight check fails, its `WorkerResult` reports
`status: "BLOCKED"` with the `block_reason` matching which part of the
formula failed: `"INPUT"` if `WorkerInput` itself is malformed/incomplete
(checked first), `"SCOPE"` if `scope_verdict != "ALLOW"`, `"RULES"` if
`rule_permission_status != "PERMITTED"` or `execution_status != "PLANNED"`,
or `"CHECKPOINT"` if the checkpoint clause fails. See `block_reason` in
`WorkerResult` below for the full enum and Master Orchestrator's handling of
each.

## WorkerResult

What every worker skill writes to `jobs/<job_id>/outputs/<phase>-output.json`,
and mirrors as a short plain-text summary in its final response.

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

`requests_made` is a redacted array of every request the worker actually
sent — one entry per request, at minimum `{"method": "", "url": "",
"principal": "", "purpose": "", "status_code": 0}`, where `purpose` is a
short tag such as `"baseline"`, `"boundary"`, or `"restoration"` — and must
never contain a raw credential, cookie, or secret value (invariant #13; same
redaction standard as `evidence`). Populate it for every request sent
regardless of outcome, including a passing/no-finding result; leave it `[]`
only when zero requests were sent, e.g. a preflight `BLOCKED` result.

`status` is exactly this four-value enum and nothing else. **`PASS`,
`FINDING`, `BLOCKED_SETUP`, and `BLOCKED_INFORMATION` are not
`WorkerResult.status` values** — they belong to `planned_tests[].execution_status`
(see `JobState`) and are values Master Orchestrator assigns when it merges a
`WorkerResult` into `job_state.json`, never something a worker skill writes
into `status` itself.

`block_reason` is a small, generic, machine-readable enum every worker uses
the same way — it is not a place for worker-specific reason codes:

- `NONE` — result is not blocked.
- `SETUP` — a required controlled account/resource/environment is missing.
- `INFORMATION` — required endpoint/request/identifier information is
  unavailable.
- `CHECKPOINT` — the required human checkpoint is not satisfied.
- `SCOPE` — the worker's own scope preflight failed (`scope_verdict` wasn't
  `ALLOW`).
- `RULES` — the worker's own permission preflight failed
  (`rule_permission_status` wasn't `PERMITTED`, or `execution_status`
  wasn't `PLANNED`).
- `INPUT` — `WorkerInput` itself is missing, malformed, or internally
  inconsistent (e.g. an unrecognized enum value, a `human_checkpoint`
  object missing one of its two booleans).

Rules:

1. `block_reason` is **required** (must be a value other than `NONE`) when
   `status == "BLOCKED"`.
2. `block_reason` **must be `"NONE"`** when `status` is `"OK"`,
   `"NEEDS_REVIEW"`, or `"ERROR"` — a non-`NONE` reason paired with a
   non-`BLOCKED` status is an invalid result.
3. Never invent a worker-specific value for this field — if none of the
   seven values fit, that's a signal the worker needs a genuinely new
   category added here first, not a local workaround.
4. Human-readable detail (which account is missing, which identifier is
   unavailable, etc.) still goes in `errors` / `follow_up_required` as
   before — `block_reason` is the machine-readable classification, not a
   replacement for the prose explanation.

The mapping a worker's result implies for Master Orchestrator:

- `status: "OK"` with `candidate_finding` populated → Master Orchestrator
  records `execution_status: "FINDING"`.
- `status: "OK"` with `candidate_finding: null` → Master Orchestrator
  records `execution_status: "PASS"`.
- `status: "BLOCKED"`, `block_reason: "SETUP"` → `execution_status:
  "BLOCKED_SETUP"`.
- `status: "BLOCKED"`, `block_reason: "INFORMATION"` → `execution_status:
  "BLOCKED_INFORMATION"`.
- `status: "BLOCKED"`, `block_reason: "CHECKPOINT"` → `execution_status`
  stays `"PLANNED"` (unchanged) and Master Orchestrator surfaces the
  unsatisfied checkpoint to the user rather than treating the test as
  resolved — this is a delegation the orchestrator should not have made
  yet, not a terminal outcome for the test.
- `status: "BLOCKED"`, `block_reason: "SCOPE"` or `"RULES"` → treat as a
  signal the orchestrator's own gating was inconsistent with what the
  worker independently derived (this should not happen if Phase 7 gated
  correctly); Master Orchestrator re-runs Scope Guard / re-checks
  `rule_permission_status` for this test rather than silently trusting
  either side.
- `status: "BLOCKED"`, `block_reason: "INPUT"` → Master Orchestrator
  treats its own `WorkerInput` write as suspect and regenerates it rather
  than retrying the same delegation unchanged.
- `status: "NEEDS_REVIEW"` or `"ERROR"` (`block_reason: "NONE"`) map onto
  themselves; Master Orchestrator decides the resulting `execution_status`
  case by case (e.g. `NOT_RUN` plus a note, or surfacing the error to the
  user). A worker that stops because of a 5xx, timeout, degraded latency, or
  other availability/transport anomaly (invariant #9) uses exactly this
  case — `status: "NEEDS_REVIEW"`, `block_reason: "NONE"` — never a
  fabricated `candidate_finding` and never a new `block_reason` value.

## FindingCandidate

Produced during testing, refined by Ineligible Finding Filter.

```json
{
  "title": "",
  "asset": "",
  "endpoint": "",
  "vulnerability_class": "",
  "prerequisites": [],
  "test_accounts": [],
  "requests": [],
  "responses": [],
  "observed_behavior": "",
  "expected_behavior": "",
  "security_boundary": "",
  "demonstrated_impact": "",
  "reproducibility": "",
  "evidence": [],
  "rule_references": []
}
```

This is the only finding shape. A test-type worker's vulnerability-class-
specific concepts (e.g. which principal acted, which boundary variable
changed, before/after state for a write) must map into these existing
fields rather than growing a parallel, worker-specific schema:

- acting principal / credential used → `test_accounts`
- the specific boundary variable changed (resource ID, org ID, role, etc.)
  and the expected vs. actual result → `expected_behavior` /
  `observed_behavior`
- which authorization boundary was crossed (ownership, tenant, role,
  function-level, etc.) → `security_boundary`
- raw requests/responses (redacted per invariant #13), before/after state
  for write tests, timestamps → `requests` / `responses` / `evidence`
- which program rule made this test permitted → `rule_references`

If a worker finds it genuinely cannot represent something it needs in these
fields, that's a signal to raise it for a contract change — not to invent a
worker-local field silently.
