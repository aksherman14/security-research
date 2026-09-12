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

## WorkerInput

What the Master Orchestrator writes to `jobs/<job_id>/inputs/<phase>-input.json`
before delegating to a worker skill.

```json
{
  "job_id": "",
  "test_id": "",
  "target": "",
  "scope_verdict": "ALLOW|DENY|UNCERTAIN",
  "rule_permission_status": "PERMITTED|PROHIBITED|NOT_ESTABLISHED",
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

`scope_verdict` and `rule_permission_status` are echoed here for
defense-in-depth: Master Orchestrator only ever delegates a test that is
already `PLANNED` (meaning both were already `ALLOW` / `PERMITTED`), but a
worker skill must still check both fields itself before acting and refuse to
proceed if either isn't affirmative — never assume a delegation implies
authorization (invariant #16).

## WorkerResult

What every worker skill writes to `jobs/<job_id>/outputs/<phase>-output.json`,
and mirrors as a short plain-text summary in its final response.

```json
{
  "test_id": "",
  "status": "OK|BLOCKED|NEEDS_REVIEW|ERROR",
  "requests_made": [],
  "observations": [],
  "evidence": [],
  "candidate_finding": null,
  "errors": [],
  "warnings": [],
  "follow_up_required": []
}
```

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
