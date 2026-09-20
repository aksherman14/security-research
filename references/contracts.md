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
    "authorization_model": {
      "policy_mode": "UNRESOLVED",
      "general_authorization_evidence": "",
      "mode_provenance": ""
    },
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

## Authorization concepts — structurally separate, never substitutable

**(Rules + Scope Semantics Hardening.)** Nine distinct concepts govern
whether a proposed test may run. Each is tracked independently; none may
stand in for another, and no single one is sufficient on its own:

| Concept | Where it lives | Answers |
|---|---|---|
| `PROGRAM_RESEARCH_AUTHORIZATION` | `authorization.authorized`/`verified_by_user` | Is security research against this program authorized at all? |
| `TECHNIQUE_PERMISSION` | `rules.authorization_model` + `rules.permitted_testing` (resolved via `resolve_technique_permission`, below) | Is *this specific category* of testing permitted? |
| `TECHNIQUE_PROHIBITION` | `rules.prohibited_testing` | Is this specific category explicitly forbidden? |
| `FINDING_ELIGIBILITY` | `eligibility.eligible_vulnerabilities`/`ineligible_vulnerabilities` | Is a finding of this class eligible for a bounty/reward if found? |
| `SAFE_HARBOR` | `authorization.authorization_source` (Safe Harbor text) | Is the researcher protected from legal action for good-faith research? |
| `ASSET_SCOPE` | `scope.*` (resolved via `resolve_scope`, below) | Is this specific asset a valid target at all? |
| `ACCOUNT_IDENTITY_RESTRICTIONS` | `rules.account_rules` | What identity/account constraints apply (own-accounts-only, etc.)? |
| `RATE_CADENCE_RESTRICTIONS` | `rules.rate_limits` (+ `rate-limit-cadence-governor`) | How fast/often may requests be sent? |
| `DATA_PII_RESTRICTIONS` | `rules.data_handling_rules` | What must happen if PII is encountered? |
| `THIRD_PARTY_RESTRICTIONS` | `rules.special_conditions` (+ Safe Harbor condition 4/third-party diligence) | Is this asset actually first-party, and is third-party infrastructure excluded? |

A `YES` on any one of these is never a `YES` on another. Concretely, all
four of these hold simultaneously and are not contradictions:

- A finding can be `FINDING_ELIGIBILITY`-eligible while the technique used
  to test for it is `TECHNIQUE_PROHIBITION`-prohibited or simply
  `TECHNIQUE_PERMISSION`-unestablished.
- `SAFE_HARBOR` can exist (the program broadly protects good-faith
  research) while a specific technique remains `TECHNIQUE_PROHIBITION`-prohibited.
- An asset can be `ASSET_SCOPE`-ALLOW while a particular action against it
  is `TECHNIQUE_PROHIBITION`-prohibited.
- A program can grant `PROGRAM_RESEARCH_AUTHORIZATION` broadly while
  explicitly carving out `TECHNIQUE_PROHIBITION`-prohibited techniques.

No worker may read one of these ten fields and answer for a different one
— `ineligible-finding-filter` never affects `rule_permission_status`,
`safe-harbor-authorization-verifier` never treats its own Safe Harbor
condition as satisfying condition 2 (technique permission) by itself, and
`attack-surface-planner` never infers `PERMITTED` from `eligibility` list
membership. See `resolve_technique_permission` immediately below for the
one canonical function that may ever set `rule_permission_status`.

## Technique permission resolution — policy modes and the canonical algorithm

`rules.authorization_model.policy_mode` is one of exactly three values,
determined by Program Rules Parser from the program's actual language —
**never from the platform (HackerOne/Bugcrowd/etc.) or from the program's
brand/name, only from what the text itself establishes**:

- **`GENERAL_AUTHORIZATION_WITH_EXCEPTIONS`** — the program's own text
  affirmatively authorizes security testing/research broadly (an
  open-world grant — e.g. "we authorize good-faith security testing of
  in-scope assets") and then separately enumerates specific
  prohibitions/exceptions. Requires `general_authorization_evidence` to
  hold the actual quoted/paraphrased sentence establishing the open-world
  grant — never set this mode on the strength of general Safe Harbor
  legal-non-prosecution language alone (Safe Harbor answers `SAFE_HARBOR`,
  not `TECHNIQUE_PERMISSION` — see above); the evidence must be a
  testing-authorization statement, not merely a won't-sue statement.
- **`EXPLICIT_ALLOWLIST`** — the program's text states or clearly implies
  that only enumerated techniques/actions are authorized ("only the
  following testing techniques are permitted: ...", "authorized testing is
  limited to: ..."). Everything not on that list is unestablished (or
  prohibited, if a separate prohibition names it), never permitted by
  virtue of not being prohibited.
- **`UNRESOLVED`** — the text does not clearly establish either an
  open-world grant or an allowlist (e.g. the program merely "welcomes
  reports" without ever authorizing testing activity itself, or the
  authorization language is genuinely ambiguous/self-contradictory). This
  is the required default when the parser cannot confidently determine
  which of the other two applies — **never guess between the two others
  when the text doesn't clearly support one.**

`mode_provenance` records *why* the parser chose this mode (which sentence,
and why it was read as open-world vs. allowlist vs. neither) — an
unsupported mode value with empty `mode_provenance` is itself a defect a
downstream reader should treat as `UNRESOLVED`, never trust at face value.

**`resolve_technique_permission(program_context, category)` is the one
canonical function that may ever produce a `rule_permission_status` value**
(`tests/test_api_authorization_integration.py`). No worker, including
`attack-surface-planner`, may compute this status by any other logic, and
Master Orchestrator may never override its output by prose reasoning
("this seems like it should be fine given the Safe Harbor language").
Algorithm, checked in this exact order:

1. If `category` matches an entry in `rules.prohibited_testing` →
   `PROHIBITED`. **This check runs first, unconditionally** — an explicit
   prohibition wins even over an explicit `permitted_testing` entry naming
   the same category (contradictory source data fails closed toward the
   more conservative reading, never the more permissive one).
2. Else if `category` matches an entry in `rules.permitted_testing` →
   `PERMITTED` (an explicit, specific allowlist entry — this holds
   regardless of `policy_mode`).
3. Else, consult `policy_mode`:
   - `GENERAL_AUTHORIZATION_WITH_EXCEPTIONS` **with a non-empty
     `general_authorization_evidence`**: `PERMITTED`, citing that evidence —
     the open-world grant, having already cleared the prohibition check in
     step 1, extends to this category. This is the **one deliberate,
     narrow, evidence-gated exception** to "silence is never permission":
     the evidence for permission here is not silence, it is the affirmative
     open-world sentence itself. **The evidence requirement is load-bearing,
     not incidental:** if `general_authorization_evidence` is missing,
     empty, or not a non-blank string, the mode is treated as malformed and
     falls through to the fail-closed `NOT_ESTABLISHED` default below —
     `policy_mode` being the literal string
     `GENERAL_AUTHORIZATION_WITH_EXCEPTIONS` never by itself grants
     `PERMITTED`; only the mode *together with* its required evidence does.
     This holds unless an earlier step (an explicit prohibition, or an
     explicit `permitted_testing` entry for this same category) already
     resolved the category first.
   - `EXPLICIT_ALLOWLIST`: `NOT_ESTABLISHED` (the category was not on the
     enumerated list, and this policy mode's whole premise is that nothing
     outside the list is authorized).
   - `UNRESOLVED`, or `policy_mode` absent/malformed/unrecognized:
     `NOT_ESTABLISHED` — the original, fully backward-compatible behavior
     for a `ProgramContext` that never populates `authorization_model` at
     all.

**This function never reads `eligibility.eligible_vulnerabilities`/
`ineligible_vulnerabilities` at all** — bounty/reward eligibility cannot
influence technique permission by construction, not merely by convention
(`tests/test_api_authorization_integration.py` proves this structurally, the same
AST-based absence-proof pattern Skills 13–16 already use for their own
prohibited fields). A vulnerability class named in `eligibility` and never
mentioned in `rules.permitted_testing`/`prohibited_testing` still resolves
exactly as step 3 says for the current `policy_mode` — eligibility-list
membership is not itself evidence of anything for this function.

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
      "execution_status": "CANDIDATE|PLANNED|RUNNING|PASS|FAIL|FINDING|SKIPPED_RULE|SKIPPED_SCOPE|SKIPPED_NOT_APPLICABLE|BLOCKED_SETUP|BLOCKED_INFORMATION|BLOCKED_RULES|NOT_RUN",
      "rationale": "",
      "evidence_references": [],
      "candidate_provenance_hash": ""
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
  ],
  "required_human_decisions": [
    { "...": "HumanDecisionRequirement" }
  ]
}
```

`required_human_decisions` holds every `HumanDecisionRequirement` (see
below) created for this job — `AUTOMATION_PERMISSION`, `SAFETY_CHECKPOINT`,
`FINDING_VALIDITY`, and `SUBMISSION_SIGNOFF` alike — appended, never
overwritten in place; a superseded or expired entry stays in this array
with its `status` updated, for the audit trail. Master Orchestrator owns
and sequences this array exactly as it owns the rest of `job_state.json` —
a worker may request that Master create a new `REQUIRED` entry, but never
writes to this array itself.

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

**Candidate provenance (Master Orchestrator audit, Fix 5).** The CANDIDATE
→ PLANNED gate above only checks a candidate's `scope_status`/
`rule_permission_status` *values* — nothing about that check, by itself,
establishes that the candidate genuinely came from `attack-surface-planner`
rather than being hand-constructed by Master itself (a self-invented
candidate's fields look structurally identical either way). This is the
exact same shape of gap `provenance_hash` closed for
`HumanDecisionRequirement` (Fix 1, "Structural provenance" above), applied
here to `planned_tests` output:

- `candidate_provenance_hash` is a deterministic SHA-256 over the
  candidate's own canonical JSON (sorted keys, compact separators),
  excluding only `candidate_provenance_hash` itself and `execution_status`
  — `execution_status` is excluded because it is Master's own, legitimately
  mutated field (this exact CANDIDATE → PLANNED transition); hashing it
  would break the instant Phase 7 does its documented job.
- The one function that legitimately computes it is
  `mint_candidate_provenance` (`tests/test_attack_surface_planner.py`),
  called by `attack-surface-planner` as the literal last step before a
  candidate leaves its `WorkerResult`.
- **Phase 7 must independently recompute this hash from the candidate it is
  about to gate (`verify_candidate_provenance`/`phase7_accept_candidate`,
  same file) and refuse it — never treat it as `PLANNED`, `SKIPPED_*`, or
  `BLOCKED_*`, just absent from consideration — on any absent or mismatched
  hash, before consulting `scope_status`/`rule_permission_status` at all.**
  A candidate this check refuses is not a new `execution_status` value; it
  never reaches a `planned_tests` entry Master keeps.
- The one documented exception is unaffected: Master's own direct
  construction of an Endpoint Discovery `REQUEST` / GraphQL Discovery
  `ACTIVE` candidate (`master-orchestrator/SKILL.md`, Phase 7's hard rule)
  is gated by that worker's own preflight, not this mechanism — this
  candidate-provenance check applies specifically to the
  `attack-surface-planner`-derived path.

**Phase 7 decision provenance (H1 pre-dispatch trust diagnostic fix) — a
second, separate layer from Planner provenance above.**
`candidate_provenance_hash` proves a candidate's identity/origin came from
`attack-surface-planner`; it says nothing about *why* `execution_status`
currently reads `PLANNED` — `execution_status` is deliberately excluded
from that hash so Phase 7 can legitimately set it, but that same exclusion
means nothing stopped a `planned_tests` entry canonical Phase 7 actually
left `BLOCKED_SETUP`/`BLOCKED_INFORMATION`/`SKIPPED_NOT_APPLICABLE` from
being hand-edited back to `PLANNED` afterward while
`candidate_provenance_hash` still recomputed cleanly. `phase7_decision_hash`
closes this:

- It is a deterministic SHA-256 over exactly the fields a Phase 7 decision
  binds: `candidate_provenance_hash` (so a decision proof cannot be grafted
  onto a different candidate), `scope_status`, `rule_permission_status`,
  `phase7_environment_ok`, `phase7_applicable`, `phase7_stopping_condition`,
  and the resulting `execution_status` itself.
- The one function that legitimately produces it is `mint_phase7_decision`
  (`tests/test_attack_surface_planner.py`), which computes the verdict by
  calling `phase7_accept_candidate` — the one and only place the actual
  verdict logic lives — never accepting a caller-supplied verdict as fact.
- `verify_phase7_decision` (same file) recomputes this hash from a
  candidate's own current fields and compares. An absent, non-string, or
  mismatched hash fails verification, exactly like `verify_candidate_
  provenance` above.
- Planner provenance and Phase-7 decision provenance are independently
  verified and neither substitutes for the other: a candidate can hold
  valid Planner provenance and still fail decision provenance (e.g.
  hand-edited back to `PLANNED` after a genuine non-`PLANNED` verdict, or
  never decided by Phase 7 at all) — canonical Phase 7 remains the sole
  owner of the authoritative candidate verdict; this hash only lets Phase 8
  later prove that verdict is what it is currently looking at.

**Phase 8 verifies both provenance layers
(`phase8_predispatch_verify_candidate`, `tests/test_attack_surface_planner.py`)
for every ordinary Planner-derived candidate**, in this order, immediately
before dispatch construction: (1) `verify_candidate_provenance`; (2)
`verify_phase7_decision` — checked before the status check below
specifically so a candidate with no decision proof at all is refused for
that reason, never mistaken for one Phase 7 genuinely evaluated and
correctly left non-`PLANNED`; (3) `execution_status == "PLANNED"`. Failing
any of these fails closed; the candidate must return to Phase 7 (or Phase
5) for a fresh, genuine mint — never repaired by minting a replacement hash
outside `attack-surface-planner`/Phase 7 themselves.

**`build_worker_input()` mechanically performs and requires this
verification (H1 P1 remediation) — it is not satisfied by caller
discipline alone.** For every ordinary Planner-derived candidate,
`build_worker_input()` (`tests/test_api_authorization_integration.py`)
itself invokes `phase8_predispatch_verify_candidate()` before constructing
anything, and raises `Phase8VerificationRefused` — no `WorkerInput` is
constructed — on any failure. Phase 8 verification is therefore a property
of `WorkerInput` construction itself: there is no separate, standalone
`phase8_predispatch_verify_candidate()` call left in front of it for a
caller to forget, because construction performs the check itself, every
call, recomputing both hashes from the candidate's own current fields.
**Ordinary Planner-derived candidates cannot rely on caller discipline
alone to skip Phase 8.**

The one documented exemption is unchanged and equally narrow: a candidate
with `vulnerability_class == ""` **and** no `candidate_provenance_hash` key
at all (structurally, Master's own direct construction of an Endpoint
Discovery `REQUEST` / GraphQL Discovery `ACTIVE` candidate, which never
passed through `mint_candidate_provenance`) skips this mechanical check and
is gated by that worker's own preflight instead. This exemption test is
structural, not an authenticated or unforgeable signal — it defeats the one
caller-discipline gap this fix closes (blanking `vulnerability_class` alone
on a genuine ordinary candidate does not grant exemption, because its
still-present `candidate_provenance_hash` now mismatches), but it cannot
detect a caller that strips *every* Planner-provenance field before calling
`build_worker_input()`, which is then structurally indistinguishable from a
genuine exempt candidate. That is the same standing, accepted class of
limitation already documented above for `candidate_provenance_hash`: these
are public, callable reference functions and deterministic hashes, not a
sealed, privileged minting service. They deterministically reject
accidental or careless tampering; they do not stop Master itself, in bad
faith, deliberately reimplementing the same logic by hand.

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

**`graphql_action_class` (additive, `graphql-discovery` only).** A single,
optional `WorkerInput` field, following the exact same additive-growth
pattern the `HEAD`/`OPTIONS` enum extension above and OPR's `ownership_method`
discriminator (below) already established: harmless and unread by every
worker except `graphql-discovery`, which uses it (only when `http_method ==
"POST"`) to select exactly one of three sanctioned active discovery classes
— `GRAPHQL_TYPENAME_PROBE`, `GRAPHQL_INTROSPECTION_PROBE`, or
`GRAPHQL_KNOWN_OPERATION_ERROR_PROBE`. See
`.claude/skills/graphql-discovery/SKILL.md` for the full contract. Two
further additive, `graphql-discovery`-only fields nest under `environment`
for the same reason `controlled_objects`' ownership discriminators do:
`environment.graphql_known_operation` (an already passively-observed
operation, required and structurally kind-checked for the third class only)
and `environment.graphql_discovery_budget` (a small numeric active-request
budget local to this worker — no canonical numeric request-budget primitive
exists elsewhere in this project for it to reuse). None of these three
fields is a `vulnerability_class` value, and `graphql-discovery` never
receives, or needs, a row in the routing table below — it is a
discovery/inventory worker, invoked directly by name exactly like
`endpoint-discovery` (see that rule stated explicitly further down this
file).

## HumanDecisionRequirement

Canonical, shared structure for a decision that only a human may make. See
`human-control-policy.md` for the governing principle this implements:
**judgment-heavy decisions remain human-controlled; mechanical work may be
automated.** Four categories of decision are permanently non-delegable — no
worker, adapter, validator, reporter, Master shortcut, confidence threshold,
historical pattern, trusted mode, or future automation feature may produce
an `APPROVED` status for any of them on a human's behalf.

```json
{
  "decision_id": "",
  "decision_type": "AUTOMATION_PERMISSION|SAFETY_CHECKPOINT|FINDING_VALIDITY|SUBMISSION_SIGNOFF",
  "status": "REQUIRED|APPROVED|REJECTED|EXPIRED|SUPERSEDED",
  "requested_at": "",
  "decided_at": "",
  "decision": "",
  "rationale": "",
  "evidence_references": [],
  "applies_to": "",
  "decided_by": "",
  "policy_snapshot_reference": "",
  "decided_via_channel": "",
  "provenance_hash": ""
}
```

`decided_via_channel` and `provenance_hash` are additive fields (Master Orchestrator audit, Fix 1) — see "Structural provenance" below. Every other field's meaning is unchanged.

`decision_type` — exactly one of:

- `AUTOMATION_PERMISSION` — whether autonomous/tool-driven live testing
  activity may proceed at all in this engagement (see "Automation
  permission and policy snapshots" below). `applies_to` names the
  engagement/`job_id` (v1 is engagement-wide, not per-asset/per-technique).
- `SAFETY_CHECKPOINT` — the per-test safety/risk checkpoint invariant #7
  already requires before intrusive/state-changing testing. `applies_to`
  names the specific `test_id`.
- `FINDING_VALIDITY` — whether a candidate is a valid, reportable finding.
  `applies_to` names the candidate (see "CandidateReviewPackage" below).
- `SUBMISSION_SIGNOFF` — whether a completed report may be submitted.
  `applies_to` names the specific finding/report — never the engagement as
  a whole (see "Submission sign-off boundary" below).

`status` — exactly one of:

- `REQUIRED` — the initial status of every newly created decision. A
  worker/subagent may create a `REQUIRED` decision request when its work
  surfaces the need for one (e.g. a candidate finished mechanical
  validation and needs `FINDING_VALIDITY` review). **A worker/subagent may
  never itself transition a decision to `APPROVED`.**
- `APPROVED` — can only originate through the designated human-decision-
  input path (in this repository, Master Orchestrator, and only at the
  moment it records the user's own explicit textual approval for that exact
  decision — see `master-orchestrator/SKILL.md`).
- `REJECTED` — likewise represents explicit human judgment, recorded the
  same way `APPROVED` is.
- `EXPIRED` — an existing decision that is no longer valid because relevant
  state or policy changed underneath it (see the material policy change
  rule below for `AUTOMATION_PERMISSION`). Never deleted — stays in the
  audit trail.
- `SUPERSEDED` — a newer decision request replaced an older, now-obsolete
  outstanding (or resolved-but-stale) request for the same `applies_to` +
  `decision_type`. Never deleted — stays in the audit trail.

Rules:

1. **Absence of a decision is never approval.** No `applies_to` target may
   proceed past a gate that requires a given `decision_type` unless a
   `HumanDecisionRequirement` for it exists **and** its `status ==
   APPROVED`, checked fresh every time (never cached as "already handled"
   from a different, even superficially similar, decision).
2. A boolean like `human_signoff_required: true/false` is never the
   authority for whether a decision is satisfied — the
   `HumanDecisionRequirement` object itself, specifically its current
   `status`, is authoritative. Do not add or rely on a shortcut boolean
   anywhere in this pipeline.
3. `rationale` is required (non-empty) whenever the decision is `APPROVED`
   or `REJECTED` in any case where fail-closed evidence pointed away from
   approval (see the `AUTOMATION_PERMISSION` + 3a classification rule
   below, and `FINDING_VALIDITY`/`SUBMISSION_SIGNOFF` review generally). The
   framework itself must never author this rationale on the human's behalf
   — it is the human's own stated reasoning, recorded verbatim or in close
   paraphrase of what they actually said.
4. `decided_by` must be explicit and auditable — see "Submission sign-off
   boundary" below for why `SUBMISSION_SIGNOFF` in particular cannot reuse a
   `FINDING_VALIDITY` approval's `decided_by`/decision event.
5. **A `HumanDecisionRequirement` is never trusted on the strength of its
   own claimed fields** — see "Structural provenance" immediately below.
   Rule 1 above ("absence of a decision is never approval") has a sibling:
   *presence of a decision, by itself, is never approval either* — a record
   must also independently verify.

## Structural provenance

`job_state.json` is a plain file Master Orchestrator edits directly
(`transition_decision`'s channel gate governs who is *permitted* to write
`APPROVED`/`REJECTED` at call time — it says nothing about what a
*downstream reader* does when it later encounters a record on disk). A
hand-typed `{"status": "APPROVED", ...}` object that never went through
`create_decision_request`/`transition_decision` at all is otherwise
indistinguishable from a genuine one by shape alone. This happened three
times in the Capital One engagement (`jobs/job-20260917T221125Z-capitalone-
testb-anon-get/AUDIT.md`, Part 1) and was only caught because Safe Harbor
found the record *semantically* suspicious (a circular `evidence_references`
entry, a just-in-time edit) — a heuristic an LLM subagent happened to
notice, not a mechanical rejection every consumer performs identically
every time.

`provenance_hash` closes this, extending the exact mint/validate hashing
pattern `Tier3BootstrapAuthorization` already established
(`tests/test_tier3_bootstrap_authorization.py`'s `canonical_hash`) to this
narrower, lifecycle-mutable object:

- `create_decision_request` and `transition_decision`
  (`tests/test_human_control_foundation.py`) are the only two functions
  that ever compute `provenance_hash` — a deterministic SHA-256 over the
  record's own canonical JSON (sorted keys, compact separators),
  **excluding only `provenance_hash` itself**. `decided_via_channel`
  records the channel that produced the record's *current* status
  (including a mechanical `SUPERSEDED`/`EXPIRED` transition, not only a
  human one) and is itself part of what gets hashed.
- **Every consumer of a `HumanDecisionRequirement` must call
  `verify_decision_provenance` — recompute the hash from the record's own
  current fields and compare — before trusting anything else about the
  record.** An absent, non-string, or mismatched hash means verification
  fails; the record is treated exactly as absent, never as "probably fine."
  In this repository's reference layer, that is every one of:
  `automation_permission_valid`, `project_safety_checkpoint`,
  `promote_to_accepted_finding`, `authorize_submission`
  (`tests/test_human_control_foundation.py`), and
  `_require_approved_decision`
  (`tests/test_tier3_bootstrap_authorization.py`, the Tier-3 bootstrap
  path's own consumer). Safe Harbor and the rate-limit/cadence governor do
  not read raw `HumanDecisionRequirement` objects at all today — Master
  projects only already-verified booleans into their `WorkerInput`
  (`human_checkpoint`, the automation-permission gate) — so there is
  nothing to wire there directly; if a future worker ever reads one
  directly, it inherits this same obligation, no exceptions.
- This is additive to, never a replacement for, the existing
  `HUMAN_DECISION_CHANNEL` gate in `transition_decision`: that gate still
  controls who may *write* `APPROVED`/`REJECTED`; `provenance_hash`
  controls whether anyone who later *reads* a record can trust that its
  current fields actually came from that write.
- **Limit, stated plainly:** this is an integrity check, not a secret-keyed
  authentication check — there is no HMAC key, only a public, documented
  hash algorithm. It deterministically rejects anything not produced by
  literally calling `create_decision_request`/`transition_decision`
  (accidental hand-typing, the failure mode actually observed), which is
  the entire point; it does not stop an adversary with source-code access
  who deliberately reimplements the same hash function by hand — but doing
  that *is* calling the real function, not bypassing it.

**Human-origin authentication — reviewed, not solved (Master Orchestrator
audit, integration-fix review).** This review looked specifically for an
existing, authoritative event/tool boundary this project could bind
`HumanDecisionRequirement` to — something representing an actual human
response that Master itself cannot mint, distinct from the file-based
integrity check above. **None exists in this project's current
architecture.** The genuine human-turn boundary lives one layer up, in the
host agent harness's own transcript (a real user-authored chat turn or a
tool-response payload the harness itself populates, which the assistant
process cannot forge) — but nothing in this repository's file-based data
model (`job_state.json`, the mint/verify functions above) has any
visibility into that transcript or reads from it. Every function in this
project — `create_decision_request`, `transition_decision`,
`verify_decision_provenance`, and every consumer — operates purely on JSON
content Master itself chooses to write; there is no second, independent
process in this repository that observes the harness transcript and
attests to it. Building one would be a genuine architecture change (a
separate, harness-transcript-reading verifier, external to Master's own
write path) — out of scope for this review, and not attempted here,
specifically to avoid manufacturing false confidence: adding another
value Master itself computes and stores (a second unkeyed hash, a nonce
kept beside the record, a self-signed token) would not close this gap, it
would only add a second thing indistinguishable in kind from the first.
**Accurate summary of what `provenance_hash` protects today:** accidental
hand-typing/omission, post-mint field tampering (including the new
`rationale`/`evidence_references` fields — see "Candidate provenance"
below), cross-test/cross-action/cross-decision-type reuse (via `applies_to`
and `decision_type`, independently checked by every consumer). **What it
does not protect against:** Master itself, in good or bad faith,
fabricating an entire `HumanDecisionRequirement` end-to-end and correctly
computing its own hash — the record would verify cleanly because nothing
external to Master's own write attests that `decided_via_channel ==
"human_decision_input"` corresponds to a real human turn. This remains a
standing P1, not a P0, because the fabrication scenario requires Master
itself to misrepresent what happened — the same trust boundary every other
prose instruction in this project already rests on (e.g. "you are the
designated human-decision-input path," "never author the JSON object by
hand") — rather than a bypass an external actor could exploit without
Master's own cooperation.

## Automation permission and policy snapshots

`AUTOMATION_PERMISSION` is **engagement-wide** in v1 — not per-asset or
per-technique. Exactly one live `AUTOMATION_PERMISSION` decision governs
whether Master may dispatch *any* autonomous live action in the current
engagement; it is a prerequisite layered on top of (never a substitute for)
the existing per-action gate (Scope Guard → 3a →
`rate-limit-cadence-governor` → checkpoint, per
`master-orchestrator/SKILL.md`).

An `AUTOMATION_PERMISSION` decision authorizes autonomous live activity
only when **all** of the following hold, re-checked immediately before
every live dispatch — never cached across dispatches:

```
(decision_type == "AUTOMATION_PERMISSION")
AND (status == "APPROVED")
AND (applies_to == <this engagement's job_id>)
AND (policy_snapshot_reference == <current authoritative policy snapshot>)
```

Passive/local/offline analysis (parsing, planning, PLAN-mode setup
identification, etc.) never needs this decision — only an actual live
network dispatch does: a Phase 8 test, an Endpoint Discovery `REQUEST`, or
a Test Environment Builder `EXECUTE` action.

**This is a positive allowlist check on all four conjuncts, not an
exclusion check on any one of them.** The implementation must read as "all
four of these exact things are true," never as a shortcut equivalent to
`status != "REJECTED"`, `status not in {"REQUIRED", "REJECTED", "EXPIRED",
"SUPERSEDED"}`, "a decision object exists," or any other truthy/blocklist
form. Those forms are wrong even when they happen to agree with the
allowlist on today's five-value `status` enum, because they silently
authorize dispatch for any *future* status value nobody has reasoned about
yet — the allowlist form fails closed on an unrecognized value by
construction; a blocklist form fails open on one.

### Material policy change

`policy_snapshot_reference` is a fingerprint/identifier of the normalized
`program_context` at the moment `AUTOMATION_PERMISSION` was approved. Any
**material** change to normalized policy since that snapshot expires the
approval (`status` becomes `EXPIRED`) — a fresh decision must be requested
and approved against the new snapshot before autonomous live activity may
resume. A change is material when it affects any of:

- asset scope entries (`scope.in_scope_assets`, `scope.wildcard_rules`)
- out-of-scope entries (`scope.out_of_scope_assets`)
- exclusions / ineligible findings (`eligibility.ineligible_vulnerabilities`)
- technique permissions/prohibitions (`rules.permitted_testing`,
  `rules.prohibited_testing`)
- scanner/tool/automation restrictions (`rules.automation_rules`)
- rate/concurrency restrictions (`rules.rate_limits`)
- safe-harbor/authorization language (`authorization.*`)
- account/environment requirements (`rules.account_rules`,
  `environment.*`)
- IP/VPN/region/header/testing-window requirements
  (`rules.special_conditions`, `rules.testing_hours`)
- third-party/customer-data restrictions (`rules.data_handling_rules`)
- destructive/high-impact testing rules (`rules.special_conditions`)
- relevant disclosure/submission requirements
  (`eligibility.duplicate_policy`, `eligibility.severity_requirements`)

A change confined to whitespace, formatting, field ordering, page
timestamps (`metadata.parsed_at`, `metadata.rules_last_verified`), or other
cosmetic metadata is **not** material and must not expire an existing
approval. Compute the fingerprint over a normalized projection of
`program_context` that excludes exactly these cosmetic fields — sort
list/object keys, drop the cosmetic fields above, then hash or otherwise
derive a stable reference from what remains. This project has no diff
engine and does not need one for v1: the rule above is the canonical test
for "material," applied by Master Orchestrator (see
`master-orchestrator/SKILL.md`) whenever it re-parses or re-confirms
program rules, not a free-form judgment call made differently each time.

### Raw-content policy drift (conservative fallback)

The normalized material fingerprint above is a *projection* — it only
represents the specific fields this document currently knows to treat as
material. It cannot prove that nothing else in the raw policy content
changed; a change the projection doesn't yet model is invisible to it by
construction. To avoid silently trusting an incomplete projection, Master
also maintains a second, independent fingerprint over the raw retrieved
policy content itself, syntactically normalized only — whitespace-only
differences, formatting-only differences, key ordering in structured
content, and known retrieval metadata/timestamps (e.g. a fetch
timestamp) are ignored where they can be safely separated from content,
but **no semantic/AI equivalence judgment is attempted**: two raw texts
that differ in any other way produce different raw-content fingerprints,
full stop.

Whenever Master re-parses or re-confirms program rules, compare both
fingerprints against the values recorded when the current
`AUTOMATION_PERMISSION` was approved:

- **Material fingerprint changed** (regardless of the raw fingerprint) →
  the existing approval `EXPIRED`, exactly as above. A fresh decision
  against the new material snapshot is required.
- **Material fingerprint unchanged, raw-content fingerprint unchanged** →
  the existing approval remains valid and usable; nothing to do.
- **Material fingerprint unchanged, but raw-content fingerprint changed**
  → this is exactly the case the material projection could not see. Do
  **not** silently keep authorizing live traffic on the existing approval,
  and do not invent a new canonical `HumanDecisionRequirement.status` for
  it (the status vocabulary is closed at five values). Instead, Master's
  own pre-dispatch check returns a local, non-canonical control result —
  `POLICY_DRIFT_REVIEW_REQUIRED` — meaning: zero further autonomous live
  dispatch on this `AUTOMATION_PERMISSION` until a human reviews what
  changed in the raw content and either confirms it's immaterial (at which
  point Master records the new raw fingerprint as the reviewed baseline,
  same approval, same material snapshot) or the review surfaces something
  that should have been material, in which case treat it as a material
  change instead (`EXPIRED`, fresh decision required). This is a
  conservative, fail-closed hold, not a rejection of the existing
  decision — the decision itself is untouched; only further dispatch
  against it pauses.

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

OAuth/OIDC/authentication/session-boundary categories, routed to
`oauth-authentication-testing` (this worker's Slice 1 is PLAN-only — a
routing entry here means Master may *delegate* a `PLANNED` test of one of
these classes to this worker, not that the worker can currently execute
one; see that worker's own `SKILL.md` for its Slice 1 capability limit):

- `OAUTH_REDIRECT_URI_VALIDATION`
- `OAUTH_STATE_VALIDATION`
- `OAUTH_NONCE_VALIDATION`
- `OAUTH_CODE_BINDING`
- `OAUTH_CODE_REPLAY`
- `OAUTH_PKCE`
- `OAUTH_TOKEN_LEAKAGE`
- `OAUTH_TOKEN_AUDIENCE`
- `OAUTH_TOKEN_CONFUSION`
- `OAUTH_REFRESH_TOKEN_HANDLING`
- `OAUTH_REVOCATION_CONSISTENCY`
- `OAUTH_SCOPE_ENFORCEMENT`
- `OAUTH_CONSENT_BOUNDARY`
- `OAUTH_ACCOUNT_LINKING`
- `OAUTH_CLIENT_CONFUSION`
- `LOGIN_CSRF`
- `SESSION_FIXATION`
- `SESSION_INVALIDATION`
- `PASSWORD_RESET_LOGIC`
- `ACCOUNT_RECOVERY_LOGIC`
- `MFA_FLOW_LOGIC`
- `DEVICE_SESSION_PERSISTENCE`
- `CROSS_TENANT_TOKEN_REUSE`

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
| `OAUTH_REDIRECT_URI_VALIDATION` | `oauth-authentication-testing` |
| `OAUTH_STATE_VALIDATION` | `oauth-authentication-testing` |
| `OAUTH_NONCE_VALIDATION` | `oauth-authentication-testing` |
| `OAUTH_CODE_BINDING` | `oauth-authentication-testing` |
| `OAUTH_CODE_REPLAY` | `oauth-authentication-testing` |
| `OAUTH_PKCE` | `oauth-authentication-testing` |
| `OAUTH_TOKEN_LEAKAGE` | `oauth-authentication-testing` |
| `OAUTH_TOKEN_AUDIENCE` | `oauth-authentication-testing` |
| `OAUTH_TOKEN_CONFUSION` | `oauth-authentication-testing` |
| `OAUTH_REFRESH_TOKEN_HANDLING` | `oauth-authentication-testing` |
| `OAUTH_REVOCATION_CONSISTENCY` | `oauth-authentication-testing` |
| `OAUTH_SCOPE_ENFORCEMENT` | `oauth-authentication-testing` |
| `OAUTH_CONSENT_BOUNDARY` | `oauth-authentication-testing` |
| `OAUTH_ACCOUNT_LINKING` | `oauth-authentication-testing` |
| `OAUTH_CLIENT_CONFUSION` | `oauth-authentication-testing` |
| `LOGIN_CSRF` | `oauth-authentication-testing` |
| `SESSION_FIXATION` | `oauth-authentication-testing` |
| `SESSION_INVALIDATION` | `oauth-authentication-testing` |
| `PASSWORD_RESET_LOGIC` | `oauth-authentication-testing` |
| `ACCOUNT_RECOVERY_LOGIC` | `oauth-authentication-testing` |
| `MFA_FLOW_LOGIC` | `oauth-authentication-testing` |
| `DEVICE_SESSION_PERSISTENCE` | `oauth-authentication-testing` |
| `CROSS_TENANT_TOKEN_REUSE` | `oauth-authentication-testing` |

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

`safe-harbor-authorization-verifier` (Skill #3a) additionally requires, for
its own condition 4 only, a discriminated `ownership_method`
(`MECHANICALLY_VERIFIED` or `HUMAN_ATTESTED` — see that worker's SKILL.md
and `ownership-provenance-resolver/SKILL.md`) on any object it must resolve
ownership for; a bare `researcher_controlled: true` with no such
discriminator never satisfies 3a's ownership condition by itself, even
though it remains sufficient for every other worker's own
`researcher_controlled` check above. This is an additive requirement local
to 3a's own boundary, not a change to the generic rule in this section.

**A third, narrower discriminator — `TIER3_BOOTSTRAP_ATTESTED`.** Ordinary
condition 4 has exactly two ways to resolve `true` for a general candidate
(above). A single, structural exception exists for one specific, otherwise
unreachable case: minting a Tier 3 `HUMAN_ATTESTED` `OwnershipProvenanceRecord`
requires an already-verified nonce-echo corroboration entry
(`ownership-provenance-resolver/SKILL.md`), which can only be produced by
dispatching `CorroborationExecutor` — and that dispatch is itself gated
exactly like any other live request, including condition 4
(`master-orchestrator/SKILL.md`, "Tier 3 corroboration"). Condition 4 would
therefore have nothing to point to for the one request whose entire purpose
is to produce the evidence condition 4 eventually needs.

`TIER3_BOOTSTRAP_ATTESTED` closes this gap without touching ordinary
condition 4 semantics: a third `ownership_method` value, recognized by 3a
**only** for a `controlled_objects` entry whose `candidate_id` and
`action_class` exactly match a validated `Tier3BootstrapAuthorization` (see
`tests/test_tier3_bootstrap_authorization.py`) — a distinct object type,
never an `OwnershipProvenanceRecord`, never accepted by
`ownership-provenance-resolver`'s own mint/validate functions as
`HUMAN_ATTESTED` evidence or a substitute provenance method, and never
added to this project's `PROVENANCE_METHODS`. It authorizes **only** the
exact `(job_id, test_id, candidate_id, action_class, approved_endpoint)`
tuple it was minted for — never an ordinary vulnerability-test dispatch,
never a different candidate (including reuse against another already-
`PLANNED` test's own dispatch), and never anything beyond the single
pinned `CorroborationExecutor` bootstrap request. Minting one requires,
all explicit: mechanical `TIER_3_TUNNEL` locality classification with a
genuinely loopback declared origin; exact job/test/candidate/action-class
binding; `purpose`/`control_basis`/`human_attester`; `egress_beyond_loopback_excluded
== true` (no `SAFETY_CHECKPOINT` fallback the way an ordinary
`HUMAN_ATTESTED` record's ownership resolution has); entry through
`HUMAN_DECISION_CHANNEL`; `scope_verdict == ALLOW` and
`rule_permission_status == PERMITTED` for that exact candidate; an
independently-tracked, unexhausted cadence budget with `cadence_decision
== CONTINUE`; an `APPROVED`, engagement-wide `AUTOMATION_PERMISSION`
(`applies_to == job_id`); and a distinct, `APPROVED`, candidate-specific
`AUTOMATION_PERMISSION` and `SAFETY_CHECKPOINT` (both `applies_to ==
candidate_id`). Missing, malformed, mismatched, stale, or misapplied input
on any one of these fails closed — this is a real, validated, auditable,
hash-bound ownership input with narrower authority than `HUMAN_ATTESTED`,
never an `if purpose == "..."` shortcut around condition 4.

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

## CandidateReviewPackage and the finding-validity boundary

No mechanical validator may create an accepted finding. The pipeline is:

```
FindingCandidate
  -> mechanical validation
  -> CandidateReviewPackage
  -> HumanDecisionRequirement(FINDING_VALIDITY)
  -> only APPROVED (decision == "ACCEPT_AS_FINDING") may produce AcceptedFinding
```

This section documents the shared shape sufficient for a future
finding-validity-review skill to implement against; it does not require
that skill to exist yet.

```json
{
  "plain_language_summary": "",
  "identity_context": {
    "candidate_id": "", "program": "", "asset": "", "endpoint": "",
    "vulnerability_class": "", "involved_principals": [],
    "policy_snapshot_reference": ""
  },
  "reproduction": {
    "minimal_steps": [], "sanitized_requests": [], "sanitized_responses": [],
    "controlled_object_provenance": [], "expected_behavior": "",
    "observed_behavior": "", "reproduction_count": 0,
    "reproduction_consistent": null
  },
  "evidence": {
    "redacted_evidence_references": [], "before_after_state": [],
    "timestamps": [], "request_ids": [], "artifact_references": [],
    "third_party_data_status": "NONE|PRESENT|UNKNOWN"
  },
  "mechanical_assessment": {
    "proposed_class": "", "confidence": 0.0, "false_positive_checks": [],
    "expected_behavior_checks": [], "alternate_explanations": []
  },
  "impact_hypothesis": {
    "potential_attacker_capability": "", "prerequisites": [],
    "privilege_boundary": "", "possible_blast_radius": "",
    "proven_facts": [], "hypotheses": []
  },
  "duplicate_disclosure": {
    "duplicate_check_result": "", "public_disclosure_result": "",
    "related_findings": [], "confidence": 0.0
  },
  "program_eligibility": {
    "scope_entry": "", "exclusions": [], "technique_permission": "",
    "automation_permission_decision_reference": "", "special_rules": []
  },
  "novelty_consistency": {
    "similarity_to_prior_candidates": [], "decision_consistency_concerns": []
  },
  "machine_recommendation": {
    "recommendation": "REPORTABLE|NOT_REPORTABLE|UNCERTAIN", "confidence": 0.0,
    "supporting_evidence": [], "contrary_evidence": []
  }
}
```

`machine_recommendation` is **advisory only** — it may never itself produce
`AcceptedFinding`, no matter how high `confidence` is or how strongly
`supporting_evidence` outweighs `contrary_evidence`.

The `HumanDecisionRequirement(FINDING_VALIDITY)`'s `decision` field takes
one of:

- `ACCEPT_AS_FINDING`
- `REJECT_EXPECTED_BEHAVIOR`
- `REJECT_NO_IMPACT`
- `REJECT_DUPLICATE`
- `REJECT_OUT_OF_SCOPE`
- `NEEDS_MORE_EVIDENCE`
- `OTHER`

Only `status == "APPROVED"` and `decision == "ACCEPT_AS_FINDING"` together
produce an `AcceptedFinding` — the existing `FindingCandidate` fields
(above) plus:

```json
{ "accepted_at": "", "human_decision_reference": "" }
```

`human_decision_reference` points at the `decision_id` that approved it —
every `AcceptedFinding` must be traceable to exactly one human decision.

## Submission sign-off boundary

```
Report draft
  -> HumanDecisionRequirement(SUBMISSION_SIGNOFF)
  -> only APPROVED for that SPECIFIC finding/report may submission occur
```

An engagement-level sign-off is never sufficient — `applies_to` on a
`SUBMISSION_SIGNOFF` decision names the specific finding/report, and a
decision approved for one report never authorizes submitting a different
one, even from the same engagement or the same `AcceptedFinding`.

**Approval binds to exact report content, not merely a reusable
`report_id`.** A `report_id` alone is not immutable — the drafted report
behind it can be edited after approval. `applies_to` for a
`SUBMISSION_SIGNOFF` decision must therefore encode both the report
identity and a fingerprint/reference of its exact reviewed content/
revision — e.g. `"<report_id>::<content_fingerprint>"` — not the bare
`report_id`. If the report's content materially changes after approval
(edited findings text, added/removed evidence, a different severity
score, anything that changes what the human actually reviewed), its
content fingerprint changes, `applies_to` on the existing decision no
longer matches the report's current revision, and the existing
`SUBMISSION_SIGNOFF` **does not authorize submitting the edited report** —
a fresh, distinct sign-off is required for the new revision. This is the
smallest mechanism consistent with the existing free-text `applies_to`
field; it requires no new canonical field and no submission
infrastructure.

`SUBMISSION_SIGNOFF` approval is a **distinct, deliberate confirmation
event** from `FINDING_VALIDITY` approval — accepting that a candidate is a
valid finding is not the same decision as approving that a specific
drafted report about it may go out the door. A `FINDING_VALIDITY`
decision's `decided_by`/`decided_at` must never be reused or copied onto a
`SUBMISSION_SIGNOFF` decision for the same finding; each requires its own
recorded confirmation, even when the same human makes both calls back to
back.

This project has no authenticated-user subsystem. `decided_by` for now is
whatever explicit, auditable identity/context is actually available (e.g.
the interactive user of the current session) — documented as a v1
limitation, not papered over with invented authentication.

## Review queue model

Two interaction modes, by `decision_type`:

- **BLOCKING** — `AUTOMATION_PERMISSION`, `SAFETY_CHECKPOINT`. Nothing the
  decision gates may proceed until it resolves; Master surfaces it
  immediately and waits.
- **QUEUED** — `FINDING_VALIDITY`, `SUBMISSION_SIGNOFF`. Independent work
  elsewhere in the engagement may continue while these sit `REQUIRED`; they
  accumulate for later, batched human review rather than blocking the
  whole engagement per item.

Queue metadata (`job_state.json` or an equivalent Master-owned structure)
exposes at minimum:

```json
{ "pending_count": 0, "oldest_pending_age_seconds": 0, "queue_created_at": "" }
```

A configurable **pending-review ceiling** applies to the `FINDING_VALIDITY`
queue. When `pending_count` reaches the ceiling:

- already-authorized, independent work already in flight is never
  invalidated because of the ceiling;
- Master throttles/pauses generation of **additional new** finding
  candidates until human review reduces the queue below the ceiling;
- the framework never auto-approves a queued decision to relieve pressure,
  never silently drops a candidate to keep the count down, and never hides
  the ceiling being hit from the user — it is reported the same way any
  other blocker is (invariant #15).

No queue service exists in this repository; Master computes this metadata
from its own `job_state.json` and applies the ceiling rule directly — see
`master-orchestrator/SKILL.md`.

## Secret-like value fingerprinting and redaction (shared convention)

Any worker that observes a secret-like value in evidence it processes — a
token, key, credential, connection string, or other value that must never
be persisted verbatim — follows this convention rather than inventing its
own. This generalizes the pattern `oauth-authentication-testing`'s Slice 2A
`LOCAL_EXECUTE` mode already established and validated for JWT analysis
(`oauth-authentication-testing/SKILL.md`, "Token fingerprint"); it is
purely additive and does not change or weaken that worker's existing
contract — Slice 2A's own `token_fingerprint` already satisfies this
convention exactly as written there today.

A worker that classifies a secret-like value must never emit the raw value
itself in `WorkerResult`, `evidence/redacted/`, `job_state.json`, logs, or
exception text (invariant #13). Instead it emits, for each such value:

- **`fingerprint`** — a one-way, full, untruncated SHA-256 hex digest of
  the raw value (`"sha256:<hex digest>"`, no HMAC required), letting the
  same underlying value be correlated across independent observations
  without ever storing or echoing it. Never a prefix, suffix, partial raw
  value, or any other reversible encoding. **Fingerprint equality
  establishes only "the same bytes were observed twice" — it is never
  evidence of validity, authenticity, or exploitability**, and no worker
  may treat a fingerprint match as proof a value still works.
- **`redacted_display`** — a short, non-reversible display form (e.g. a
  fixed-length masked preview) sufficient for a human reviewer to
  recognize which observation is being discussed, never sufficient to
  reconstruct the value.
- **`evidence_reference`/`source_reference`** — where the value was
  observed (source artifact, location, evidence file), so a downstream
  human-reviewed decision can go look at the original evidence under
  proper authorization, rather than the raw value being copied forward
  into every consumer.

The output object for a secret-like observation is built by **positive
construction** — a brand-new object listing exactly these allowlisted
fields — never by copying the matched raw string and redacting it in
place, which risks an incomplete redaction step leaking the original
value by omission of a scrub step rather than by construction. A worker
following this convention never needs, and must never add, a
`raw_secret`/`raw_token`/`raw_credential`-shaped field to its own output.

This convention establishes representation only. It says nothing about
whether a worker may attempt to determine whether a secret-like value is
still valid — that remains a separate, worker-specific policy decision
(see each worker's own `SKILL.md`); as of this writing, no worker in this
project performs credential validity testing, and none may add it merely
by having adopted this fingerprinting/redaction convention.
