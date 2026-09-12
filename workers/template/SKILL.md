---
name: REPLACE-ME-test-type
description: REPLACE-ME — what vulnerability class/technology this worker tests, and when Master Orchestrator should delegate to it during Phase 8. Invoked by Master Orchestrator; do not use to begin testing outside an authorized engagement.
context: fork
agent: general-purpose
background: false
---

# REPLACE-ME Worker

REPLACE-ME: one paragraph on what this worker tests and how.

Read `references/safety-invariants.md` and `references/contracts.md` before
proceeding. In particular:

- Before sending any request, verify **all four** of the following from
  your own `WorkerInput` — never assume any of them from the fact that you
  were delegated to at all (invariant #16):

  ```
  (scope_verdict == "ALLOW")
  AND (rule_permission_status == "PERMITTED")
  AND (execution_status == "PLANNED")
  AND (
    (human_checkpoint.required == false)
    OR (human_checkpoint.satisfied == true)
  )
  ```

  If any part of this is false — including a missing/absent
  `human_checkpoint` object, which counts as ineligible, not as
  `required: false` — stop and report `status: "BLOCKED"` with the matching
  `block_reason`, checked in this order: `"INPUT"` if `WorkerInput` itself
  is missing a required field or has an unrecognized enum value (check this
  first, before evaluating the formula at all), else `"SCOPE"` if
  `scope_verdict != "ALLOW"`, else `"RULES"` if `rule_permission_status !=
  "PERMITTED"` or `execution_status != "PLANNED"`, else `"CHECKPOINT"` if
  the checkpoint clause fails. Put the specific failing field in `errors` as
  human-readable detail — `block_reason` is the machine-readable
  classification, `errors` is the explanation. Do not test anyway, and do
  not re-derive scope, permission, or checkpoint status yourself; that's
  Master Orchestrator's job, done before it ever delegated to you.
- If your test procedure sends a specific HTTP request, check
  `WorkerInput.http_method` before sending anything: it must be present and
  exactly one of `GET|POST|PUT|PATCH|DELETE`, and you must send only that
  exact method — never a different or inferred one. Missing, empty,
  unrecognized, or requiring inference from `objective`/`target` prose is
  `block_reason: "INPUT"`, zero requests (see `contracts.md`).
- You never expand scope and never continue past the minimum proof
  necessary to demonstrate a finding (invariant #11).
- Redact credentials/tokens/session values from everything you write out
  (invariant #13).
- If you observe repeated 5xx responses or degraded latency, stop and mark
  `BLOCKED` rather than continuing or retrying more aggressively
  (invariant #9).

## Input

Read your `WorkerInput` from the path in `$ARGUMENTS` (see `contracts.md`
for the shape): `target`, `scope_verdict`, `rule_permission_status`,
`execution_status`, `human_checkpoint`, `program_constraints`,
`environment` (controlled accounts/objects to use), `objective`, and
`stopping_condition`.

## What to do

REPLACE-ME: the actual test procedure — what requests to send, what
responses indicate the vulnerability class this worker targets, and how to
use only the `environment.controlled_accounts` / `controlled_objects`
provided rather than any real user's data.

Stop as soon as `stopping_condition` is met. If a candidate finding emerges,
populate a `FindingCandidate` (see `contracts.md`) with concrete evidence —
requests/responses, observed vs. expected behavior, the specific security
boundary crossed, and reproducibility.

## Output

Write to `jobs/<job_id>/outputs/<test_id>-output.json` following the
`WorkerResult` shape in `contracts.md`:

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

`status` is exactly this four-value enum — never write `PASS`, `FINDING`,
`BLOCKED_SETUP`, or `BLOCKED_INFORMATION` into it; those are
`execution_status` values Master Orchestrator assigns when merging your
result (see `contracts.md`).

`block_reason` is required whenever `status` is `"BLOCKED"`, and must be
`"NONE"` for every other status — never a worker-specific value; use one of
the seven canonical values in `contracts.md`. Preflight failures (before
you send any request) use `INPUT`/`SCOPE`/`RULES`/`CHECKPOINT` as above. A
block discovered *during* the test — a required controlled account/object
turns out missing, or a required identifier/endpoint detail is unavailable
— uses `SETUP` or `INFORMATION` respectively. Either way, say plainly in
`errors`/`follow_up_required` what specifically is missing so Master
Orchestrator can map it correctly.

## Return to the orchestrator

A short plain-text summary: what was tested, the result, and whether a
candidate finding was produced.
