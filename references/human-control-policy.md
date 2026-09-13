# Human Control Policy

Version: 1.0

Every skill in this project reads this file, alongside `safety-invariants.md`
and `contracts.md`, before doing structured work. It states one governing
principle and its direct consequences:

**Judgment-heavy decisions remain human-controlled. Mechanical work may be
automated.**

## The four permanently non-delegable decisions

The following are never delegated to any worker, adapter, validator,
reporter, Master shortcut, confidence threshold, historical pattern, trusted
mode, or future automation feature — no matter how reliable that mechanism
has proven to be on prior engagements or prior turns of the same engagement:

1. **Whether autonomous/tool-driven testing is permitted** at all in this
   engagement (`AUTOMATION_PERMISSION`).
2. **Safety/risk checkpoint approval** before intrusive or state-changing
   testing (`SAFETY_CHECKPOINT`).
3. **Whether a candidate is a valid, reportable finding**
   (`FINDING_VALIDITY`).
4. **Whether a completed report may be submitted** (`SUBMISSION_SIGNOFF`).

These are modeled as ordinary control-plane states via the canonical
`HumanDecisionRequirement` structure in `contracts.md` — they are not
errors, not temporary limitations, and not something a future version of
this framework "graduates out of" by proving itself reliable. A framework
that got every prior decision right is not evidence it may make the next
one; each decision instance is independently non-delegable.

## What mechanical analysis may do

Mechanical analysis — parsing, classification, scoring, evidence
preparation, summarization, recommendation — may freely run, and should: a
human making one of the four decisions above is better served by thorough
mechanical preparation (a `CandidateReviewPackage`, a 3a automation
classification, a coverage summary) than by raw, unprocessed data. What
mechanical analysis may never do is convert its own output into one of the
four decisions above. A `machine_recommendation` of `REPORTABLE` with high
confidence, a 3a classification of `ALLOWS_AUTOMATED_TESTING`, or an
unbroken string of prior `APPROVED` decisions is evidence to show the human
— never a decision by itself, and never a threshold past which the
framework starts deciding on the human's behalf.

## The designated human-decision-input path

Only a designated human-decision-input path may produce a
`HumanDecisionRequirement.status` of `APPROVED` (or `REJECTED`). In this
repository, that path is Master Orchestrator — and only at the literal
moment it records the user's own explicit textual response to that exact
decision, never inferred from an adjacent statement, a prior similar
decision, silence, or the passage of time. See `master-orchestrator/SKILL.md`
for how each of the four decision types is presented to the user and
recorded.

A worker/subagent may create a `REQUIRED` decision request when its work
surfaces the need for one. It may never itself write `APPROVED` or
`REJECTED` — that capability does not exist in any worker's contract, by
design, regardless of what the worker's own internal analysis concludes.

## Interaction with existing invariants

This policy narrows what earlier phases already established; it never
substitutes for `safety-invariants.md` or loosens any invariant there.
`AUTOMATION_PERMISSION` in particular is an *additional* engagement-level
prerequisite layered on top of the existing per-action gate (Scope Guard →
3a → `rate-limit-cadence-governor` → checkpoint) — never a replacement for
any step in that chain, and never something a favorable per-action gate
result can substitute for.
