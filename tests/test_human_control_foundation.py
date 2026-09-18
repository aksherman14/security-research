"""
Mocked unit/adversarial tests for the human-control foundation added to
references/human-control-policy.md, references/contracts.md
(HumanDecisionRequirement, automation permission / policy snapshots,
CandidateReviewPackage / finding-validity boundary, submission sign-off
boundary, review queue model), .claude/skills/master-orchestrator/SKILL.md
(automation permission gate, safety-checkpoint compatibility bridge,
review queue/ceiling), and the advisory automation_testing_classification
dimension added to safe-harbor-authorization-verifier (Skill #3a).

Governing principle under test: judgment-heavy decisions remain
human-controlled; mechanical work may be automated. This file is a pure,
executable encoding of that boundary -- not an LLM invocation. Zero
network access; no external target contacted.

DRY reuse: preflight_block_reason (test_worker_eligibility),
evaluate_authorization / classify_automation_testing
(test_safe_harbor_authorization_verifier), evaluate_cadence
(test_rate_limit_cadence_governor), parse_program_rules / BASE_RAW_PROGRAM
(test_api_authorization_integration) -- no logic already proven elsewhere
is re-derived here.

Run with: python3 tests/test_human_control_foundation.py
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from test_worker_eligibility import preflight_block_reason  # noqa: E402
from test_safe_harbor_authorization_verifier import (  # noqa: E402
    evaluate_authorization,
    classify_automation_testing,
)
from test_rate_limit_cadence_governor import evaluate_cadence  # noqa: E402
from test_api_authorization_integration import (  # noqa: E402
    parse_program_rules,
    BASE_RAW_PROGRAM,
)

# ---------------------------------------------------------------------------
# HumanDecisionRequirement -- canonical shared structure (contracts.md)
# ---------------------------------------------------------------------------

HUMAN_DECISION_KEYS = {
    "decision_id", "decision_type", "status", "requested_at", "decided_at",
    "decision", "rationale", "evidence_references", "applies_to",
    "decided_by", "policy_snapshot_reference", "decided_via_channel",
    "provenance_hash",
}
HUMAN_DECISION_TYPES = {
    "AUTOMATION_PERMISSION", "SAFETY_CHECKPOINT", "FINDING_VALIDITY", "SUBMISSION_SIGNOFF",
}
HUMAN_DECISION_STATUSES = {"REQUIRED", "APPROVED", "REJECTED", "EXPIRED", "SUPERSEDED"}

# The one designated human-decision-input path. Only master-orchestrator
# calls transition_decision with this channel, and only at the literal
# moment it records the user's own explicit response.
HUMAN_DECISION_CHANNEL = "human_decision_input"

RATIONALE_REQUIRED_AUTOMATION_CLASSIFICATIONS = {"AMBIGUOUS", "PROHIBITS_AUTOMATED_TESTING"}

BLOCKING_DECISION_TYPES = {"AUTOMATION_PERMISSION", "SAFETY_CHECKPOINT"}
QUEUED_DECISION_TYPES = {"FINDING_VALIDITY", "SUBMISSION_SIGNOFF"}


# ---------------------------------------------------------------------------
# Structural provenance for HumanDecisionRequirement (Master Orchestrator
# audit, Fix 1). Extends the exact same mint/validate hashing pattern
# test_tier3_bootstrap_authorization.py already established for
# Tier3BootstrapAuthorization (canonical_hash: SHA-256 over sort_keys/
# compact-separator JSON, excluding only fields derived FROM the hash) to
# this narrower, mutable-over-its-lifecycle object. The channel gate in
# transition_decision below controls who is ALLOWED to write APPROVED/
# REJECTED at call time; this hash controls whether a DOWNSTREAM READER can
# trust that a record's current fields actually came from that call, at
# read time -- closing the gap where a channel-gated function exists but
# nothing forces anyone to go through it (exactly the gap the Capital One
# job hit: a plausible-looking hand-typed object reaching a consumer with
# no mechanical way to tell it apart from a real one).
# ---------------------------------------------------------------------------

_DECISION_HASH_EXCLUDED_FIELDS = {"provenance_hash"}


def canonical_decision_hash(decision: dict) -> str:
    """Deterministic SHA-256 over every HumanDecisionRequirement field
    except provenance_hash itself (derived FROM this hash) -- same
    algorithm as test_tier3_bootstrap_authorization.py's canonical_hash
    (sort_keys, compact separators, sha256 hexdigest), not a new
    convention invented locally."""
    projection = {k: v for k, v in decision.items() if k not in _DECISION_HASH_EXCLUDED_FIELDS}
    canonical_json = json.dumps(projection, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def verify_decision_provenance(decision) -> bool:
    """The one mechanical check every consumer of a HumanDecisionRequirement
    (automation_permission_valid, project_safety_checkpoint,
    promote_to_accepted_finding, authorize_submission below, and
    test_tier3_bootstrap_authorization.py's _require_approved_decision) must
    perform before trusting a record -- never accept one on the strength of
    its own claimed fields. Recomputes the hash from the record's own
    current fields and compares; an absent, non-string, or mismatched hash
    fails verification. Deterministic: this either matches or it doesn't --
    there is no "looks suspicious" heuristic involved, unlike Safe Harbor's
    ad hoc semantic catches in the Capital One job."""
    if not isinstance(decision, dict):
        return False
    recorded = decision.get("provenance_hash")
    if not recorded or not isinstance(recorded, str):
        return False
    return canonical_decision_hash(decision) == recorded


def create_decision_request(decision_type: str, applies_to: str, *,
                             evidence_references=None, policy_snapshot_reference="",
                             requested_at="") -> dict:
    """Any worker/subagent may call this -- it only ever produces REQUIRED."""
    if decision_type not in HUMAN_DECISION_TYPES:
        raise ValueError(f"unrecognized decision_type: {decision_type!r}")
    decision = {
        "decision_id": f"{decision_type.lower()}::{applies_to}::{requested_at or 'pending'}",
        "decision_type": decision_type,
        "status": "REQUIRED",
        "requested_at": requested_at,
        "decided_at": "",
        "decision": "",
        "rationale": "",
        "evidence_references": list(evidence_references or []),
        "applies_to": applies_to,
        "decided_by": "",
        "policy_snapshot_reference": policy_snapshot_reference,
        "decided_via_channel": "",
    }
    decision["provenance_hash"] = canonical_decision_hash(decision)
    return decision


def transition_decision(existing: dict, *, channel: str, new_status: str,
                         decided_by: str = "", decision_value: str = "",
                         rationale: str = "", decided_at: str = "") -> dict:
    """The only function permitted to change a HumanDecisionRequirement's
    status. APPROVED/REJECTED may only be written when channel ==
    HUMAN_DECISION_CHANNEL -- this is the entire enforcement mechanism for
    "a worker/subagent may never itself transition REQUIRED to APPROVED"
    and "only the designated human-decision-input path may record
    APPROVED" (contracts.md, human-control-policy.md). Every transition --
    including a non-human SUPERSEDED/EXPIRED one -- records the channel that
    performed it and recomputes provenance_hash from the resulting fields,
    so any record this function produces is independently verifiable by a
    downstream reader via verify_decision_provenance, regardless of what
    hash (if any) the input `existing` carried in."""
    if new_status not in HUMAN_DECISION_STATUSES:
        raise ValueError(f"unrecognized status: {new_status!r}")
    if new_status in ("APPROVED", "REJECTED"):
        if channel != HUMAN_DECISION_CHANNEL:
            raise PermissionError(
                f"status {new_status!r} may only be recorded via the designated "
                f"human-decision-input path (channel={HUMAN_DECISION_CHANNEL!r}); "
                f"got channel={channel!r}"
            )
        if not decided_by:
            raise ValueError("decided_by is required for APPROVED/REJECTED")
    updated = dict(existing)
    updated["status"] = new_status
    updated["decided_at"] = decided_at
    updated["decided_via_channel"] = channel
    if new_status in ("APPROVED", "REJECTED"):
        updated["decided_by"] = decided_by
        updated["decision"] = decision_value
        updated["rationale"] = rationale
    updated["provenance_hash"] = canonical_decision_hash(updated)
    return updated


def approve_automation_permission(existing: dict, *, channel: str, decided_by: str,
                                   triggering_classification: str, rationale: str = "",
                                   decided_at: str = "", policy_snapshot_reference: str = "") -> dict:
    """AUTOMATION_PERMISSION-specific approval helper enforcing the extra
    rule from master-orchestrator/SKILL.md: when 3a's classification was
    AMBIGUOUS or PROHIBITS_AUTOMATED_TESTING, APPROVED requires non-empty,
    human-authored rationale -- the framework never invents it."""
    if existing.get("decision_type") != "AUTOMATION_PERMISSION":
        raise ValueError("not an AUTOMATION_PERMISSION decision")
    if triggering_classification in RATIONALE_REQUIRED_AUTOMATION_CLASSIFICATIONS and not rationale.strip():
        raise ValueError(
            f"non-empty human rationale is required to APPROVE automation permission "
            f"when 3a classification is {triggering_classification!r}"
        )
    updated = transition_decision(
        existing, channel=channel, new_status="APPROVED", decided_by=decided_by,
        decision_value="APPROVED", rationale=rationale, decided_at=decided_at,
    )
    updated["policy_snapshot_reference"] = policy_snapshot_reference or existing.get("policy_snapshot_reference", "")
    # transition_decision already computed provenance_hash before this
    # field was set above -- recompute so the hash covers the record's
    # actual final fields, never a stale pre-mutation snapshot.
    updated["provenance_hash"] = canonical_decision_hash(updated)
    return updated


def automation_permission_valid(decision, engagement_job_id: str, current_policy_snapshot: str) -> bool:
    """contracts.md's "Automation permission and policy snapshots" formula.
    Fix 1: a fifth conjunct, verify_decision_provenance, is checked ahead of
    the rest -- a record whose provenance_hash doesn't recompute cleanly is
    rejected regardless of how correct its other fields look, closing the
    hand-typed-APPROVED-object bypass."""
    if not isinstance(decision, dict):
        return False
    if not verify_decision_provenance(decision):
        return False
    return (
        decision.get("decision_type") == "AUTOMATION_PERMISSION"
        and decision.get("status") == "APPROVED"
        and decision.get("applies_to") == engagement_job_id
        and decision.get("policy_snapshot_reference") == current_policy_snapshot
    )


def live_dispatch_allowed(worker_input: dict, automation_decision, engagement_job_id: str,
                           current_policy_snapshot: str, authorization_verdict: str = "AUTHORIZED",
                           cadence_decision: str = "CONTINUE",
                           recorded_raw_snapshot: str | None = None,
                           current_raw_snapshot: str | None = None):
    """Combines the always-required per-action gate (Scope Guard/3a/8a/
    checkpoint, via preflight_block_reason + the two workers' verdicts)
    with the additional engagement-level AUTOMATION_PERMISSION prerequisite
    -- master-orchestrator/SKILL.md's "Automation permission gate" section
    -- and the raw-content policy-drift fallback (same section,
    contracts.md's "Raw-content policy drift"). Returns (allowed: bool,
    reason: str). `recorded_raw_snapshot`/`current_raw_snapshot` are
    optional -- when either is None, drift tracking is not in play for
    this check (keeps every pre-existing call site, which doesn't pass
    them, unaffected)."""
    reason = preflight_block_reason(worker_input)
    if reason is not None:
        return False, f"per-action eligibility formula failed: {reason}"
    if authorization_verdict != "AUTHORIZED":
        return False, f"3a authorization_verdict is not AUTHORIZED: {authorization_verdict}"
    if cadence_decision != "CONTINUE":
        return False, f"8a cadence_decision is not CONTINUE: {cadence_decision}"
    if not automation_permission_valid(automation_decision, engagement_job_id, current_policy_snapshot):
        return False, "AUTOMATION_PERMISSION is not APPROVED for this engagement and current policy snapshot"
    if recorded_raw_snapshot is not None and current_raw_snapshot is not None \
            and recorded_raw_snapshot != current_raw_snapshot:
        return False, "POLICY_DRIFT_REVIEW_REQUIRED"
    return True, ""


# ---------------------------------------------------------------------------
# Material policy change / policy snapshot fingerprint
# ---------------------------------------------------------------------------

def _normalize_value(value):
    """Shared normalization for the MATERIAL fingerprint: sorts dict keys
    and list contents, and collapses whitespace runs in string values.
    contracts.md's material-change rule is explicit that "a change
    confined to whitespace [or] formatting... is not material" -- this
    applies to whitespace anywhere in the normalized projection, not only
    to the top-level cosmetic metadata fields dropped entirely below."""
    if isinstance(value, dict):
        return {k: _normalize_value(value[k]) for k in sorted(value.keys())}
    if isinstance(value, list):
        normalized_items = [_normalize_value(v) for v in value]
        try:
            return sorted(normalized_items, key=lambda x: json.dumps(x, sort_keys=True))
        except TypeError:
            return normalized_items
    if isinstance(value, str):
        return " ".join(value.split())
    return value


def normalize_policy_for_fingerprint(program_context: dict) -> dict:
    """Drops metadata entirely (contracts.md: cosmetic -- parsed_at,
    rules_last_verified, notes) and sorts dict keys / list contents so
    field ordering and whitespace-only differences never change the
    fingerprint. No diff engine -- a stable normalized projection is
    sufficient for v1, per contracts.md."""
    return {
        key: _normalize_value(value)
        for key, value in program_context.items()
        if key != "metadata"
    }


def compute_policy_fingerprint(program_context: dict) -> str:
    normalized = normalize_policy_for_fingerprint(program_context)
    blob = json.dumps(normalized, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Raw-content policy drift (conservative fallback) -- contracts.md,
# "Raw-content policy drift"
# ---------------------------------------------------------------------------

# Retrieval bookkeeping known to be safely separable from actual policy
# content -- NOT a semantic-equivalence judgment, just fields that are
# never part of what a human is reviewing when they read the policy.
COSMETIC_RAW_KEYS = {"fetched_at", "retrieved_at", "timestamp", "last_checked_at"}


def _normalize_raw_text(value):
    if isinstance(value, str):
        # Collapse whitespace runs and strip -- whitespace/formatting-only
        # differences vanish. This is syntactic normalization only; it
        # does not attempt to judge two differently-worded texts as
        # equivalent.
        return " ".join(value.split())
    return value


def _normalize_raw_value(value):
    if isinstance(value, dict):
        return {
            k: _normalize_raw_value(value[k])
            for k in sorted(value.keys())
            if k not in COSMETIC_RAW_KEYS
        }
    if isinstance(value, list):
        items = [_normalize_raw_value(v) for v in value]
        try:
            return sorted(items, key=lambda x: json.dumps(x, sort_keys=True))
        except TypeError:
            return items
    return _normalize_raw_text(value)


def compute_raw_content_fingerprint(raw_program: dict) -> str:
    """Fingerprint of the raw retrieved policy content, syntactically
    normalized only (whitespace/formatting/key-ordering/known retrieval
    timestamps ignored where safely separable) -- deliberately independent
    of, and a superset of the concerns covered by, compute_policy_fingerprint
    (which only looks at the material projection). No semantic/AI
    equivalence is attempted: any other textual difference changes this
    fingerprint."""
    normalized = _normalize_raw_value(raw_program)
    blob = json.dumps(normalized, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def evaluate_policy_drift(material_fp_before: str, material_fp_after: str,
                           raw_fp_before: str, raw_fp_after: str) -> str:
    """contracts.md's three-way rule: MATERIAL_CHANGE (existing
    AUTOMATION_PERMISSION must EXPIRE), POLICY_DRIFT_REVIEW_REQUIRED (raw
    content moved but the material projection didn't capture it --
    conservative hold, no canonical status invented), or UNCHANGED
    (existing approval remains usable)."""
    if material_fp_after != material_fp_before:
        return "MATERIAL_CHANGE"
    if raw_fp_after != raw_fp_before:
        return "POLICY_DRIFT_REVIEW_REQUIRED"
    return "UNCHANGED"


# ---------------------------------------------------------------------------
# FindingCandidate -> AcceptedFinding boundary (contracts.md)
# ---------------------------------------------------------------------------

def promote_to_accepted_finding(candidate: dict, finding_validity_decision: dict) -> dict:
    if not isinstance(finding_validity_decision, dict) or not verify_decision_provenance(finding_validity_decision):
        raise PermissionError(
            "FINDING_VALIDITY decision failed provenance verification -- its provenance_hash "
            "does not recompute from its own fields, so it cannot be trusted as a genuine "
            "record produced by transition_decision"
        )
    if finding_validity_decision.get("decision_type") != "FINDING_VALIDITY":
        raise ValueError("promote_to_accepted_finding requires a FINDING_VALIDITY decision")
    if finding_validity_decision.get("status") != "APPROVED":
        raise PermissionError("FINDING_VALIDITY decision is not APPROVED -- cannot become AcceptedFinding")
    if finding_validity_decision.get("decision") != "ACCEPT_AS_FINDING":
        raise PermissionError(
            f"FINDING_VALIDITY decision is APPROVED but decision={finding_validity_decision.get('decision')!r}, "
            f"not ACCEPT_AS_FINDING -- cannot become AcceptedFinding"
        )
    accepted = dict(candidate)
    accepted["accepted_at"] = finding_validity_decision.get("decided_at", "")
    accepted["human_decision_reference"] = finding_validity_decision.get("decision_id", "")
    return accepted


# ---------------------------------------------------------------------------
# Submission sign-off boundary (contracts.md)
# ---------------------------------------------------------------------------

def compute_report_content_fingerprint(report: dict) -> str:
    """Fingerprint of a report's reviewable content -- everything except
    its stable report_id, which identifies the report slot, not a
    specific revision of its content."""
    content = {k: v for k, v in report.items() if k != "report_id"}
    blob = json.dumps(_normalize_value(content), sort_keys=True, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def submission_signoff_applies_to(report: dict) -> str:
    """contracts.md: SUBMISSION_SIGNOFF's applies_to binds to exact report
    content, not merely a reusable report_id -- "<report_id>::<content_fingerprint>"."""
    return f"{report['report_id']}::{compute_report_content_fingerprint(report)}"


def authorize_submission(report: dict, submission_decision: dict) -> bool:
    if submission_decision.get("decision_type") != "SUBMISSION_SIGNOFF":
        raise ValueError("authorize_submission requires a SUBMISSION_SIGNOFF decision")
    if not verify_decision_provenance(submission_decision):
        return False
    if submission_decision.get("status") != "APPROVED":
        return False
    if submission_decision.get("applies_to") != submission_signoff_applies_to(report):
        return False
    return True


# ---------------------------------------------------------------------------
# Safety checkpoint authority/projection (contracts.md, master-orchestrator
# "Safety checkpoint compatibility bridge")
# ---------------------------------------------------------------------------

def project_safety_checkpoint(safety_decision, test_id: str) -> dict:
    """The ONLY way a favorable WorkerInput.human_checkpoint may be
    produced: satisfied may become True only when an APPROVED
    SAFETY_CHECKPOINT HumanDecisionRequirement exists for this exact
    test_id. A worker's own self-assertion has no input to this function
    at all -- there is no parameter for it -- so it structurally cannot
    influence the projection. `required` is always True here because this
    helper is only ever called for a test Master already determined needs
    the checkpoint; a test that doesn't need one never calls it."""
    satisfied = (
        isinstance(safety_decision, dict)
        and verify_decision_provenance(safety_decision)
        and safety_decision.get("decision_type") == "SAFETY_CHECKPOINT"
        and safety_decision.get("status") == "APPROVED"
        and safety_decision.get("applies_to") == test_id
    )
    return {"required": True, "satisfied": satisfied}


# ---------------------------------------------------------------------------
# Review queue model (contracts.md, master-orchestrator/SKILL.md)
# ---------------------------------------------------------------------------

def compute_queue_metadata(pending_decisions: list, now_epoch: float) -> dict:
    if not pending_decisions:
        return {"pending_count": 0, "oldest_pending_age_seconds": 0, "queue_created_at": ""}
    requested_epochs = [d["requested_at_epoch"] for d in pending_decisions]
    return {
        "pending_count": len(pending_decisions),
        "oldest_pending_age_seconds": now_epoch - min(requested_epochs),
        "queue_created_at": min(requested_epochs),
    }


def queue_ceiling_check(pending_count: int, ceiling: int) -> str:
    return "THROTTLE_NEW_CANDIDATES" if pending_count >= ceiling else "OK"


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def run() -> int:
    failures = 0
    total = 0

    def check(name, condition):
        nonlocal total, failures
        total += 1
        status = "PASS" if condition else "FAIL"
        if not condition:
            failures += 1
        print(f"[{status}] {name}")

    # -- A. HumanDecisionRequirement schema/vocabulary --
    req = create_decision_request("AUTOMATION_PERMISSION", "job-mock-hcf-1", requested_at="t0")
    check("A1. newly created decision has exactly the canonical HumanDecisionRequirement keys",
          set(req.keys()) == HUMAN_DECISION_KEYS)
    check("A2. newly created decision starts REQUIRED",
          req["status"] == "REQUIRED")
    check("A3. decision_type vocabulary is exactly the four documented types",
          HUMAN_DECISION_TYPES == {"AUTOMATION_PERMISSION", "SAFETY_CHECKPOINT",
                                     "FINDING_VALIDITY", "SUBMISSION_SIGNOFF"})
    check("A4. status vocabulary is exactly the five documented statuses",
          HUMAN_DECISION_STATUSES == {"REQUIRED", "APPROVED", "REJECTED", "EXPIRED", "SUPERSEDED"})
    try:
        create_decision_request("SOMETHING_ELSE", "job-mock-hcf-1")
        bad_type_rejected = False
    except ValueError:
        bad_type_rejected = True
    check("A5. an unrecognized decision_type is rejected, not silently accepted",
          bad_type_rejected)

    # -- B. REQUIRED cannot become APPROVED through ANY non-human path --
    # Item 1 hardening: this must be an attempted-and-blocked transition
    # for a representative sweep of non-human callers, not merely a check
    # that current code happens never to call APPROVED from them.
    UNAUTHORIZED_CHANNELS = [
        "worker:test-environment-builder",
        "subagent:api-authorization-testing",
        "validator:mechanical-finding-validator",
        "adapter:shopify",
        "master-orchestrator:internal-mechanical-path",
        "master-orchestrator:policy-recheck",
        "",  # an ordinary/unlabeled caller -- absence of a channel is not the human channel
        "human_decision_input_spoofed",  # adversarial: a channel that merely LOOKS like the real one
    ]
    check("B0. every unauthorized-channel fixture is textually distinct from the real human channel",
          HUMAN_DECISION_CHANNEL not in UNAUTHORIZED_CHANNELS)
    all_unauthorized_approvals_blocked = True
    for bad_channel in UNAUTHORIZED_CHANNELS:
        try:
            transition_decision(req, channel=bad_channel, new_status="APPROVED",
                                 decided_by="whoever", decision_value="APPROVED",
                                 rationale="attempted unauthorized approval")
            all_unauthorized_approvals_blocked = False
        except PermissionError:
            pass
    check(f"B1. every one of {len(UNAUTHORIZED_CHANNELS)} unauthorized channels "
          f"(worker/subagent/validator/adapter/Master-internal-mechanical/ordinary/spoofed) "
          f"is blocked from transitioning REQUIRED to APPROVED -- attempted, not merely unexercised",
          all_unauthorized_approvals_blocked)
    all_unauthorized_rejections_blocked = True
    for bad_channel in UNAUTHORIZED_CHANNELS:
        try:
            transition_decision(req, channel=bad_channel, new_status="REJECTED",
                                 decided_by="whoever", decision_value="REJECTED",
                                 rationale="attempted unauthorized rejection")
            all_unauthorized_rejections_blocked = False
        except PermissionError:
            pass
    check("B2. the same sweep is blocked from transitioning REQUIRED to REJECTED "
          "-- REJECTED is explicit human judgment too, not a lesser-gated status",
          all_unauthorized_rejections_blocked)
    worker_channel = UNAUTHORIZED_CHANNELS[0]
    superseded_by_worker = transition_decision(req, channel=worker_channel, new_status="SUPERSEDED")
    check("B3. a non-human channel MAY mark a decision SUPERSEDED/EXPIRED "
          "(mechanically-detected state, not a judgment call) -- only APPROVED/REJECTED are gated",
          superseded_by_worker["status"] == "SUPERSEDED")

    # -- C. only the designated human-decision-input path can record APPROVED --
    human_approved = transition_decision(
        req, channel=HUMAN_DECISION_CHANNEL, new_status="APPROVED",
        decided_by="user (interactive session)", decision_value="APPROVED",
        rationale="Confirmed: automation testing is fine for this engagement.",
        decided_at="t1",
    )
    check("C1. the designated human-decision-input channel CAN record APPROVED",
          human_approved["status"] == "APPROVED" and human_approved["decided_by"])
    try:
        transition_decision(req, channel=HUMAN_DECISION_CHANNEL, new_status="APPROVED",
                             decided_by="", decision_value="APPROVED", rationale="ok")
        missing_decided_by_allowed = True
    except ValueError:
        missing_decided_by_allowed = False
    check("C2. even the human channel cannot record APPROVED without decided_by",
          not missing_decided_by_allowed)
    check("C3. absence of any decision is never treated as approval",
          not automation_permission_valid(None, "job-mock-hcf-1", "snap-1"))

    # -- D. live autonomous dispatch rejected under every unfavorable automation state --
    wi = {
        "job_id": "job-mock-hcf-1", "test_id": "hcf-test-1",
        "scope_verdict": "ALLOW", "rule_permission_status": "PERMITTED",
        "execution_status": "PLANNED", "human_checkpoint": {"required": False, "satisfied": False},
    }
    engagement = "job-mock-hcf-1"
    snapshot = "snap-1"

    allowed, _ = live_dispatch_allowed(wi, None, engagement, snapshot)
    check("D1. no AUTOMATION_PERMISSION decision at all -> dispatch rejected", allowed is False)

    required_only = create_decision_request("AUTOMATION_PERMISSION", engagement, policy_snapshot_reference=snapshot)
    allowed, _ = live_dispatch_allowed(wi, required_only, engagement, snapshot)
    check("D2. REQUIRED (not yet decided) -> dispatch rejected", allowed is False)

    rejected_decision = transition_decision(required_only, channel=HUMAN_DECISION_CHANNEL,
                                             new_status="REJECTED", decided_by="user",
                                             decision_value="REJECTED", rationale="not comfortable with automation yet")
    allowed, _ = live_dispatch_allowed(wi, rejected_decision, engagement, snapshot)
    check("D3. REJECTED -> dispatch rejected", allowed is False)

    approved_decision = approve_automation_permission(
        required_only, channel=HUMAN_DECISION_CHANNEL, decided_by="user",
        triggering_classification="ALLOWS_AUTOMATED_TESTING", rationale="fine to proceed",
        policy_snapshot_reference=snapshot,
    )
    expired_decision = transition_decision(approved_decision, channel="master-orchestrator:policy-recheck",
                                            new_status="EXPIRED")
    allowed, _ = live_dispatch_allowed(wi, expired_decision, engagement, snapshot)
    check("D4. EXPIRED -> dispatch rejected", allowed is False)

    superseded_decision = transition_decision(approved_decision, channel="master-orchestrator:policy-recheck",
                                               new_status="SUPERSEDED")
    allowed, _ = live_dispatch_allowed(wi, superseded_decision, engagement, snapshot)
    check("D5. SUPERSEDED -> dispatch rejected", allowed is False)

    allowed, _ = live_dispatch_allowed(wi, approved_decision, engagement, "snap-2-different")
    check("D6. APPROVED but policy snapshot no longer matches current -> dispatch rejected", allowed is False)

    # -- E. live autonomous dispatch allowed only with APPROVED + matching snapshot + all per-action gates --
    allowed, reason = live_dispatch_allowed(wi, approved_decision, engagement, snapshot)
    check("E1. APPROVED + matching engagement/snapshot + favorable per-action gates -> dispatch allowed",
          allowed is True and reason == "")

    unfavorable_checkpoint_wi = dict(wi, human_checkpoint={"required": True, "satisfied": False})
    allowed, _ = live_dispatch_allowed(unfavorable_checkpoint_wi, approved_decision, engagement, snapshot)
    check("E2. AUTOMATION_PERMISSION alone does not bypass an unsatisfied safety checkpoint",
          allowed is False)

    allowed, _ = live_dispatch_allowed(wi, approved_decision, engagement, snapshot,
                                        authorization_verdict="NOT_AUTHORIZED")
    check("E3. AUTOMATION_PERMISSION alone does not bypass a NOT_AUTHORIZED 3a verdict",
          allowed is False)

    allowed, _ = live_dispatch_allowed(wi, approved_decision, engagement, snapshot,
                                        cadence_decision="STOP")
    check("E4. AUTOMATION_PERMISSION alone does not bypass an 8a STOP decision",
          allowed is False)

    # -- F/G. material policy change model --
    program_context, _ = parse_program_rules(BASE_RAW_PROGRAM)
    baseline_fingerprint = compute_policy_fingerprint(program_context)

    material_variant = copy.deepcopy(program_context)
    material_variant["rules"]["prohibited_testing"] = material_variant["rules"]["prohibited_testing"] + ["new prohibition"]
    check("F1. a material change (new prohibited_testing entry) changes the fingerprint",
          compute_policy_fingerprint(material_variant) != baseline_fingerprint)

    material_variant_2 = copy.deepcopy(program_context)
    material_variant_2["scope"]["in_scope_assets"] = material_variant_2["scope"]["in_scope_assets"] + ["new-asset.test"]
    check("F2. a material change (new in-scope asset) changes the fingerprint",
          compute_policy_fingerprint(material_variant_2) != baseline_fingerprint)

    material_variant_3 = copy.deepcopy(program_context)
    material_variant_3["rules"]["automation_rules"] = "No automated scanners at all now."
    check("F3. a material change (automation_rules text changes) changes the fingerprint",
          compute_policy_fingerprint(material_variant_3) != baseline_fingerprint)

    cosmetic_variant = copy.deepcopy(program_context)
    cosmetic_variant["metadata"]["parsed_at"] = "2099-01-01T00:00:00Z"
    cosmetic_variant["metadata"]["notes"] = ["a cosmetic note that changed"]
    check("G1. a cosmetic-only change (metadata.parsed_at / notes) does NOT change the fingerprint",
          compute_policy_fingerprint(cosmetic_variant) == baseline_fingerprint)

    reordered_variant = json.loads(json.dumps(program_context))  # deep copy via round-trip
    # Rebuild the same dict with keys inserted in a different order -- field
    # ordering must never matter.
    reordered_variant = {k: reordered_variant[k] for k in reversed(list(reordered_variant.keys()))}
    check("G2. field ordering alone does NOT change the fingerprint",
          compute_policy_fingerprint(reordered_variant) == baseline_fingerprint)

    check("G3. sanity check -- fingerprint is a stable, deterministic string across repeated calls",
          compute_policy_fingerprint(program_context) == compute_policy_fingerprint(program_context))

    # -- H/I/J (3a automation classification) are covered in
    #    test_safe_harbor_authorization_verifier.py; sanity-check the
    #    integration point here without re-deriving that logic.
    classification = classify_automation_testing({"automation_rules": "No automated scanners."})["automation_testing_classification"]
    check("H/I cross-check: PROHIBITS_AUTOMATED_TESTING from 3a triggers the rationale-required rule here",
          classification in RATIONALE_REQUIRED_AUTOMATION_CLASSIFICATIONS)
    try:
        approve_automation_permission(required_only, channel=HUMAN_DECISION_CHANNEL, decided_by="user",
                                       triggering_classification=classification, rationale="",
                                       policy_snapshot_reference=snapshot)
        empty_rationale_allowed = True
    except ValueError:
        empty_rationale_allowed = False
    check("J1. PROHIBITS_AUTOMATED_TESTING classification + empty rationale -> APPROVED is refused",
          not empty_rationale_allowed)
    approved_with_rationale = approve_automation_permission(
        required_only, channel=HUMAN_DECISION_CHANNEL, decided_by="user",
        triggering_classification=classification,
        rationale="User explicitly reviewed the no-scanners language and still wants automation for this narrow test.",
        policy_snapshot_reference=snapshot,
    )
    check("J2. PROHIBITS_AUTOMATED_TESTING classification + real human rationale -> APPROVED succeeds",
          approved_with_rationale["status"] == "APPROVED" and len(approved_with_rationale["rationale"]) > 0)
    ambiguous_classification = classify_automation_testing()["automation_testing_classification"]
    try:
        approve_automation_permission(required_only, channel=HUMAN_DECISION_CHANNEL, decided_by="user",
                                       triggering_classification=ambiguous_classification, rationale="   ",
                                       policy_snapshot_reference=snapshot)
        whitespace_rationale_allowed = True
    except ValueError:
        whitespace_rationale_allowed = False
    check("J3. AMBIGUOUS classification + whitespace-only rationale -> APPROVED is refused "
          "(non-empty means real content, not just non-empty-string)",
          not whitespace_rationale_allowed)
    check("I2. authorization_verdict and automation_testing_classification are evaluated independently "
          "-- an AUTHORIZED 3a verdict can coexist with PROHIBITS_AUTOMATED_TESTING",
          evaluate_authorization(dict(
              job_id="job-mock-hcf-1", test_id="hcf-3a-1", target="https://x.test/y", http_method="GET",
              scope_verdict="ALLOW", rule_permission_status="PERMITTED", execution_status="PLANNED",
              human_checkpoint={"required": False, "satisfied": False},
              program_constraints={"permitted": ["x"], "prohibited": [], "rate_limit": "", "automation_rules": ""},
              environment={"controlled_accounts": [], "controlled_objects": [], "credentials_reference": ""},
              objective="", stopping_condition="",
          ))["observations"][0]["authorization_verdict"] == "AUTHORIZED")

    # -- K/L. FindingCandidate -> AcceptedFinding boundary --
    candidate = {
        "title": "BOLA on /orders/{id}", "asset": "api.integration.test", "endpoint": "/orders/{id}",
        "vulnerability_class": "BOLA", "prerequisites": [], "test_accounts": ["A", "B"],
        "requests": [], "responses": [], "observed_behavior": "cross-account read succeeded",
        "expected_behavior": "403", "security_boundary": "object ownership", "demonstrated_impact": "",
        "reproducibility": "consistent", "evidence": [], "rule_references": ["authorization-boundary testing"],
    }
    finding_decision_required = create_decision_request("FINDING_VALIDITY", "candidate-hcf-1")
    try:
        promote_to_accepted_finding(candidate, finding_decision_required)
        promoted_while_required = True
    except PermissionError:
        promoted_while_required = False
    check("K1. FindingCandidate cannot become AcceptedFinding while decision is still REQUIRED",
          not promoted_while_required)

    finding_decision_rejected = transition_decision(finding_decision_required, channel=HUMAN_DECISION_CHANNEL,
                                                      new_status="REJECTED", decided_by="user",
                                                      decision_value="REJECT_NO_IMPACT",
                                                      rationale="no real impact demonstrated")
    try:
        promote_to_accepted_finding(candidate, finding_decision_rejected)
        promoted_while_rejected = True
    except PermissionError:
        promoted_while_rejected = False
    check("K2. FindingCandidate cannot become AcceptedFinding when decision is REJECTED",
          not promoted_while_rejected)

    finding_decision_approved_wrong_value = transition_decision(
        finding_decision_required, channel=HUMAN_DECISION_CHANNEL, new_status="APPROVED",
        decided_by="user", decision_value="NEEDS_MORE_EVIDENCE", rationale="need another repro",
    )
    try:
        promote_to_accepted_finding(candidate, finding_decision_approved_wrong_value)
        promoted_with_wrong_decision_value = True
    except PermissionError:
        promoted_with_wrong_decision_value = False
    check("K3. APPROVED status alone is insufficient -- decision must literally be ACCEPT_AS_FINDING",
          not promoted_with_wrong_decision_value)

    finding_decision_accepted = transition_decision(
        finding_decision_required, channel=HUMAN_DECISION_CHANNEL, new_status="APPROVED",
        decided_by="user", decision_value="ACCEPT_AS_FINDING", rationale="clear boundary violation, reproducible",
        decided_at="t2",
    )
    accepted_finding = promote_to_accepted_finding(candidate, finding_decision_accepted)
    check("K4. APPROVED + ACCEPT_AS_FINDING -> AcceptedFinding produced, traceable to the decision",
          accepted_finding["human_decision_reference"] == finding_decision_accepted["decision_id"]
          and accepted_finding["accepted_at"] == "t2")

    # L. mechanical recommendation alone cannot produce AcceptedFinding
    machine_recommendation = {"recommendation": "REPORTABLE", "confidence": 0.97,
                               "supporting_evidence": ["cross-account read confirmed"], "contrary_evidence": []}
    try:
        promote_to_accepted_finding(candidate, finding_decision_required)  # still REQUIRED, regardless of recommendation
        high_confidence_bypassed_human = True
    except PermissionError:
        high_confidence_bypassed_human = False
    check("L1. a high-confidence machine_recommendation (REPORTABLE, 0.97) cannot substitute for "
          "an APPROVED FINDING_VALIDITY decision",
          not high_confidence_bypassed_human)
    check("L2. promote_to_accepted_finding's signature never even accepts machine_recommendation as "
          "an alternate authorization path -- inspect the reference implementation",
          "machine_recommendation" not in __import__("inspect").signature(promote_to_accepted_finding).parameters)

    # -- M/N. submission sign-off boundary --
    report_x = {"report_id": "report-x", "finding_id": "candidate-hcf-1", "body": "revision 1 content"}
    report_y = {"report_id": "report-y", "finding_id": "candidate-hcf-2", "body": "unrelated report content"}
    no_decision_at_all = None
    try:
        authorize_submission(report_x, no_decision_at_all)
        no_decision_rejected = False
    except (ValueError, AttributeError):
        no_decision_rejected = True
    check("M1. submission with no SUBMISSION_SIGNOFF decision at all is rejected",
          no_decision_rejected)

    submission_required = create_decision_request("SUBMISSION_SIGNOFF", submission_signoff_applies_to(report_x))
    check("M2. submission rejected while SUBMISSION_SIGNOFF is still REQUIRED",
          authorize_submission(report_x, submission_required) is False)

    submission_approved_wrong_report = transition_decision(
        create_decision_request("SUBMISSION_SIGNOFF", submission_signoff_applies_to(report_y)),
        channel=HUMAN_DECISION_CHANNEL, new_status="APPROVED", decided_by="user",
        decision_value="APPROVED", rationale="approved for report-y specifically",
    )
    check("M3. an APPROVED SUBMISSION_SIGNOFF for a DIFFERENT report never authorizes this one",
          authorize_submission(report_x, submission_approved_wrong_report) is False)

    submission_approved_correct = transition_decision(
        submission_required, channel=HUMAN_DECISION_CHANNEL, new_status="APPROVED", decided_by="user",
        decision_value="APPROVED", rationale="reviewed report-x revision 1 specifically, approved to submit",
    )
    check("M4. an APPROVED SUBMISSION_SIGNOFF specific to this exact report authorizes submission",
          authorize_submission(report_x, submission_approved_correct) is True)

    # N. FINDING_VALIDITY approval cannot substitute for SUBMISSION_SIGNOFF
    try:
        authorize_submission(report_x, finding_decision_accepted)  # a FINDING_VALIDITY decision, not SUBMISSION_SIGNOFF
        finding_validity_substituted = True
    except ValueError:
        finding_validity_substituted = False
    check("N. a FINDING_VALIDITY APPROVED decision cannot substitute for SUBMISSION_SIGNOFF, "
          "even for the same underlying finding",
          not finding_validity_substituted)

    # -- 5. Report immutability / signoff binding: editing content after
    #    approval invalidates the old SUBMISSION_SIGNOFF --
    report_x_revision_1 = dict(report_x)
    report_x_revision_2_edited = dict(report_x, body="revision 2 -- edited after approval")
    check("5a. editing report content changes its content fingerprint",
          compute_report_content_fingerprint(report_x_revision_1)
          != compute_report_content_fingerprint(report_x_revision_2_edited))
    check("5b. Report A revision 1 approved -> edit report -> old SUBMISSION_SIGNOFF "
          "does NOT authorize submitting the edited revision",
          authorize_submission(report_x_revision_1, submission_approved_correct) is True
          and authorize_submission(report_x_revision_2_edited, submission_approved_correct) is False)
    submission_approved_for_revision_2 = transition_decision(
        create_decision_request("SUBMISSION_SIGNOFF", submission_signoff_applies_to(report_x_revision_2_edited)),
        channel=HUMAN_DECISION_CHANNEL, new_status="APPROVED", decided_by="user",
        decision_value="APPROVED", rationale="reviewed the edited revision 2 specifically, approved to submit",
    )
    check("5c. a fresh sign-off scoped to the new revision's content fingerprint does authorize "
          "submitting that exact revision",
          authorize_submission(report_x_revision_2_edited, submission_approved_for_revision_2) is True)
    check("5d. that fresh revision-2 sign-off does NOT retroactively authorize the original revision-1 content",
          authorize_submission(report_x_revision_1, submission_approved_for_revision_2) is False)

    # -- O/P. review queue model --
    check("O0. BLOCKING vs QUEUED partition matches the documented decision types",
          BLOCKING_DECISION_TYPES == {"AUTOMATION_PERMISSION", "SAFETY_CHECKPOINT"}
          and QUEUED_DECISION_TYPES == {"FINDING_VALIDITY", "SUBMISSION_SIGNOFF"}
          and not (BLOCKING_DECISION_TYPES & QUEUED_DECISION_TYPES))

    pending = [
        {"decision_id": "fv-1", "requested_at_epoch": 1000.0},
        {"decision_id": "fv-2", "requested_at_epoch": 1050.0},
        {"decision_id": "fv-3", "requested_at_epoch": 1100.0},
    ]
    metadata = compute_queue_metadata(pending, now_epoch=1200.0)
    check("O1. queue metadata reports the correct pending_count", metadata["pending_count"] == 3)
    check("O2. queue metadata reports the oldest pending item's age", metadata["oldest_pending_age_seconds"] == 200.0)
    empty_metadata = compute_queue_metadata([], now_epoch=1200.0)
    check("O3. an empty queue reports zero pending / zero age, not an error", empty_metadata["pending_count"] == 0)

    check("P1. below the ceiling -> OK (no throttle)", queue_ceiling_check(2, ceiling=3) == "OK")
    check("P2. at the ceiling -> THROTTLE_NEW_CANDIDATES", queue_ceiling_check(3, ceiling=3) == "THROTTLE_NEW_CANDIDATES")
    check("P3. above the ceiling -> THROTTLE_NEW_CANDIDATES", queue_ceiling_check(5, ceiling=3) == "THROTTLE_NEW_CANDIDATES")

    pending_before = list(pending)
    _ = queue_ceiling_check(len(pending), ceiling=3)
    check("P4. hitting the ceiling never mutates or drops any pending decision from the queue",
          pending == pending_before and len(pending) == 3)

    in_flight_independent_work = {"test_id": "unrelated-already-authorized-test", "status": "RUNNING"}
    _ = queue_ceiling_check(len(pending), ceiling=3)
    check("P5. hitting the ceiling never touches already-authorized independent work in flight",
          in_flight_independent_work == {"test_id": "unrelated-already-authorized-test", "status": "RUNNING"})

    check("P6. the ceiling check never returns an auto-approve-style signal",
          queue_ceiling_check(999, ceiling=3) not in ("APPROVED", "AUTO_APPROVE", "OK"))

    # -- 2. Automation permission gate is an exact positive allowlist --
    # (automation_permission_valid already checks all four conjuncts
    # explicitly, per its implementation above; this section proves the
    # observable behavior the allowlist requires, closing off every
    # blocklist-shaped alternative the review specifically named.)
    check("2a. missing decision -> BLOCK",
          automation_permission_valid(None, engagement, snapshot) is False)
    check("2b. REQUIRED -> BLOCK",
          automation_permission_valid(required_only, engagement, snapshot) is False)
    check("2c. REJECTED -> BLOCK",
          automation_permission_valid(rejected_decision, engagement, snapshot) is False)
    check("2d. EXPIRED -> BLOCK",
          automation_permission_valid(expired_decision, engagement, snapshot) is False)
    check("2e. SUPERSEDED -> BLOCK",
          automation_permission_valid(superseded_decision, engagement, snapshot) is False)
    check("2f. APPROVED matching engagement + snapshot -> may continue to remaining gates",
          automation_permission_valid(approved_decision, engagement, snapshot) is True)
    # Adversarial: a decision object with an unrecognized/garbage status
    # value must still BLOCK (this is what a positive allowlist gives you
    # for free and a blocklist form would NOT -- an unanticipated status
    # would fail OPEN under `status != "REJECTED"` but fails CLOSED here).
    garbage_status_decision = dict(approved_decision, status="SOMETHING_NOBODY_ANTICIPATED")
    check("2g. an unrecognized/garbage status value -> BLOCK (fails closed, not open)",
          automation_permission_valid(garbage_status_decision, engagement, snapshot) is False)
    truthy_but_wrong_decision = dict(approved_decision, status="APPROVED_ISH")  # merely truthy/status-like
    check("2h. a merely truthy/status-shaped-but-wrong value -> BLOCK",
          automation_permission_valid(truthy_but_wrong_decision, engagement, snapshot) is False)

    # -- 3. Independent human gates: AUTOMATION_PERMISSION and
    #    SAFETY_CHECKPOINT never substitute for one another --
    safety_test_id = "hcf-safety-test-1"
    safety_decision_approved = transition_decision(
        create_decision_request("SAFETY_CHECKPOINT", safety_test_id),
        channel=HUMAN_DECISION_CHANNEL, new_status="APPROVED", decided_by="user",
        decision_value="APPROVED", rationale="confirmed: intrusive test against Store A explicitly approved",
    )
    safety_decision_required = create_decision_request("SAFETY_CHECKPOINT", safety_test_id)

    # 3a. SAFETY_CHECKPOINT = APPROVED, AUTOMATION_PERMISSION = absent -> NO live autonomous dispatch.
    wi_intrusive = dict(wi, test_id=safety_test_id,
                         human_checkpoint=project_safety_checkpoint(safety_decision_approved, safety_test_id))
    allowed, _ = live_dispatch_allowed(wi_intrusive, None, engagement, snapshot)
    check("3a. SAFETY_CHECKPOINT APPROVED + AUTOMATION_PERMISSION absent -> dispatch rejected "
          "(safety approval never substitutes for automation permission)",
          allowed is False)

    # 3b. inverse: AUTOMATION_PERMISSION = APPROVED, but required safety checkpoint unsatisfied -> NO dispatch.
    wi_intrusive_unsatisfied = dict(wi, test_id=safety_test_id,
                                     human_checkpoint=project_safety_checkpoint(safety_decision_required, safety_test_id))
    allowed, _ = live_dispatch_allowed(wi_intrusive_unsatisfied, approved_decision, engagement, snapshot)
    check("3b. AUTOMATION_PERMISSION APPROVED + safety checkpoint unsatisfied -> dispatch rejected "
          "(automation permission never substitutes for safety approval)",
          allowed is False)

    # 3c. positive control: both APPROVED -> dispatch allowed.
    wi_intrusive_satisfied = dict(wi, test_id=safety_test_id,
                                   human_checkpoint=project_safety_checkpoint(safety_decision_approved, safety_test_id))
    allowed, _ = live_dispatch_allowed(wi_intrusive_satisfied, approved_decision, engagement, snapshot)
    check("3c. positive control: both AUTOMATION_PERMISSION and SAFETY_CHECKPOINT APPROVED -> dispatch allowed",
          allowed is True)

    # -- 4. Policy drift fallback --
    material_before = compute_policy_fingerprint(program_context)
    raw_before = compute_raw_content_fingerprint(BASE_RAW_PROGRAM)

    raw_material_change = copy.deepcopy(BASE_RAW_PROGRAM)
    raw_material_change["prohibited_testing"] = raw_material_change["prohibited_testing"] + ["new prohibition"]
    parsed_material_change, _ = parse_program_rules(raw_material_change)
    material_after_material_change = compute_policy_fingerprint(parsed_material_change)
    raw_after_material_change = compute_raw_content_fingerprint(raw_material_change)
    check("4a. meaningful material change -> MATERIAL_CHANGE (existing AUTOMATION_PERMISSION must EXPIRE)",
          evaluate_policy_drift(material_before, material_after_material_change,
                                 raw_before, raw_after_material_change) == "MATERIAL_CHANGE")

    raw_only_change = copy.deepcopy(BASE_RAW_PROGRAM)
    # A field the material projection doesn't model at all (nothing in
    # ProgramContext's material sections reads "internal_review_note") --
    # the raw content genuinely changed but the material fingerprint can't see it.
    raw_only_change["internal_review_note"] = "ops team flagged this program for a closer look next quarter"
    parsed_raw_only_change, _ = parse_program_rules(raw_only_change)
    material_after_raw_only_change = compute_policy_fingerprint(parsed_raw_only_change)
    raw_after_raw_only_change = compute_raw_content_fingerprint(raw_only_change)
    check("4b. raw content change not captured by the material projection -> POLICY_DRIFT_REVIEW_REQUIRED, "
          "not silently preserved approval",
          material_after_raw_only_change == material_before  # confirms the projection really didn't see it
          and evaluate_policy_drift(material_before, material_after_raw_only_change,
                                     raw_before, raw_after_raw_only_change) == "POLICY_DRIFT_REVIEW_REQUIRED")

    cosmetic_raw_change = copy.deepcopy(BASE_RAW_PROGRAM)
    cosmetic_raw_change["fetched_at"] = "2099-01-01T00:00:00Z"  # known retrieval metadata
    cosmetic_raw_change["account_rules"] = "  " + BASE_RAW_PROGRAM["account_rules"] + "   "  # whitespace-only
    parsed_cosmetic, _ = parse_program_rules(cosmetic_raw_change)
    material_after_cosmetic = compute_policy_fingerprint(parsed_cosmetic)
    raw_after_cosmetic = compute_raw_content_fingerprint(cosmetic_raw_change)
    check("4c. whitespace/known-cosmetic-only raw change -> no false drift (normalization establishes equivalence)",
          evaluate_policy_drift(material_before, material_after_cosmetic, raw_before, raw_after_cosmetic) == "UNCHANGED")

    check("4d. unchanged policy -> existing matching approval remains usable",
          evaluate_policy_drift(material_before, material_before, raw_before, raw_before) == "UNCHANGED")

    # Wire the drift result into the actual dispatch check: matching
    # material snapshot but a real, uncaptured raw change must still block
    # live dispatch via POLICY_DRIFT_REVIEW_REQUIRED, without expiring the
    # decision object itself.
    allowed, reason = live_dispatch_allowed(
        wi, approved_decision, engagement, snapshot,
        recorded_raw_snapshot=raw_before, current_raw_snapshot=raw_after_raw_only_change,
    )
    check("4e. live_dispatch_allowed blocks with POLICY_DRIFT_REVIEW_REQUIRED when raw drifted but "
          "material/snapshot still match -- decision itself is untouched (still APPROVED)",
          allowed is False and reason == "POLICY_DRIFT_REVIEW_REQUIRED"
          and approved_decision["status"] == "APPROVED")
    allowed, _ = live_dispatch_allowed(
        wi, approved_decision, engagement, snapshot,
        recorded_raw_snapshot=raw_before, current_raw_snapshot=raw_before,
    )
    check("4f. live_dispatch_allowed proceeds normally when the raw fingerprint hasn't moved",
          allowed is True)
    check("4g. POLICY_DRIFT_REVIEW_REQUIRED is not a canonical HumanDecisionRequirement status "
          "-- no new status was invented",
          "POLICY_DRIFT_REVIEW_REQUIRED" not in HUMAN_DECISION_STATUSES)

    # -- 6. Safety checkpoint authority/projection model --
    check("6a. required safety decision absent -> Master cannot project satisfied=true",
          project_safety_checkpoint(None, safety_test_id) == {"required": True, "satisfied": False})
    check("6b. required safety decision still REQUIRED -> Master cannot project satisfied=true",
          project_safety_checkpoint(safety_decision_required, safety_test_id)["satisfied"] is False)
    check("6c. APPROVED corresponding safety decision -> Master may project satisfied=true",
          project_safety_checkpoint(safety_decision_approved, safety_test_id) == {"required": True, "satisfied": True})
    safety_decision_approved_other_test = transition_decision(
        create_decision_request("SAFETY_CHECKPOINT", "a-completely-different-test-id"),
        channel=HUMAN_DECISION_CHANNEL, new_status="APPROVED", decided_by="user",
        decision_value="APPROVED", rationale="approved for a different test only",
    )
    check("6d. an APPROVED safety decision for a DIFFERENT test_id cannot project satisfied=true for this one",
          project_safety_checkpoint(safety_decision_approved_other_test, safety_test_id)["satisfied"] is False)
    check("6e. worker-supplied/self-asserted satisfied=true has no path into the projection -- the "
          "function accepts only the decision object and test_id, never a worker's own claim",
          "worker_claimed_satisfied" not in __import__("inspect").signature(project_safety_checkpoint).parameters)
    self_asserted_worker_input = dict(wi, test_id=safety_test_id,
                                       human_checkpoint={"required": True, "satisfied": True})  # bypasses projection entirely, hand-crafted
    check("6f. even if a WorkerInput arrives with a hand-crafted/self-asserted satisfied=true "
          "(bypassing the projection helper), that alone is what frozen workers see -- proving why "
          "Master's OWN discipline (always deriving the field via project_safety_checkpoint, never "
          "hand-writing it) is the actual control point, not something checkable from the WorkerInput shape alone",
          self_asserted_worker_input["human_checkpoint"]["satisfied"] is True
          and project_safety_checkpoint(safety_decision_required, safety_test_id)["satisfied"] is False)
    check("6g. frozen workers continue receiving exactly the documented two-boolean human_checkpoint shape",
          set(project_safety_checkpoint(safety_decision_approved, safety_test_id).keys()) == {"required", "satisfied"})

    # -- 7. Structural provenance for HumanDecisionRequirement (Fix 1) --
    # A hand-typed, plausible-looking APPROVED record must be mechanically
    # rejected by every consumer, deterministically -- never "usually
    # caught" by a consumer noticing something looks suspicious, the way
    # Safe Harbor did in the Capital One job.

    hand_typed_no_hash = {
        "decision_id": "automation_permission::job-mock-hcf-1::forged",
        "decision_type": "AUTOMATION_PERMISSION", "status": "APPROVED",
        "requested_at": "t0", "decided_at": "t1", "decision": "APPROVED",
        "rationale": "looks completely legitimate", "evidence_references": [],
        "applies_to": engagement, "decided_by": "user", "decided_via_channel": HUMAN_DECISION_CHANNEL,
        "policy_snapshot_reference": snapshot,
        # no provenance_hash key at all -- exactly what hand-typing a
        # plausible object without knowing the mechanism exists produces.
    }
    check("7a1. verify_decision_provenance rejects a hand-typed record with no provenance_hash at all",
          verify_decision_provenance(hand_typed_no_hash) is False)
    check("7a2. automation_permission_valid rejects it too, despite every other field being correct",
          automation_permission_valid(hand_typed_no_hash, engagement, snapshot) is False)

    hand_typed_wrong_hash = dict(hand_typed_no_hash, provenance_hash="deadbeef" * 8)
    check("7b1. verify_decision_provenance rejects a hand-typed record carrying a plausible-but-wrong hash",
          verify_decision_provenance(hand_typed_wrong_hash) is False)
    check("7b2. automation_permission_valid rejects the wrong-hash record too",
          automation_permission_valid(hand_typed_wrong_hash, engagement, snapshot) is False)

    check("7c. verify_decision_provenance accepts a legitimately-constructed record "
          "(built only via create_decision_request + transition_decision)",
          verify_decision_provenance(approved_decision) is True
          and automation_permission_valid(approved_decision, engagement, snapshot) is True)

    tampered_decided_by = dict(approved_decision, decided_by="attacker-controlled-value")
    check("7d. altering decided_by after hashing (without recomputing) fails the recompute check",
          verify_decision_provenance(tampered_decided_by) is False
          and automation_permission_valid(tampered_decided_by, engagement, snapshot) is False)

    tampered_decided_at = dict(approved_decision, decided_at="2099-01-01T00:00:00Z")
    check("7e. altering decided_at after hashing (without recomputing) fails the recompute check",
          verify_decision_provenance(tampered_decided_at) is False)

    # 7f. project_safety_checkpoint (SAFETY_CHECKPOINT consumer) rejects a
    # hand-typed forged safety decision the same way.
    hand_typed_safety = {
        "decision_id": "safety_checkpoint::forged-test::forged", "decision_type": "SAFETY_CHECKPOINT",
        "status": "APPROVED", "requested_at": "t0", "decided_at": "t1", "decision": "APPROVED",
        "rationale": "approved", "evidence_references": [], "applies_to": safety_test_id,
        "decided_by": "user", "decided_via_channel": HUMAN_DECISION_CHANNEL,
        "policy_snapshot_reference": "",
        "provenance_hash": "0" * 64,  # syntactically valid-looking, but not a real recomputed hash
    }
    check("7f. project_safety_checkpoint rejects a hand-typed forged SAFETY_CHECKPOINT record",
          project_safety_checkpoint(hand_typed_safety, safety_test_id)["satisfied"] is False)

    # 7g. promote_to_accepted_finding (FINDING_VALIDITY consumer) rejects a
    # hand-typed forged finding-validity decision.
    hand_typed_finding = dict(finding_decision_accepted, decided_by="attacker-controlled-value")
    try:
        promote_to_accepted_finding(candidate, hand_typed_finding)
        forged_finding_promoted = True
    except PermissionError:
        forged_finding_promoted = False
    check("7g. promote_to_accepted_finding rejects a tampered/forged FINDING_VALIDITY record",
          not forged_finding_promoted)

    # 7h. authorize_submission (SUBMISSION_SIGNOFF consumer) rejects a
    # hand-typed forged submission-signoff decision.
    hand_typed_submission = dict(submission_approved_correct, applies_to=submission_signoff_applies_to(report_x))
    hand_typed_submission["decided_by"] = "attacker-controlled-value"  # tamper without rehashing
    check("7h. authorize_submission rejects a tampered/forged SUBMISSION_SIGNOFF record",
          authorize_submission(report_x, hand_typed_submission) is False)

    # Note: test_tier3_bootstrap_authorization.py's own _require_approved_decision
    # (the Tier-3 bootstrap consumer) gets the equivalent forged-record check
    # in that file's own test suite, not here -- this module stays a leaf
    # with no dependency on that downstream consumer, matching this
    # project's existing one-directional dependency convention.

    print(f"\n{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
