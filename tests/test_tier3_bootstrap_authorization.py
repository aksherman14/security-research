"""
Tier-3 CorroborationExecutor bootstrap authorization -- closes the
architectural gap documented in
jobs/job-20260914T140000Z-livehttpstransport-testA-rerun/job_state.json's
pre_dispatch_gate.testA-rerun-corroboration analysis:

Safe Harbor's ordinary condition 4 (ownership) can only resolve `true` via
MECHANICALLY_VERIFIED or an already-existing, already-corroborated
HUMAN_ATTESTED OwnershipProvenanceRecord (test_opr_record_core.py's
validate_record; Tier 3 additionally requires an already-verified
nonce-echo corroboration entry). But that corroboration entry can only be
produced by dispatching CorroborationExecutor, and
master-orchestrator/SKILL.md documents that dispatch as gated "exactly like
any other live request" -- including Safe Harbor. Condition 4 therefore has
nothing to point to for the very request meant to produce it: a genuine
circular dependency, with no bootstrap exception anywhere in the repository
before this module.

This module adds a THIRD, narrowly-scoped, discriminated ownership input --
`TIER3_BOOTSTRAP_ATTESTED` -- consumed only by
test_safe_harbor_authorization_verifier.py's condition-4 boundary check. It
is never an `OwnershipProvenanceRecord`: test_opr_record_core.py's
`PROVENANCE_METHODS` set (`MECHANICALLY_VERIFIED`, `HUMAN_ATTESTED`) is
untouched, and nothing here is ever accepted by
`ownership-provenance-resolver`'s `mint_tier3_record`/`validate_record` as
corroboration evidence or as a substitute provenance method. A bootstrap
authorization can only ever resolve ownership for the exact
`(job_id, test_id, candidate_id, action_class, approved_endpoint)` tuple it
was minted for -- never for an ordinary vulnerability-test candidate, and
never for a different candidate (including TEST A's own dispatch), by
construction of `validate_bootstrap_authorization`'s exact-match checks
below, not by a `if purpose == "..."` shortcut.

Depends only on leaf modules (test_human_control_foundation,
test_opr_record_core, test_environment_builder) -- never on
test_safe_harbor_authorization_verifier or test_ownership_provenance_resolver,
so importing this from Safe Harbor introduces no cycle.

Zero network access anywhere in this module.

Run with: python3 tests/test_tier3_bootstrap_authorization.py
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(__file__))

from test_opr_record_core import classify_asset_locality  # noqa: E402
from test_environment_builder import DEFAULT_ADAPTER_REGISTRY  # noqa: E402

# HUMAN_DECISION_CHANNEL is imported lazily (inside the functions below,
# not here at module level) because test_human_control_foundation.py
# itself imports `evaluate_authorization` from
# test_safe_harbor_authorization_verifier.py, which in turn needs to
# import THIS module -- a module-level import here would create a genuine
# three-way import cycle. This mirrors the existing precedent in
# test_opr_record_core.py's own docstring (leaf modules defer such
# imports rather than restructure a frozen file's own import graph).

# The one, and only, action class a bootstrap authorization can ever be
# minted for. A caller supplying any other value is refused outright --
# this, plus the exact candidate_id/approved_endpoint binding below, is
# what structurally prevents reuse for an ordinary vulnerability-test
# dispatch (never an `if purpose == "..."` string-matched shortcut).
BOOTSTRAP_ACTION_CLASS = "TIER3_NONCE_ECHO_BOOTSTRAP"

# Documentation constant only (mirrors test_safe_harbor_authorization_verifier.py's
# OWNERSHIP_METHODS comment style): the discriminator this module mints and
# validates. Deliberately NOT added to test_opr_record_core.py's
# PROVENANCE_METHODS -- this is never a provenance method, never
# interchangeable with HUMAN_ATTESTED, and never satisfies ordinary
# condition 4 for anything but the one pinned bootstrap request.
BOOTSTRAP_OWNERSHIP_METHOD = "TIER3_BOOTSTRAP_ATTESTED"

_HASH_EXCLUDED_FIELDS = {"authorization_hash", "authorization_id", "superseded_by"}


def _utcnow():
    return datetime.now(timezone.utc)


def _parse_iso(value):
    return datetime.fromisoformat(value)


def canonical_hash(authorization: dict) -> str:
    """Deterministic SHA-256 over every field except authorization_hash/
    authorization_id (derived FROM this hash) and superseded_by (recorded
    onto an existing, otherwise-immutable authorization after the fact) --
    mirrors test_opr_record_core.py's canonical_hash exactly."""
    projection = {k: v for k, v in authorization.items() if k not in _HASH_EXCLUDED_FIELDS}
    canonical_json = json.dumps(projection, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def _new_authorization_id(authorization_hash: str) -> str:
    return f"tier3boot-{authorization_hash[:16]}"


def _require_nonempty_str(value, field_name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} is required and must be a non-empty string")


def _require_approved_decision(decision, *, decision_type, expected_applies_to, label):
    """Fail-closed check that `decision` is a genuinely APPROVED
    HumanDecisionRequirement of exactly the expected type and scope. Reads
    `status` only -- never sets it, never transitions it. There is no code
    path in this module that writes `status: "APPROVED"` anywhere, exactly
    like every other worker in this project (human-control-policy.md).
    Also independently recomputes and checks the record's provenance_hash
    (test_human_control_foundation.verify_decision_provenance) -- a
    plausible-looking hand-typed decision with the right fields but no
    genuine hash is refused here exactly like everywhere else one is read."""
    from test_human_control_foundation import verify_decision_provenance  # deferred: see import note above
    if not isinstance(decision, dict):
        raise ValueError(f"{label} must be a HumanDecisionRequirement dict")
    if not verify_decision_provenance(decision):
        raise ValueError(
            f"{label} failed provenance verification -- its provenance_hash does not "
            "recompute from its own fields, so it cannot be trusted as a genuine record "
            "produced by transition_decision")
    if decision.get("decision_type") != decision_type:
        raise ValueError(
            f"{label} must have decision_type == {decision_type!r} "
            f"(got {decision.get('decision_type')!r})")
    if decision.get("status") != "APPROVED":
        raise ValueError(f"{label} must be APPROVED (status={decision.get('status')!r})")
    if decision.get("applies_to") != expected_applies_to:
        raise ValueError(
            f"{label}.applies_to ({decision.get('applies_to')!r}) does not match the exact "
            f"binding this bootstrap authorization is being minted for ({expected_applies_to!r})")
    if not decision.get("decision_id"):
        raise ValueError(f"{label} must carry a decision_id")


def mint_tier3_bootstrap_authorization(
    *, channel, job_id, test_id, candidate_id, action_class,
    endpoint_host, endpoint_port, endpoint_scheme, origin_host, origin_port, origin_scheme,
    approved_endpoint, purpose, control_basis, human_attester,
    egress_beyond_loopback_excluded, scope_verdict, rule_permission_status,
    cadence_decision, cadence_budget_remaining,
    engagement_automation_permission, candidate_automation_permission,
    candidate_safety_checkpoint, ttl_seconds=900, now=None,
    registry=DEFAULT_ADAPTER_REGISTRY,
) -> dict:
    """Mint a TIER3_BOOTSTRAP_ATTESTED authorization -- see module docstring
    for what this is and is not. Fail-closed: every check below
    independently blocks minting; any missing, malformed, mismatched, or
    stale input raises, never a partial or best-effort authorization. This
    function grants authority for exactly one thing: Safe Harbor condition 4
    resolving `true` for the one pinned CorroborationExecutor bootstrap
    request this exact tuple describes -- nothing else, ever."""
    from test_human_control_foundation import HUMAN_DECISION_CHANNEL  # deferred: see import note above
    if channel != HUMAN_DECISION_CHANNEL:
        raise PermissionError(
            f"Tier-3 bootstrap authorization requires the designated human-decision-input "
            f"channel (channel={HUMAN_DECISION_CHANNEL!r}); got channel={channel!r} -- a "
            "worker/agent context can never mint this authorization on its own "
            "(human-control-policy.md)")

    if action_class != BOOTSTRAP_ACTION_CLASS:
        raise ValueError(
            f"action_class must be exactly {BOOTSTRAP_ACTION_CLASS!r} -- this authorization "
            "can never be minted for, or reused against, any other action class")

    locality = classify_asset_locality(
        endpoint_host, {"endpoint_host": endpoint_host, "origin_host": origin_host})
    if locality != "TIER_3_TUNNEL":
        raise ValueError(
            "endpoint_host/origin_host do not mechanically classify as a genuine "
            "TIER_3_TUNNEL binding -- bootstrap ownership is never granted on hostname "
            "text alone")
    if classify_asset_locality(origin_host) != "TIER_0_LOOPBACK":
        raise ValueError(
            "declared tunnel origin does not independently classify as a genuine loopback "
            "asset -- the same proxy-laundering rejection Tier 3 OPR records already apply")

    if registry is not None:
        applicable = registry.find_applicable(endpoint_host)
        if applicable:
            raise ValueError(
                f"a registered mechanical adapter ({applicable!r}) independently applies -- "
                "bootstrap attestation is refused whenever mechanical verification is "
                "available, exactly like Tier 3 OPR minting")

    for value, name in (
        (job_id, "job_id"), (test_id, "test_id"), (candidate_id, "candidate_id"),
        (purpose, "purpose"), (control_basis, "control_basis"), (human_attester, "human_attester"),
        (approved_endpoint, "approved_endpoint"),
    ):
        _require_nonempty_str(value, name)

    if egress_beyond_loopback_excluded is not True:
        raise ValueError(
            "egress_beyond_loopback_excluded must be exactly True for a bootstrap "
            "authorization -- unlike an ordinary HUMAN_ATTESTED record (which may fall back "
            "on a satisfied SAFETY_CHECKPOINT when this is unknown/false), this narrower "
            "authorization grants no such fallback")

    if scope_verdict != "ALLOW":
        raise ValueError(
            f"scope_verdict must be ALLOW for this exact bootstrap candidate (got "
            f"{scope_verdict!r}) -- never inferred or reused from a different candidate")
    if rule_permission_status != "PERMITTED":
        raise ValueError(
            f"rule_permission_status must be PERMITTED for this exact bootstrap candidate "
            f"(got {rule_permission_status!r})")
    if cadence_decision != "CONTINUE":
        raise ValueError(f"cadence_decision must be CONTINUE (got {cadence_decision!r})")
    if not isinstance(cadence_budget_remaining, int) or isinstance(cadence_budget_remaining, bool) \
            or cadence_budget_remaining < 1:
        raise ValueError(
            "cadence_budget_remaining must be a positive integer -- an exhausted, zero, or "
            "unspecified budget never authorizes a bootstrap request")

    _require_approved_decision(
        engagement_automation_permission, decision_type="AUTOMATION_PERMISSION",
        expected_applies_to=job_id, label="engagement_automation_permission")
    _require_approved_decision(
        candidate_automation_permission, decision_type="AUTOMATION_PERMISSION",
        expected_applies_to=candidate_id, label="candidate_automation_permission")
    _require_approved_decision(
        candidate_safety_checkpoint, decision_type="SAFETY_CHECKPOINT",
        expected_applies_to=candidate_id, label="candidate_safety_checkpoint")
    if engagement_automation_permission.get("decision_id") == candidate_automation_permission.get("decision_id"):
        raise ValueError(
            "engagement_automation_permission and candidate_automation_permission must be "
            "two distinct decisions -- the single engagement-wide grant can never double as "
            "the candidate-specific one, and vice versa")

    endpoint_norm = endpoint_host.strip().lower()
    origin_norm = origin_host.strip().lower()
    now = now or _utcnow()
    authorization = {
        "engagement": {"job_id": job_id, "test_id": test_id},
        "candidate_id": candidate_id,
        "action_class": action_class,
        "approved_endpoint": approved_endpoint,
        "tunnel_binding": {
            "endpoint_host": endpoint_norm, "endpoint_port": endpoint_port,
            "endpoint_scheme": endpoint_scheme, "origin_host": origin_norm,
            "origin_port": origin_port, "origin_scheme": origin_scheme,
        },
        "asset_tier": "TIER_3_TUNNEL",
        "ownership_method": BOOTSTRAP_OWNERSHIP_METHOD,
        "purpose": purpose,
        "control_basis": control_basis,
        "human_attester": human_attester,
        "egress_beyond_loopback_excluded": True,
        "scope_verdict": scope_verdict,
        "rule_permission_status": rule_permission_status,
        "cadence_decision": cadence_decision,
        "gates": {
            "engagement_automation_permission_decision_id": engagement_automation_permission["decision_id"],
            "candidate_automation_permission_decision_id": candidate_automation_permission["decision_id"],
            "candidate_safety_checkpoint_decision_id": candidate_safety_checkpoint["decision_id"],
        },
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(seconds=ttl_seconds)).isoformat(),
        "superseded_by": None,
    }
    authorization["authorization_hash"] = canonical_hash(authorization)
    authorization["authorization_id"] = _new_authorization_id(authorization["authorization_hash"])
    return authorization


def validate_bootstrap_authorization(authorization, *, job_id, test_id, candidate_id,
                                      action_class, approved_endpoint, now=None,
                                      registry=DEFAULT_ADAPTER_REGISTRY):
    """(is_valid: bool, reason_code: str, human_reason: str) -- mirrors
    test_opr_record_core.py's validate_record shape and philosophy exactly,
    applied to this narrower object. This is the ONE place a bootstrap
    authorization is ever considered valid; Safe Harbor calls this exact
    function at its own boundary every time, never trusting a precomputed
    boolean (same hardening as the existing HUMAN_ATTESTED path)."""
    now = now or _utcnow()
    if not isinstance(authorization, dict):
        return False, "MALFORMED", "authorization is not a dict"
    if canonical_hash(authorization) != authorization.get("authorization_hash"):
        return False, "TAMPERED", (
            "authorization_hash does not match a fresh hash over the authorization's own "
            "fields -- tampering detected")
    if authorization.get("superseded_by"):
        return False, "SUPERSEDED", f"authorization has been superseded by {authorization['superseded_by']!r}"
    expires_at = authorization.get("expires_at")
    try:
        if not expires_at or _parse_iso(expires_at) <= now:
            return False, "EXPIRED", "authorization has expired"
    except (TypeError, ValueError):
        return False, "EXPIRED", "authorization has an unparseable expiry -- treated as expired"

    engagement = authorization.get("engagement") or {}
    if engagement.get("job_id") != job_id or engagement.get("test_id") != test_id:
        return False, "WRONG_ENGAGEMENT", "authorization is not bound to this exact engagement"
    if authorization.get("candidate_id") != candidate_id:
        return False, "WRONG_CANDIDATE", (
            "authorization was minted for a different candidate_id -- never reusable across "
            "candidates, including reuse against TEST A's own dispatch")
    if action_class != BOOTSTRAP_ACTION_CLASS or authorization.get("action_class") != action_class:
        return False, "WRONG_ACTION_CLASS", "authorization does not apply to this action class"
    if authorization.get("approved_endpoint") != approved_endpoint:
        return False, "ENDPOINT_MISMATCH", (
            "authorization's pinned approved_endpoint does not exactly match the candidate's "
            "own target -- no substitution, ever")
    if authorization.get("ownership_method") != BOOTSTRAP_OWNERSHIP_METHOD:
        return False, "INVALID_METHOD", (
            f"only {BOOTSTRAP_OWNERSHIP_METHOD!r} authorizations are ever validated here")
    if authorization.get("egress_beyond_loopback_excluded") is not True:
        return False, "EGRESS_NOT_EXCLUDED", "egress_beyond_loopback_excluded must be exactly True"
    if authorization.get("scope_verdict") != "ALLOW":
        return False, "SCOPE_NOT_ALLOW", "authorization's own recorded scope_verdict is not ALLOW"
    if authorization.get("rule_permission_status") != "PERMITTED":
        return False, "RULE_NOT_PERMITTED", (
            "authorization's own recorded rule_permission_status is not PERMITTED")
    if authorization.get("cadence_decision") != "CONTINUE":
        return False, "CADENCE_NOT_CONTINUE", "authorization's own recorded cadence_decision is not CONTINUE"

    tunnel = authorization.get("tunnel_binding") or {}
    if registry is not None:
        applicable = registry.find_applicable(tunnel.get("endpoint_host"))
        if applicable:
            return False, "MECHANICAL_ADAPTER_APPLIES", (
                f"a registered mechanical adapter ({applicable!r}) now independently applies "
                "to this host -- re-checked fresh on every validation, not only at mint time")
    if classify_asset_locality(tunnel.get("endpoint_host"), tunnel) != "TIER_3_TUNNEL":
        return False, "LOCALITY_MISMATCH", (
            "tunnel_binding no longer independently classifies as TIER_3_TUNNEL")

    return True, "", ""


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

    from test_human_control_foundation import (
        HUMAN_DECISION_CHANNEL, create_decision_request, transition_decision,
    )

    JOB_ID, TEST_ID, CANDIDATE_ID = "job-boot-1", "test-boot-1", "candidate-boot-1"
    ENDPOINT_HOST, ORIGIN_HOST = "abc123.ngrok.io", "127.0.0.1"
    APPROVED_ENDPOINT = f"https://{ENDPOINT_HOST}/nonce-check"

    def _approved(decision_type, applies_to, decided_at="t1"):
        req = create_decision_request(decision_type, applies_to)
        return transition_decision(req, channel=HUMAN_DECISION_CHANNEL, new_status="APPROVED",
                                    decided_by="user", decided_at=decided_at)

    def _base_kwargs(**overrides):
        kw = dict(
            channel=HUMAN_DECISION_CHANNEL, job_id=JOB_ID, test_id=TEST_ID,
            candidate_id=CANDIDATE_ID, action_class=BOOTSTRAP_ACTION_CLASS,
            endpoint_host=ENDPOINT_HOST, endpoint_port=443, endpoint_scheme="https",
            origin_host=ORIGIN_HOST, origin_port=8080, origin_scheme="http",
            approved_endpoint=APPROVED_ENDPOINT, purpose="p", control_basis="c",
            human_attester="a", egress_beyond_loopback_excluded=True,
            scope_verdict="ALLOW", rule_permission_status="PERMITTED",
            cadence_decision="CONTINUE", cadence_budget_remaining=1,
            engagement_automation_permission=_approved("AUTOMATION_PERMISSION", JOB_ID),
            candidate_automation_permission=_approved("AUTOMATION_PERMISSION", CANDIDATE_ID),
            candidate_safety_checkpoint=_approved("SAFETY_CHECKPOINT", CANDIDATE_ID),
        )
        kw.update(overrides)
        return kw

    # === Happy path ===========================================================
    auth = mint_tier3_bootstrap_authorization(**_base_kwargs())
    check("1. happy path mints a TIER3_BOOTSTRAP_ATTESTED authorization",
          auth["ownership_method"] == BOOTSTRAP_OWNERSHIP_METHOD)
    ok, code, _ = validate_bootstrap_authorization(
        auth, job_id=JOB_ID, test_id=TEST_ID, candidate_id=CANDIDATE_ID,
        action_class=BOOTSTRAP_ACTION_CLASS, approved_endpoint=APPROVED_ENDPOINT)
    check("2. happy path validates true", ok is True and code == "")

    # === Never reusable as HUMAN_ATTESTED evidence ===========================
    from test_opr_record_core import PROVENANCE_METHODS
    check("3. TIER3_BOOTSTRAP_ATTESTED is never a recognized OPR provenance method",
          BOOTSTRAP_OWNERSHIP_METHOD not in PROVENANCE_METHODS)
    check("3b. minted authorization has no provenance_method field an OPR validator could "
          "mistake for HUMAN_ATTESTED", "provenance_method" not in auth)

    # === Negative: wrong endpoint / path ======================================
    ok, code, _ = validate_bootstrap_authorization(
        auth, job_id=JOB_ID, test_id=TEST_ID, candidate_id=CANDIDATE_ID,
        action_class=BOOTSTRAP_ACTION_CLASS, approved_endpoint=f"https://{ENDPOINT_HOST}/other-path")
    check("4. wrong endpoint/path rejected", ok is False and code == "ENDPOINT_MISMATCH")

    # === Negative: wrong job/test binding =====================================
    ok, code, _ = validate_bootstrap_authorization(
        auth, job_id="job-different", test_id=TEST_ID, candidate_id=CANDIDATE_ID,
        action_class=BOOTSTRAP_ACTION_CLASS, approved_endpoint=APPROVED_ENDPOINT)
    check("5. wrong job_id rejected", ok is False and code == "WRONG_ENGAGEMENT")
    ok, code, _ = validate_bootstrap_authorization(
        auth, job_id=JOB_ID, test_id="test-different", candidate_id=CANDIDATE_ID,
        action_class=BOOTSTRAP_ACTION_CLASS, approved_endpoint=APPROVED_ENDPOINT)
    check("5b. wrong test_id rejected", ok is False and code == "WRONG_ENGAGEMENT")

    # === Negative: attempted reuse for a different candidate (e.g. TEST A) ===
    ok, code, _ = validate_bootstrap_authorization(
        auth, job_id=JOB_ID, test_id=TEST_ID, candidate_id="testA-rerun",
        action_class=BOOTSTRAP_ACTION_CLASS, approved_endpoint=APPROVED_ENDPOINT)
    check("6. attempted reuse against a different candidate_id (e.g. TEST A) rejected",
          ok is False and code == "WRONG_CANDIDATE")

    # === Negative: non-loopback origin ========================================
    try:
        mint_tier3_bootstrap_authorization(**_base_kwargs(origin_host="8.8.8.8"))
        check("7. non-loopback declared origin refused at mint time", False)
    except ValueError:
        check("7. non-loopback declared origin refused at mint time", True)

    # === Negative: missing human attestation fields ==========================
    for field in ("purpose", "control_basis", "human_attester"):
        try:
            mint_tier3_bootstrap_authorization(**_base_kwargs(**{field: ""}))
            check(f"8. missing {field} refused at mint time", False)
        except ValueError:
            check(f"8. missing {field} refused at mint time", True)

    # === Negative: egress_beyond_loopback_excluded != true ===================
    for bad in (False, None, "true"):
        try:
            mint_tier3_bootstrap_authorization(**_base_kwargs(egress_beyond_loopback_excluded=bad))
            check(f"9. egress_beyond_loopback_excluded={bad!r} refused at mint time", False)
        except ValueError:
            check(f"9. egress_beyond_loopback_excluded={bad!r} refused at mint time", True)

    # === Negative: missing Scope Guard ALLOW / rule permission ===============
    for verdict in ("DENY", "UNCERTAIN"):
        try:
            mint_tier3_bootstrap_authorization(**_base_kwargs(scope_verdict=verdict))
            check(f"10. scope_verdict={verdict!r} refused at mint time", False)
        except ValueError:
            check(f"10. scope_verdict={verdict!r} refused at mint time", True)
    for status in ("PROHIBITED", "NOT_ESTABLISHED"):
        try:
            mint_tier3_bootstrap_authorization(**_base_kwargs(rule_permission_status=status))
            check(f"11. rule_permission_status={status!r} refused at mint time", False)
        except ValueError:
            check(f"11. rule_permission_status={status!r} refused at mint time", True)

    # === Negative: missing engagement-wide / candidate automation permission =
    required_only_engagement = create_decision_request("AUTOMATION_PERMISSION", JOB_ID)  # still REQUIRED
    try:
        mint_tier3_bootstrap_authorization(**_base_kwargs(
            engagement_automation_permission=required_only_engagement))
        check("12. missing/REQUIRED engagement-wide AUTOMATION_PERMISSION refused at mint time", False)
    except ValueError:
        check("12. missing/REQUIRED engagement-wide AUTOMATION_PERMISSION refused at mint time", True)

    required_only_candidate = create_decision_request("AUTOMATION_PERMISSION", CANDIDATE_ID)
    try:
        mint_tier3_bootstrap_authorization(**_base_kwargs(
            candidate_automation_permission=required_only_candidate))
        check("13. missing/REQUIRED candidate-specific AUTOMATION_PERMISSION refused at mint time", False)
    except ValueError:
        check("13. missing/REQUIRED candidate-specific AUTOMATION_PERMISSION refused at mint time", True)

    # === Negative: missing safety checkpoint ==================================
    required_only_safety = create_decision_request("SAFETY_CHECKPOINT", CANDIDATE_ID)
    try:
        mint_tier3_bootstrap_authorization(**_base_kwargs(
            candidate_safety_checkpoint=required_only_safety))
        check("14. missing/REQUIRED candidate-specific SAFETY_CHECKPOINT refused at mint time", False)
    except ValueError:
        check("14. missing/REQUIRED candidate-specific SAFETY_CHECKPOINT refused at mint time", True)

    # === Negative: exhausted cadence budget / STOP/REVIEW cadence ============
    for cd in ("STOP", "REVIEW"):
        try:
            mint_tier3_bootstrap_authorization(**_base_kwargs(cadence_decision=cd))
            check(f"15. cadence_decision={cd!r} refused at mint time", False)
        except ValueError:
            check(f"15. cadence_decision={cd!r} refused at mint time", True)
    try:
        mint_tier3_bootstrap_authorization(**_base_kwargs(cadence_budget_remaining=0))
        check("15b. exhausted cadence_budget_remaining (0) refused at mint time", False)
    except ValueError:
        check("15b. exhausted cadence_budget_remaining (0) refused at mint time", True)

    # === Negative: wrong action_class (attempted use against another action) =
    try:
        mint_tier3_bootstrap_authorization(**_base_kwargs(action_class="ORDINARY_VULN_TEST"))
        check("16. non-bootstrap action_class refused at mint time", False)
    except ValueError:
        check("16. non-bootstrap action_class refused at mint time", True)

    # === Negative: candidate/action binding changes after minting ============
    tampered = dict(auth)
    tampered["candidate_id"] = "some-other-candidate"
    ok, code, _ = validate_bootstrap_authorization(
        tampered, job_id=JOB_ID, test_id=TEST_ID, candidate_id="some-other-candidate",
        action_class=BOOTSTRAP_ACTION_CLASS, approved_endpoint=APPROVED_ENDPOINT)
    check("17. mutating candidate_id after minting breaks the hash -- tampering detected",
          ok is False and code == "TAMPERED")

    # === Negative: forged/wrong nonce echo is out of this module's scope but
    # the authorization itself grants no shortcut around it -- proven by
    # confirming mint never accepts or requires corroboration_evidence at all
    # (it authorizes the REQUEST, not the evidence produced by it).
    check("18. minted authorization carries no corroboration_evidence field -- it "
          "authorizes dispatching the request, never substitutes for the evidence "
          "that request produces", "corroboration_evidence" not in auth)

    # === Structural: never satisfies ordinary condition 4 for a different
    # endpoint (attempted use against another endpoint) =======================
    ok, code, _ = validate_bootstrap_authorization(
        auth, job_id=JOB_ID, test_id=TEST_ID, candidate_id=CANDIDATE_ID,
        action_class=BOOTSTRAP_ACTION_CLASS, approved_endpoint=f"https://attacker.example.test/")
    check("19. attempted use against another endpoint rejected", ok is False and code == "ENDPOINT_MISMATCH")

    # === Negative: forged/tampered HumanDecisionRequirement input (Master
    # Orchestrator audit, Fix 1) -- _require_approved_decision must reject a
    # plausible-looking but tampered decision record, not just an absent or
    # wrong-status one. Mirrors test_human_control_foundation.py's own
    # provenance tests, applied at this consumer's own boundary.
    forged_engagement_automation = dict(
        _approved("AUTOMATION_PERMISSION", JOB_ID), decided_by="attacker-controlled-value")
    try:
        mint_tier3_bootstrap_authorization(**_base_kwargs(
            engagement_automation_permission=forged_engagement_automation))
        check("20. tampered/forged engagement_automation_permission (valid-looking fields, "
              "stale provenance_hash) refused at mint time", False)
    except ValueError:
        check("20. tampered/forged engagement_automation_permission (valid-looking fields, "
              "stale provenance_hash) refused at mint time", True)

    print(f"\n{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
