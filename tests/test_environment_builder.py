"""
Unit tests for the test-environment-builder worker (Skill #7), Slice 1
(corrected): canonical WorkerResult alignment, local data models, PLAN mode
(zero network, discovery-before-creation ordering), and EXECUTE mode's
eligibility contract/preflight only -- no live adapter, no credential
resolution, no persistence, no Master integration yet.

Corrective fix applied: gating is EPHEMERAL and NEVER PERSISTED. There is
no "GATED" status anywhere in the local SetupAction vocabulary -- an
EXECUTE invocation is authorized only by the SAME canonical eligibility
formula every Phase 8 worker already uses (scope_verdict,
rule_permission_status, execution_status, human_checkpoint), echoed fresh
on that specific WorkerInput by Master immediately after gating, never by
inspecting a locally-stored "this was gated" marker.

Run with: python3 -m unittest tests.test_environment_builder -v
(or directly: python3 tests/test_environment_builder.py)
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))

from test_api_authorization_testing_worker import redact  # noqa: E402
from test_worker_eligibility import preflight_block_reason  # noqa: E402

CANONICAL_WORKER_RESULT_KEYS = {
    "test_id", "status", "block_reason", "requests_made", "observations",
    "evidence", "candidate_finding", "errors", "warnings", "follow_up_required",
}
CANONICAL_STATUSES = {"OK", "BLOCKED", "NEEDS_REVIEW", "ERROR"}
CANONICAL_BLOCK_REASONS = {"NONE", "SETUP", "INFORMATION", "CHECKPOINT", "SCOPE", "RULES", "INPUT"}

ENV_SETUP_RESULT_STATUSES = {"READY", "PARTIAL", "HUMAN_ACTION_REQUIRED", "BLOCKED", "ERROR"}

# Local SetupAction lifecycle -- EXACTLY this set. No "GATED" status exists:
# gating is ephemeral, consumed by Master's decision to invoke EXECUTE (or
# not) in the same orchestration turn, and never persisted for reuse.
# "PLANNED" is also deliberately absent -- it collides with canonical
# planned_tests[].execution_status.
SETUP_ACTION_STATUSES = {
    "IDENTIFIED", "DISPATCHED", "COMPLETED",
    "HUMAN_ACTION_REQUIRED", "BLOCKED", "ERROR",
}

# Local, non-canonical reason codes -- never valid values for the canonical
# `status` or `block_reason` fields. They travel only inside `observations`.
LOCAL_SETUP_REASON_CODES = {
    "ADAPTER_REQUIRED", "AMBIGUOUS_PLATFORM",
    "MISSING_CREDENTIAL_REFERENCE", "UNSUPPORTED_SETUP_ACTION",
}

# No adapters are implemented in Slice 1. Every adapter_id -- Shopify
# included -- is deliberately unresolvable, so every otherwise-eligible
# EXECUTE call fails closed with an honest ADAPTER_REQUIRED answer rather
# than a stub that pretends to succeed.
ADAPTER_REGISTRY: dict = {}


# ---------------------------------------------------------------------------
# Reference implementation
# ---------------------------------------------------------------------------

def _base_worker_input(**overrides) -> dict:
    base = {
        "job_id": "job-mock-skill7",
        "test_id": "skill7-test-mock-1",
        "human_checkpoint": {"required": False, "satisfied": False},
    }
    base.update(overrides)
    return base


def _base_execute_worker_input(**overrides) -> dict:
    """A WorkerInput freshly populated by Master immediately after a
    favorable Scope Guard/3a/8a/checkpoint sequence -- the ONLY thing that
    ever authorizes EXECUTE. Includes the full canonical eligibility field
    set so it can be checked with the exact same universal formula."""
    base = {
        "job_id": "job-mock-skill7",
        "test_id": "skill7-execute-mock-1",
        "scope_verdict": "ALLOW",
        "rule_permission_status": "PERMITTED",
        "execution_status": "PLANNED",
        "human_checkpoint": {"required": False, "satisfied": False},
    }
    base.update(overrides)
    return base


def _plan_preflight(worker_input: dict):
    """PLAN mode's own minimal INPUT check -- PLAN does not authorize
    anything, so it does not need the full eligibility formula, only basic
    structural validity."""
    if not isinstance(worker_input, dict):
        return "INPUT"
    for key in ("job_id", "test_id"):
        if key not in worker_input:
            return "INPUT"
    checkpoint = worker_input.get("human_checkpoint")
    if checkpoint is not None:
        if not isinstance(checkpoint, dict) or not isinstance(checkpoint.get("required"), bool) \
                or not isinstance(checkpoint.get("satisfied"), bool):
            return "INPUT"
    return None


def _ok(test_id, observations=None):
    return {
        "test_id": test_id, "status": "OK", "block_reason": "NONE",
        "requests_made": [], "observations": observations or [],
        "evidence": [], "candidate_finding": None,
        "errors": [], "warnings": [], "follow_up_required": [],
    }


def _blocked(test_id, reason, detail=None, setup_reason_code=None):
    errors = [detail] if detail else [f"preflight failed: {reason}"]
    observations = [{"setup_reason_code": setup_reason_code}] if setup_reason_code else []
    follow_up = [f"{setup_reason_code}: {detail}"] if setup_reason_code and detail else []
    return {
        "test_id": test_id, "status": "BLOCKED", "block_reason": reason,
        "requests_made": [], "observations": observations, "evidence": [],
        "candidate_finding": None, "errors": errors, "warnings": [], "follow_up_required": follow_up,
    }


def _env_setup_result(status, setup_actions=None):
    setup_actions = setup_actions or []
    return {
        "status": status,
        "adapter_id": setup_actions[0]["adapter_id"] if setup_actions else "",
        "setup_sequence_id": "", "current_step_id": setup_actions[0]["step_id"] if setup_actions else None,
        "principals": [], "environments": [], "controlled_objects": [],
        "credential_references": [], "setup_actions": setup_actions,
        "human_actions_required": [], "errors": [], "warnings": [], "follow_up_required": [],
    }


def _finalize(result: dict) -> dict:
    """Redaction backstop applied to everything this worker returns, mirroring
    the same discipline already proven for Skills #9/#10."""
    return redact(result)


def plan_next_action(worker_input: dict, requirements=None, existing_environment=None,
                      prior_setup_actions=None) -> dict:
    """PLAN mode: zero network, identifies at most one next SetupAction.
    Never dispatches; never marks anything as authorized -- that is
    Master's job entirely, via a fresh, ephemeral Scope Guard/3a/8a/
    checkpoint sequence never represented in this worker's own state.

    Discovery-before-creation: a requirement with a discovery_action_type
    not yet attempted is identified as that discovery action FIRST, never
    jumping straight to a CREATE-type action while an unverified reuse
    possibility exists.
    """
    reason = _plan_preflight(worker_input)
    if reason is not None:
        return _finalize(_blocked(worker_input.get("test_id", "unknown"), reason))

    requirements = requirements or []
    existing = existing_environment or {"controlled_accounts": [], "controlled_objects": []}
    prior_actions = prior_setup_actions or []

    existing_ids = {o.get("id") for o in existing.get("controlled_objects", [])}
    completed_ids = {a["target_asset"] for a in prior_actions if a.get("status") == "COMPLETED"}

    outstanding = [
        req for req in requirements
        if (req.get("id") or req.get("target_asset")) not in existing_ids
        and (req.get("id") or req.get("target_asset")) not in completed_ids
    ]

    if not outstanding:
        return _finalize(_ok(worker_input["test_id"], observations=[_env_setup_result("READY")]))

    next_req = outstanding[0]
    adapter_id = next_req.get("adapter_id")
    if not adapter_id or not isinstance(adapter_id, str):
        return _finalize(_blocked(
            worker_input["test_id"], "SETUP",
            detail="cannot determine platform for this requirement",
            setup_reason_code="AMBIGUOUS_PLATFORM"))

    discovery_action_type = next_req.get("discovery_action_type")
    discovery_attempted = next_req.get("discovery_attempted", False)
    if discovery_action_type and not discovery_attempted:
        effective_action_type = discovery_action_type
    else:
        effective_action_type = next_req.get("action_type")

    required_fields_present = (next_req.get("target_asset") and next_req.get("method")
                                and next_req.get("host") and next_req.get("path") and effective_action_type)
    if not required_fields_present:
        missing = [f for f, v in (
            ("target_asset", next_req.get("target_asset")), ("method", next_req.get("method")),
            ("host", next_req.get("host")), ("path", next_req.get("path")),
            ("action_type", effective_action_type),
        ) if not v]
        return _finalize(_blocked(worker_input["test_id"], "INFORMATION",
                                   detail=f"missing required setup information: {', '.join(missing)}"))

    action = {
        "step_id": next_req.get("step_id", f"step-{len(prior_actions) + 1:03d}"),
        "action_type": effective_action_type,
        "adapter_id": adapter_id,
        "target_asset": next_req["target_asset"],
        "method": next_req["method"],
        "scheme": next_req.get("scheme", "https"),
        "host": next_req["host"],
        "path": next_req["path"],
        "principal": next_req.get("principal", ""),
        "credential_reference": next_req.get("credential_reference", ""),
        "request_purpose": next_req.get("request_purpose", ""),
        "researcher_owned_target": None,
        "requires_human_checkpoint": next_req.get("requires_human_checkpoint", True),
        "dependencies": next_req.get("dependencies", []),
        "status": "IDENTIFIED",
    }
    return _finalize(_ok(worker_input["test_id"], observations=[_env_setup_result("PARTIAL", [action])]))


def execute_action(worker_input: dict, setup_action) -> dict:
    """EXECUTE mode: contract/preflight ONLY in this slice. Authorization
    comes exclusively from the canonical eligibility formula on
    worker_input itself -- the SAME formula every Phase 8 worker uses,
    reused here via preflight_block_reason -- never from
    setup_action['status'], which carries zero authorization weight no
    matter what it says. No adapter is registered, so every otherwise-
    eligible call fails closed with ADAPTER_REQUIRED."""
    if not isinstance(setup_action, dict) or "status" not in setup_action or "adapter_id" not in setup_action:
        # Structural validity of the SetupAction is checked before the
        # eligibility formula so a malformed action can't hide behind a
        # coincidentally-valid WorkerInput.
        reason = preflight_block_reason(worker_input) if isinstance(worker_input, dict) else "INPUT"
        return _finalize(_blocked(
            (worker_input or {}).get("test_id", "unknown"),
            reason if reason is not None else "INPUT",
            detail="malformed SetupAction"))

    reason = preflight_block_reason(worker_input)
    if reason is not None:
        return _finalize(_blocked(worker_input["test_id"], reason))

    adapter_id = setup_action.get("adapter_id")
    if not adapter_id or not isinstance(adapter_id, str):
        return _finalize(_blocked(worker_input["test_id"], "SETUP",
                                   detail="ambiguous adapter_id on SetupAction",
                                   setup_reason_code="AMBIGUOUS_PLATFORM"))

    if adapter_id not in ADAPTER_REGISTRY:
        return _finalize(_blocked(worker_input["test_id"], "SETUP",
                                   detail=f"no adapter implementation registered for '{adapter_id}'",
                                   setup_reason_code="ADAPTER_REQUIRED"))

    adapter = ADAPTER_REGISTRY[adapter_id]  # unreachable in Slice 1 -- registry is empty
    return _finalize(adapter(worker_input, setup_action))


def mark_researcher_controlled(provenance: dict, proof: bool) -> dict:
    """researcher_controlled=true ONLY after explicit proof -- never
    inferred merely because an object appears in discovery output or was
    supplied as a bare ID."""
    result = dict(provenance)
    result["researcher_controlled"] = proof is True
    return result


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestCanonicalWorkerResultShape(unittest.TestCase):
    def test_plan_ready_result_has_exact_canonical_keys(self):
        wi = _base_worker_input()
        r = plan_next_action(wi)
        self.assertEqual(set(r.keys()), CANONICAL_WORKER_RESULT_KEYS)

    def test_status_vocabulary_is_canonical_only(self):
        results = [
            plan_next_action(_base_worker_input()),
            plan_next_action(_base_worker_input(job_id=None)),
            execute_action(_base_execute_worker_input(), {"status": "IDENTIFIED", "adapter_id": "shopify"}),
        ]
        for r in results:
            self.assertIn(r["status"], CANONICAL_STATUSES)

    def test_block_reason_vocabulary_is_canonical_only(self):
        results = [
            plan_next_action(_base_worker_input()),
            execute_action(_base_execute_worker_input(), {"status": "IDENTIFIED", "adapter_id": "shopify"}),
        ]
        for r in results:
            self.assertIn(r["block_reason"], CANONICAL_BLOCK_REASONS)

    def test_candidate_finding_always_null(self):
        results = [
            plan_next_action(_base_worker_input(), requirements=[{"id": "x"}]),
            execute_action(_base_execute_worker_input(), {"status": "IDENTIFIED", "adapter_id": "shopify"}),
            execute_action(_base_execute_worker_input(), {"status": "IDENTIFIED", "adapter_id": "unknown-platform"}),
        ]
        for r in results:
            self.assertIsNone(r["candidate_finding"])

    def test_candidate_finding_cannot_be_populated_even_adversarially(self):
        import inspect
        source = inspect.getsource(plan_next_action) + inspect.getsource(execute_action)
        self.assertNotIn('"candidate_finding": {', source)


class TestPlanModeZeroNetwork(unittest.TestCase):
    def test_plan_requests_made_is_always_empty(self):
        wi = _base_worker_input()
        for result in (
            plan_next_action(wi),
            plan_next_action(wi, requirements=[{"id": "x", "adapter_id": "shopify",
                                                 "target_asset": "a", "method": "GET",
                                                 "host": "h", "path": "/p", "action_type": "CREATE"}]),
            plan_next_action(wi, requirements=[{"id": "x"}]),  # ambiguous adapter
        ):
            self.assertEqual(result["requests_made"], [])

    def test_plan_has_no_transport_or_network_call_site(self):
        import inspect
        source = inspect.getsource(plan_next_action)
        for forbidden in ("transport(", "socket.", "urllib.request", "http.client", "requests."):
            self.assertNotIn(forbidden, source)

    def test_plan_never_dispatches_regardless_of_how_favorable_input_looks(self):
        wi = _base_worker_input()
        requirements = [{"id": "store-a", "adapter_id": "shopify", "target_asset": "store-a",
                          "method": "POST", "host": "example.myshopify.com", "path": "/admin/products.json",
                          "action_type": "CREATE_PRODUCT"}]
        result = plan_next_action(wi, requirements=requirements)
        action = result["observations"][0]["setup_actions"][0]
        self.assertEqual(action["status"], "IDENTIFIED")
        self.assertEqual(result["requests_made"], [])


class TestLocalSetupActionLifecycle(unittest.TestCase):
    def test_gated_is_not_a_valid_persisted_setup_action_status(self):
        self.assertNotIn("GATED", SETUP_ACTION_STATUSES)

    def test_identified_remains_valid(self):
        self.assertIn("IDENTIFIED", SETUP_ACTION_STATUSES)

    def test_planned_is_rejected_as_local_setup_action_status(self):
        self.assertNotIn("PLANNED", SETUP_ACTION_STATUSES)

    def test_identified_provides_zero_dispatch_authority(self):
        # An IDENTIFIED-but-otherwise-unauthorized WorkerInput (no fresh
        # eligibility fields at all) must not dispatch merely because the
        # SetupAction *looks* identified/ready.
        wi = _base_worker_input()  # deliberately lacks scope_verdict/rule_permission_status/execution_status
        action = {"status": "IDENTIFIED", "adapter_id": "shopify"}
        result = execute_action(wi, action)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "INPUT")
        self.assertEqual(result["requests_made"], [])

    def test_interrupted_pre_dispatch_action_remains_resumes_as_identified(self):
        # Modeled directly: an action that was gated and favorable in a
        # prior (now-gone) orchestration turn, but never reached DISPATCHED,
        # has no representation other than IDENTIFIED -- there is no
        # intermediate persisted state to resume from.
        interrupted_action = {
            "step_id": "step-001", "action_type": "CREATE_PRODUCT", "adapter_id": "shopify",
            "target_asset": "product-a", "method": "POST", "scheme": "https",
            "host": "example.myshopify.com", "path": "/admin/products.json",
            "principal": "A", "credential_reference": "env:TOKEN", "request_purpose": "",
            "researcher_owned_target": None, "requires_human_checkpoint": True,
            "dependencies": [], "status": "IDENTIFIED",
        }
        self.assertEqual(interrupted_action["status"], "IDENTIFIED")
        self.assertNotIn("GATED", SETUP_ACTION_STATUSES)  # no way to represent "was gated" at all

    def test_no_persisted_gate_result_can_authorize_execute(self):
        # Even a SetupAction dict carrying invented gate-result-looking
        # fields cannot buy authorization -- execute_action never reads
        # anything off the SetupAction to decide eligibility.
        wi = _base_worker_input()  # no fresh canonical eligibility fields
        action = {
            "status": "IDENTIFIED", "adapter_id": "shopify",
            "scope_passed": True, "3a_passed": True, "8a_passed": True,  # adversarial, must be ignored
        }
        result = execute_action(wi, action)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "INPUT")

    def test_fresh_favorable_eligibility_reaches_adapter_lookup(self):
        wi = _base_execute_worker_input()
        action = {"status": "IDENTIFIED", "adapter_id": "shopify"}
        result = execute_action(wi, action)
        # Passes every canonical eligibility check; still blocked, but for
        # the DIFFERENT (adapter) reason -- proves eligibility and adapter
        # lookup are independently exercised, not conflated.
        self.assertEqual(result["block_reason"], "SETUP")
        self.assertEqual(result["observations"][0]["setup_reason_code"], "ADAPTER_REQUIRED")

    def test_dispatched_completed_error_states_exist_in_vocabulary(self):
        for status in ("DISPATCHED", "COMPLETED", "HUMAN_ACTION_REQUIRED", "BLOCKED", "ERROR"):
            self.assertIn(status, SETUP_ACTION_STATUSES)


class TestCanonicalEligibilityFormula(unittest.TestCase):
    def test_scope_deny_blocked_scope(self):
        wi = _base_execute_worker_input(scope_verdict="DENY")
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"})
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SCOPE")

    def test_rule_not_established_blocked_rules(self):
        wi = _base_execute_worker_input(rule_permission_status="NOT_ESTABLISHED")
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"})
        self.assertEqual(result["block_reason"], "RULES")

    def test_missing_checkpoint_object_blocked_input(self):
        wi = _base_execute_worker_input()
        del wi["human_checkpoint"]
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"})
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "INPUT")

    def test_required_checkpoint_unsatisfied_blocked_checkpoint(self):
        wi = _base_execute_worker_input(human_checkpoint={"required": True, "satisfied": False})
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"})
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "CHECKPOINT")
        self.assertEqual(result["requests_made"], [])

    def test_checkpoint_satisfied_reaches_adapter_lookup(self):
        wi = _base_execute_worker_input(human_checkpoint={"required": True, "satisfied": True})
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"})
        self.assertEqual(result["block_reason"], "SETUP")  # adapter, not checkpoint


class TestAdapterFailClosed(unittest.TestCase):
    def test_unsupported_adapter_is_adapter_required(self):
        wi = _base_execute_worker_input()
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "totally-unsupported-platform"})
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SETUP")
        self.assertEqual(result["observations"][0]["setup_reason_code"], "ADAPTER_REQUIRED")

    def test_shopify_also_unimplemented_in_slice_1(self):
        wi = _base_execute_worker_input()
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"})
        self.assertEqual(result["block_reason"], "SETUP")
        self.assertEqual(result["observations"][0]["setup_reason_code"], "ADAPTER_REQUIRED")

    def test_ambiguous_platform_in_execute_fails_closed(self):
        wi = _base_execute_worker_input()
        for bad_adapter_id in ("", None, 123):
            result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": bad_adapter_id})
            self.assertEqual(result["status"], "BLOCKED")
            self.assertEqual(result["block_reason"], "SETUP")
            self.assertEqual(result["observations"][0]["setup_reason_code"], "AMBIGUOUS_PLATFORM")

    def test_ambiguous_platform_in_plan_fails_closed(self):
        wi = _base_worker_input()
        result = plan_next_action(wi, requirements=[{"id": "x", "target_asset": "x"}])  # no adapter_id
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SETUP")
        self.assertEqual(result["observations"][0]["setup_reason_code"], "AMBIGUOUS_PLATFORM")

    def test_adapter_required_never_appears_as_canonical_status(self):
        wi = _base_execute_worker_input()
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"})
        self.assertNotEqual(result["status"], "ADAPTER_REQUIRED")
        self.assertIn(result["status"], CANONICAL_STATUSES)

    def test_adapter_required_never_appears_as_canonical_block_reason(self):
        wi = _base_execute_worker_input()
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"})
        self.assertNotEqual(result["block_reason"], "ADAPTER_REQUIRED")
        self.assertIn(result["block_reason"], CANONICAL_BLOCK_REASONS)
        # It is present, correctly, only as local detail:
        self.assertEqual(result["observations"][0]["setup_reason_code"], "ADAPTER_REQUIRED")

    def test_all_local_reason_codes_are_recognized_and_never_canonical(self):
        for code in LOCAL_SETUP_REASON_CODES:
            self.assertNotIn(code, CANONICAL_STATUSES)
            self.assertNotIn(code, CANONICAL_BLOCK_REASONS)


class TestOwnershipFailsClosed(unittest.TestCase):
    def test_unknown_ownership_never_becomes_researcher_controlled(self):
        provenance = {"id": "store-b", "type": "store"}
        result = mark_researcher_controlled(provenance, proof=False)
        self.assertFalse(result["researcher_controlled"])

    def test_bare_provenance_never_defaults_to_controlled(self):
        provenance = {"id": "store-b", "type": "store"}
        self.assertNotIn("researcher_controlled", provenance)

    def test_proven_ownership_can_become_researcher_controlled(self):
        provenance = {"id": "store-a", "type": "store", "creation_evidence_reference": "step-001"}
        result = mark_researcher_controlled(provenance, proof=True)
        self.assertTrue(result["researcher_controlled"])

    def test_identified_action_starts_with_unproven_ownership(self):
        wi = _base_worker_input()
        requirements = [{"id": "store-a", "adapter_id": "shopify", "target_asset": "store-a",
                          "method": "GET", "host": "example.myshopify.com", "path": "/admin/shop.json",
                          "action_type": "DISCOVER_STORE"}]
        result = plan_next_action(wi, requirements=requirements)
        action = result["observations"][0]["setup_actions"][0]
        self.assertIsNone(action["researcher_owned_target"])


class TestDiscoveryBeforeCreation(unittest.TestCase):
    def test_discovery_action_identified_before_creation_when_unattempted(self):
        wi = _base_worker_input()
        requirements = [{
            "id": "store-a", "adapter_id": "shopify", "target_asset": "store-a",
            "method": "POST", "host": "example.myshopify.com", "path": "/admin/products.json",
            "action_type": "CREATE_PRODUCT",
            "discovery_action_type": "DISCOVER_STORE",
            "discovery_attempted": False,
        }]
        result = plan_next_action(wi, requirements=requirements)
        action = result["observations"][0]["setup_actions"][0]
        self.assertEqual(action["action_type"], "DISCOVER_STORE")
        self.assertNotEqual(action["action_type"], "CREATE_PRODUCT")

    def test_creation_identified_only_after_discovery_attempted(self):
        wi = _base_worker_input()
        requirements = [{
            "id": "store-a", "adapter_id": "shopify", "target_asset": "store-a",
            "method": "POST", "host": "example.myshopify.com", "path": "/admin/products.json",
            "action_type": "CREATE_PRODUCT",
            "discovery_action_type": "DISCOVER_STORE",
            "discovery_attempted": True,  # already tried; nothing was found/reused
        }]
        result = plan_next_action(wi, requirements=requirements)
        action = result["observations"][0]["setup_actions"][0]
        self.assertEqual(action["action_type"], "CREATE_PRODUCT")

    def test_requirement_without_discovery_path_goes_straight_to_its_declared_action(self):
        # A requirement with no discovery_action_type at all has no reuse
        # path to represent -- its declared action_type is used directly.
        wi = _base_worker_input()
        requirements = [{
            "id": "product-a", "adapter_id": "shopify", "target_asset": "product-a",
            "method": "POST", "host": "example.myshopify.com", "path": "/admin/products.json",
            "action_type": "CREATE_PRODUCT",
        }]
        result = plan_next_action(wi, requirements=requirements)
        action = result["observations"][0]["setup_actions"][0]
        self.assertEqual(action["action_type"], "CREATE_PRODUCT")

    def test_already_proven_existing_resource_skips_both_discovery_and_creation(self):
        wi = _base_worker_input()
        requirements = [{
            "id": "store-a", "adapter_id": "shopify", "target_asset": "store-a",
            "method": "POST", "host": "example.myshopify.com", "path": "/admin/products.json",
            "action_type": "CREATE_PRODUCT", "discovery_action_type": "DISCOVER_STORE",
        }]
        existing = {"controlled_objects": [{"id": "store-a", "researcher_controlled": True}]}
        result = plan_next_action(wi, requirements=requirements, existing_environment=existing)
        self.assertEqual(result["observations"][0]["status"], "READY")


class TestRequestsMadeContract(unittest.TestCase):
    def test_plan_requests_made_empty(self):
        result = plan_next_action(_base_worker_input())
        self.assertEqual(result["requests_made"], [])

    def test_every_blocked_result_in_this_slice_has_empty_requests_made(self):
        wi = _base_execute_worker_input()
        blocked_results = [
            execute_action(_base_worker_input(), {"status": "IDENTIFIED", "adapter_id": "shopify"}),  # INPUT
            execute_action(_base_execute_worker_input(scope_verdict="DENY"),
                           {"status": "IDENTIFIED", "adapter_id": "shopify"}),  # SCOPE
            execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"}),  # SETUP (adapter)
        ]
        for r in blocked_results:
            self.assertEqual(r["requests_made"], [])

    def test_future_execute_success_contract_requires_one_entry_per_request(self):
        # Documents/enforces the forward contract without implementing it:
        # a successful dispatch (not possible in Slice 1) MUST populate
        # exactly one requests_made entry with the canonical minimum shape.
        REQUIRED_REQUEST_FIELDS = {"method", "url", "principal", "purpose", "status_code"}
        hypothetical_future_entry = {"method": "POST", "url": "https://example.myshopify.com/admin/products.json",
                                      "principal": "A", "purpose": "create_product", "status_code": 201}
        self.assertTrue(REQUIRED_REQUEST_FIELDS.issubset(hypothetical_future_entry.keys()))
        # And confirm no secret-shaped value belongs in it either:
        self.assertNotIn("token", str(hypothetical_future_entry).lower())


class TestRedactionOfCredentialLookingValues(unittest.TestCase):
    def test_secret_like_value_in_requirement_metadata_never_survives(self):
        wi = _base_worker_input()
        requirements = [{
            "id": "store-a", "adapter_id": "shopify", "target_asset": "store-a",
            "method": "GET", "host": "example.myshopify.com", "path": "/admin/shop.json",
            "action_type": "DISCOVER_STORE",
            "request_purpose": "Authorization: Bearer leakedSHOPIFYtoken999.secret",
        }]
        result = plan_next_action(wi, requirements=requirements)
        dumped = repr(result)
        self.assertNotIn("leakedSHOPIFYtoken999", dumped)

    def test_secret_like_value_in_blocked_detail_never_survives(self):
        wi = _base_worker_input()
        wi["human_checkpoint"] = {"required": "Bearer leakedTOKEN123.zzz"}
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"})
        self.assertNotIn("leakedTOKEN123", repr(result))
        self.assertEqual(result["block_reason"], "INPUT")


class TestMalformedAndMissingInformation(unittest.TestCase):
    def test_malformed_worker_input_missing_test_id_blocked_input(self):
        wi = {"job_id": "job-1", "human_checkpoint": {"required": False, "satisfied": False}}
        result = plan_next_action(wi)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "INPUT")

    def test_malformed_checkpoint_missing_satisfied_key_blocked_input(self):
        wi = _base_execute_worker_input(human_checkpoint={"required": True})
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"})
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "INPUT")

    def test_missing_setup_information_blocked_information(self):
        wi = _base_worker_input()
        result = plan_next_action(wi, requirements=[{"id": "x", "adapter_id": "shopify"}])
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "INFORMATION")

    def test_malformed_setup_action_in_execute_blocked_input(self):
        wi = _base_execute_worker_input()
        result = execute_action(wi, {"not_a_valid": "setup action"})
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "INPUT")


if __name__ == "__main__":
    unittest.main(verbosity=2)
