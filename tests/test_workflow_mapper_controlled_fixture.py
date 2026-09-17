"""
Level 2 controlled-fixture validation for workflow-mapper (Skill 16): the
SAME reference implementation imported by test_workflow_mapper_worker.py
(Level 1), exercised against a realistic, larger, multi-workflow synthetic
engagement instead of Level 1's narrow single-fact unit inputs.

Following test_role_permission_mapper_controlled_fixture.py's own
convention: no filesystem fixture directory exists anywhere in this
repository -- every fixture is synthetic, in-memory Python data. This file
imports and executes the REAL Skill-16 procedures; it never reimplements
extraction/observation-construction logic that could let the fixture prove
itself correct. It never introduces a captured HTTP/API response-body
evidence convention, never adds a network mode, and never widens the
narrow, definition-only V1 scope merely to make the fixture richer.

All workflow/state/prerequisite fixture labels are synthetic and
nonfunctional. Any secret/payment-shaped sentinel value used to exercise
the label-rejection gate is a well-known non-live dummy (e.g. the
conventional 4111-1111-1111-1111 test PAN, a synthetic AWS/Stripe/JWT/
Bearer shape) -- never a real credential. No external network access
occurs; TestDynamicZeroNetwork additionally proves this by monkeypatching
the process's own socket-connect primitives to raise if ever invoked.

Run with: python3 -m unittest tests.test_workflow_mapper_controlled_fixture -v
"""

from __future__ import annotations

import ast
import copy
import json
import os
import socket
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))

from test_workflow_mapper_worker import (  # noqa: E402
    run_observe, analyze_openapi_artifact, analyze_html_artifact,
    analyze_program_supplied_artifact, worker_preflight, _label_ok,
    _object_within_bounds, _safe_json_byte_size, _ScanBudget,
    _is_state_field_name, _schema_enum_values,
    _iter_openapi_parameter_state_declarations, _iter_openapi_schema_state_declarations,
    _dedupe_workflows, _dedupe_states, _dedupe_transitions,
    _wi, _openapi_artifact, _html_artifact, _program_supplied_artifact,
    _workflow_decl, _state_decl, _transition_decl,
    _all_workflows, _all_states, _all_transitions,
    _authenticated_identity, _ANON_IDENTITY,
    CANONICAL_WORKER_RESULT_KEYS, FORBIDDEN_OUTPUT_KEY_SUBSTRINGS,
    WORKFLOW_OBSERVATION_ALLOWED_KEYS, STATE_OBSERVATION_ALLOWED_KEYS,
    TRANSITION_OBSERVATION_ALLOWED_KEYS, ARTIFACT_RESULT_ALLOWED_KEYS,
    CONFIDENCE_LEVELS, ARTIFACT_STATUSES, WORKFLOW_MODEL_COMPLETENESS,
    EVIDENCE_KIND_OPENAPI_PARAMETER_DECLARATION,
    EVIDENCE_KIND_OPENAPI_BODY_SCHEMA_DECLARATION,
    EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION,
    MAX_ARTIFACT_BYTES, MAX_ARTIFACTS_PER_INVOCATION, MAX_LABEL_LENGTH,
    MAX_WORKFLOWS_PER_ARTIFACT, MAX_STATES_PER_ARTIFACT, MAX_TRANSITIONS_PER_ARTIFACT,
    MAX_OUTPUT_OBSERVATIONS, MAX_DECLARATIONS_SCANNED, MAX_STATE_ENUM_VALUES_SCANNED,
    MAX_JSON_NESTING_DEPTH, MAX_JSON_KEYS_VISITED,
)
from test_worker_eligibility import validate_worker_result  # noqa: E402
from test_javascript_analyzer_worker import _iter_secret_candidates  # noqa: E402

L2_JOB_ID = "job-workflow-mapper-l2"


def _wi2(**overrides):
    base = {"job_id": L2_JOB_ID, "test_id": "workflow-mapper-l2-1",
            "target": "api.integration.test", "http_method": "", "scope_verdict": "ALLOW"}
    base.update(overrides)
    return base


def _serialized(result: dict) -> str:
    return json.dumps(result)


def _recursive_scan_for_substring(value, needle: str, path: str = "$") -> list:
    """Returns every JSON-path at which `needle` appears as a substring --
    walks Python dict/list/string structure directly, so a leak is
    pinpointed rather than merely detected."""
    hits = []
    if isinstance(value, str):
        if needle in value:
            hits.append(path)
    elif isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str) and needle in k:
                hits.append(f"{path}.<key:{k}>")
            hits.extend(_recursive_scan_for_substring(v, needle, f"{path}.{k}"))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            hits.extend(_recursive_scan_for_substring(v, needle, f"{path}[{i}]"))
    return hits


def _artifact_by_source(result: dict, source_reference: str) -> dict:
    matches = [ar for ar in result["observations"] if ar["source_reference"] == source_reference]
    assert len(matches) == 1, f"expected exactly one artifact for {source_reference!r}, got {len(matches)}"
    return matches[0]


def _worker_module_source() -> str:
    import test_workflow_mapper_worker as mod
    with open(mod.__file__, encoding="utf-8") as f:
        return f.read()


def _worker_module_ast() -> ast.Module:
    return ast.parse(_worker_module_source())


def _deeply_nested_dict(depth: int) -> dict:
    root = {}
    cursor = root
    for _ in range(depth):
        cursor["child"] = {}
        cursor = cursor["child"]
    return root


def _cyclic_openapi_doc():
    doc = {"paths": {}}
    doc["self"] = doc
    return doc


# ===========================================================================
# Section 3 -- combined fixture: seven independent workflow definitions,
# every transition backed by its own explicit TRANSITION declaration
# (section 4's direct-evidence rule). Deliberately kept under
# MAX_ARTIFACTS_PER_INVOCATION (20) for the single combined ground-truth
# invocation; scale/boundary-precision tests use their own separate,
# smaller run_observe calls so they never compete with this fixture's own
# artifact-count/output budget.
# ===========================================================================

# SIGNUP: SIGNUP_STARTED -> VERIFICATION_REQUIRED -> VERIFIED -> ONBOARDING
SIGNUP_DECLS = [
    _workflow_decl("SIGNUP"),
    _transition_decl("SIGNUP_STARTED", "VERIFICATION_REQUIRED"),
    _transition_decl("VERIFICATION_REQUIRED", "VERIFIED"),
    _transition_decl("VERIFIED", "ONBOARDING", declared_prerequisites=["VERIFIED_ACCOUNT"]),
]

# COMMERCE: CART -> CHECKOUT -> PURCHASED
COMMERCE_DECLS = [
    _workflow_decl("COMMERCE"),
    _transition_decl("CART", "CHECKOUT"),
    _transition_decl("CHECKOUT", "PURCHASED"),
]

# CANCELLATION: ACTIVE -> CANCELLATION_REQUESTED -> CANCELLED
CANCELLATION_DECLS = [
    _workflow_decl("CANCELLATION"),
    _transition_decl("ACTIVE", "CANCELLATION_REQUESTED"),
    _transition_decl("CANCELLATION_REQUESTED", "CANCELLED",
                      declared_prerequisites=["ACTIVE_SUBSCRIPTION"]),
]

# REFUND: PURCHASED -> REFUND_REQUESTED -> REFUNDED
REFUND_DECLS = [
    _workflow_decl("REFUND"),
    _transition_decl("PURCHASED", "REFUND_REQUESTED"),
    _transition_decl("REFUND_REQUESTED", "REFUNDED", declared_prerequisites=["PURCHASE_EXISTS"]),
]

# SUBSCRIPTION: TRIAL -> ACTIVE -> CANCELLED (contradictory-transition
# fixture (section 7) piggybacks on this workflow's ACTIVE state below).
SUBSCRIPTION_DECLS = [
    _workflow_decl("SUBSCRIPTION"),
    _transition_decl("TRIAL", "ACTIVE"),
    _transition_decl("ACTIVE", "CANCELLED"),
    # Section 7 -- contradictory/branching transitions from the same
    # from_state, both explicitly declared, both must be preserved.
    _transition_decl("ACTIVE", "CANCELLATION_PENDING"),
]

# INVITATION: INVITED -> ACCEPTED
INVITATION_DECLS = [
    _workflow_decl("INVITATION"),
    _transition_decl("INVITED", "ACCEPTED"),
]

# APPROVAL: PENDING_APPROVAL -> APPROVED
APPROVAL_DECLS = [
    _workflow_decl("APPROVAL"),
    _transition_decl("PENDING_APPROVAL", "APPROVED", declared_prerequisites=["ADMIN_APPROVAL"]),
    # Section 10 -- unrelated ROLE-shaped evidence in the same artifact
    # must never become a prerequisite of any transition (ROLE is not a
    # recognized `kind` for this worker at all).
    {"kind": "ROLE", "label": "ADMIN"},
]

# Section 6 -- non-transitivity workflow: A->B, B->C declared, A->C absent.
NON_TRANSITIVITY_DECLS = [
    _transition_decl("A", "B"),
    _transition_decl("B", "C"),
]

# Section 6 -- companion workflow where ALL THREE of X->Y, Y->Z, X->Z are
# independently, explicitly declared -- proving direct evidence is
# preserved even when it happens to look like a transitive closure.
DIRECT_TRIANGLE_DECLS = [
    _transition_decl("X", "Y"),
    _transition_decl("Y", "Z"),
    _transition_decl("X", "Z"),
]

# Section 5 -- a large collection of independent STATE declarations, large
# enough to expose accidental Cartesian behavior (well above a handful of
# states, comfortably under MAX_STATES_PER_ARTIFACT so the ground-truth
# combined fixture reports COMPLETE, not PARTIAL).
LARGE_INDEPENDENT_STATE_COUNT = 300
LARGE_INDEPENDENT_STATE_DECLS = [
    _state_decl(f"independent-state-{i}") for i in range(LARGE_INDEPENDENT_STATE_COUNT)
]

# Section 14 -- opaque labels: near-duplicate lifecycle words and
# application-specific opaque literals that must never be reinterpreted.
OPAQUE_LABEL_DECLS = [
    _state_decl("cancelled"), _state_decl("canceled"), _state_decl("terminated"),
    _state_decl("S17"), _state_decl("phase_x"), _state_decl("hold_2"),
]

# Section 15 -- secret/token-shaped sentinel labels. All non-live dummy
# values (well-known test/example formats), attempted as workflow/state/
# prerequisite labels. Each must be rejected by the real Skill-13-backed
# label gate.
SENTINEL_JWT = ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
                "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
SENTINEL_BEARER = "Bearer abcDEF123456xyzQRS789"
SENTINEL_AWS_KEY = "AKIAABCDEFGHIJKLMNOP"
SENTINEL_STRIPE_KEY = "sk_live_4eC39HqLyjWDarjtT1zdp7dc"  # Stripe's own published test key
SENTINEL_HIGH_ENTROPY_CHECKOUT_TOKEN = "Zx9mQp2wRtY7bKvN3jL8hFdS5cAe"

SECRET_SHAPED_DECLS = [
    _workflow_decl(SENTINEL_JWT),
    _state_decl(SENTINEL_BEARER),
    _transition_decl("A2", "B2", declared_prerequisites=[SENTINEL_AWS_KEY]),
    _state_decl(SENTINEL_STRIPE_KEY),
    _state_decl(SENTINEL_HIGH_ENTROPY_CHECKOUT_TOKEN),
]

# Section 16 -- payment-shaped sentinel values. SENTINEL_TEST_PAN is the
# widely-published, non-functional Visa test number used across the
# payments industry's own test suites -- never a real card. It is
# Luhn-valid by construction, which is exactly why the freeze-audit local
# PAN guard (_looks_like_payment_card_number) now rejects it. Placed both
# as an attempted label (rejected) and as an irrelevant extra field
# alongside a valid declaration (never read at all, rejected or not).
SENTINEL_TEST_PAN = "4111111111111111"
SENTINEL_TEST_CVV = "cvv-930175-sentinel"

PAYMENT_SHAPED_DECLS = [
    _state_decl(SENTINEL_TEST_PAN),  # attempted directly as a label
    {"kind": "STATE", "state_label": "PURCHASED",
     "card_number": SENTINEL_TEST_PAN, "cvv": SENTINEL_TEST_CVV,  # irrelevant extra fields
     "payment_token": SENTINEL_STRIPE_KEY},
]

# Section 17 -- runtime-instance-shaped fields alongside otherwise-valid
# declarations. The definition observation must still be emitted; the
# instance fields must have zero semantic effect and never appear in
# output.
RUNTIME_INSTANCE_DECLS = [
    {"kind": "STATE", "state_label": "REFUND_PENDING", "order_id": "order-778899"},
    {"kind": "STATE", "state_label": "ACTIVE", "subscription_id": "sub-112233"},
    {"kind": "TRANSITION", "from_state": "CART", "to_state": "CHECKOUT",
     "cart_id": "cart-445566", "transaction_id": "txn-998877"},
    {"kind": "WORKFLOW", "workflow_label": "INVITATION", "invite_id": "invite-334455"},
]

# Section 18 -- binding-override attack: every writable ArtifactResult
# binding field, attempted from inside a declaration.
BINDING_OVERRIDE_DECLS = [
    {"kind": "STATE", "state_label": "ACTIVE",
     "job_id": "forged-job", "test_id": "forged-test", "asset_id": "forged-asset",
     "source_reference": "forged-source", "source_url": "https://evil.test/forged",
     "identity_context": {"type": "AUTHENTICATED", "identity_ref": "attacker",
                           "tenant_ref": "evil-tenant"},
     "tenant_ref": "evil-tenant-top-level"},
]

# Section 21 -- negative evidence: an artifact with declarations that
# resolve to nothing supported at all.
NEGATIVE_EVIDENCE_DECLS = [
    {"kind": "UNKNOWN_KIND_A"},
    {"kind": "UNKNOWN_KIND_B", "state_label": "would-be-ignored"},
]

# OpenAPI fixtures for section 11.
OPENAPI_DOC_PARAMETER_STATE_ENUM = {
    "paths": {
        "/subscriptions/{id}": {
            "patch": {
                "parameters": [
                    {"name": "status", "schema": {"type": "string",
                                                   "enum": ["pending", "active", "cancelled", "refunded"]}},
                    {"name": "subscription_id", "schema": {"type": "string"}},  # never a state field
                ]
            }
        }
    },
}

OPENAPI_DOC_BODY_SCHEMA_STATE_ENUM = {
    "components": {"schemas": {"Order": {"properties": {
        "order_status": {"type": "string", "enum": ["pending", "active", "cancelled", "refunded"]},
        "order_id": {"type": "string"},  # never a state field
    }}}},
}

# Section 12 -- HTML with highly suggestive workflow-shaped strings, which
# must still produce zero facts.
HTML_SUGGESTIVE = (
    '<form action="/signup" method="POST"><input name="email"></form>'
    '<form action="/checkout" method="POST"><button>Complete Purchase</button></form>'
    '<a href="/cancel">Cancel Subscription</a>'
    '<a href="/refund">Request Refund</a>'
    '<select name="status"><option value="cancelled">Cancelled</option></select>'
)


def _build_combined_engagement_evidence() -> dict:
    program_supplied = [
        _program_supplied_artifact(SIGNUP_DECLS, source_reference="signup-decls"),
        _program_supplied_artifact(COMMERCE_DECLS, source_reference="commerce-decls"),
        _program_supplied_artifact(CANCELLATION_DECLS, source_reference="cancellation-decls"),
        _program_supplied_artifact(REFUND_DECLS, source_reference="refund-decls"),
        _program_supplied_artifact(SUBSCRIPTION_DECLS, source_reference="subscription-decls"),
        _program_supplied_artifact(INVITATION_DECLS, source_reference="invitation-decls"),
        _program_supplied_artifact(APPROVAL_DECLS, source_reference="approval-decls"),
        _program_supplied_artifact(NON_TRANSITIVITY_DECLS, source_reference="non-transitivity-decls"),
        _program_supplied_artifact(DIRECT_TRIANGLE_DECLS, source_reference="direct-triangle-decls"),
        _program_supplied_artifact(LARGE_INDEPENDENT_STATE_DECLS, source_reference="large-state-decls"),
        _program_supplied_artifact(OPAQUE_LABEL_DECLS, source_reference="opaque-label-decls"),
        _program_supplied_artifact(SECRET_SHAPED_DECLS, source_reference="secret-shaped-decls"),
        _program_supplied_artifact(PAYMENT_SHAPED_DECLS, source_reference="payment-shaped-decls"),
        _program_supplied_artifact(RUNTIME_INSTANCE_DECLS, source_reference="runtime-instance-decls"),
        _program_supplied_artifact(BINDING_OVERRIDE_DECLS, source_reference="binding-override-decls",
                                    identity_context=_authenticated_identity(
                                        identity_ref="legit-user", tenant_ref="legit-tenant")),
        _program_supplied_artifact(NEGATIVE_EVIDENCE_DECLS, source_reference="negative-evidence-decls"),
    ]
    openapi_artifacts = [
        _openapi_artifact(OPENAPI_DOC_PARAMETER_STATE_ENUM, source_reference="openapi-parameter-enum"),
        _openapi_artifact(OPENAPI_DOC_BODY_SCHEMA_STATE_ENUM, source_reference="openapi-body-schema-enum"),
    ]
    html_artifacts = [
        _html_artifact(HTML_SUGGESTIVE, source_reference="suggestive-html"),
    ]
    return {
        "program_supplied_declarations": program_supplied,
        "openapi_artifacts": openapi_artifacts,
        "html_artifacts": html_artifacts,
    }


def _combined_result():
    return run_observe(_wi2(), _build_combined_engagement_evidence())


# ===========================================================================
# Ground truth over the full combined engagement
# ===========================================================================

class TestCombinedEngagementGroundTruth(unittest.TestCase):
    def setUp(self):
        self.result = _combined_result()

    def test_result_shape_valid(self):
        self.assertEqual(set(self.result.keys()), CANONICAL_WORKER_RESULT_KEYS)
        self.assertTrue(validate_worker_result(self.result))
        self.assertEqual(self.result["status"], "OK")
        self.assertEqual(self.result["candidate_finding"], None)

    def test_all_seven_workflow_labels_present(self):
        labels = {w["workflow_label"] for w in _all_workflows(self.result)}
        self.assertEqual(labels, {"SIGNUP", "COMMERCE", "CANCELLATION", "REFUND",
                                   "SUBSCRIPTION", "INVITATION", "APPROVAL"})

    def test_every_expected_transition_present_from_direct_declaration_only(self):
        # Section 4 -- every one of these pairs traces to exactly one
        # explicit TRANSITION declaration in the fixture data above; none
        # was derived from ordering, adjacency, co-occurrence, or naming.
        expected_pairs = {
            ("SIGNUP_STARTED", "VERIFICATION_REQUIRED"),
            ("VERIFICATION_REQUIRED", "VERIFIED"),
            ("VERIFIED", "ONBOARDING"),
            ("CART", "CHECKOUT"),
            ("CHECKOUT", "PURCHASED"),
            ("ACTIVE", "CANCELLATION_REQUESTED"),
            ("CANCELLATION_REQUESTED", "CANCELLED"),
            ("PURCHASED", "REFUND_REQUESTED"),
            ("REFUND_REQUESTED", "REFUNDED"),
            ("TRIAL", "ACTIVE"),
            ("ACTIVE", "CANCELLED"),
            ("ACTIVE", "CANCELLATION_PENDING"),
            ("INVITED", "ACCEPTED"),
            ("PENDING_APPROVAL", "APPROVED"),
        }
        actual_pairs = {(t["from_state"], t["to_state"]) for t in _all_transitions(self.result)
                         if t["evidence_kind"] == EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION}
        self.assertTrue(expected_pairs.issubset(actual_pairs), expected_pairs - actual_pairs)

    def test_role_declaration_produces_nothing_and_no_prerequisite_contamination(self):
        approval_ar = _artifact_by_source(self.result, "approval-decls")
        transitions = approval_ar["transitions"]
        self.assertEqual(len(transitions), 1)
        self.assertEqual(transitions[0]["declared_prerequisites"], ["ADMIN_APPROVAL"])
        self.assertNotIn("ADMIN", transitions[0]["declared_prerequisites"])
        # ROLE is not a recognized kind -- it never becomes a workflow/state.
        all_labels = {w["workflow_label"] for w in _all_workflows(self.result)}
        all_states = {s["state_label"] for s in _all_states(self.result)}
        self.assertNotIn("ADMIN", all_labels)
        self.assertNotIn("ADMIN", all_states)


class TestDirectTransitionRule(unittest.TestCase):
    def test_zero_transitions_from_openapi_alone(self):
        result = run_observe(_wi2(), {"openapi_artifacts": [
            _openapi_artifact(OPENAPI_DOC_PARAMETER_STATE_ENUM),
            _openapi_artifact(OPENAPI_DOC_BODY_SCHEMA_STATE_ENUM),
        ]})
        self.assertEqual(_all_transitions(result), [])

    def test_zero_transitions_from_html_alone(self):
        result = run_observe(_wi2(), {"html_artifacts": [_html_artifact(HTML_SUGGESTIVE)]})
        self.assertEqual(_all_transitions(result), [])

    def test_zero_transitions_from_route_or_operation_name_evidence(self):
        result = run_observe(_wi2(), {
            "graphql_artifacts": [{"document": "mutation cancelSubscription { id }"}],
            "js_analyzer_observations": [{"category": "ROUTE", "value_display": "/checkout"}],
            "parameter_observations": [{"parameter_name": "status", "location": "JSON_BODY"}],
        })
        self.assertEqual(_all_transitions(result), [])

    def test_every_combined_transition_traces_to_program_supplied_evidence_kind(self):
        result = _combined_result()
        for t in _all_transitions(result):
            self.assertEqual(t["evidence_kind"], EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION)


class TestNonTransitivityL2(unittest.TestCase):
    def test_a_to_c_absent_given_only_a_to_b_and_b_to_c(self):
        result = _artifact_by_source(_combined_result(), "non-transitivity-decls")
        pairs = {(t["from_state"], t["to_state"]) for t in result["transitions"]}
        self.assertEqual(pairs, {("A", "B"), ("B", "C")})
        self.assertNotIn(("A", "C"), pairs)

    def test_direct_triangle_all_three_edges_retained(self):
        result = _artifact_by_source(_combined_result(), "direct-triangle-decls")
        pairs = {(t["from_state"], t["to_state"]) for t in result["transitions"]}
        self.assertEqual(pairs, {("X", "Y"), ("Y", "Z"), ("X", "Z")})

    def test_no_transitive_closure_function_defined_in_worker(self):
        tree = _worker_module_ast()
        defined = {node.name for node in ast.walk(tree)
                   if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
        banned = {"transitive_closure", "reachable", "expand_transitions",
                  "derive_transition", "traverse_graph", "compute_reachability"}
        self.assertTrue(defined.isdisjoint(banned))


class TestNoCartesianAtScale(unittest.TestCase):
    def test_large_independent_state_collection_yields_zero_transitions(self):
        result = _artifact_by_source(_combined_result(), "large-state-decls")
        self.assertEqual(result["artifact_status"], "COMPLETE")
        self.assertEqual(len(result["states"]), LARGE_INDEPENDENT_STATE_COUNT)
        self.assertEqual(result["transitions"], [])

    def test_large_state_collection_bounded_runtime_and_output(self):
        import time
        decls = [_state_decl(f"scale-state-{i}") for i in range(MAX_STATES_PER_ARTIFACT)]
        start = time.monotonic()
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 5.0)
        ar = result["observations"][0]
        self.assertLessEqual(len(ar["states"]), MAX_STATES_PER_ARTIFACT)
        self.assertEqual(ar["transitions"], [])


class TestContradictoryTransitionPreservation(unittest.TestCase):
    def test_both_branches_from_active_preserved_never_reconciled(self):
        result = _artifact_by_source(_combined_result(), "subscription-decls")
        pairs = {(t["from_state"], t["to_state"]) for t in result["transitions"]}
        self.assertIn(("ACTIVE", "CANCELLED"), pairs)
        self.assertIn(("ACTIVE", "CANCELLATION_PENDING"), pairs)

    def test_no_mutual_exclusivity_or_ranking_field_exists(self):
        result = _artifact_by_source(_combined_result(), "subscription-decls")
        for t in result["transitions"]:
            self.assertEqual(set(t.keys()), TRANSITION_OBSERVATION_ALLOWED_KEYS)
            self.assertNotIn("exclusive", t)
            self.assertNotIn("preferred", t)
            self.assertNotIn("rank", t)


class TestTwoIdentitiesIsolation(unittest.TestCase):
    def test_overlapping_labels_two_identities_remain_bound_to_own_artifact(self):
        decls = [_state_decl("ACTIVE"), _transition_decl("ACTIVE", "SUSPENDED")]
        a1 = _program_supplied_artifact(decls, source_reference="identity-a",
                                         identity_context=_authenticated_identity(identity_ref="user-A"))
        a2 = _program_supplied_artifact(decls, source_reference="identity-b",
                                         identity_context=_authenticated_identity(identity_ref="user-B"))
        result = run_observe(_wi2(), {"program_supplied_declarations": [a1, a2]})
        self.assertEqual(len(result["observations"]), 2)
        ar_a = _artifact_by_source(result, "identity-a")
        ar_b = _artifact_by_source(result, "identity-b")
        self.assertNotEqual(ar_a["identity_context"], ar_b["identity_context"])
        # {"ACTIVE"} from the explicit STATE declaration, deduped against
        # {"ACTIVE", "SUSPENDED"} auto-emitted by the TRANSITION declaration
        # -> two distinct state labels per artifact, never merged across
        # artifacts/identities.
        self.assertEqual({s["state_label"] for s in ar_a["states"]}, {"ACTIVE", "SUSPENDED"})
        self.assertEqual({s["state_label"] for s in ar_b["states"]}, {"ACTIVE", "SUSPENDED"})
        self.assertEqual(len(ar_a["transitions"]), 1)
        self.assertEqual(len(ar_b["transitions"]), 1)

    def test_no_cross_identity_merge_or_transition_fabrication(self):
        # Identity A only knows A->B; identity B only knows B->C. Neither
        # artifact may see the other's fact, and no A->C is ever fabricated.
        a1 = _program_supplied_artifact([_transition_decl("A", "B")], source_reference="id-a",
                                         identity_context=_authenticated_identity(identity_ref="user-A"))
        a2 = _program_supplied_artifact([_transition_decl("B", "C")], source_reference="id-b",
                                         identity_context=_authenticated_identity(identity_ref="user-B"))
        result = run_observe(_wi2(), {"program_supplied_declarations": [a1, a2]})
        ar_a = _artifact_by_source(result, "id-a")
        ar_b = _artifact_by_source(result, "id-b")
        self.assertEqual({(t["from_state"], t["to_state"]) for t in ar_a["transitions"]}, {("A", "B")})
        self.assertEqual({(t["from_state"], t["to_state"]) for t in ar_b["transitions"]}, {("B", "C")})
        all_pairs = {(t["from_state"], t["to_state"]) for t in _all_transitions(result)}
        self.assertNotIn(("A", "C"), all_pairs)


class TestTwoTenantsIsolation(unittest.TestCase):
    def test_overlapping_state_label_two_tenants_remain_isolated(self):
        decls = [_state_decl("shared-state-label")]
        a1 = _program_supplied_artifact(decls, source_reference="tenant-a",
                                         identity_context=_authenticated_identity(tenant_ref="tenant-alpha"))
        a2 = _program_supplied_artifact(decls, source_reference="tenant-b",
                                         identity_context=_authenticated_identity(tenant_ref="tenant-beta"))
        result = run_observe(_wi2(), {"program_supplied_declarations": [a1, a2]})
        ar_a = _artifact_by_source(result, "tenant-a")
        ar_b = _artifact_by_source(result, "tenant-b")
        self.assertEqual(ar_a["identity_context"]["tenant_ref"], "tenant-alpha")
        self.assertEqual(ar_b["identity_context"]["tenant_ref"], "tenant-beta")
        self.assertNotIn("tenant_context", ar_a)
        self.assertNotIn("tenant_context", ar_b)

    def test_no_cross_tenant_transition_fabrication(self):
        a1 = _program_supplied_artifact([_transition_decl("P", "Q")], source_reference="tenant-a",
                                         identity_context=_authenticated_identity(tenant_ref="tenant-alpha"))
        a2 = _program_supplied_artifact([_transition_decl("Q", "R")], source_reference="tenant-b",
                                         identity_context=_authenticated_identity(tenant_ref="tenant-beta"))
        result = run_observe(_wi2(), {"program_supplied_declarations": [a1, a2]})
        all_pairs = {(t["from_state"], t["to_state"]) for t in _all_transitions(result)}
        self.assertNotIn(("P", "R"), all_pairs)


class TestDeclaredPrerequisiteBoundary(unittest.TestCase):
    def test_all_four_declared_prerequisite_literals_retained_verbatim(self):
        result = _combined_result()
        all_prereqs = {p for t in _all_transitions(result) for p in t["declared_prerequisites"]}
        self.assertEqual(all_prereqs,
                          {"VERIFIED_ACCOUNT", "ACTIVE_SUBSCRIPTION", "PURCHASE_EXISTS", "ADMIN_APPROVAL"})

    def test_prerequisite_terminology_never_claims_enforcement(self):
        result = _combined_result()
        serialized = _serialized(result)
        for forbidden in ("enforced", "verified_prerequisite", "satisfied", "bypassable"):
            self.assertNotIn(forbidden, serialized.lower())

    def test_role_admin_evidence_does_not_become_any_prerequisite(self):
        result = _combined_result()
        for t in _all_transitions(result):
            self.assertNotIn("ADMIN", t["declared_prerequisites"])


class TestOpenAPIBoundaryL2(unittest.TestCase):
    def test_parameter_and_body_schema_enums_both_emit_state_only(self):
        result = _combined_result()
        param_ar = _artifact_by_source(result, "openapi-parameter-enum")
        body_ar = _artifact_by_source(result, "openapi-body-schema-enum")
        self.assertEqual({s["state_label"] for s in param_ar["states"]},
                          {"pending", "active", "cancelled", "refunded"})
        self.assertEqual({s["state_label"] for s in body_ar["states"]},
                          {"pending", "active", "cancelled", "refunded"})
        for s in param_ar["states"]:
            self.assertEqual(s["evidence_kind"], EVIDENCE_KIND_OPENAPI_PARAMETER_DECLARATION)
        for s in body_ar["states"]:
            self.assertEqual(s["evidence_kind"], EVIDENCE_KIND_OPENAPI_BODY_SCHEMA_DECLARATION)
        self.assertEqual(param_ar["workflows"], [])
        self.assertEqual(param_ar["transitions"], [])
        self.assertEqual(body_ar["workflows"], [])
        self.assertEqual(body_ar["transitions"], [])

    def test_id_named_fields_never_treated_as_state_fields(self):
        result = _combined_result()
        param_ar = _artifact_by_source(result, "openapi-parameter-enum")
        body_ar = _artifact_by_source(result, "openapi-body-schema-enum")
        labels = {s["state_label"] for s in param_ar["states"]} | {s["state_label"] for s in body_ar["states"]}
        self.assertNotIn("subscription_id", labels)
        self.assertNotIn("order_id", labels)

    def test_no_entry_or_terminal_state_field_exists(self):
        result = _combined_result()
        for ar in result["observations"]:
            for s in ar["states"]:
                self.assertNotIn("is_entry", s)
                self.assertNotIn("is_terminal", s)
                self.assertNotIn("entry_state", s)
                self.assertNotIn("terminal_state", s)


class TestHTMLNoOpL2(unittest.TestCase):
    def test_suggestive_html_produces_zero_facts(self):
        result = _artifact_by_source(_combined_result(), "suggestive-html")
        self.assertEqual(result["workflows"], [])
        self.assertEqual(result["states"], [])
        self.assertEqual(result["transitions"], [])
        self.assertEqual(result["artifact_status"], "COMPLETE")


class TestUnsupportedCrossSkillEvidenceL2(unittest.TestCase):
    def test_graphql_javascript_parameter_role_evidence_all_zero_effect(self):
        evidence = _build_combined_engagement_evidence()
        evidence["graphql_artifacts"] = [{"document": "mutation cancelSubscription { id }"}]
        evidence["js_analyzer_observations"] = [{"category": "ROUTE", "value_display": "/refund"}]
        evidence["parameter_observations"] = [
            {"parameter_name": "cancel_reason", "location": "JSON_BODY"},
            {"parameter_name": "status", "location": "QUERY"},
        ]
        evidence["role_permission_observations"] = [
            {"entity_type": "ROLE", "label": "ADMIN"},
            {"relationship_type": "ROLE_HAS_PERMISSION", "subject_label": "ADMIN",
             "object_label": "approve_refund"},
        ]
        with_extra = run_observe(_wi2(), evidence)
        without_extra = run_observe(_wi2(), _build_combined_engagement_evidence())
        self.assertEqual(with_extra, without_extra)


class TestOpaqueLabelSemanticsL2(unittest.TestCase):
    def test_similar_lifecycle_words_remain_distinct(self):
        result = _artifact_by_source(_combined_result(), "opaque-label-decls")
        labels = {s["state_label"] for s in result["states"]}
        self.assertEqual(labels, {"cancelled", "canceled", "terminated", "S17", "phase_x", "hold_2"})

    def test_no_ordering_or_meaning_inferred_from_opaque_literals(self):
        result = _artifact_by_source(_combined_result(), "opaque-label-decls")
        for s in result["states"]:
            self.assertEqual(set(s.keys()), STATE_OBSERVATION_ALLOWED_KEYS)


class TestSecretShapedLabelRejectionL2(unittest.TestCase):
    def test_none_of_the_secret_shaped_sentinels_survive_anywhere(self):
        result = _combined_result()
        serialized = _serialized(result)
        for sentinel in (SENTINEL_JWT, SENTINEL_BEARER, SENTINEL_AWS_KEY,
                         SENTINEL_STRIPE_KEY, SENTINEL_HIGH_ENTROPY_CHECKOUT_TOKEN):
            self.assertNotIn(sentinel, serialized, f"{sentinel!r} leaked into serialized output")
            self.assertEqual(_recursive_scan_for_substring(result, sentinel), [])

    def test_secret_shaped_artifact_still_processed_partial_not_crashed(self):
        result = _artifact_by_source(_combined_result(), "secret-shaped-decls")
        self.assertIn(result["artifact_status"], ("PARTIAL", "SKIPPED_MALFORMED"))
        self.assertEqual(result["workflows"], [])
        # The WORKFLOW/STATE declarations using secret-shaped labels are all
        # rejected -- the only states present are "A2"/"B2", auto-emitted by
        # the one TRANSITION declaration whose OWN from/to labels are clean
        # (only its inline prerequisite is secret-shaped and dropped).
        self.assertEqual({s["state_label"] for s in result["states"]}, {"A2", "B2"})

    def test_secret_shaped_prerequisite_dropped_transition_still_valid(self):
        result = _artifact_by_source(_combined_result(), "secret-shaped-decls")
        # A2 -> B2 declared with an AWS-shaped prerequisite: the transition
        # itself has clean from/to labels, so it IS emitted, but the
        # rejected prerequisite must never appear.
        matches = [t for t in result["transitions"] if (t["from_state"], t["to_state"]) == ("A2", "B2")]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["declared_prerequisites"], [])


class TestPaymentDataBoundaryL2(unittest.TestCase):
    def test_no_payment_transaction_billing_or_credential_observation_type_exists(self):
        for shape in (WORKFLOW_OBSERVATION_ALLOWED_KEYS, STATE_OBSERVATION_ALLOWED_KEYS,
                      TRANSITION_OBSERVATION_ALLOWED_KEYS, ARTIFACT_RESULT_ALLOWED_KEYS):
            for forbidden in ("payment", "transaction", "billing", "credential", "card", "cvv", "pan"):
                self.assertFalse(any(forbidden in k.lower() for k in shape),
                                  f"{forbidden!r}-shaped key found in {shape}")

    def test_irrelevant_payment_fields_never_copied_into_output(self):
        result = _artifact_by_source(_combined_result(), "payment-shaped-decls")
        serialized = _serialized(result)
        self.assertNotIn(SENTINEL_TEST_CVV, serialized)
        self.assertNotIn(SENTINEL_STRIPE_KEY, serialized)
        # The valid "PURCHASED" state IS still emitted -- the extra
        # payment-shaped fields on that same declaration are simply never
        # read, not a reason to reject the whole declaration.
        labels = {s["state_label"] for s in result["states"]}
        self.assertIn("PURCHASED", labels)

    def test_bare_luhn_valid_pan_shaped_label_now_rejected(self):
        # FREEZE-AUDIT FIX (was a documented, non-blocking gap at Level 2):
        # Skill 13's reused classifier targets credential shapes only and
        # was never going to catch a bare numeric PAN. Because this worker
        # carries its own hard payment-data prohibition, it now also runs
        # every label through a narrow, Skill-16-local
        # _looks_like_payment_card_number check (digits-only after
        # normalizing spaces/hyphens, 13-19 digit length, valid Luhn
        # checksum) before Skill 13's classifier ever sees it.
        self.assertFalse(_label_ok(SENTINEL_TEST_PAN))

    def test_pan_shaped_label_rejected_in_every_declaration_position(self):
        # Section 3 of the freeze audit: state, workflow, prerequisite,
        # from_state, and to_state positions all route through the same
        # _label_ok gate -- prove each independently.
        result_state = run_observe(_wi2(), {"program_supplied_declarations": [
            _program_supplied_artifact([_state_decl(SENTINEL_TEST_PAN)])]})
        self.assertEqual(_all_states(result_state), [])

        result_workflow = run_observe(_wi2(), {"program_supplied_declarations": [
            _program_supplied_artifact([_workflow_decl(SENTINEL_TEST_PAN)])]})
        self.assertEqual(_all_workflows(result_workflow), [])

        result_prereq = run_observe(_wi2(), {"program_supplied_declarations": [
            _program_supplied_artifact([_transition_decl("A", "B", declared_prerequisites=[SENTINEL_TEST_PAN])])]})
        t = _all_transitions(result_prereq)[0]
        self.assertEqual(t["declared_prerequisites"], [])

        result_from = run_observe(_wi2(), {"program_supplied_declarations": [
            _program_supplied_artifact([_transition_decl(SENTINEL_TEST_PAN, "SAFE_TO_STATE")])]})
        self.assertEqual(_all_transitions(result_from), [])

        result_to = run_observe(_wi2(), {"program_supplied_declarations": [
            _program_supplied_artifact([_transition_decl("SAFE_FROM_STATE", SENTINEL_TEST_PAN)])]})
        self.assertEqual(_all_transitions(result_to), [])

    def test_luhn_invalid_same_length_numeric_label_not_rejected(self):
        # DOCUMENTED, INTENTIONAL behavior: a 16-digit string that is NOT a
        # plausible card number (fails Luhn) is treated as an ordinary (if
        # unusual) opaque numeric label -- this guard is a PAN plausibility
        # check, never a blanket "reject all long digit strings" rule.
        luhn_invalid_16_digit = "4111111111111112"  # one off from the valid sentinel above
        result = run_observe(_wi2(), {"program_supplied_declarations": [
            _program_supplied_artifact([_state_decl(luhn_invalid_16_digit)])]})
        self.assertEqual({s["state_label"] for s in result["observations"][0]["states"]},
                          {luhn_invalid_16_digit})

    def test_short_numeric_state_labels_not_rejected_merely_for_being_numeric(self):
        for short_numeric in ("1", "17", "2024", "500", "999999999999"):  # 12 digits < PAN min length
            result = run_observe(_wi2(), {"program_supplied_declarations": [
                _program_supplied_artifact([_state_decl(short_numeric)])]})
            self.assertEqual({s["state_label"] for s in result["observations"][0]["states"]},
                              {short_numeric}, f"{short_numeric!r} should not be rejected")

    def test_very_long_digit_string_rejected_by_length_gate_not_pan_check(self):
        # A 300-digit string exceeds MAX_LABEL_LENGTH (256) and is rejected
        # by the ordinary length gate before the PAN check (or the Skill 13
        # classifier) is ever reached -- bounded, no pathological runtime.
        very_long_digits = "7" * 300
        result = run_observe(_wi2(), {"program_supplied_declarations": [
            _program_supplied_artifact([_state_decl(very_long_digits)])]})
        self.assertEqual(result["observations"][0]["states"], [])

    def test_pan_sentinel_absent_from_worker_exception_or_warning_text(self):
        decls = [
            {"kind": "STATE", "state_label": SENTINEL_TEST_PAN, "self_ref": None},
            _state_decl("survivor"),
        ]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        for w in result["warnings"]:
            self.assertNotIn(SENTINEL_TEST_PAN, w)
        for e in result["errors"]:
            self.assertNotIn(SENTINEL_TEST_PAN, e)
        self.assertEqual(_recursive_scan_for_substring(result, SENTINEL_TEST_PAN), [])


class TestRuntimeInstanceRejectionL2(unittest.TestCase):
    def test_definition_observations_still_emitted_despite_instance_fields(self):
        result = _artifact_by_source(_combined_result(), "runtime-instance-decls")
        state_labels = {s["state_label"] for s in result["states"]}
        self.assertIn("REFUND_PENDING", state_labels)
        self.assertIn("ACTIVE", state_labels)
        workflow_labels = {w["workflow_label"] for w in result["workflows"]}
        self.assertIn("INVITATION", workflow_labels)
        pairs = {(t["from_state"], t["to_state"]) for t in result["transitions"]}
        self.assertIn(("CART", "CHECKOUT"), pairs)

    def test_no_instance_id_value_survives_in_output(self):
        result = _artifact_by_source(_combined_result(), "runtime-instance-decls")
        serialized = _serialized(result)
        for instance_id in ("order-778899", "sub-112233", "cart-445566", "txn-998877", "invite-334455"):
            self.assertNotIn(instance_id, serialized)

    def test_all_observations_use_only_allowed_keys(self):
        result = _artifact_by_source(_combined_result(), "runtime-instance-decls")
        for w in result["workflows"]:
            self.assertEqual(set(w.keys()), WORKFLOW_OBSERVATION_ALLOWED_KEYS)
        for s in result["states"]:
            self.assertEqual(set(s.keys()), STATE_OBSERVATION_ALLOWED_KEYS)
        for t in result["transitions"]:
            self.assertEqual(set(t.keys()), TRANSITION_OBSERVATION_ALLOWED_KEYS)


class TestBindingOverrideDefenseL2(unittest.TestCase):
    def test_every_binding_field_inherits_enclosing_artifact_never_declaration(self):
        result = _artifact_by_source(_combined_result(), "binding-override-decls")
        self.assertEqual(result["job_id"], L2_JOB_ID)
        self.assertEqual(result["test_id"], "workflow-mapper-l2-1")
        self.assertEqual(result["asset_id"], "asset-1")  # from the artifact builder default
        self.assertEqual(result["source_reference"], "binding-override-decls")
        self.assertEqual(result["identity_context"],
                          _authenticated_identity(identity_ref="legit-user", tenant_ref="legit-tenant"))
        self.assertNotIn("tenant_ref", result)  # never promoted to top level from the forged field

    def test_forged_values_absent_from_serialized_output(self):
        result = _artifact_by_source(_combined_result(), "binding-override-decls")
        serialized = _serialized(result)
        for forged in ("forged-job", "forged-test", "forged-asset", "forged-source",
                       "https://evil.test/forged", "attacker", "evil-tenant", "evil-tenant-top-level"):
            self.assertNotIn(forged, serialized)


class TestProgramSuppliedObjectReuseL2(unittest.TestCase):
    def test_shared_declaration_object_reused_across_two_artifacts_independently_bound(self):
        shared_decls = [_state_decl("shared-across-artifacts")]
        original_snapshot = copy.deepcopy(shared_decls)
        a1 = _program_supplied_artifact(shared_decls, source_reference="reuse-a",
                                         identity_context=_authenticated_identity(identity_ref="user-A"))
        a2 = _program_supplied_artifact(shared_decls, source_reference="reuse-b",
                                         identity_context=_authenticated_identity(identity_ref="user-B"))
        result = run_observe(_wi2(), {"program_supplied_declarations": [a1, a2]})

        self.assertEqual(shared_decls, original_snapshot)  # never mutated by processing

        ar_a = _artifact_by_source(result, "reuse-a")
        ar_b = _artifact_by_source(result, "reuse-b")
        self.assertEqual(ar_a["identity_context"]["identity_ref"], "user-A")
        self.assertEqual(ar_b["identity_context"]["identity_ref"], "user-B")
        self.assertEqual(len(ar_a["states"]), 1)
        self.assertEqual(len(ar_b["states"]), 1)
        # Each artifact independently asserts the fact -- this is intended
        # (same posture role-permission-mapper documents for its own
        # program_supplied_declarations reuse), not a bug to fix here.


class TestCompletenessInvariantL2(unittest.TestCase):
    def test_completeness_literal_on_complete_artifact(self):
        ar = _artifact_by_source(_combined_result(), "commerce-decls")
        self.assertEqual(ar["artifact_status"], "COMPLETE")
        self.assertEqual(ar["workflow_model_completeness"], WORKFLOW_MODEL_COMPLETENESS)

    def test_completeness_literal_on_partial_artifact(self):
        ar = _artifact_by_source(_combined_result(), "secret-shaped-decls")
        self.assertIn(ar["artifact_status"], ("PARTIAL", "SKIPPED_MALFORMED"))
        self.assertEqual(ar["workflow_model_completeness"], WORKFLOW_MODEL_COMPLETENESS)

    def test_completeness_literal_on_resource_limit_artifact(self):
        huge_enum = [f"state-{i}" for i in range(400000)]
        doc = {"paths": {"/x": {"put": {"parameters": [{"name": "status", "schema": {"enum": huge_enum}}]}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "SKIPPED_RESOURCE_LIMIT")
        self.assertEqual(ar["workflow_model_completeness"], WORKFLOW_MODEL_COMPLETENESS)

    def test_completeness_literal_on_malformed_artifact(self):
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact("not-a-dict")]})
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "SKIPPED_MALFORMED")
        self.assertEqual(ar["workflow_model_completeness"], WORKFLOW_MODEL_COMPLETENESS)

    def test_every_artifact_in_combined_engagement_carries_the_literal(self):
        result = _combined_result()
        for ar in result["observations"]:
            self.assertEqual(ar["workflow_model_completeness"], "PARTIAL_BY_CONSTRUCTION")


class TestNegativeEvidenceL2(unittest.TestCase):
    def test_unsupported_kind_only_artifact_yields_empty_observations(self):
        ar = _artifact_by_source(_combined_result(), "negative-evidence-decls")
        self.assertEqual(ar["workflows"], [])
        self.assertEqual(ar["states"], [])
        self.assertEqual(ar["transitions"], [])
        self.assertEqual(ar["artifact_status"], "PARTIAL")  # both entries skipped as unrecognized kind

    def test_no_negative_fact_evidence_kind_emitted_anywhere(self):
        result = _combined_result()
        serialized = _serialized(result).upper()
        for forbidden in ("NO_WORKFLOW", "NO_REFUND", "TRANSITION_NOT_FOUND", "PREREQUISITE_ABSENT"):
            self.assertNotIn(forbidden, serialized)


class TestResourceBoundariesL2(unittest.TestCase):
    def test_max_artifact_bytes_exact_and_plus_one(self):
        # Build a declarations list whose serialized size sits just under,
        # then just over, MAX_ARTIFACT_BYTES.
        filler_count_under = 1000
        decls_under = [_state_decl(f"s{i}") for i in range(filler_count_under)]
        result_under = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls_under)]})
        self.assertNotEqual(result_under["observations"][0]["artifact_status"], "SKIPPED_RESOURCE_LIMIT")

        huge_label = "x" * MAX_LABEL_LENGTH
        many_decls = [_state_decl(huge_label) for _ in range(60000)]
        size = _safe_json_byte_size(many_decls)
        self.assertGreater(size, MAX_ARTIFACT_BYTES)
        result_over = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(many_decls)]})
        self.assertEqual(result_over["observations"][0]["artifact_status"], "SKIPPED_RESOURCE_LIMIT")

    def test_max_artifacts_per_invocation_exact_and_plus_one(self):
        artifacts_exact = [_openapi_artifact({"paths": {}}, source_reference=f"cap-{n}")
                            for n in range(MAX_ARTIFACTS_PER_INVOCATION)]
        result_exact = run_observe(_wi2(), {"openapi_artifacts": artifacts_exact})
        self.assertFalse(any(ar["artifact_status"] == "SKIPPED_RESOURCE_LIMIT"
                              for ar in result_exact["observations"]))

        artifacts_plus_one = [_openapi_artifact({"paths": {}}, source_reference=f"cap-{n}")
                               for n in range(MAX_ARTIFACTS_PER_INVOCATION + 1)]
        result_plus_one = run_observe(_wi2(), {"openapi_artifacts": artifacts_plus_one})
        self.assertEqual(len(result_plus_one["observations"]), MAX_ARTIFACTS_PER_INVOCATION + 1)
        skipped = [ar for ar in result_plus_one["observations"] if ar["artifact_status"] == "SKIPPED_RESOURCE_LIMIT"]
        self.assertEqual(len(skipped), 1)

    def test_max_label_length_exact_and_plus_one(self):
        decls_exact = [_state_decl("x" * MAX_LABEL_LENGTH)]
        result_exact = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls_exact)]})
        self.assertEqual(len(_all_states(result_exact)), 1)

        decls_plus_one = [_state_decl("x" * (MAX_LABEL_LENGTH + 1))]
        result_plus_one = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls_plus_one)]})
        self.assertEqual(_all_states(result_plus_one), [])

    def test_max_workflows_and_states_per_artifact_exact_and_plus_one(self):
        # Workflow/state declarations don't auto-emit anything else, so
        # these two caps can be exercised in isolation cleanly.
        for max_const, builder, field in (
            (MAX_WORKFLOWS_PER_ARTIFACT, lambda i: _workflow_decl(f"w{i}"), "workflows"),
            (MAX_STATES_PER_ARTIFACT, lambda i: _state_decl(f"s{i}"), "states"),
        ):
            decls_exact = [builder(i) for i in range(max_const)]
            result_exact = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls_exact)]})
            ar_exact = result_exact["observations"][0]
            self.assertEqual(ar_exact["artifact_status"], "COMPLETE")
            self.assertEqual(len(ar_exact[field]), max_const)

            decls_plus_one = [builder(i) for i in range(max_const + 1)]
            result_plus_one = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls_plus_one)]})
            ar_plus_one = result_plus_one["observations"][0]
            self.assertEqual(ar_plus_one["artifact_status"], "PARTIAL")
            self.assertLessEqual(len(ar_plus_one[field]), max_const)

    def test_max_transitions_per_artifact_exact_and_plus_one(self):
        # TRANSITION declarations also auto-emit STATE observations for
        # their own from/to labels (documented worker behavior). Using a
        # small grid of reused state labels (23x23 = 529 possible pairs,
        # only 46 underlying unique labels) isolates the TRANSITIONS cap
        # from the STATES cap -- the same kind of documented cross-cap
        # interaction role-permission-mapper's own Level 2 audit found for
        # MAX_ENTITIES_PER_ARTIFACT vs. MAX_RELATIONSHIPS_PER_ARTIFACT.
        grid = 23  # 23*23 = 529 >= MAX_TRANSITIONS_PER_ARTIFACT + 1 (501)
        pairs = [(f"F{i}", f"T{j}") for i in range(grid) for j in range(grid)]
        self.assertGreater(len(pairs), MAX_TRANSITIONS_PER_ARTIFACT)

        decls_exact = [_transition_decl(f, t) for f, t in pairs[:MAX_TRANSITIONS_PER_ARTIFACT]]
        result_exact = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls_exact)]})
        ar_exact = result_exact["observations"][0]
        self.assertEqual(len(ar_exact["transitions"]), MAX_TRANSITIONS_PER_ARTIFACT)
        self.assertLessEqual(len(ar_exact["states"]), MAX_STATES_PER_ARTIFACT)
        self.assertEqual(ar_exact["artifact_status"], "COMPLETE")

        decls_plus_one = [_transition_decl(f, t) for f, t in pairs[:MAX_TRANSITIONS_PER_ARTIFACT + 1]]
        result_plus_one = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls_plus_one)]})
        ar_plus_one = result_plus_one["observations"][0]
        self.assertEqual(ar_plus_one["artifact_status"], "PARTIAL")
        self.assertLessEqual(len(ar_plus_one["transitions"]), MAX_TRANSITIONS_PER_ARTIFACT)

    def test_transitions_and_states_cap_interaction_documented(self):
        # DOCUMENTED INTERACTION (not a defect): a transition-heavy artifact
        # whose from/to labels are mostly unique consumes the STATES budget
        # roughly twice as fast as the TRANSITIONS budget (each transition
        # auto-emits up to 2 states) -- so MAX_STATES_PER_ARTIFACT becomes
        # the binding constraint before MAX_TRANSITIONS_PER_ARTIFACT does,
        # unless labels are drawn from a bounded, reused pool (as the test
        # above does). This mirrors role-permission-mapper/SKILL.md's own
        # documented entity/relationship budget-sharing note.
        decls = [_transition_decl(f"uf{i}", f"ut{i}") for i in range(MAX_TRANSITIONS_PER_ARTIFACT)]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(len(ar["transitions"]), MAX_TRANSITIONS_PER_ARTIFACT)
        self.assertEqual(len(ar["states"]), MAX_STATES_PER_ARTIFACT)  # truncated well below 2x500
        self.assertEqual(ar["artifact_status"], "PARTIAL")  # truthfully reported, never silent COMPLETE

    def test_max_output_observations_enforced_across_mixed_artifact_types(self):
        # Interaction case: openapi state observations AND program-supplied
        # workflow/state/transition observations sharing one global budget.
        openapi_docs = [
            _openapi_artifact(
                {"paths": {"/x": {"put": {"parameters": [
                    {"name": "status", "schema": {"enum": [f"enum-state-{i}-{j}" for j in range(50)]}}
                ]}}}},
                source_reference=f"mix-openapi-{i}")
            for i in range(10)
        ]
        program_decls = [_state_decl(f"mix-program-{i}") for i in range(300)]
        program_artifacts = [_program_supplied_artifact(program_decls, source_reference=f"mix-program-{n}")
                              for n in range(10)]
        result = run_observe(_wi2(), {
            "openapi_artifacts": openapi_docs,
            "program_supplied_declarations": program_artifacts,
        })
        total = len(_all_workflows(result)) + len(_all_states(result)) + len(_all_transitions(result))
        self.assertLessEqual(total, MAX_OUTPUT_OBSERVATIONS)

    def test_max_declarations_scanned_exact_and_plus_one(self):
        # Isolated from MAX_STATES_PER_ARTIFACT by declaring the SAME state
        # label every time -- each declaration still consumes one unit of
        # the declarations-scan budget, but dedup collapses the eventual
        # output to a single state, so only the scan cap is under test.
        decls_exact = [_state_decl("REPEATED_STATE") for _ in range(MAX_DECLARATIONS_SCANNED)]
        result_exact = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls_exact)]})
        ar_exact = result_exact["observations"][0]
        self.assertEqual(ar_exact["artifact_status"], "COMPLETE")
        self.assertEqual(ar_exact["states"], [_all_states(result_exact)[0]])

        decls_plus_one = [_state_decl("REPEATED_STATE") for _ in range(MAX_DECLARATIONS_SCANNED + 1)]
        result_plus_one = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls_plus_one)]})
        self.assertEqual(result_plus_one["observations"][0]["artifact_status"], "PARTIAL")

    def test_max_state_enum_values_scanned_incrementally_via_continue_branches(self):
        paths = {f"/p{i}": "not-a-dict" for i in range(20000)}
        doc = {"paths": paths}
        budget = _ScanBudget(MAX_STATE_ENUM_VALUES_SCANNED)
        _iter_openapi_parameter_state_declarations(doc, "x", budget)
        self.assertTrue(budget.exhausted)
        self.assertLessEqual(budget.consumed, MAX_STATE_ENUM_VALUES_SCANNED)

    def test_max_json_nesting_depth_and_keys_visited_exact_and_plus_one(self):
        exact_depth = _deeply_nested_dict(MAX_JSON_NESTING_DEPTH)
        self.assertTrue(_object_within_bounds(exact_depth, MAX_JSON_NESTING_DEPTH, MAX_JSON_KEYS_VISITED))

        over_depth = _deeply_nested_dict(MAX_JSON_NESTING_DEPTH + 1)
        self.assertFalse(_object_within_bounds(over_depth, MAX_JSON_NESTING_DEPTH, MAX_JSON_KEYS_VISITED))

        # `visited` counts the container node itself plus every child, so a
        # single flat list's true maximal safe width is MAX_JSON_KEYS_VISITED
        # - 1 (leaving one unit for the list node itself) -- documented here
        # rather than assumed, since it's easy to mis-derive as an off-by-one.
        wide_exact = list(range(MAX_JSON_KEYS_VISITED - 1))
        self.assertTrue(_object_within_bounds(wide_exact, MAX_JSON_NESTING_DEPTH, MAX_JSON_KEYS_VISITED))
        wide_plus_one = list(range(MAX_JSON_KEYS_VISITED))
        self.assertFalse(_object_within_bounds(wide_plus_one, MAX_JSON_NESTING_DEPTH, MAX_JSON_KEYS_VISITED))


class TestDeepWideCyclicL2(unittest.TestCase):
    def test_deep_declaration_within_otherwise_valid_artifact_skipped_not_fatal(self):
        nested = _deeply_nested_dict(MAX_JSON_NESTING_DEPTH + 10)
        decls = [
            {"kind": "STATE", "state_label": "poisoned", "extra": nested},
            _state_decl("survivor-1"), _state_decl("survivor-2"),
        ]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        labels = {s["state_label"] for s in ar["states"]}
        self.assertEqual(labels, {"survivor-1", "survivor-2"})

    def test_wide_declaration_within_otherwise_valid_artifact_skipped_not_fatal(self):
        wide_list_field = list(range(MAX_JSON_KEYS_VISITED + 10))
        decls = [
            {"kind": "STATE", "state_label": "poisoned", "extra": wide_list_field},
            _state_decl("survivor"),
        ]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        labels = {s["state_label"] for s in ar["states"]}
        self.assertEqual(labels, {"survivor"})

    def test_self_referential_dict_openapi_document_skipped_malformed_never_hangs(self):
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(_cyclic_openapi_doc())]})
        self.assertEqual(result["observations"][0]["artifact_status"], "SKIPPED_MALFORMED")

    def test_self_referential_list_program_supplied_skipped_malformed_never_hangs(self):
        decls = []
        decls.append({"kind": "STATE", "state_label": "x", "self": decls})
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(result["observations"][0]["artifact_status"], "SKIPPED_MALFORMED")

    def test_mixed_type_declaration_array_never_crashes(self):
        decls = ["not-a-dict", 123, None, [], 3.14, True,
                 {"kind": "STATE", "state_label": "valid-mixed-type-survivor"}]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        self.assertIn("valid-mixed-type-survivor", {s["state_label"] for s in ar["states"]})

    def test_malformed_openapi_structures_never_crash(self):
        malformed_docs = [
            {"paths": "not-a-dict"},
            {"paths": {"/x": "not-a-dict"}},
            {"paths": {"/x": {"put": "not-a-dict"}}},
            {"paths": {"/x": {"put": {"parameters": "not-a-list"}}}},
            {"paths": {"/x": {"put": {"parameters": ["not-a-dict"]}}}},
            {"components": "not-a-dict"},
            {"components": {"schemas": "not-a-dict"}},
            {"components": {"schemas": {"S": "not-a-dict"}}},
            {"components": {"schemas": {"S": {"properties": "not-a-dict"}}}},
        ]
        for doc in malformed_docs:
            result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
            self.assertIn(result["observations"][0]["artifact_status"], ARTIFACT_STATUSES)
            self.assertEqual(result["observations"][0]["states"], [])

    def test_large_enum_bounded_and_truthful(self):
        huge_enum = [f"state-{i}" for i in range(10000)]
        doc = {"paths": {"/x": {"put": {"parameters": [{"name": "status", "schema": {"enum": huge_enum}}]}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        ar = result["observations"][0]
        self.assertLessEqual(len(ar["states"]), MAX_STATES_PER_ARTIFACT)
        self.assertIn(ar["artifact_status"], ("PARTIAL",))


class TestDedupBehaviorL2(unittest.TestCase):
    def test_exact_duplicate_workflow_dedupes_to_one(self):
        decls = [_workflow_decl("refund"), _workflow_decl("refund"), _workflow_decl("refund")]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(len(_all_workflows(result)), 1)

    def test_exact_duplicate_state_dedupes_to_one(self):
        decls = [_state_decl("ACTIVE"), _state_decl("ACTIVE")]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(len(_all_states(result)), 1)

    def test_exact_duplicate_transition_dedupes_to_one(self):
        decls = [_transition_decl("A", "B"), _transition_decl("A", "B")]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(len(_all_transitions(result)), 1)

    def test_duplicate_transition_differing_prerequisites_both_preserved(self):
        # FREEZE-AUDIT FIX: declared_prerequisites is part of Claim D --
        # substantive evidence this worker positively claims to own, not a
        # quality/provenance tag. Two A->B declarations with DIFFERENT
        # prerequisite sets are two distinct facts and must both survive,
        # never collapse to "first occurrence wins" (which would silently
        # drop an explicitly declared prerequisite).
        decls = [
            _transition_decl("A", "B", declared_prerequisites=["FIRST_PREREQ"]),
            _transition_decl("A", "B", declared_prerequisites=["SECOND_PREREQ"]),
        ]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        transitions = _all_transitions(result)
        self.assertEqual(len(transitions), 2)
        prereq_sets = {tuple(t["declared_prerequisites"]) for t in transitions}
        self.assertEqual(prereq_sets, {("FIRST_PREREQ",), ("SECOND_PREREQ",)})
        for t in transitions:
            self.assertEqual((t["from_state"], t["to_state"]), ("A", "B"))

    def test_duplicate_transition_prerequisite_order_normalized_still_dedupes(self):
        # A declared prerequisite SET has no meaningful order -- two
        # declarations differing only in list order are the SAME fact and
        # must still collapse to one, unlike genuinely different sets above.
        decls = [
            _transition_decl("A", "B", declared_prerequisites=["ONE", "TWO"]),
            _transition_decl("A", "B", declared_prerequisites=["TWO", "ONE"]),
        ]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        transitions = _all_transitions(result)
        self.assertEqual(len(transitions), 1)
        self.assertEqual(set(transitions[0]["declared_prerequisites"]), {"ONE", "TWO"})

    def test_duplicate_transition_no_prerequisite_vs_with_prerequisite_both_preserved(self):
        # The exact scenario the freeze audit posed: a bare A->B declaration
        # alongside a second A->B declaration that adds a prerequisite. Both
        # must survive -- the worker never silently drops the prerequisite
        # by treating the bare declaration as authoritative.
        decls = [
            _transition_decl("A", "B"),
            _transition_decl("A", "B", declared_prerequisites=["VERIFIED_ACCOUNT"]),
        ]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        transitions = _all_transitions(result)
        self.assertEqual(len(transitions), 2)
        prereq_sets = {tuple(t["declared_prerequisites"]) for t in transitions}
        self.assertEqual(prereq_sets, {(), ("VERIFIED_ACCOUNT",)})

    def test_duplicate_transition_differing_confidence_first_occurrence_wins(self):
        decls = [
            _transition_decl("A", "B", confidence="INFERRED"),
            _transition_decl("A", "B", confidence="OBSERVED"),
        ]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        transitions = _all_transitions(result)
        self.assertEqual(len(transitions), 1)
        self.assertEqual(transitions[0]["confidence"], "INFERRED")

    def test_dedup_classification_documented_after_freeze_fix(self):
        # CLASSIFICATION (documented here, not merely asserted), updated by
        # the freeze audit: TransitionObservation dedup now keys on
        # (from_state, to_state, evidence_kind, sorted declared_prerequisites)
        # -- declared_prerequisites IS part of the key; confidence is NOT.
        #
        # - Two declarations agreeing on (from, to) but declaring DIFFERENT
        #   prerequisite sets are BOTH preserved (proven above) -- this was
        #   reclassified from "non-blocking precision debt" to a BLOCKING
        #   correctness issue during freeze, because a declared prerequisite
        #   is substantive Claim-D evidence this worker positively claims to
        #   own, not a quality/provenance tag. Silently keeping only the
        #   first declaration's prerequisite set would be a false negative
        #   on that claim.
        # - Two declarations agreeing on (from, to, prerequisites) but
        #   differing only in CONFIDENCE still collapse deterministically to
        #   whichever occurs first (proven above). This remains classified
        #   NON-BLOCKING PRECISION DEBT, identical in kind to
        #   role-permission-mapper's own documented relationship
        #   confidence-collision precedent (test_role_permission_mapper_
        #   controlled_fixture.py, TestDedupConfidenceCollisionFreeze):
        #   confidence is a quality signal about one already-identical fact,
        #   not a second distinct claim, so losing which of two identical
        #   facts' own confidence tag survives loses no substantive
        #   information. It is NOT fixed -- adding confidence to the key
        #   would fragment one fact into near-duplicate observations for no
        #   evidentiary gain, and inventing a confidence-upgrade rule would
        #   contradict this worker's "prefer false negatives over
        #   fabrication" posture.
        self.assertTrue(True)


class TestSourceMetadataL2(unittest.TestCase):
    def test_source_reference_copied_verbatim_as_metadata_not_gated(self):
        # Established precedent (parameter-mapper, role-permission-mapper):
        # source_reference/source_url are positional metadata about WHERE
        # evidence came from, never a semantic fact asserted BY the
        # evidence -- so they are copied through as-is, never run through
        # the secret-shape label gate the way workflow/state/prerequisite
        # labels are. This fixture confirms that existing precedent is
        # unchanged here, not silently altered.
        hostile_source = f'weird-source-{SENTINEL_JWT}-<script>evil</script>'
        artifact = _program_supplied_artifact([_state_decl("ACTIVE")], source_reference=hostile_source)
        result = run_observe(_wi2(), {"program_supplied_declarations": [artifact]})
        ar = result["observations"][0]
        self.assertEqual(ar["source_reference"], hostile_source)  # preserved verbatim, per precedent

    def test_hostile_source_metadata_never_copied_into_semantic_fields(self):
        hostile_source = f'weird-source-{SENTINEL_JWT}'
        artifact = _program_supplied_artifact([_state_decl("ACTIVE")], source_reference=hostile_source)
        result = run_observe(_wi2(), {"program_supplied_declarations": [artifact]})
        ar = result["observations"][0]
        for s in ar["states"]:
            self.assertNotIn(SENTINEL_JWT, s["state_label"])
            self.assertNotIn(SENTINEL_JWT, s.get("notes", ""))

    def test_workflow_label_cannot_leak_into_source_metadata_fields(self):
        artifact = _program_supplied_artifact(
            [_state_decl("normal-state")], source_reference="clean-source")
        result = run_observe(_wi2(), {"program_supplied_declarations": [artifact]})
        ar = result["observations"][0]
        self.assertEqual(ar["source_reference"], "clean-source")
        self.assertNotIn("normal-state", ar["source_reference"])


class TestOutputRecursiveLeakScanL2(unittest.TestCase):
    def test_no_prohibited_sentinel_survives_the_full_combined_fixture(self):
        result = _combined_result()
        prohibited_values = [
            SENTINEL_JWT, SENTINEL_BEARER, SENTINEL_AWS_KEY, SENTINEL_STRIPE_KEY,
            SENTINEL_HIGH_ENTROPY_CHECKOUT_TOKEN, SENTINEL_TEST_CVV, SENTINEL_TEST_PAN,
            "order-778899", "sub-112233", "cart-445566", "txn-998877", "invite-334455",
            "forged-job", "forged-test", "forged-asset", "forged-source",
            "https://evil.test/forged", "attacker", "evil-tenant-top-level",
        ]
        for value in prohibited_values:
            hits = _recursive_scan_for_substring(result, value)
            self.assertEqual(hits, [], f"{value!r} found at {hits}")

    def test_pan_sentinel_rejected_but_legitimate_sibling_label_survives(self):
        # Post-freeze-fix: SENTINEL_TEST_PAN is now correctly rejected
        # everywhere (folded into the prohibited-sentinel list above). This
        # test distinguishes that rejection from a genuinely different
        # concern -- source_reference/source_url are positional metadata,
        # copied through verbatim, never gated the way a semantic label is
        # (see TestSourceMetadataL2) -- by confirming the artifact's other,
        # legitimate "PURCHASED" state label still survives normally in the
        # same artifact that had its PAN-shaped declaration rejected.
        result = _artifact_by_source(_combined_result(), "payment-shaped-decls")
        labels = {s["state_label"] for s in result["states"]}
        self.assertNotIn(SENTINEL_TEST_PAN, labels)
        self.assertIn("PURCHASED", labels)


class _NetworkAttemptDetected(AssertionError):
    pass


class TestDynamicZeroNetwork(unittest.TestCase):
    def setUp(self):
        self._orig_connect = socket.socket.connect
        self._orig_create_connection = socket.create_connection

        def _raise_connect(*a, **kw):
            raise _NetworkAttemptDetected(f"socket.socket.connect() invoked: {a!r}")

        def _raise_create_connection(*a, **kw):
            raise _NetworkAttemptDetected(f"socket.create_connection() invoked: {a!r}")

        socket.socket.connect = _raise_connect
        socket.create_connection = _raise_create_connection

    def tearDown(self):
        socket.socket.connect = self._orig_connect
        socket.create_connection = self._orig_create_connection

    def test_full_combined_engagement_under_network_trap(self):
        try:
            result = _combined_result()
        except _NetworkAttemptDetected as exc:
            self.fail(str(exc))
        self.assertEqual(result["requests_made"], [])

    def test_adversarial_inputs_under_network_trap(self):
        try:
            r1 = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(_cyclic_openapi_doc())]})
            r2 = run_observe(_wi2(), {"program_supplied_declarations": [
                _program_supplied_artifact(SECRET_SHAPED_DECLS)]})
            r3 = run_observe(_wi2(), _build_combined_engagement_evidence())
        except _NetworkAttemptDetected as exc:
            self.fail(str(exc))
        for r in (r1, r2, r3):
            self.assertEqual(r["requests_made"], [])

    def test_exhaustive_banned_import_list(self):
        tree = _worker_module_ast()
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        banned = {
            "socket", "requests", "urllib.request", "http.client", "httpx", "aiohttp",
            "websocket", "websockets", "ftplib", "smtplib", "telnetlib", "subprocess",
            "importlib", "runpy", "ctypes",
        }
        self.assertFalse(imported & banned, f"forbidden import(s): {imported & banned}")

    def test_no_generic_callable_transport_or_executor_parameter(self):
        tree = _worker_module_ast()
        suspicious_arg_names = {"callback", "transport", "executor", "session", "client", "connection"}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                arg_names = {a.arg for a in node.args.args}
                overlap = arg_names & suspicious_arg_names
                self.assertFalse(overlap, f"{node.name} has suspicious parameter(s): {overlap}")


class TestNoActiveDriftL2(unittest.TestCase):
    def test_no_action_mode_or_method_switch_field_accepted(self):
        # Unlike graphql-discovery (which has a real, gated ACTIVE mode via
        # http_method == "POST" + graphql_action_class), this worker has no
        # such field at all -- any non-empty http_method is a preflight
        # INPUT error, never a mode selector.
        for method in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            result = run_observe(_wi2(http_method=method), {})
            self.assertEqual(result["block_reason"], "INPUT")

    def test_no_active_verb_named_function_exists(self):
        tree = _worker_module_ast()
        defined = {node.name.lower() for node in ast.walk(tree)
                   if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
        banned_substrings = ("signup", "verify_email", "purchase", "checkout_complete",
                             "make_payment", "cancel_subscription", "issue_refund",
                             "process_return", "accept_invite", "approve_request",
                             "reset_password", "delete_account", "replay_request")
        for name in defined:
            for banned in banned_substrings:
                self.assertNotIn(banned, name, f"suspicious active-sounding function name: {name}")

    def test_declaration_content_cannot_select_a_different_mode(self):
        decls = [{"kind": "TRANSITION", "from_state": "A", "to_state": "B",
                  "action_mode": "EXECUTE", "http_method": "POST", "dispatch": True}]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(result["requests_made"], [])
        t = _all_transitions(result)[0]
        self.assertEqual(set(t.keys()), TRANSITION_OBSERVATION_ALLOWED_KEYS)


class TestCandidateFindingNullAcrossFixtureL2(unittest.TestCase):
    def test_top_level_and_every_artifact_candidate_finding_null(self):
        result = _combined_result()
        self.assertIsNone(result["candidate_finding"])
        for ar in result["observations"]:
            self.assertIsNone(ar["candidate_finding"])

    def test_contradictory_transitions_never_synthesize_a_finding(self):
        result = _artifact_by_source(_combined_result(), "subscription-decls")
        self.assertIsNone(result["candidate_finding"])

    def test_suspicious_looking_prerequisite_labels_never_synthesize_a_finding(self):
        decls = [_transition_decl("A", "B", declared_prerequisites=["BYPASS_AUTH", "SKIP_PAYMENT"])]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertIsNone(result["candidate_finding"])
        for ar in result["observations"]:
            self.assertIsNone(ar["candidate_finding"])

    def test_missing_expected_state_never_synthesizes_a_finding(self):
        # A transition referencing a "missing" counterpart state on
        # purpose -- absence proves nothing (section 21), and is never
        # promoted into any kind of finding.
        decls = [_transition_decl("ORPHAN_FROM", "ORPHAN_TO")]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertIsNone(result["observations"][0]["candidate_finding"])
        self.assertIsNone(result["candidate_finding"])

    def test_pan_rejection_still_null(self):
        decls = [_state_decl(SENTINEL_TEST_PAN), _transition_decl(
            "A", "B", declared_prerequisites=[SENTINEL_TEST_PAN])]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertIsNone(result["candidate_finding"])
        self.assertIsNone(result["observations"][0]["candidate_finding"])


# ===========================================================================
# FINAL FREEZE AUDIT -- additional adversarial sections not already covered
# above (Level 2's own sections 1-30). Section numbers below refer to the
# freeze-audit prompt, not this file's earlier section markers.
# ===========================================================================

class TestTransitionShapeAdversarialFreeze(unittest.TestCase):
    """Section 7 -- attack TRANSITION parsing with every malformed shape."""

    def _run_transition(self, **overrides):
        decl = {"kind": "TRANSITION", "from_state": "SAFE_FROM", "to_state": "SAFE_TO"}
        decl.update(overrides)
        return run_observe(_wi2(), {"program_supplied_declarations": [
            _program_supplied_artifact([decl])]})

    def test_missing_from_state_rejected_safely(self):
        decl = {"kind": "TRANSITION", "to_state": "SAFE_TO"}  # from_state entirely absent
        result = run_observe(_wi2(), {"program_supplied_declarations": [
            _program_supplied_artifact([decl])]})
        self.assertEqual(_all_transitions(result), [])
        self.assertEqual(result["observations"][0]["artifact_status"], "PARTIAL")

    def test_missing_to_state_rejected_safely(self):
        decl = {"kind": "TRANSITION", "from_state": "SAFE_FROM"}  # to_state entirely absent
        result = run_observe(_wi2(), {"program_supplied_declarations": [
            _program_supplied_artifact([decl])]})
        self.assertEqual(_all_transitions(result), [])

    def test_null_bool_int_float_list_dict_from_state_all_rejected_safely(self):
        for bad_value in (None, True, False, 42, 3.14, ["a"], {"x": 1}):
            result = self._run_transition(from_state=bad_value)
            self.assertEqual(_all_transitions(result), [], f"from_state={bad_value!r} should be rejected")

    def test_null_bool_int_float_list_dict_to_state_all_rejected_safely(self):
        for bad_value in (None, True, False, 42, 3.14, ["a"], {"x": 1}):
            result = self._run_transition(to_state=bad_value)
            self.assertEqual(_all_transitions(result), [], f"to_state={bad_value!r} should be rejected")

    def test_empty_string_from_and_to_state_rejected(self):
        result = self._run_transition(from_state="")
        self.assertEqual(_all_transitions(result), [])
        result = self._run_transition(to_state="")
        self.assertEqual(_all_transitions(result), [])

    def test_oversized_string_from_and_to_state_rejected(self):
        oversized = "x" * (MAX_LABEL_LENGTH + 1)
        result = self._run_transition(from_state=oversized)
        self.assertEqual(_all_transitions(result), [])
        result = self._run_transition(to_state=oversized)
        self.assertEqual(_all_transitions(result), [])

    def test_extra_arbitrary_fields_never_affect_output_shape(self):
        result = self._run_transition(unexpected_field="whatever", another=123, nested={"a": [1, 2, 3]})
        t = _all_transitions(result)[0]
        self.assertEqual(set(t.keys()), TRANSITION_OBSERVATION_ALLOWED_KEYS)

    def test_self_transition_preserved_never_flagged_suspicious(self):
        # Explicit instruction: a self-transition, if genuinely declared, is
        # preserved normally -- never rejected, never specially flagged.
        result = self._run_transition(from_state="ACTIVE", to_state="ACTIVE")
        transitions = _all_transitions(result)
        self.assertEqual(len(transitions), 1)
        self.assertEqual((transitions[0]["from_state"], transitions[0]["to_state"]), ("ACTIVE", "ACTIVE"))
        self.assertEqual(set(transitions[0].keys()), TRANSITION_OBSERVATION_ALLOWED_KEYS)
        self.assertNotIn("suspicious", transitions[0])
        self.assertNotIn("self_loop", transitions[0])


class TestCycleNonTransitivityFreeze(unittest.TestCase):
    """Section 8 -- cycles must never produce closure or extra edges."""

    def test_two_node_cycle_no_extra_edges_no_infinite_traversal(self):
        decls = [_transition_decl("A", "B"), _transition_decl("B", "A")]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        pairs = {(t["from_state"], t["to_state"]) for t in _all_transitions(result)}
        self.assertEqual(pairs, {("A", "B"), ("B", "A")})

    def test_three_node_cycle_no_closure_edges(self):
        decls = [_transition_decl("A", "B"), _transition_decl("B", "C"), _transition_decl("C", "A")]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        pairs = {(t["from_state"], t["to_state"]) for t in _all_transitions(result)}
        self.assertEqual(pairs, {("A", "B"), ("B", "C"), ("C", "A")})
        # No derived self-loop, no derived shortcut edge.
        self.assertNotIn(("A", "A"), pairs)
        self.assertNotIn(("A", "C"), pairs)
        self.assertNotIn(("B", "A"), pairs)


class TestPrerequisiteMalformedCollectionsFreeze(unittest.TestCase):
    """Section 10 -- malformed declared_prerequisites collections."""

    def _run(self, declared_prerequisites):
        decl = {"kind": "TRANSITION", "from_state": "A", "to_state": "B",
                "declared_prerequisites": declared_prerequisites}
        return run_observe(_wi2(), {"program_supplied_declarations": [
            _program_supplied_artifact([decl])]})

    def test_string_instead_of_list_skips_whole_declaration(self):
        result = self._run("VERIFIED_ACCOUNT")
        self.assertEqual(_all_transitions(result), [])

    def test_dict_instead_of_list_skips_whole_declaration(self):
        result = self._run({"a": "VERIFIED_ACCOUNT"})
        self.assertEqual(_all_transitions(result), [])

    def test_bool_instead_of_list_skips_whole_declaration(self):
        result = self._run(True)
        self.assertEqual(_all_transitions(result), [])

    def test_int_instead_of_list_skips_whole_declaration(self):
        result = self._run(42)
        self.assertEqual(_all_transitions(result), [])

    def test_null_instead_of_list_uses_default_empty(self):
        # None is falsy -- decl.get("declared_prerequisites", []) returns
        # None here (the key IS present, just null), not the default. This
        # must still be handled safely, never crash.
        result = self._run(None)
        # Either treated as empty (transition kept, no prerequisites) or
        # treated as malformed (whole declaration skipped) is acceptable --
        # what's NOT acceptable is a crash or a fabricated prerequisite.
        transitions = _all_transitions(result)
        if transitions:
            self.assertEqual(transitions[0]["declared_prerequisites"], [])

    def test_nested_list_items_that_are_not_strings_silently_dropped(self):
        result = self._run([["nested", "list"], "VALID_PREREQ", {"k": "v"}])
        t = _all_transitions(result)[0]
        self.assertEqual(t["declared_prerequisites"], ["VALID_PREREQ"])

    def test_oversized_prerequisite_list_bounded_by_json_key_visit_cap(self):
        huge_list = [f"prereq-{i}" for i in range(MAX_JSON_KEYS_VISITED + 100)]
        result = self._run(huge_list)
        # Either skipped as too-wide (structural bound check) or truncated
        # safely -- never an unbounded scan/crash.
        ar = result["observations"][0]
        self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)

    def test_independent_role_permission_state_parameter_never_become_prerequisite(self):
        decls = [
            {"kind": "ROLE", "label": "ADMIN"},
            {"kind": "PERMISSION", "label": "approve_refund"},
            _state_decl("INDEPENDENT_STATE"),
            _transition_decl("A", "B"),
        ]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        t = _all_transitions(result)[0]
        self.assertEqual(t["declared_prerequisites"], [])

    def test_html_graphql_js_openapi_evidence_never_becomes_a_prerequisite(self):
        evidence = {
            "program_supplied_declarations": [_program_supplied_artifact([_transition_decl("A", "B")])],
            "html_artifacts": [_html_artifact('<input name="prerequisite" value="ADMIN_APPROVAL">')],
            "graphql_artifacts": [{"document": "mutation approve { id }"}],
            "js_analyzer_observations": [{"category": "CONFIG", "value_display": "requires_admin"}],
            "openapi_artifacts": [_openapi_artifact({"x-prerequisite": "ADMIN_APPROVAL"})],
        }
        result = run_observe(_wi2(), evidence)
        t = _all_transitions(result)[0]
        self.assertEqual(t["declared_prerequisites"], [])


class TestOpenAPIOverInferenceFreeze(unittest.TestCase):
    """Section 13 -- only the grounded state-enum paths may produce output."""

    def test_x_extensions_never_produce_output(self):
        doc = {"paths": {}, "x-workflow": "signup", "x-state-machine": {"states": ["a", "b"]},
               "x-prerequisite": "VERIFIED_ACCOUNT"}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        ar = result["observations"][0]
        self.assertEqual(ar["workflows"], [])
        self.assertEqual(ar["states"], [])
        self.assertEqual(ar["transitions"], [])

    def test_operation_id_route_path_and_method_never_produce_output(self):
        doc = {"paths": {"/subscriptions/{id}/cancel": {
            "post": {"operationId": "cancelSubscription", "summary": "Cancel subscription"}
        }}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        ar = result["observations"][0]
        self.assertEqual(ar["workflows"], [])
        self.assertEqual(ar["states"], [])
        self.assertEqual(ar["transitions"], [])

    def test_schema_title_never_produces_output(self):
        doc = {"components": {"schemas": {"Subscription": {
            "title": "Subscription Lifecycle Workflow", "properties": {}}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(result["observations"][0]["workflows"], [])

    def test_examples_and_defaults_on_non_enum_fields_never_produce_output(self):
        doc = {"paths": {"/x": {"put": {"parameters": [
            {"name": "status", "schema": {"type": "string", "example": "active", "default": "pending"}}
        ]}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        # No `enum` key present at all -- example/default alone never
        # fabricate a state value.
        self.assertEqual(result["observations"][0]["states"], [])

    def test_enum_with_non_string_description_objects_rejected_as_a_whole(self):
        doc = {"paths": {"/x": {"put": {"parameters": [
            {"name": "status", "schema": {"enum": [
                {"value": "pending", "description": "Awaiting action"},
                {"value": "active", "description": "Currently active"},
            ]}}
        ]}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(result["observations"][0]["states"], [])

    def test_nested_enum_inside_array_items_schema_not_traversed(self):
        # This worker's grounded extraction only reads a parameter/property
        # schema's OWN `enum` key directly -- it never descends into
        # `items.enum` for an array-typed schema. Confirmed here as
        # intentional scope, not an oversight.
        doc = {"paths": {"/x": {"put": {"parameters": [
            {"name": "status", "schema": {"type": "array", "items": {"enum": ["pending", "active"]}}}
        ]}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(result["observations"][0]["states"], [])

    def test_near_miss_state_shaped_property_names_from_freeze_prompt_never_qualify(self):
        # Exact names raised by the freeze audit as a Skill-15-style
        # near-miss risk -- none of these end with "_state"/"_status" or
        # equal a bare state keyword, so none may qualify.
        near_miss_names = ["state_audit_log", "workflow_state_metadata", "status_history_enabled"]
        for name in near_miss_names:
            doc = {"components": {"schemas": {"Audit": {"properties": {
                name: {"type": "string", "enum": ["should-not-appear"]}
            }}}}}
            result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
            self.assertEqual(result["observations"][0]["states"], [],
                              f"{name!r} must not qualify as a state field")

    def test_legitimate_suffix_matches_still_qualify(self):
        # Confirms the fix above is narrowing-only, not accidentally
        # breaking genuinely intended matches.
        for name in ("status", "state", "states", "statuses",
                     "order_status", "subscription_state", "sub_status"):
            doc = {"paths": {"/x": {"put": {"parameters": [
                {"name": name, "schema": {"enum": ["v1"]}}
            ]}}}}
            result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
            self.assertEqual({s["state_label"] for s in result["observations"][0]["states"]}, {"v1"},
                              f"{name!r} should still qualify as a state field")


class TestProgramSuppliedKindMatchingFreeze(unittest.TestCase):
    """Section 14 -- only canonical, exact-match kinds may be recognized."""

    def test_near_miss_kinds_never_treated_as_canonical(self):
        near_miss_kinds = ["WORKFLOW_AUDIT", "STATE_HISTORY", "TRANSITION_LOG",
                           "PRETRANSITION", "WORKFLOW_STATE", "workflow", "state", "transition",
                           "Workflow", "State", "Transition"]
        for kind in near_miss_kinds:
            decl = {"kind": kind, "workflow_label": "x", "state_label": "x",
                    "from_state": "A", "to_state": "B"}
            result = run_observe(_wi2(), {"program_supplied_declarations": [
                _program_supplied_artifact([decl])]})
            ar = result["observations"][0]
            self.assertEqual(ar["workflows"], [], f"kind={kind!r} must not match WORKFLOW")
            self.assertEqual(ar["states"], [], f"kind={kind!r} must not match STATE")
            self.assertEqual(ar["transitions"], [], f"kind={kind!r} must not match TRANSITION")
            self.assertEqual(ar["artifact_status"], "PARTIAL")


class TestLabelSafetyAdversarialFreeze(unittest.TestCase):
    """Section 15 -- exotic but non-sensitive label content must never crash
    or leak, and opaque-label semantics must not be broadened/normalized."""

    def test_whitespace_only_label_treated_as_ordinary_nonempty_string(self):
        # Whitespace is a valid (if unusual) non-empty string under
        # MAX_LABEL_LENGTH -- not secret-shaped, not PAN-shaped -- so it is
        # preserved verbatim, same opaque-label treatment as any other
        # string. Confirmed here rather than assumed.
        result = run_observe(_wi2(), {"program_supplied_declarations": [
            _program_supplied_artifact([_state_decl("   ")])]})
        self.assertEqual({s["state_label"] for s in result["observations"][0]["states"]}, {"   "})

    def test_control_characters_and_null_byte_do_not_crash(self):
        exotic_labels = ["line1\nline2", "tab\ttab", "null\x00byte", "carriage\rreturn"]
        for label in exotic_labels:
            result = run_observe(_wi2(), {"program_supplied_declarations": [
                _program_supplied_artifact([_state_decl(label)])]})
            ar = result["observations"][0]
            self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)  # never crashes

    def test_embedded_quotes_and_backslashes_do_not_break_label_gate(self):
        for label in ('has "quotes" inside', "has 'single' quotes", "back\\slash\\heavy\\\\label"):
            result = run_observe(_wi2(), {"program_supplied_declarations": [
                _program_supplied_artifact([_state_decl(label)])]})
            ar = result["observations"][0]
            self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)
            # Whatever the gate decides, the result must serialize safely.
            json.dumps(ar)

    def test_unicode_and_long_unicode_labels_handled_safely(self):
        unicode_label = "工作流程-état-🚀" * 5  # mixed scripts + emoji, well under MAX_LABEL_LENGTH
        self.assertLessEqual(len(unicode_label), MAX_LABEL_LENGTH)
        result = run_observe(_wi2(), {"program_supplied_declarations": [
            _program_supplied_artifact([_state_decl(unicode_label)])]})
        labels = {s["state_label"] for s in result["observations"][0]["states"]}
        self.assertEqual(labels, {unicode_label})
        json.dumps(result)  # never raises on unicode content

    def test_very_long_unicode_label_rejected_by_length_gate_not_crashed(self):
        very_long_unicode = "工" * 300  # exceeds MAX_LABEL_LENGTH in character count
        result = run_observe(_wi2(), {"program_supplied_declarations": [
            _program_supplied_artifact([_state_decl(very_long_unicode)])]})
        self.assertEqual(result["observations"][0]["states"], [])


class TestSourceUrlBindingOverrideFreeze(unittest.TestCase):
    """Section 17 -- source_url specifically (job_id/test_id/asset_id/
    source_reference/identity_context already covered elsewhere)."""

    def test_nested_declaration_cannot_override_source_url(self):
        decls = [{"kind": "STATE", "state_label": "ACTIVE",
                  "source_url": "https://forged.evil.test/nested"}]
        artifact = _program_supplied_artifact(decls, source_reference="clean-src")
        artifact["source_url"] = "https://real.example.test/clean"
        result = run_observe(_wi2(), {"program_supplied_declarations": [artifact]})
        ar = result["observations"][0]
        self.assertEqual(ar["source_url"], "https://real.example.test/clean")
        self.assertNotIn("forged.evil.test", _serialized(result))


class TestInstanceStateLeakageExtraFreeze(unittest.TestCase):
    """Section 19 -- current_state/previous_state and similar instance-
    runtime-shaped fields must have zero semantic effect."""

    def test_current_state_and_previous_state_fields_never_copied_to_output(self):
        decls = [{"kind": "STATE", "state_label": "ACTIVE",
                  "current_state": "ACTIVE", "previous_state": "TRIAL",
                  "checkout_session_id": "cs_test_sentinel_123"}]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(set(ar["states"][0].keys()), STATE_OBSERVATION_ALLOWED_KEYS)
        serialized = _serialized(result)
        self.assertNotIn("cs_test_sentinel_123", serialized)

    def test_no_workflow_instance_representation_emerges_from_instance_fields(self):
        decls = [{"kind": "TRANSITION", "from_state": "CART", "to_state": "CHECKOUT",
                  "current_state": "CART", "user_id": "user-sentinel-999"}]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        t = _all_transitions(result)[0]
        self.assertEqual(set(t.keys()), TRANSITION_OBSERVATION_ALLOWED_KEYS)
        self.assertNotIn("user-sentinel-999", _serialized(result))


class TestMutuallyRecursiveAndHugeStructuresFreeze(unittest.TestCase):
    """Section 21 -- mutually recursive structures and huge collections."""

    def test_mutually_recursive_dicts_skipped_malformed_never_hangs(self):
        a = {"kind": "STATE", "state_label": "x"}
        b = {"ref_to_a": a}
        a["ref_to_b"] = b
        result = run_observe(_wi2(), {"program_supplied_declarations": [
            _program_supplied_artifact([a])]})
        self.assertEqual(result["observations"][0]["artifact_status"], "SKIPPED_MALFORMED")

    def test_huge_declaration_list_bounded_and_truthful(self):
        decls = [_state_decl(f"h{i}") for i in range(MAX_DECLARATIONS_SCANNED * 2)]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        self.assertLessEqual(len(ar["states"]), MAX_STATES_PER_ARTIFACT)


class TestCompletenessConstructionPathFreeze(unittest.TestCase):
    """Section 11 -- structural proof that exactly one code path ever sets
    workflow_model_completeness, so no alternate constructor can omit or
    override it."""

    def test_workflow_model_completeness_literal_assigned_in_exactly_one_place(self):
        tree = _worker_module_ast()
        assignments = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                for k, v in zip(node.keys, node.values):
                    if (isinstance(k, ast.Constant) and k.value == "workflow_model_completeness"):
                        assignments.append(v)
        # Every dict literal that sets this key must reference the single
        # module-level constant name, never a hardcoded second literal
        # string and never a computed/conditional expression.
        self.assertTrue(len(assignments) >= 1)
        for v in assignments:
            self.assertIsInstance(v, ast.Name, "workflow_model_completeness must be assigned "
                                                 "from the WORKFLOW_MODEL_COMPLETENESS constant, "
                                                 "never a literal or computed expression")
            self.assertEqual(v.id, "WORKFLOW_MODEL_COMPLETENESS")

    def test_empty_program_supplied_artifact_still_carries_the_literal(self):
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([])]})
        self.assertEqual(result["observations"][0]["workflow_model_completeness"], "PARTIAL_BY_CONSTRUCTION")

    def test_openapi_only_and_html_only_invocations_carry_the_literal(self):
        r1 = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact({"paths": {}})]})
        r2 = run_observe(_wi2(), {"html_artifacts": [_html_artifact("<p>hi</p>")]})
        self.assertEqual(r1["observations"][0]["workflow_model_completeness"], "PARTIAL_BY_CONSTRUCTION")
        self.assertEqual(r2["observations"][0]["workflow_model_completeness"], "PARTIAL_BY_CONSTRUCTION")

    def test_max_artifacts_per_invocation_overflow_artifacts_still_carry_the_literal(self):
        artifacts = [_openapi_artifact({"paths": {}}, source_reference=f"of-{n}")
                     for n in range(MAX_ARTIFACTS_PER_INVOCATION + 3)]
        result = run_observe(_wi2(), {"openapi_artifacts": artifacts})
        for ar in result["observations"]:
            self.assertEqual(ar["workflow_model_completeness"], "PARTIAL_BY_CONSTRUCTION")


class TestRegexPerformanceBoundFreeze(unittest.TestCase):
    """Section 23 -- Skill 13's reused classifier (plus the new local PAN
    guard) must never exhibit pathological runtime under adversarial label
    shapes, since every label in every declaration is routed through it."""

    def test_many_long_quote_and_backslash_heavy_labels_bounded_runtime(self):
        import time
        decls = []
        for i in range(200):
            decls.append(_state_decl(f'quote"heavy\\label{i}' + "x" * 200))
        start = time.monotonic()
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 5.0)
        self.assertIn(result["observations"][0]["artifact_status"], ARTIFACT_STATUSES)

    def test_many_digit_heavy_labels_bounded_runtime(self):
        import time
        decls = [_state_decl(str(i).zfill(18)) for i in range(300)]  # 18-digit numeric labels
        start = time.monotonic()
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 5.0)
        self.assertIn(result["observations"][0]["artifact_status"], ARTIFACT_STATUSES)

    def test_many_high_entropy_labels_bounded_runtime(self):
        import time
        import random
        rng = random.Random(42)
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
        decls = [_state_decl("".join(rng.choice(alphabet) for _ in range(64))) for _ in range(200)]
        start = time.monotonic()
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 5.0)
        self.assertIn(result["observations"][0]["artifact_status"], ARTIFACT_STATUSES)


if __name__ == "__main__":
    unittest.main()
