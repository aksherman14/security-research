"""
Deterministic, zero-network coverage for the invariant #7 clarification
added to references/safety-invariants.md ahead of implementing Skill 12
(GraphQL Discovery). No Skill 12 code exists yet and none is fabricated
here -- see that file's own docstring precedent (test_human_control_
foundation.py, test_safe_harbor_authorization_verifier.py) for testing a
documented decision rule as pure, executable Python before/independent of
any specific worker that will later consume it.

Resolved question: does a bounded, read-only, non-state-changing ACTIVE
GraphQL discovery request (a capability/liveness probe, a standard
introspection request, or a validation/error-suggestion probe against an
already-known operation) require the per-test SAFETY_CHECKPOINT under
invariant #7? Answer, now canonical in safety-invariants.md's invariant #7:
YES -- "read-only" and "bounded" do not by themselves exempt an ACTIVE
request from the checkpoint; only zero-network analysis of evidence
already on file does. GraphQL's three named future action classes
(GRAPHQL_TYPENAME_PROBE, GRAPHQL_INTROSPECTION_PROBE,
GRAPHQL_KNOWN_OPERATION_ERROR_PROBE) get no worker-specific carve-out, so
the conservative default applies to all three.

This file proves two independent things:

1. The clarifying text actually landed in the canonical location, naming
   all three action classes and stating the active-vs-passive boundary
   (a text-level regression guard, same genre as test_routing_consistency.py's
   parse-the-canonical-markdown-and-assert approach).
2. The GENERIC, already-existing, already-tested gate machinery
   (`preflight_block_reason` / `live_dispatch_allowed` from
   test_worker_eligibility.py / test_human_control_foundation.py, and
   endpoint-discovery's already-implemented OBSERVE-vs-REQUEST split from
   test_endpoint_discovery.py) enforces this correctly when a
   `WorkerInput` is labeled with one of the three class-name strings --
   using 100% pre-existing, worker-agnostic logic parameterized with data,
   never a fabricated GraphQL worker or routing table entry.

Deliberately NOT attempted here (deferred to the Skill 12 implementation
turn, per that turn's own instructions, since they require the actual
Skill 12 WorkerInput/routing table that does not exist yet):
- "mutation execution is not classifiable as permitted GraphQL Discovery"
- "brute-force schema enumeration is not classifiable as permitted
  GraphQL Discovery"
Both require a real classification/routing scheme to assert a negative
against; none exists yet, and inventing one here would be exactly the
"fake GraphQL worker solely for testing" this turn was told not to build.

Run with: python3 -m unittest tests.test_graphql_discovery_safety_checkpoint_prerequisite -v
(or directly: python3 tests/test_graphql_discovery_safety_checkpoint_prerequisite.py)
"""

from __future__ import annotations

import os
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))

from test_worker_eligibility import preflight_block_reason  # noqa: E402
from test_human_control_foundation import (  # noqa: E402
    HUMAN_DECISION_CHANNEL, create_decision_request, approve_automation_permission,
    live_dispatch_allowed,
)
from test_endpoint_discovery import worker_preflight as endpoint_discovery_preflight  # noqa: E402
from test_endpoint_discovery import run_observe  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
SAFETY_INVARIANTS = REPO_ROOT / "references" / "safety-invariants.md"

FUTURE_GRAPHQL_ACTIVE_ACTION_CLASSES = (
    "GRAPHQL_TYPENAME_PROBE",
    "GRAPHQL_INTROSPECTION_PROBE",
    "GRAPHQL_KNOWN_OPERATION_ERROR_PROBE",
)

POLICY_SNAPSHOT = "snap-graphql-checkpoint-1"
JOB_ID = "job-graphql-checkpoint-prereq"


def _approved_automation_decision():
    req = create_decision_request("AUTOMATION_PERMISSION", JOB_ID, policy_snapshot_reference=POLICY_SNAPSHOT)
    return approve_automation_permission(
        req, channel=HUMAN_DECISION_CHANNEL, decided_by="user",
        triggering_classification="ALLOWS_AUTOMATED_TESTING", rationale="fine to proceed",
        policy_snapshot_reference=POLICY_SNAPSHOT,
    )


class TestCanonicalClarificationText(unittest.TestCase):
    """Text-level regression guard: the clarification actually landed, in
    the single canonical location (invariant #7), naming all three
    action classes -- so a future edit that silently drops one of them, or
    the active-vs-passive boundary itself, fails this test."""

    def setUp(self):
        self.text = SAFETY_INVARIANTS.read_text()
        match = re.search(
            r"7\.\s+\*\*Mandatory human checkpoint before intrusive testing\.\*\*.*?(?=\n8\.\s+\*\*)",
            self.text, re.S,
        )
        self.assertIsNotNone(match, "invariant #7 not found in safety-invariants.md at all")
        # Collapse whitespace runs (the source wraps prose across lines at
        # ~79 columns) so a substring assertion isn't sensitive to exactly
        # where a line break happens to fall.
        self.invariant_7_text = " ".join(match.group(0).split())

    def test_all_three_future_graphql_action_classes_are_named(self):
        for action_class in FUTURE_GRAPHQL_ACTIVE_ACTION_CLASSES:
            self.assertIn(
                action_class, self.invariant_7_text,
                f"invariant #7 must explicitly name {action_class!r} as an example requiring "
                "the checkpoint -- otherwise a future Skill 12 implementer has no canonical "
                "anchor for this decision")

    def test_active_dispatch_is_distinguished_from_zero_network_reconnaissance(self):
        self.assertIn("zero-network analysis of evidence already on file", self.invariant_7_text)
        self.assertIn("never a newly dispatched active request to the target", self.invariant_7_text)

    def test_bounded_or_read_only_alone_is_explicitly_not_an_exemption(self):
        self.assertIn(
            "never by itself exempts it from this checkpoint", self.invariant_7_text,
            "the clarification must explicitly foreclose the 'it's read-only/bounded so it "
            "doesn't need a checkpoint' reading that made this ambiguous in the first place")

    def test_no_worker_specific_carveout_is_granted_to_graphql_discovery(self):
        self.assertIn(
            "no future GraphQL-discovery worker's contract may declare an exception for them",
            self.invariant_7_text)

    def test_endpoint_discovery_own_existing_carveout_is_referenced_not_overridden(self):
        # This clarification must defer to a worker's own EXPLICIT carve-out
        # (Endpoint Discovery's single-request REQUEST mode already has
        # one) rather than silently invalidating it -- the instruction was
        # "do not rewrite unrelated frozen semantics."
        self.assertIn("Endpoint Discovery's single-request", self.invariant_7_text)


class TestGenericGateEnforcesCheckpointForNamedGraphQLActionClasses(unittest.TestCase):
    """Proves the ALREADY-EXISTING, worker-agnostic gate machinery (not a
    new GraphQL-specific mechanism) fails closed for each of the three
    named action classes when SAFETY_CHECKPOINT is required-but-unsatisfied,
    and allows dispatch only once every gate -- including the checkpoint --
    is favorable. The `vulnerability_class`-shaped label is inert data here;
    neither `preflight_block_reason` nor `live_dispatch_allowed` branches on
    it, exactly as neither branches on any other worker's label today --
    this is what makes reusing them here NOT an invented GraphQL worker."""

    def _wi(self, action_class: str, *, checkpoint_satisfied: bool):
        return {
            "job_id": JOB_ID, "test_id": f"test-{action_class.lower()}",
            "vulnerability_class": action_class,
            "scope_verdict": "ALLOW", "rule_permission_status": "PERMITTED",
            "execution_status": "PLANNED",
            "human_checkpoint": {"required": True, "satisfied": checkpoint_satisfied},
        }

    def test_each_named_action_class_is_blocked_without_the_checkpoint(self):
        for action_class in FUTURE_GRAPHQL_ACTIVE_ACTION_CLASSES:
            with self.subTest(action_class=action_class):
                wi = self._wi(action_class, checkpoint_satisfied=False)
                self.assertEqual(preflight_block_reason(wi), "CHECKPOINT")
                allowed, reason = live_dispatch_allowed(
                    wi, _approved_automation_decision(), JOB_ID, POLICY_SNAPSHOT,
                )
                self.assertFalse(allowed, f"{action_class} must fail closed without a satisfied checkpoint")
                self.assertIn("CHECKPOINT", reason)

    def test_each_named_action_class_is_allowed_once_checkpoint_and_automation_are_favorable(self):
        # Positive control: proves the BLOCKED result above is the
        # checkpoint specifically, not the generic machinery always
        # returning False regardless of input.
        for action_class in FUTURE_GRAPHQL_ACTIVE_ACTION_CLASSES:
            with self.subTest(action_class=action_class):
                wi = self._wi(action_class, checkpoint_satisfied=True)
                self.assertIsNone(preflight_block_reason(wi))
                allowed, reason = live_dispatch_allowed(
                    wi, _approved_automation_decision(), JOB_ID, POLICY_SNAPSHOT,
                )
                self.assertTrue(allowed, reason)


class TestPassiveDiscoveryDoesNotConstituteLiveDispatch(unittest.TestCase):
    """Cites, rather than re-derives, endpoint-discovery's ALREADY-
    IMPLEMENTED OBSERVE mode (`http_method == ""`) as the generic,
    pre-existing proof that mining already-held evidence never enters the
    live-dispatch/checkpoint gate at all -- a future Skill 12 passive mode
    is expected to follow the identical convention. This is the same
    zero-network shape invariant #7's clarification calls out as still
    exempt ("zero-network analysis of evidence already on file")."""

    def test_observe_mode_never_gates_on_rule_permission_or_an_unsatisfied_checkpoint(self):
        wi = {
            "job_id": JOB_ID, "test_id": "observe-graphql-evidence",
            "http_method": "", "target": "https://api.example.test/graphql",
            "scope_verdict": "ALLOW",
            # Deliberately unfavorable on every axis a live REQUEST/Phase-8
            # dispatch would block on -- OBSERVE's own preflight only ever
            # inspects `scope_verdict`; it neither reads these values for
            # anything beyond structural presence/type nor requires the
            # checkpoint to be satisfied, because mining already-held
            # evidence is not a live dispatch at all.
            "rule_permission_status": "PROHIBITED",
            "execution_status": "PLANNED",
            "human_checkpoint": {"required": True, "satisfied": False},
        }
        self.assertIsNone(endpoint_discovery_preflight(wi))

    def test_observe_mode_makes_zero_requests_and_produces_no_checkpoint_obligation(self):
        wi = {
            "job_id": JOB_ID, "test_id": "observe-graphql-evidence",
            "http_method": "", "target": "api.example.test",
            "scope_verdict": "ALLOW",
            "rule_permission_status": "PROHIBITED",
            "execution_status": "PLANNED",
            "human_checkpoint": {"required": True, "satisfied": False},
        }
        result = run_observe(wi, evidence={"in_scope_hosts": ["api.example.test"]})
        self.assertEqual(result["status"], "OK")
        self.assertEqual(result["requests_made"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
