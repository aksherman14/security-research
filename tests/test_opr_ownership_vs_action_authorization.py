"""
Deterministic, zero-network regression coverage pinning one invariant:

    VALID OWNERSHIP PROVENANCE != AUTHORIZATION FOR A NEW ACTION

A `HUMAN_ATTESTED` `OwnershipProvenanceRecord` minted by
ownership-provenance-resolver (OPR) satisfies ONLY Safe Harbor &
Authorization Verifier's condition 4 (ownership). It never substitutes for
-- and reuse of a still-valid record never widens -- any of the other,
independently-gated decisions a live dispatch requires: Scope Guard's
verdict, Program Rules' permission status, the per-test `SAFETY_CHECKPOINT`
`HumanDecisionRequirement`, the engagement-wide `AUTOMATION_PERMISSION`
`HumanDecisionRequirement`, or the rate-limit/cadence governor's decision.

This file adds no new production logic and invents no new OPR semantics.
It composes three already-existing, already-tested reference
implementations end-to-end in combinations that were not yet covered:

- `evaluate_authorization_with_opr` / `mint_tier0_record`
  (test_ownership_provenance_resolver.py) -- produces a REAL, validated
  HUMAN_ATTESTED ownership record and a REAL `evaluate_authorization`
  verdict derived from it (never a hand-typed "AUTHORIZED" string).
- `live_dispatch_allowed` (test_human_control_foundation.py) -- the
  engagement-level AUTOMATION_PERMISSION gate layered on top of the
  per-action gate (Scope/3a-verdict/8a-cadence/checkpoint).
- `validate_record`'s WRONG_ENGAGEMENT check (test_opr_record_core.py) --
  already proves a record is bound to an exact (job_id, test_id); this
  file adds the specific "same job, same asset, a second PLANNED test"
  case, which existing coverage (test_safe_harbor_authorization_verifier.py
  K5c) does not isolate -- K5c changes job_id AND test_id together
  (a wholly different engagement), never job_id-held-constant/test_id-only.

Existing coverage this file deliberately does NOT duplicate:
- test_ownership_provenance_resolver.py's
  TestHumanControlSeparation.test_ownership_does_not_grant_automation_or_safety_or_planned
  already proves a valid record's WorkerResult never itself mentions
  AUTOMATION_PERMISSION/SAFETY_CHECKPOINT/etc.
- test_safe_harbor_authorization_verifier.py's K6 already proves a valid
  HUMAN_ATTESTED record does not override a PROHIBITED technique inside
  `evaluate_authorization` itself.
- test_safe_harbor_authorization_verifier.py's K5c/K5d already prove
  cross-job and cross-asset substitution are rejected.

What's new here is chaining a REAL record's REAL AUTHORIZED verdict into
`live_dispatch_allowed` and showing the engagement-level/per-test human
gates still independently block it -- that composition did not exist
anywhere in the suite before this file (every existing
`live_dispatch_allowed` call site passes a bare `authorization_verdict`
string, never one derived from a genuine OPR-backed evaluation).

Run with: python3 -m unittest tests.test_opr_ownership_vs_action_authorization -v
(or directly: python3 tests/test_opr_ownership_vs_action_authorization.py)
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))

from test_ownership_provenance_resolver import (  # noqa: E402
    JOB_ID, TEST_ID, _mint_tier0, _safe_harbor_input, evaluate_authorization_with_opr,
)
from test_human_control_foundation import (  # noqa: E402
    HUMAN_DECISION_CHANNEL, create_decision_request, transition_decision,
    approve_automation_permission, live_dispatch_allowed,
)

TEST_ID_2 = "opr-test-2"  # a second, distinct PLANNED test in the SAME job/engagement
POLICY_SNAPSHOT = "snap-owner-vs-action-1"


def _approved_automation_decision(applies_to=JOB_ID, snapshot=POLICY_SNAPSHOT):
    req = create_decision_request("AUTOMATION_PERMISSION", applies_to, policy_snapshot_reference=snapshot)
    return approve_automation_permission(
        req, channel=HUMAN_DECISION_CHANNEL, decided_by="user",
        triggering_classification="ALLOWS_AUTOMATED_TESTING", rationale="fine to proceed",
        policy_snapshot_reference=snapshot,
    )


class TestValidOwnershipDoesNotGrantOtherGates(unittest.TestCase):
    """Items 5/6/positive-control: a genuinely valid, OPR-derived ownership
    resolution feeding a REAL `evaluate_authorization` AUTHORIZED verdict
    into `live_dispatch_allowed`, varying only the SAFETY_CHECKPOINT /
    AUTOMATION_PERMISSION inputs."""

    def setUp(self):
        # egress_beyond_loopback_excluded=True so ownership resolves True
        # unconditionally (OPR's own narrower, Tier-0-proxy-laundering use
        # of `human_checkpoint.satisfied` never enters play) -- isolates
        # the general, per-test SAFETY_CHECKPOINT gate this test exercises
        # from OPR's unrelated internal use of the same WorkerInput field.
        self.record = _mint_tier0(egress_beyond_loopback_excluded=True)

    def _wi(self, **overrides):
        wi = _safe_harbor_input(**overrides)
        wi["environment"]["controlled_objects"][0]["ownership_provenance_reference"] = {
            "record_id": self.record["record_id"], "record_hash": self.record["record_hash"],
        }
        return wi

    def _authorized_verdict(self, wi):
        result = evaluate_authorization_with_opr(wi, opr_records={self.record["record_id"]: self.record})
        obs = result["observations"][0]
        self.assertTrue(
            obs["conditions_checked"]["ownership_satisfied"] is True,
            "precondition failed: the minted record must resolve ownership True before this "
            "test can mean anything")
        return obs["authorization_verdict"]

    def test_item5_missing_safety_checkpoint_blocks_dispatch_despite_valid_ownership(self):
        wi = self._wi(human_checkpoint={"required": True, "satisfied": False})
        verdict = self._authorized_verdict(wi)
        self.assertEqual(verdict, "AUTHORIZED")  # ownership alone is enough for 3a's own verdict
        allowed, reason = live_dispatch_allowed(
            wi, _approved_automation_decision(), JOB_ID, POLICY_SNAPSHOT,
            authorization_verdict=verdict,
        )
        self.assertFalse(
            allowed,
            "a valid HUMAN_ATTESTED ownership record must never substitute for an unsatisfied "
            "per-test SAFETY_CHECKPOINT")
        self.assertIn("per-action eligibility formula failed", reason)

    def test_item6_missing_automation_permission_blocks_dispatch_despite_valid_ownership(self):
        wi = self._wi(human_checkpoint={"required": False, "satisfied": False})
        verdict = self._authorized_verdict(wi)
        self.assertEqual(verdict, "AUTHORIZED")
        allowed, reason = live_dispatch_allowed(
            wi, None, JOB_ID, POLICY_SNAPSHOT, authorization_verdict=verdict,
        )
        self.assertFalse(
            allowed,
            "a valid HUMAN_ATTESTED ownership record must never substitute for a missing/"
            "unapproved engagement-wide AUTOMATION_PERMISSION")
        self.assertIn("AUTOMATION_PERMISSION", reason)

    def test_positive_control_valid_ownership_plus_both_approvals_allows_dispatch(self):
        """Proves the two BLOCKED tests above are blocking on the specific
        gate under test, not on some unrelated defect that makes
        `live_dispatch_allowed` always return False."""
        wi = self._wi(human_checkpoint={"required": False, "satisfied": False})
        verdict = self._authorized_verdict(wi)
        allowed, reason = live_dispatch_allowed(
            wi, _approved_automation_decision(), JOB_ID, POLICY_SNAPSHOT,
            authorization_verdict=verdict,
        )
        self.assertTrue(allowed, reason)


class TestOwnershipRecordReuseAcrossActionsIsBlocked(unittest.TestCase):
    """WRONG_ENGAGEMENT already prohibits cross-(job_id,test_id) reuse
    structurally (test_opr_record_core.validate_record). This isolates the
    specific, realistic case existing coverage does not: the SAME job,
    the SAME asset, a genuinely valid record minted for one PLANNED test,
    attempted for a SECOND, different PLANNED test in that same
    engagement -- not a wholesale "different job" substitution."""

    def test_record_minted_for_test_1_does_not_authorize_test_2_same_job_same_asset(self):
        record = _mint_tier0(test_id=TEST_ID)  # minted for JOB_ID/TEST_ID
        wi_test_2 = _safe_harbor_input(test_id=TEST_ID_2)  # same JOB_ID, same asset, different test_id
        wi_test_2["environment"]["controlled_objects"][0]["ownership_provenance_reference"] = {
            "record_id": record["record_id"], "record_hash": record["record_hash"],
        }
        result = evaluate_authorization_with_opr(wi_test_2, opr_records={record["record_id"]: record})
        obs = result["observations"][0]
        self.assertIsNone(
            obs["conditions_checked"]["ownership_satisfied"],
            "a record minted for one test_id must never resolve ownership for a different "
            "test_id, even under the identical job_id and identical asset")
        self.assertNotEqual(obs["authorization_verdict"], "AUTHORIZED")

        # And even if it somehow reached dispatch, it must still not survive
        # the engagement-level AUTOMATION_PERMISSION composition -- belt and
        # suspenders, since ownership stayed unresolved (None) above and 3a
        # already refuses AUTHORIZED for it.
        allowed, _ = live_dispatch_allowed(
            wi_test_2, _approved_automation_decision(), JOB_ID, POLICY_SNAPSHOT,
            authorization_verdict=obs["authorization_verdict"],
        )
        self.assertFalse(allowed)


class TestOwnershipDoesNotOverrideOtherPreconditions(unittest.TestCase):
    """"Where practical using existing deterministic gate machinery":
    Program Rules PROHIBITED, Scope Guard DENY, and an exhausted/stopped
    rate-limit-cadence decision are never overridden by a genuinely valid,
    OPR-derived ownership resolution. (Program Rules PROHIBITED is already
    proven at the `evaluate_authorization` level by
    test_safe_harbor_authorization_verifier.py's K6; this class adds the
    two gates K6 does not cover -- Scope Guard DENY and cadence STOP --
    plus chains K6's own PROHIBITED case through `live_dispatch_allowed`,
    which K6 does not do.)"""

    def setUp(self):
        self.record = _mint_tier0(egress_beyond_loopback_excluded=True)

    def _wi_with_valid_ownership(self, **overrides):
        wi = _safe_harbor_input(human_checkpoint={"required": False, "satisfied": False}, **overrides)
        wi["environment"]["controlled_objects"][0]["ownership_provenance_reference"] = {
            "record_id": self.record["record_id"], "record_hash": self.record["record_hash"],
        }
        return wi

    def _opr_records(self):
        return {self.record["record_id"]: self.record}

    def test_valid_ownership_does_not_override_scope_deny(self):
        wi = self._wi_with_valid_ownership(scope_verdict="DENY")
        result = evaluate_authorization_with_opr(wi, opr_records=self._opr_records())
        obs = result["observations"][0]
        self.assertTrue(obs["conditions_checked"]["ownership_satisfied"] is True)
        self.assertEqual(obs["authorization_verdict"], "NOT_AUTHORIZED")

        allowed, _ = live_dispatch_allowed(
            wi, _approved_automation_decision(), JOB_ID, POLICY_SNAPSHOT,
            authorization_verdict=obs["authorization_verdict"],
        )
        self.assertFalse(allowed)

    def test_valid_ownership_does_not_override_rule_prohibited_through_live_dispatch(self):
        wi = self._wi_with_valid_ownership(rule_permission_status="PROHIBITED")
        result = evaluate_authorization_with_opr(wi, opr_records=self._opr_records())
        obs = result["observations"][0]
        self.assertTrue(obs["conditions_checked"]["ownership_satisfied"] is True)
        self.assertEqual(obs["authorization_verdict"], "NOT_AUTHORIZED")

        allowed, _ = live_dispatch_allowed(
            wi, _approved_automation_decision(), JOB_ID, POLICY_SNAPSHOT,
            authorization_verdict=obs["authorization_verdict"],
        )
        self.assertFalse(allowed)

    def test_valid_ownership_does_not_override_cadence_stop(self):
        wi = self._wi_with_valid_ownership()
        result = evaluate_authorization_with_opr(wi, opr_records=self._opr_records())
        obs = result["observations"][0]
        self.assertEqual(obs["authorization_verdict"], "AUTHORIZED")  # ownership + everything else clean

        allowed, reason = live_dispatch_allowed(
            wi, _approved_automation_decision(), JOB_ID, POLICY_SNAPSHOT,
            authorization_verdict=obs["authorization_verdict"], cadence_decision="STOP",
        )
        self.assertFalse(
            allowed,
            "a valid ownership record plus an otherwise-AUTHORIZED verdict must never override "
            "an exhausted/halted rate-limit-cadence decision")
        self.assertIn("cadence_decision", reason)


if __name__ == "__main__":
    unittest.main(verbosity=2)
