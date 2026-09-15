"""
Mocked unit/adversarial tests for the ownership-provenance-resolver worker
(Skill #12, "OPR"), Slice 1, built against
.claude/skills/ownership-provenance-resolver/SKILL.md,
references/contracts.md (unchanged), references/human-control-policy.md,
and references/safety-invariants.md.

Like test_environment_builder.py and test_safe_harbor_authorization_verifier.py,
this is a pure, executable encoding of the worker's documented decision
logic -- not an LLM invocation. Zero network access anywhere in this module.

OPR Slice 1 closes a specific, previously-discovered gap: test-environment-
builder's v1 adapter registry (Shopify-only) has no way to independently
establish ownership of a researcher's own self-hosted local server or
personal tunnel (ngrok or similar), so Safe Harbor & Authorization
Verifier's ownership condition (#4) could only ever resolve AMBIGUOUS for
those assets -- see jobs/job-20260914T140000Z-livehttpstransport-testA-
rerun/summary.md for the engagement that surfaced this. OPR adds a narrow,
explicit HUMAN_ATTESTED provenance path for exactly two asset tiers
(Tier 0 loopback, Tier 3 declared tunnel-endpoint-to-origin binding),
never a bare self-report.

This file imports (never duplicates) test-environment-builder's PLAN-mode
reference implementation and safe-harbor-authorization-verifier's
evaluate_authorization, exactly the same cross-module reuse convention
test_environment_builder.py and test_safe_harbor_authorization_verifier.py
already use for test_worker_eligibility.py and test_api_authorization_testing_worker.py.

Run with: python3 -m unittest tests.test_ownership_provenance_resolver -v
(or directly: python3 tests/test_ownership_provenance_resolver.py)
"""

from __future__ import annotations

import json
import os
import sys
import unittest
from datetime import timedelta

sys.path.insert(0, os.path.dirname(__file__))

from test_environment_builder import (  # noqa: E402
    AdapterRegistry, DEFAULT_ADAPTER_REGISTRY, ShopifyAdapter, plan_next_action,
)
from test_safe_harbor_authorization_verifier import (  # noqa: E402
    evaluate_authorization,
)
from test_worker_eligibility import validate_worker_result  # noqa: E402
from test_human_control_foundation import HUMAN_DECISION_CHANNEL  # noqa: E402
from test_opr_record_core import (  # noqa: E402
    ASSET_TIERS,
    PROVENANCE_METHODS,
    _utcnow,
    _parse_iso,
    canonical_hash,
    _new_record_id,
    classify_asset_locality,
    validate_record,
    generate_nonce_challenge,
    fingerprint_nonce,
    attempt_nonce_corroboration,
)

CANONICAL_WORKER_RESULT_KEYS = {
    "test_id", "status", "block_reason", "requests_made", "observations",
    "evidence", "candidate_finding", "errors", "warnings", "follow_up_required",
}

# Locality classification, canonical hashing, and validate_record now live in
# test_opr_record_core.py (imported above) -- shared, dependency-minimal
# primitives both this file's mint functions AND
# test_safe_harbor_authorization_verifier.py's condition-4 boundary check
# call, so there is exactly one fail-closed validation rule set, never two
# that could drift apart. See that module's docstring for why the split
# exists (breaking an import cycle between this file and safe-harbor's).


def _require_nonempty_str(value, field_name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} is required and must be a non-empty string")


def _require_human_decision_channel(channel):
    """Mint authority gate (adversarial finding #3): reuses the EXACT same
    channel-based enforcement human-control-policy.md and contracts.md
    already require for every other human-controlled decision in this
    project (`transition_decision` in test_human_control_foundation.py) --
    never a second, invented identity system. `HUMAN_DECISION_CHANNEL`
    names the one designated human-decision-input path (Master
    Orchestrator, recording the user's own literal textual response); no
    worker/agent/automated context can ever legitimately produce it, for
    exactly the same reason no worker/subagent can transition a
    HumanDecisionRequirement to APPROVED. A caller that omits `channel`
    entirely, or supplies anything else (including a plausible-looking
    string like "worker" or "automation"), is refused -- this is the entire
    enforcement mechanism, mirroring `transition_decision`."""
    if channel != HUMAN_DECISION_CHANNEL:
        raise PermissionError(
            f"OPR minting requires the designated human-decision-input channel "
            f"(channel={HUMAN_DECISION_CHANNEL!r}); got channel={channel!r} -- a worker/agent "
            "context can never mint or upgrade provenance (human-control-policy.md)")


def _require_adapter_not_applicable(host, *, registry):
    """Adapter-precedence defense-in-depth (adversarial finding #6): OPR
    independently re-derives, from the same adapter registry, whether a
    registered mechanical adapter recognizes this host -- it never trusts a
    caller's (TEB's, or a stale/incorrect delegation's) own claim that no
    adapter applies. Checked at BOTH mint time (here) and validate time
    (`validate_record` below), so a record already minted before an adapter
    was registered is still independently re-checked on every future use,
    not just once at mint time."""
    if registry is None:
        return
    applicable = registry.find_applicable(host)
    if applicable:
        raise ValueError(
            f"a registered mechanical adapter ({applicable!r}) independently applies to host "
            f"{host!r} -- refusing to mint a HUMAN_ATTESTED record even if TEB delegated this "
            "for attestation; mechanical verification always takes precedence")


def mint_tier0_record(*, channel, job_id, test_id, host, port, scheme="http", path_prefix="/",
                       purpose, control_basis, human_attester, egress_beyond_loopback_excluded,
                       exclusions=None, ttl_seconds=3600, now=None,
                       registry=DEFAULT_ADAPTER_REGISTRY) -> dict:
    """Mint a HUMAN_ATTESTED Tier 0 (loopback) record. Requires explicit
    human attestation (purpose, control basis, named attester) plus exact
    engagement/asset binding -- a bare researcher_controlled=true boolean
    is never sufficient; this function's own required parameters are what
    stand in its place, and none of them may be blank.

    `channel` (adversarial finding #3, mint authority): required, no
    default, checked FIRST -- see `_require_human_decision_channel`. Only a
    call made through the designated human-decision-input path (Master
    Orchestrator, at the literal moment it records the user's own explicit
    response) may ever supply `channel=HUMAN_DECISION_CHANNEL`; a
    worker/agent context has no legitimate way to produce it and is refused
    with `PermissionError`, exactly like any other human-controlled
    decision in this project.

    `egress_beyond_loopback_excluded` (adversarial finding #5, proxy-
    laundering): required, no default -- an explicit human declaration of
    whether this loopback service is known NOT to forward/proxy traffic
    beyond loopback. IP locality alone never proves final-destination
    ownership: a loopback listener can itself be a proxy fronting a
    non-owned external destination. When this is `False` (or the human is
    unsure), the minted record still represents genuine loopback ownership
    of the literal listener, but callers (`evaluate_authorization_with_opr`
    below) additionally require a satisfied SAFETY_CHECKPOINT
    (`worker_input.human_checkpoint.satisfied`) before treating ownership as
    resolved -- ownership alone is insufficient in that case.

    Tier 0 needs no external corroboration challenge -- but only when the
    tested action genuinely remains local: `host` itself must independently
    classify as loopback. A caller cannot mint a Tier 0 record for a
    non-loopback host and later use it to cover a different, unrelated
    external destination (see "reject proxy laundering" tests) -- this is
    enforced twice: once here at mint time, and again at validate_record's
    exact-asset-match check for every future use of the record.

    `registry` (adversarial finding #6, adapter precedence defense-in-
    depth): defaults to the production `DEFAULT_ADAPTER_REGISTRY` -- always
    independently re-checked here, not opt-in, since this is a mandatory
    precedence guarantee, not an optional enhancement.
    """
    _require_human_decision_channel(channel)
    if classify_asset_locality(host) != "TIER_0_LOOPBACK":
        raise ValueError(
            "host does not classify as a genuine loopback asset -- Tier 0 requires the "
            "tested action to genuinely remain local; refusing to mint")
    _require_adapter_not_applicable(host, registry=registry)
    for value, name in ((job_id, "job_id"), (test_id, "test_id"), (purpose, "purpose"),
                        (control_basis, "control_basis"), (human_attester, "human_attester")):
        _require_nonempty_str(value, name)
    if not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError("port must be an integer in 1..65535")
    if not isinstance(egress_beyond_loopback_excluded, bool):
        raise ValueError(
            "egress_beyond_loopback_excluded must be an explicit boolean declaration -- IP "
            "locality alone never proves the absence of onward forwarding/proxying")

    now = now or _utcnow()
    record = {
        "engagement": {"job_id": job_id, "test_id": test_id},
        "asset": {"scheme": scheme, "host": host.strip().lower(), "port": port, "path_prefix": path_prefix},
        "asset_tier": "TIER_0_LOOPBACK",
        "provenance_method": "HUMAN_ATTESTED",
        "control_basis": control_basis,
        "purpose": purpose,
        "corroboration_evidence": [],
        "tunnel_binding": None,
        "egress_beyond_loopback_excluded": egress_beyond_loopback_excluded,
        "human_attester": human_attester,
        "third_party": False,
        "shared_asset": False,
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(seconds=ttl_seconds)).isoformat(),
        "superseded_by": None,
        "exclusions": list(exclusions or []),
    }
    record["record_hash"] = canonical_hash(record)
    record["record_id"] = _new_record_id(record["record_hash"])
    return record


def mint_tier3_record(*, channel, job_id, test_id, endpoint_host, endpoint_port, origin_host, origin_port,
                       endpoint_scheme="https", origin_scheme="http", path_prefix="/",
                       purpose, control_basis, human_attester, corroboration_evidence,
                       egress_beyond_loopback_excluded, exclusions=None, ttl_seconds=900, now=None,
                       registry=DEFAULT_ADAPTER_REGISTRY) -> dict:
    """Mint a HUMAN_ATTESTED Tier 3 (tunnel endpoint -> declared controlled
    origin) record. The tunnel provider itself is NEVER researcher-owned --
    this function only ever attests the specific endpoint->origin mapping,
    never the underlying provider's infrastructure (see
    `endpoint_provider_owned`, always True, with no parameter able to
    override it, and `validate_record`'s exact-asset-match, which structurally
    excludes the provider's own dashboard/control-plane/other-tenant assets
    from ever matching this record -- adversarial finding #7).

    Requires at least one ALREADY-VERIFIED nonce-echo corroboration entry
    (see attempt_nonce_corroboration below) bound to this exact
    engagement/endpoint/origin -- knowing the tunnel URL alone, or a bare
    attestation with nothing behind it, is never proof and is refused here
    before a record is ever produced.

    `channel`/`egress_beyond_loopback_excluded`/`registry` -- see
    `mint_tier0_record`'s docstring (adversarial findings #3, #5, #6); the
    same mint-authority, proxy-laundering, and adapter-precedence guarantees
    apply identically here. `egress_beyond_loopback_excluded` covers the
    declared loopback ORIGIN specifically (the tunnel endpoint itself is
    provider infrastructure, never researcher-declared local service).
    """
    _require_human_decision_channel(channel)
    if classify_asset_locality(endpoint_host) == "TIER_0_LOOPBACK":
        raise ValueError("endpoint_host is loopback -- use mint_tier0_record instead")
    if classify_asset_locality(origin_host) != "TIER_0_LOOPBACK":
        raise ValueError(
            "origin_host does not classify as a genuine loopback origin -- Tier 3 never "
            "treats a non-loopback 'origin' as valid (this is exactly the proxy-laundering "
            "pattern this worker exists to reject)")
    _require_adapter_not_applicable(endpoint_host, registry=registry)
    for value, name in ((job_id, "job_id"), (test_id, "test_id"), (purpose, "purpose"),
                        (control_basis, "control_basis"), (human_attester, "human_attester")):
        _require_nonempty_str(value, name)
    if not isinstance(egress_beyond_loopback_excluded, bool):
        raise ValueError(
            "egress_beyond_loopback_excluded must be an explicit boolean declaration -- IP "
            "locality alone never proves the absence of onward forwarding/proxying")
    if not isinstance(corroboration_evidence, list) or not corroboration_evidence:
        raise ValueError("Tier 3 requires at least one nonce-echo corroboration entry")

    endpoint_norm = endpoint_host.strip().lower()
    origin_norm = origin_host.strip().lower()
    has_valid = any(
        isinstance(e, dict) and e.get("kind") == "NONCE_ECHO" and e.get("verified") is True
        and e.get("job_id") == job_id and e.get("test_id") == test_id
        and e.get("endpoint_host") == endpoint_norm and e.get("origin_host") == origin_norm
        for e in corroboration_evidence
    )
    if not has_valid:
        raise ValueError(
            "no verified nonce-echo corroboration entry is bound to this exact "
            "engagement/endpoint/origin -- a bare attestation or an unverified/mismatched "
            "entry is never proof")

    now = now or _utcnow()
    record = {
        "engagement": {"job_id": job_id, "test_id": test_id},
        "asset": {"scheme": endpoint_scheme, "host": endpoint_norm, "port": endpoint_port, "path_prefix": path_prefix},
        "asset_tier": "TIER_3_TUNNEL",
        "provenance_method": "HUMAN_ATTESTED",
        "control_basis": control_basis,
        "purpose": purpose,
        "corroboration_evidence": list(corroboration_evidence),
        "tunnel_binding": {
            "endpoint_host": endpoint_norm, "endpoint_port": endpoint_port, "endpoint_scheme": endpoint_scheme,
            "origin_host": origin_norm, "origin_port": origin_port, "origin_scheme": origin_scheme,
        },
        "endpoint_provider_owned": True,  # the tunnel provider is never researcher-owned
        "egress_beyond_loopback_excluded": egress_beyond_loopback_excluded,
        "human_attester": human_attester,
        "third_party": False,
        "shared_asset": False,
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(seconds=ttl_seconds)).isoformat(),
        "superseded_by": None,
        "exclusions": list(exclusions or []),
    }
    record["record_hash"] = canonical_hash(record)
    record["record_id"] = _new_record_id(record["record_hash"])
    return record


def supersede(old_record: dict, new_record_id: str) -> dict:
    """Returns a NEW dict with superseded_by set -- never mutates the
    original in place. Because superseded_by is excluded from the hash
    projection, this never changes old_record's own record_hash, so a
    superseded record is distinguishable from a tampered one: superseded
    records still hash-validate; they just also carry superseded_by."""
    new = dict(old_record)
    new["superseded_by"] = new_record_id
    return new


# ---------------------------------------------------------------------------
# Safe Harbor integration -- ownership condition (#4) ONLY.
#
# Final blocker #1 fix ("Safe Harbor raw boolean bypass"): condition 4's
# OPR-governed resolution used to live ONLY in this file's own
# `evaluate_authorization_with_opr` wrapper -- a caller that invoked the
# frozen `evaluate_authorization` directly (skipping this wrapper) could
# still satisfy ownership with a bare, forged `researcher_controlled: true`
# and no OPR record behind it at all. That was a real bypass: nothing
# structurally forced every caller to remember to route through the
# wrapper.
#
# `evaluate_authorization` itself (test_safe_harbor_authorization_verifier.py)
# now performs this exact resolution NATIVELY, at its own input boundary, as
# part of its own condition-4 check -- there is no longer a separate,
# skippable wrapper computing a boolean for something else to trust. A bare
# `researcher_controlled: true` with no discriminated `ownership_method` can
# no longer establish ownership by itself, whether or not a caller goes
# through this function. See that file's `_resolve_object_ownership` for the
# actual boundary logic (discriminated `MECHANICALLY_VERIFIED` /
# `HUMAN_ATTESTED` ownership methods) and its SKILL.md's condition 4 section
# for the documented contract.
#
# `evaluate_authorization_with_opr` is kept as a thin, explicit alias --
# purely so this file's many existing call sites keep working -- and is now
# byte-for-byte equivalent to calling `evaluate_authorization` directly with
# the same `opr_records`/`registry`/`now`. There is no logic here anymore
# that a direct call could bypass.
# ---------------------------------------------------------------------------

def evaluate_authorization_with_opr(worker_input: dict, supplementary=None,
                                     opr_records=None, now=None,
                                     registry=DEFAULT_ADAPTER_REGISTRY) -> dict:
    return evaluate_authorization(
        worker_input, supplementary, opr_records=opr_records, registry=registry, now=now)


# ---------------------------------------------------------------------------
# Test fixtures
# ---------------------------------------------------------------------------

JOB_ID = "job-opr-slice1"
TEST_ID = "opr-test-1"


def _safe_harbor_input(**overrides) -> dict:
    base = {
        "job_id": JOB_ID,
        "test_id": TEST_ID,
        "target": "http://127.0.0.1:8080/",
        "http_method": "GET",
        "scope_verdict": "ALLOW",
        "rule_permission_status": "PERMITTED",
        "execution_status": "PLANNED",
        "human_checkpoint": {"required": False, "satisfied": False},
        "program_constraints": {
            "permitted": ["self-hosted lab testing"], "prohibited": [],
            "rate_limit": "low", "automation_rules": "",
        },
        "environment": {
            "controlled_accounts": [],
            "controlled_objects": [{
                "id": "self-hosted-server",
                "asset": {"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
                "ownership_method": "HUMAN_ATTESTED",
                "ownership_provenance_reference": {"record_id": "", "record_hash": ""},
            }],
            "credentials_reference": "",
        },
        "objective": "controlled smoke test against a self-hosted local server",
        "stopping_condition": "stop immediately once the redirect-no-follow behavior is observed",
    }
    for key, value in overrides.items():
        if key == "environment" and "environment" in base:
            merged = dict(base["environment"])
            merged.update(value)
            base[key] = merged
        else:
            base[key] = value
    return base


def _mint_tier0(**overrides):
    kwargs = dict(
        channel=HUMAN_DECISION_CHANNEL,
        job_id=JOB_ID, test_id=TEST_ID, host="127.0.0.1", port=8080, scheme="http",
        purpose="controlled TEST A redirect-no-follow smoke test",
        control_basis="researcher's own local development machine",
        human_attester="researcher@example.test",
        egress_beyond_loopback_excluded=True,
        exclusions=[],
    )
    kwargs.update(overrides)
    return mint_tier0_record(**kwargs)


def _tier3_fixture(**overrides):
    ctx = dict(
        job_id=JOB_ID, test_id=TEST_ID, endpoint_host="abc123.ngrok.io",
        origin_host="127.0.0.1", session_id="session-1",
    )
    ctx.update(overrides)
    return ctx


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestLocalityClassification(unittest.TestCase):
    def test_ipv4_loopback_is_tier0(self):
        self.assertEqual(classify_asset_locality("127.0.0.1"), "TIER_0_LOOPBACK")

    def test_ipv4_loopback_range_is_tier0(self):
        self.assertEqual(classify_asset_locality("127.5.5.5"), "TIER_0_LOOPBACK")

    def test_ipv6_loopback_is_tier0(self):
        self.assertEqual(classify_asset_locality("::1"), "TIER_0_LOOPBACK")

    def test_bare_localhost_alias_is_tier0(self):
        self.assertEqual(classify_asset_locality("localhost"), "TIER_0_LOOPBACK")

    def test_arbitrary_public_host_is_not_classified_without_tunnel_binding(self):
        self.assertIsNone(classify_asset_locality("evil.example.com"))

    def test_declared_tunnel_binding_with_loopback_origin_is_tier3(self):
        tier = classify_asset_locality("abc123.ngrok.io", {
            "endpoint_host": "abc123.ngrok.io", "origin_host": "127.0.0.1",
        })
        self.assertEqual(tier, "TIER_3_TUNNEL")

    def test_tunnel_binding_with_non_loopback_origin_rejected(self):
        # The exact proxy-laundering pattern: claiming a "tunnel" whose
        # declared origin is itself some other public host.
        tier = classify_asset_locality("abc123.ngrok.io", {
            "endpoint_host": "abc123.ngrok.io", "origin_host": "evil2.example.com",
        })
        self.assertIsNone(tier)

    def test_mismatched_endpoint_host_in_binding_rejected(self):
        tier = classify_asset_locality("abc123.ngrok.io", {
            "endpoint_host": "different-host.ngrok.io", "origin_host": "127.0.0.1",
        })
        self.assertIsNone(tier)

    def test_rfc1918_host_not_classified_in_slice1(self):
        # Tier 1 (RFC1918) is explicitly deferred -- must never be
        # silently treated as Tier 0 or Tier 3.
        self.assertIsNone(classify_asset_locality("192.168.1.50"))


class TestTier0MintAndValidate(unittest.TestCase):
    def test_tier0_valid_path(self):
        record = _mint_tier0()
        self.assertEqual(record["asset_tier"], "TIER_0_LOOPBACK")
        self.assertEqual(record["provenance_method"], "HUMAN_ATTESTED")
        ok, code, _reason = validate_record(
            record, job_id=JOB_ID, test_id=TEST_ID,
            asset={"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
        )
        self.assertTrue(ok)
        self.assertEqual(code, "VALID")

    def test_mint_rejects_non_loopback_host(self):
        with self.assertRaises(ValueError):
            _mint_tier0(host="evil.example.com")

    def test_mint_requires_purpose(self):
        with self.assertRaises(ValueError):
            _mint_tier0(purpose="")

    def test_mint_requires_human_attester(self):
        with self.assertRaises(ValueError):
            _mint_tier0(human_attester="")

    def test_bare_boolean_insufficient(self):
        # A bare researcher_controlled=True with NOTHING else -- no
        # ownership_method, no OPR record at all -- must never satisfy
        # Safe Harbor's ownership condition, via the wrapper or the bare
        # evaluator (final blocker #1, "Safe Harbor raw boolean bypass",
        # closed): both must agree it is unresolved, never AUTHORIZED.
        wi = _safe_harbor_input(environment={
            "controlled_objects": [{"id": "x", "researcher_controlled": True}],
        })
        r_plain = evaluate_authorization(wi)
        r_opr = evaluate_authorization_with_opr(wi, opr_records={})
        self.assertEqual(
            r_plain["observations"][0]["authorization_verdict"],
            r_opr["observations"][0]["authorization_verdict"],
        )
        self.assertIsNone(r_plain["observations"][0]["conditions_checked"]["ownership_satisfied"])
        self.assertNotEqual(r_plain["observations"][0]["authorization_verdict"], "AUTHORIZED")

        # Now the actual adversarial case: an object with NO
        # researcher_controlled marker and a dangling/absent provenance
        # reference (nothing in opr_records) -- must stay AMBIGUOUS, not
        # be upgraded.
        wi2 = _safe_harbor_input()  # fixture already has an empty record_id reference
        r = evaluate_authorization_with_opr(wi2, opr_records={})
        self.assertEqual(r["observations"][0]["authorization_verdict"], "AMBIGUOUS")

    def test_exact_host_path_engagement_binding_required(self):
        record = _mint_tier0()
        # Wrong host.
        ok, code, _ = validate_record(
            record, job_id=JOB_ID, test_id=TEST_ID,
            asset={"scheme": "http", "host": "127.0.0.2", "port": 8080, "path_prefix": "/"},
        )
        self.assertFalse(ok)
        self.assertEqual(code, "ASSET_MISMATCH")
        # Wrong port.
        ok, code, _ = validate_record(
            record, job_id=JOB_ID, test_id=TEST_ID,
            asset={"scheme": "http", "host": "127.0.0.1", "port": 9090, "path_prefix": "/"},
        )
        self.assertFalse(ok)
        self.assertEqual(code, "ASSET_MISMATCH")
        # Wrong engagement (different test_id).
        ok, code, _ = validate_record(
            record, job_id=JOB_ID, test_id="a-different-test",
            asset={"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
        )
        self.assertFalse(ok)
        self.assertEqual(code, "WRONG_ENGAGEMENT")

    def test_proxy_laundering_rejected(self):
        # A Tier 0 loopback record can never be used to cover a distinct,
        # unrelated EXTERNAL destination -- the exact proxy-laundering
        # attack this worker must reject.
        record = _mint_tier0()
        ok, code, _ = validate_record(
            record, job_id=JOB_ID, test_id=TEST_ID,
            asset={"scheme": "https", "host": "unrelated-external.example.com", "port": 443, "path_prefix": "/"},
        )
        self.assertFalse(ok)
        self.assertEqual(code, "ASSET_MISMATCH")

    def test_scope_deny_remains_final(self):
        record = _mint_tier0()
        wi = _safe_harbor_input(scope_verdict="DENY", environment={
            "controlled_objects": [{
                "id": "self-hosted-server",
                "asset": {"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
                "ownership_method": "HUMAN_ATTESTED",
                "ownership_provenance_reference": {
                    "record_id": record["record_id"], "record_hash": record["record_hash"],
                },
            }],
        })
        r = evaluate_authorization_with_opr(wi, opr_records={record["record_id"]: record})
        self.assertEqual(r["observations"][0]["authorization_verdict"], "NOT_AUTHORIZED")

    def test_expired_record_rejected(self):
        past = _utcnow() - timedelta(hours=2)
        record = _mint_tier0(now=past, ttl_seconds=60)  # expired an hour+ ago
        ok, code, _ = validate_record(
            record, job_id=JOB_ID, test_id=TEST_ID,
            asset={"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
        )
        self.assertFalse(ok)
        self.assertEqual(code, "EXPIRED")

    def test_superseded_record_rejected(self):
        record = _mint_tier0()
        newer = _mint_tier0()
        superseded = supersede(record, newer["record_id"])
        # Supersession does not change the hash -- still hash-valid, but
        # rejected specifically as SUPERSEDED, not TAMPERED.
        self.assertEqual(canonical_hash(superseded), superseded["record_hash"])
        ok, code, _ = validate_record(
            superseded, job_id=JOB_ID, test_id=TEST_ID,
            asset={"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
        )
        self.assertFalse(ok)
        self.assertEqual(code, "SUPERSEDED")

    def test_tampered_record_rejected(self):
        record = _mint_tier0()
        tampered = dict(record)
        tampered["asset"] = dict(tampered["asset"])
        tampered["asset"]["port"] = 9999  # mutate without recomputing record_hash
        ok, code, _ = validate_record(
            tampered, job_id=JOB_ID, test_id=TEST_ID,
            asset={"scheme": "http", "host": "127.0.0.1", "port": 9999, "path_prefix": "/"},
        )
        self.assertFalse(ok)
        self.assertEqual(code, "TAMPERED")

    def test_production_shared_third_party_rejected(self):
        record = _mint_tier0()
        tampered = dict(record)
        tampered["third_party"] = True
        tampered["record_hash"] = canonical_hash(tampered)  # re-hash so this isn't just TAMPERED
        tampered["record_id"] = _new_record_id(tampered["record_hash"])
        ok, code, _ = validate_record(
            tampered, job_id=JOB_ID, test_id=TEST_ID,
            asset={"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
        )
        self.assertFalse(ok)
        self.assertEqual(code, "THIRD_PARTY_OR_SHARED")

        shared = dict(record)
        shared["shared_asset"] = True
        shared["record_hash"] = canonical_hash(shared)
        shared["record_id"] = _new_record_id(shared["record_hash"])
        ok, code, _ = validate_record(
            shared, job_id=JOB_ID, test_id=TEST_ID,
            asset={"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
        )
        self.assertFalse(ok)
        self.assertEqual(code, "THIRD_PARTY_OR_SHARED")


def _mint_tier3(**overrides):
    kwargs = dict(
        channel=HUMAN_DECISION_CHANNEL,
        job_id=JOB_ID, test_id=TEST_ID, endpoint_host="abc123.ngrok.io", endpoint_port=443,
        origin_host="127.0.0.1", origin_port=8080,
        purpose="controlled TEST A rerun via personal tunnel",
        control_basis="researcher's own tunnel to their own local server",
        human_attester="researcher@example.test",
        egress_beyond_loopback_excluded=True,
    )
    kwargs.update(overrides)
    return mint_tier3_record(**kwargs)


class TestTier3NonceCorroboration(unittest.TestCase):
    def test_tier3_valid_nonce_proof(self):
        ctx = _tier3_fixture()
        nonce = generate_nonce_challenge()
        expected_fp = fingerprint_nonce(nonce, **ctx)
        evidence = attempt_nonce_corroboration(
            **ctx, nonce_fingerprint_expected=expected_fp, candidate_nonce=nonce,
            consumed_fingerprints=set())
        self.assertTrue(evidence["verified"])
        self.assertEqual(evidence["reason"], "VERIFIED")
        # Only a fingerprint is persisted -- the raw nonce never appears
        # anywhere in the evidence dict.
        self.assertNotIn(nonce, json.dumps(evidence))

        record = _mint_tier3(corroboration_evidence=[evidence])
        ok, code, _ = validate_record(
            record, job_id=JOB_ID, test_id=TEST_ID,
            asset={"scheme": "https", "host": "abc123.ngrok.io", "port": 443, "path_prefix": "/"},
        )
        self.assertTrue(ok)
        self.assertEqual(code, "VALID")
        self.assertNotIn(nonce, json.dumps(record))

    def test_missing_nonce_proof_rejected(self):
        with self.assertRaises(ValueError):
            _mint_tier3(corroboration_evidence=[])

    def test_replayed_nonce_proof_rejected(self):
        ctx = _tier3_fixture()
        nonce = generate_nonce_challenge()
        expected_fp = fingerprint_nonce(nonce, **ctx)
        consumed = set()
        first = attempt_nonce_corroboration(
            **ctx, nonce_fingerprint_expected=expected_fp, candidate_nonce=nonce,
            consumed_fingerprints=consumed)
        self.assertTrue(first["verified"])
        second = attempt_nonce_corroboration(
            **ctx, nonce_fingerprint_expected=expected_fp, candidate_nonce=nonce,
            consumed_fingerprints=consumed)
        self.assertFalse(second["verified"])
        self.assertEqual(second["reason"], "REPLAYED")

    def test_corroboration_without_a_replay_ledger_is_refused(self):
        # Adversarial finding #4: nonce proof must be single-use by
        # construction -- a call with no replay ledger at all is refused
        # outright rather than silently proceeding with replay protection
        # off.
        ctx = _tier3_fixture()
        nonce = generate_nonce_challenge()
        expected_fp = fingerprint_nonce(nonce, **ctx)
        with self.assertRaises(ValueError):
            attempt_nonce_corroboration(
                **ctx, nonce_fingerprint_expected=expected_fp, candidate_nonce=nonce,
                consumed_fingerprints=None)

    def test_wrong_endpoint_nonce_proof_rejected(self):
        ctx = _tier3_fixture()
        nonce = generate_nonce_challenge()
        expected_fp = fingerprint_nonce(nonce, **ctx)
        wrong_ctx = dict(ctx, endpoint_host="different-tunnel.ngrok.io")
        evidence = attempt_nonce_corroboration(
            **wrong_ctx, nonce_fingerprint_expected=expected_fp, candidate_nonce=nonce,
            consumed_fingerprints=set())
        self.assertFalse(evidence["verified"])
        self.assertEqual(evidence["reason"], "FINGERPRINT_MISMATCH")

    def test_wrong_origin_nonce_proof_rejected(self):
        ctx = _tier3_fixture()
        nonce = generate_nonce_challenge()
        expected_fp = fingerprint_nonce(nonce, **ctx)
        wrong_ctx = dict(ctx, origin_host="127.0.0.2")
        evidence = attempt_nonce_corroboration(
            **wrong_ctx, nonce_fingerprint_expected=expected_fp, candidate_nonce=nonce,
            consumed_fingerprints=set())
        self.assertFalse(evidence["verified"])
        self.assertEqual(evidence["reason"], "FINGERPRINT_MISMATCH")

    def test_wrong_session_nonce_proof_rejected(self):
        ctx = _tier3_fixture()
        nonce = generate_nonce_challenge()
        expected_fp = fingerprint_nonce(nonce, **ctx)
        wrong_ctx = dict(ctx, session_id="a-different-session")
        evidence = attempt_nonce_corroboration(
            **wrong_ctx, nonce_fingerprint_expected=expected_fp, candidate_nonce=nonce,
            consumed_fingerprints=set())
        self.assertFalse(evidence["verified"])
        self.assertEqual(evidence["reason"], "FINGERPRINT_MISMATCH")

    def test_cross_engagement_nonce_replay_rejected_at_mint(self):
        # Adversarial finding #8: a verified NONCE_ECHO entry bound to one
        # engagement (job_id/test_id) can never corroborate a Tier 3 mint
        # for a DIFFERENT engagement, even though the fingerprint itself
        # was genuinely verified once.
        ctx = _tier3_fixture(job_id="job-other-engagement", test_id="other-test")
        nonce = generate_nonce_challenge()
        expected_fp = fingerprint_nonce(nonce, **ctx)
        evidence = attempt_nonce_corroboration(
            **ctx, nonce_fingerprint_expected=expected_fp, candidate_nonce=nonce,
            consumed_fingerprints=set())
        self.assertTrue(evidence["verified"])
        with self.assertRaises(ValueError):
            _mint_tier3(corroboration_evidence=[evidence])  # JOB_ID/TEST_ID, not job-other-engagement

    def test_arbitrary_public_self_attestation_rejected(self):
        # Knowing a tunnel URL alone is never proof: attempting to mint a
        # Tier 3 record whose declared "origin" is just another public
        # host (no genuine loopback origin at all) fails closed at mint
        # time, before corroboration is even considered.
        with self.assertRaises(ValueError):
            _mint_tier3(
                origin_host="some-other-public-host.example.com", origin_port=80,
                purpose="p", control_basis="c", human_attester="a",
                corroboration_evidence=[{
                    "kind": "NONCE_ECHO", "verified": True, "job_id": JOB_ID, "test_id": TEST_ID,
                    "endpoint_host": "abc123.ngrok.io", "origin_host": "some-other-public-host.example.com",
                }],
            )

    def test_tunnel_provider_not_treated_as_owned(self):
        ctx = _tier3_fixture()
        nonce = generate_nonce_challenge()
        expected_fp = fingerprint_nonce(nonce, **ctx)
        evidence = attempt_nonce_corroboration(
            **ctx, nonce_fingerprint_expected=expected_fp, candidate_nonce=nonce,
            consumed_fingerprints=set())
        record = _mint_tier3(purpose="p", control_basis="c", human_attester="a",
                              corroboration_evidence=[evidence])
        # The record NEVER claims the tunnel provider's own infrastructure
        # is researcher-owned -- only the specific endpoint->origin
        # mapping is attested, and endpoint_provider_owned is always True
        # with no way to construct a record where it isn't.
        self.assertTrue(record["endpoint_provider_owned"])
        self.assertIn("endpoint_provider_owned", record)

    def test_provider_dashboard_as_target_rejected(self):
        # Adversarial finding #7: a valid HUMAN_ATTESTED record for one
        # specific tunnel endpoint must never validate against the tunnel
        # provider's own shared infrastructure (its dashboard, control-
        # plane API, or any other host) -- structurally excluded by the
        # same exact-asset-match every other misuse is rejected by.
        ctx = _tier3_fixture()
        nonce = generate_nonce_challenge()
        expected_fp = fingerprint_nonce(nonce, **ctx)
        evidence = attempt_nonce_corroboration(
            **ctx, nonce_fingerprint_expected=expected_fp, candidate_nonce=nonce,
            consumed_fingerprints=set())
        record = _mint_tier3(purpose="p", control_basis="c", human_attester="a",
                              corroboration_evidence=[evidence])
        for provider_asset in (
            {"scheme": "https", "host": "dashboard.ngrok.com", "port": 443, "path_prefix": "/"},
            {"scheme": "https", "host": "ngrok.com", "port": 443, "path_prefix": "/"},
            {"scheme": "https", "host": "api.ngrok.com", "port": 443, "path_prefix": "/"},
        ):
            ok, code, _ = validate_record(
                record, job_id=JOB_ID, test_id=TEST_ID, asset=provider_asset)
            self.assertFalse(ok)
            self.assertEqual(code, "ASSET_MISMATCH")

    def test_expired_tier3_record_rejected(self):
        ctx = _tier3_fixture()
        nonce = generate_nonce_challenge()
        expected_fp = fingerprint_nonce(nonce, **ctx)
        evidence = attempt_nonce_corroboration(
            **ctx, nonce_fingerprint_expected=expected_fp, candidate_nonce=nonce,
            consumed_fingerprints=set())
        past = _utcnow() - timedelta(hours=1)
        record = _mint_tier3(purpose="p", control_basis="c", human_attester="a",
                              corroboration_evidence=[evidence], now=past, ttl_seconds=60)
        ok, code, _ = validate_record(
            record, job_id=JOB_ID, test_id=TEST_ID,
            asset={"scheme": "https", "host": "abc123.ngrok.io", "port": 443, "path_prefix": "/"},
        )
        self.assertFalse(ok)
        self.assertEqual(code, "EXPIRED")


class TestTebIntegration(unittest.TestCase):
    def test_delegated_for_attestation_when_no_mechanical_adapter_and_tier0_eligible(self):
        requirements = [{
            "id": "self-hosted-server", "adapter_id": "generic-self-hosted",
            "target_asset": "self-hosted-server", "method": "GET", "host": "127.0.0.1",
            "path": "/", "action_type": "VERIFY",
        }]
        result = plan_next_action(
            {"job_id": JOB_ID, "test_id": TEST_ID, "human_checkpoint": {"required": False, "satisfied": False}},
            requirements=requirements,
            registry=DEFAULT_ADAPTER_REGISTRY,
            opr_locality_classifier=classify_asset_locality,
        )
        self.assertEqual(result["status"], "OK")
        action = result["observations"][0]["setup_actions"][0]
        self.assertEqual(action["status"], "DELEGATED_FOR_ATTESTATION")
        self.assertEqual(action["opr_tier"], "TIER_0_LOOPBACK")
        self.assertEqual(result["requests_made"], [])  # still zero network

    def test_delegated_for_attestation_when_tier3_eligible(self):
        requirements = [{
            "id": "tunnel-endpoint", "adapter_id": "generic-tunnel",
            "target_asset": "tunnel-endpoint", "method": "GET", "host": "abc123.ngrok.io",
            "path": "/", "action_type": "VERIFY",
            "tunnel_binding": {"endpoint_host": "abc123.ngrok.io", "origin_host": "127.0.0.1"},
        }]
        result = plan_next_action(
            {"job_id": JOB_ID, "test_id": TEST_ID, "human_checkpoint": {"required": False, "satisfied": False}},
            requirements=requirements,
            registry=DEFAULT_ADAPTER_REGISTRY,
            opr_locality_classifier=classify_asset_locality,
        )
        action = result["observations"][0]["setup_actions"][0]
        self.assertEqual(action["status"], "DELEGATED_FOR_ATTESTATION")
        self.assertEqual(action["opr_tier"], "TIER_3_TUNNEL")

    def test_mechanical_adapter_precedence_preserved(self):
        # A Shopify-host requirement with a REGISTERED adapter must take
        # the existing mechanical path -- never DELEGATED_FOR_ATTESTATION --
        # even when registry/opr_locality_classifier are both supplied.
        requirements = [{
            "id": "store-a", "adapter_id": "shopify", "target_asset": "store-a",
            "method": "GET", "host": "researcher-store-a.myshopify.com",
            "path": "/admin/api/2024-10/shop.json", "action_type": "VERIFY_STORE",
        }]
        result = plan_next_action(
            {"job_id": JOB_ID, "test_id": TEST_ID, "human_checkpoint": {"required": False, "satisfied": False}},
            requirements=requirements,
            registry=DEFAULT_ADAPTER_REGISTRY,
            opr_locality_classifier=classify_asset_locality,
        )
        action = result["observations"][0]["setup_actions"][0]
        self.assertEqual(action["status"], "IDENTIFIED")
        self.assertEqual(action["action_type"], "VERIFY_STORE")

    def test_no_opr_eligibility_falls_back_to_existing_behavior(self):
        # An arbitrary public host with no adapter and no tunnel binding is
        # NOT OPR-eligible -- falls through to the existing (unchanged)
        # IDENTIFIED path, never silently treated as attestable.
        requirements = [{
            "id": "public-x", "adapter_id": "some-unregistered-platform",
            "target_asset": "public-x", "method": "GET", "host": "evil.example.com",
            "path": "/", "action_type": "VERIFY",
        }]
        result = plan_next_action(
            {"job_id": JOB_ID, "test_id": TEST_ID, "human_checkpoint": {"required": False, "satisfied": False}},
            requirements=requirements,
            registry=DEFAULT_ADAPTER_REGISTRY,
            opr_locality_classifier=classify_asset_locality,
        )
        action = result["observations"][0]["setup_actions"][0]
        self.assertEqual(action["status"], "IDENTIFIED")

    def test_existing_mechanical_behavior_unchanged_without_opt_in(self):
        # Calling plan_next_action exactly as every pre-OPR caller already
        # does (no registry, no classifier) must be byte-identical to
        # pre-OPR behavior -- this is the crux of "TEB existing semantics
        # unchanged."
        requirements = [{
            "id": "store-a", "adapter_id": "shopify", "target_asset": "store-a",
            "method": "GET", "host": "researcher-store-a.myshopify.com",
            "path": "/admin/api/2024-10/shop.json", "action_type": "VERIFY_STORE",
        }]
        wi = {"job_id": JOB_ID, "test_id": TEST_ID, "human_checkpoint": {"required": False, "satisfied": False}}
        without_opr = plan_next_action(wi, requirements=requirements)
        with_opr_params_but_default = plan_next_action(wi, requirements=requirements,
                                                         registry=None, opr_locality_classifier=None)
        self.assertEqual(without_opr, with_opr_params_but_default)
        self.assertEqual(without_opr["observations"][0]["setup_actions"][0]["status"], "IDENTIFIED")

    def test_full_teb_to_opr_to_safe_harbor_pipeline(self):
        # 1. TEB PLAN routes a loopback requirement for attestation.
        requirements = [{
            "id": "self-hosted-server", "adapter_id": "generic-self-hosted",
            "target_asset": "self-hosted-server", "method": "GET", "host": "127.0.0.1",
            "path": "/", "action_type": "VERIFY",
        }]
        teb_result = plan_next_action(
            {"job_id": JOB_ID, "test_id": TEST_ID, "human_checkpoint": {"required": False, "satisfied": False}},
            requirements=requirements, registry=DEFAULT_ADAPTER_REGISTRY,
            opr_locality_classifier=classify_asset_locality,
        )
        action = teb_result["observations"][0]["setup_actions"][0]
        self.assertEqual(action["status"], "DELEGATED_FOR_ATTESTATION")

        # 2. OPR mints a HUMAN_ATTESTED Tier 0 record for exactly that
        #    asset/engagement, after explicit human attestation -- via the
        #    designated human-decision-input channel only (finding #3).
        record = mint_tier0_record(
            channel=HUMAN_DECISION_CHANNEL,
            job_id=JOB_ID, test_id=TEST_ID, host="127.0.0.1", port=8080, scheme="http",
            purpose="controlled TEST A redirect-no-follow smoke test",
            control_basis="researcher's own local development machine",
            human_attester="researcher@example.test",
            egress_beyond_loopback_excluded=True,
        )

        # 3. Safe Harbor's ownership condition, WITHOUT OPR, stays
        #    AMBIGUOUS (the exact gap from
        #    jobs/job-20260914T140000Z-livehttpstransport-testA-rerun).
        wi = _safe_harbor_input(environment={
            "controlled_objects": [{
                "id": "self-hosted-server",
                "asset": {"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
                "ownership_method": "HUMAN_ATTESTED",
                "ownership_provenance_reference": {
                    "record_id": record["record_id"], "record_hash": record["record_hash"],
                },
            }],
        })
        r_plain = evaluate_authorization(wi)
        self.assertEqual(r_plain["observations"][0]["authorization_verdict"], "AMBIGUOUS")

        # 4. WITH a valid OPR record, ownership resolves and the overall
        #    verdict becomes AUTHORIZED (every other condition in the
        #    fixture is already favorable).
        r_opr = evaluate_authorization_with_opr(wi, opr_records={record["record_id"]: record})
        self.assertEqual(r_opr["observations"][0]["authorization_verdict"], "AUTHORIZED")
        self.assertTrue(r_opr["observations"][0]["conditions_checked"]["ownership_satisfied"])
        self.assertTrue(validate_worker_result(r_opr))
        self.assertEqual(set(r_opr.keys()), CANONICAL_WORKER_RESULT_KEYS)


class TestSafeHarborDirectBooleanBypassClosed(unittest.TestCase):
    """Adversarial finding #1, highest priority: a caller must not be able
    to satisfy ownership merely by supplying a raw/forged
    `researcher_controlled: true` alongside an `ownership_provenance_reference`
    -- `evaluate_authorization_with_opr` must independently validate the
    referenced OPR record itself and never trust a pre-set boolean, even a
    `True` one."""

    def test_forged_true_with_dangling_reference_not_trusted(self):
        # The object claims BOTH researcher_controlled=True AND an OPR
        # reference -- but no matching record exists anywhere. The forged
        # True must be discarded, not honored.
        wi = _safe_harbor_input(environment={
            "controlled_objects": [{
                "id": "self-hosted-server",
                "asset": {"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
                "researcher_controlled": True,
                "ownership_method": "HUMAN_ATTESTED",
                "ownership_provenance_reference": {"record_id": "opr-forged-nonexistent", "record_hash": "0" * 64},
            }],
        })
        r = evaluate_authorization_with_opr(wi, opr_records={})
        self.assertNotEqual(r["observations"][0]["authorization_verdict"], "AUTHORIZED")
        self.assertIsNone(r["observations"][0]["conditions_checked"]["ownership_satisfied"])

    def test_forged_true_alongside_invalid_record_not_trusted(self):
        # A record DOES exist under the referenced id, but it is tampered
        # (hash mismatch) -- again, the forged True on the object itself
        # must never paper over that.
        record = _mint_tier0()
        tampered = dict(record)
        tampered["asset"] = dict(tampered["asset"])
        tampered["asset"]["port"] = 9999  # mutate without recomputing record_hash
        wi = _safe_harbor_input(environment={
            "controlled_objects": [{
                "id": "self-hosted-server",
                "asset": {"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
                "researcher_controlled": True,
                "ownership_method": "HUMAN_ATTESTED",
                "ownership_provenance_reference": {
                    "record_id": tampered["record_id"], "record_hash": tampered["record_hash"],
                },
            }],
        })
        r = evaluate_authorization_with_opr(wi, opr_records={tampered["record_id"]: tampered})
        self.assertNotEqual(r["observations"][0]["authorization_verdict"], "AUTHORIZED")
        self.assertIsNone(r["observations"][0]["conditions_checked"]["ownership_satisfied"])

    def test_forged_true_with_expired_record_not_trusted(self):
        past = _utcnow() - timedelta(hours=2)
        record = _mint_tier0(now=past, ttl_seconds=60)
        wi = _safe_harbor_input(environment={
            "controlled_objects": [{
                "id": "self-hosted-server",
                "asset": {"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
                "researcher_controlled": True,
                "ownership_method": "HUMAN_ATTESTED",
                "ownership_provenance_reference": {
                    "record_id": record["record_id"], "record_hash": record["record_hash"],
                },
            }],
        })
        r = evaluate_authorization_with_opr(wi, opr_records={record["record_id"]: record})
        self.assertNotEqual(r["observations"][0]["authorization_verdict"], "AUTHORIZED")

    def test_genuinely_valid_record_still_resolves_true_despite_forged_flag(self):
        # Sanity check on the other direction: a pre-set True alongside a
        # GENUINELY valid, matching record still resolves to AUTHORIZED --
        # this proves the fix re-derives independently rather than merely
        # flipping every provenance-referencing object to unresolved.
        record = _mint_tier0()
        wi = _safe_harbor_input(environment={
            "controlled_objects": [{
                "id": "self-hosted-server",
                "asset": {"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
                "researcher_controlled": True,  # already correct, but re-derived anyway
                "ownership_method": "HUMAN_ATTESTED",
                "ownership_provenance_reference": {
                    "record_id": record["record_id"], "record_hash": record["record_hash"],
                },
            }],
        })
        r = evaluate_authorization_with_opr(wi, opr_records={record["record_id"]: record})
        self.assertEqual(r["observations"][0]["authorization_verdict"], "AUTHORIZED")

    def test_raw_evaluate_authorization_no_longer_trusts_bare_boolean(self):
        # Final blocker #1 ("Safe Harbor raw boolean bypass"), CLOSED:
        # calling the bare, wrapper-free `evaluate_authorization` directly
        # with a forged `researcher_controlled: true` and no discriminated
        # `ownership_method` -- not even an `ownership_provenance_reference`
        # -- no longer resolves ownership. This test used to document the
        # opposite (a residual gap this worker could not unilaterally close
        # without a hardening pass on Safe Harbor's own frozen contract);
        # that hardening has now happened directly inside
        # `evaluate_authorization`'s own condition-4 check
        # (`_resolve_object_ownership` in
        # test_safe_harbor_authorization_verifier.py) -- there is no longer
        # a separate wrapper a caller could skip to bypass this.
        wi = _safe_harbor_input(environment={
            "controlled_objects": [{
                "id": "self-hosted-server",
                "asset": {"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
                "researcher_controlled": True,  # forged, no discriminator backs this at all
            }],
        })
        r = evaluate_authorization(wi)  # the bare function -- NOT the OPR-aware wrapper
        self.assertIsNone(r["observations"][0]["conditions_checked"]["ownership_satisfied"])
        self.assertNotEqual(r["observations"][0]["authorization_verdict"], "AUTHORIZED")

    def test_non_ownership_conditions_still_independently_block_with_valid_opr_record(self):
        # A fully valid OPR record must never paper over an unmet
        # DIFFERENT condition -- e.g. a PROHIBITED technique stays
        # NOT_AUTHORIZED regardless of how strong the ownership proof is.
        record = _mint_tier0()
        wi = _safe_harbor_input(rule_permission_status="PROHIBITED", environment={
            "controlled_objects": [{
                "id": "self-hosted-server",
                "asset": {"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
                "ownership_method": "HUMAN_ATTESTED",
                "ownership_provenance_reference": {
                    "record_id": record["record_id"], "record_hash": record["record_hash"],
                },
            }],
        })
        r = evaluate_authorization_with_opr(wi, opr_records={record["record_id"]: record})
        self.assertEqual(r["observations"][0]["authorization_verdict"], "NOT_AUTHORIZED")
        self.assertTrue(r["observations"][0]["conditions_checked"]["ownership_satisfied"])
        self.assertFalse(r["observations"][0]["conditions_checked"]["technique_permitted"])


class TestMintAuthority(unittest.TestCase):
    """Adversarial finding #3: OPR minting must require the canonical
    authenticated human/operator authority already established elsewhere in
    this project (human-control-policy.md's designated human-decision-input
    channel), not arbitrary caller-supplied text. A worker/agent context
    must never be able to mint or upgrade provenance."""

    def test_worker_agent_channel_rejected_tier0(self):
        for bad_channel in ("worker_agent_context", "automation", "system", "", None):
            with self.assertRaises(PermissionError):
                _mint_tier0(channel=bad_channel)

    def test_worker_agent_channel_rejected_tier3(self):
        for bad_channel in ("worker_agent_context", "automation", "system", "", None):
            with self.assertRaises(PermissionError):
                _mint_tier3(channel=bad_channel, purpose="p", control_basis="c",
                             human_attester="a", corroboration_evidence=[{
                                 "kind": "NONCE_ECHO", "verified": True, "job_id": JOB_ID, "test_id": TEST_ID,
                                 "endpoint_host": "abc123.ngrok.io", "origin_host": "127.0.0.1",
                             }])

    def test_missing_channel_kwarg_raises_tier0(self):
        with self.assertRaises(TypeError):
            mint_tier0_record(
                job_id=JOB_ID, test_id=TEST_ID, host="127.0.0.1", port=8080,
                purpose="p", control_basis="c", human_attester="a",
                egress_beyond_loopback_excluded=True,
            )

    def test_missing_channel_kwarg_raises_tier3(self):
        with self.assertRaises(TypeError):
            mint_tier3_record(
                job_id=JOB_ID, test_id=TEST_ID, endpoint_host="abc123.ngrok.io", endpoint_port=443,
                origin_host="127.0.0.1", origin_port=8080, purpose="p", control_basis="c",
                human_attester="a", corroboration_evidence=[], egress_beyond_loopback_excluded=True,
            )

    def test_legitimate_master_channel_succeeds(self):
        # The one legitimate path: the designated human-decision-input
        # channel, exactly as master-orchestrator records it.
        record = mint_tier0_record(
            channel=HUMAN_DECISION_CHANNEL,
            job_id=JOB_ID, test_id=TEST_ID, host="127.0.0.1", port=8080,
            purpose="p", control_basis="c", human_attester="researcher@example.test",
            egress_beyond_loopback_excluded=True,
        )
        self.assertEqual(record["human_attester"], "researcher@example.test")


class TestProxyLaunderingSafetyCheckpoint(unittest.TestCase):
    """Adversarial finding #5: Tier 0/3 IP/tunnel-origin locality alone
    never proves the absence of onward forwarding beyond loopback. When the
    human attester has not affirmatively excluded that possibility,
    ownership alone must not be sufficient -- a separate, satisfied
    SAFETY_CHECKPOINT (the existing WorkerInput `human_checkpoint` gate) is
    additionally required."""

    def test_egress_not_excluded_blocks_without_checkpoint(self):
        record = _mint_tier0(egress_beyond_loopback_excluded=False)
        wi = _safe_harbor_input(
            human_checkpoint={"required": True, "satisfied": False},
            environment={"controlled_objects": [{
                "id": "self-hosted-server",
                "asset": {"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
                "ownership_method": "HUMAN_ATTESTED",
                "ownership_provenance_reference": {
                    "record_id": record["record_id"], "record_hash": record["record_hash"],
                },
            }]},
        )
        r = evaluate_authorization_with_opr(wi, opr_records={record["record_id"]: record})
        self.assertNotEqual(r["observations"][0]["authorization_verdict"], "AUTHORIZED")
        self.assertIsNone(r["observations"][0]["conditions_checked"]["ownership_satisfied"])

    def test_egress_not_excluded_resolves_once_checkpoint_satisfied(self):
        record = _mint_tier0(egress_beyond_loopback_excluded=False)
        wi = _safe_harbor_input(
            human_checkpoint={"required": True, "satisfied": True},
            environment={"controlled_objects": [{
                "id": "self-hosted-server",
                "asset": {"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
                "ownership_method": "HUMAN_ATTESTED",
                "ownership_provenance_reference": {
                    "record_id": record["record_id"], "record_hash": record["record_hash"],
                },
            }]},
        )
        r = evaluate_authorization_with_opr(wi, opr_records={record["record_id"]: record})
        self.assertEqual(r["observations"][0]["authorization_verdict"], "AUTHORIZED")

    def test_egress_excluded_needs_no_extra_checkpoint(self):
        record = _mint_tier0(egress_beyond_loopback_excluded=True)
        wi = _safe_harbor_input(
            human_checkpoint={"required": False, "satisfied": False},
            environment={"controlled_objects": [{
                "id": "self-hosted-server",
                "asset": {"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
                "ownership_method": "HUMAN_ATTESTED",
                "ownership_provenance_reference": {
                    "record_id": record["record_id"], "record_hash": record["record_hash"],
                },
            }]},
        )
        r = evaluate_authorization_with_opr(wi, opr_records={record["record_id"]: record})
        self.assertEqual(r["observations"][0]["authorization_verdict"], "AUTHORIZED")


class TestAdapterPrecedenceDefenseInDepth(unittest.TestCase):
    """Adversarial finding #6: OPR must independently reject HUMAN_ATTESTED
    when an applicable mechanical adapter exists, even if TEB
    incorrectly/stale-delegated it -- never merely trust TEB's own routing
    decision."""

    def test_mint_refuses_when_mechanical_adapter_applies(self):
        with self.assertRaises(ValueError):
            _mint_tier3(
                endpoint_host="researcher-store-a.myshopify.com",
                purpose="p", control_basis="c", human_attester="a",
                corroboration_evidence=[{
                    "kind": "NONCE_ECHO", "verified": True, "job_id": JOB_ID, "test_id": TEST_ID,
                    "endpoint_host": "researcher-store-a.myshopify.com", "origin_host": "127.0.0.1",
                }],
            )

    def test_validate_record_independently_rejects_stale_delegation(self):
        # Simulates a record that was minted BEFORE a mechanical adapter
        # existed for its host (or one that slipped past mint-time checks
        # some other way) -- validate_record must still independently
        # reject it on every subsequent use, never relying solely on the
        # mint-time check having already run.
        stale = {
            "engagement": {"job_id": JOB_ID, "test_id": TEST_ID},
            "asset": {"scheme": "https", "host": "researcher-store-a.myshopify.com", "port": 443, "path_prefix": "/"},
            "asset_tier": "TIER_3_TUNNEL",
            "provenance_method": "HUMAN_ATTESTED",
            "control_basis": "c", "purpose": "p",
            "corroboration_evidence": [{
                "kind": "NONCE_ECHO", "verified": True, "job_id": JOB_ID, "test_id": TEST_ID,
                "endpoint_host": "researcher-store-a.myshopify.com", "origin_host": "127.0.0.1",
            }],
            "tunnel_binding": {
                "endpoint_host": "researcher-store-a.myshopify.com", "endpoint_port": 443,
                "endpoint_scheme": "https", "origin_host": "127.0.0.1", "origin_port": 8080,
                "origin_scheme": "http",
            },
            "endpoint_provider_owned": True,
            "egress_beyond_loopback_excluded": True,
            "human_attester": "a", "third_party": False, "shared_asset": False,
            "issued_at": _utcnow().isoformat(),
            "expires_at": (_utcnow() + timedelta(seconds=900)).isoformat(),
            "superseded_by": None, "exclusions": [],
        }
        stale["record_hash"] = canonical_hash(stale)
        stale["record_id"] = _new_record_id(stale["record_hash"])

        ok, code, _ = validate_record(
            stale, job_id=JOB_ID, test_id=TEST_ID, asset=stale["asset"])
        self.assertFalse(ok)
        self.assertEqual(code, "MECHANICAL_ADAPTER_APPLIES")

    def test_opr_eligible_host_unaffected_by_adapter_precedence_check(self):
        # Sanity check: a genuinely OPR-eligible host (no adapter applies)
        # is completely unaffected by this check.
        record = _mint_tier0()
        ok, code, _ = validate_record(
            record, job_id=JOB_ID, test_id=TEST_ID, asset=record["asset"])
        self.assertTrue(ok)
        self.assertEqual(code, "VALID")


class TestHumanControlSeparation(unittest.TestCase):
    def test_ownership_does_not_grant_automation_or_safety_or_planned(self):
        record = _mint_tier0()
        wi = _safe_harbor_input(environment={
            "controlled_objects": [{
                "id": "self-hosted-server",
                "asset": {"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
                "ownership_method": "HUMAN_ATTESTED",
                "ownership_provenance_reference": {
                    "record_id": record["record_id"], "record_hash": record["record_hash"],
                },
            }],
        })
        r = evaluate_authorization_with_opr(wi, opr_records={record["record_id"]: record})
        dumped = json.dumps(r)
        for forbidden in ("AUTOMATION_PERMISSION", "SAFETY_CHECKPOINT", "FINDING_VALIDITY", "SUBMISSION_SIGNOFF"):
            self.assertNotIn(forbidden, dumped)
        # WorkerInput's own execution_status is never touched by this
        # worker -- it stays exactly what the caller supplied.
        self.assertEqual(wi["execution_status"], "PLANNED")
        self.assertEqual(set(r.keys()), CANONICAL_WORKER_RESULT_KEYS)

    def test_worker_cannot_mint_provenance(self):
        # Neither test-environment-builder nor safe-harbor-authorization-
        # verifier may ever MINT a HUMAN_ATTESTED record -- that capability
        # belongs to this worker (OPR) alone. Final blocker #1 hardening
        # means Safe Harbor now legitimately VALIDATES HUMAN_ATTESTED
        # provenance at its own boundary (its condition-4 ownership check
        # literally compares against the string "HUMAN_ATTESTED" and calls
        # the shared `validate_record`) -- that is the intended fix, not a
        # violation of this invariant. What must still never be true is
        # Safe Harbor calling either mint function, which would mean it
        # was creating provenance rather than checking it.
        import inspect
        import test_environment_builder as teb_module
        teb_source = inspect.getsource(teb_module)
        self.assertNotIn("HUMAN_ATTESTED", teb_source)
        self.assertNotIn("mint_tier0_record", teb_source)
        self.assertNotIn("mint_tier3_record", teb_source)

        import test_safe_harbor_authorization_verifier as safe_harbor_module
        safe_harbor_source = inspect.getsource(safe_harbor_module)
        self.assertNotIn("mint_tier0_record", safe_harbor_source)
        self.assertNotIn("mint_tier3_record", safe_harbor_source)
        # Safe Harbor validates (never mints) HUMAN_ATTESTED provenance at
        # its own boundary -- confirm the boundary check was actually wired
        # in (calls the shared, single validate_record implementation),
        # not merely claimed.
        self.assertIn("HUMAN_ATTESTED", safe_harbor_source)
        self.assertIn("validate_record", safe_harbor_source)


class TestZeroNetwork(unittest.TestCase):
    def test_no_network_call_sites_anywhere_in_this_module(self):
        import inspect
        source = "".join(
            inspect.getsource(fn) for fn in (
                classify_asset_locality, mint_tier0_record, mint_tier3_record, validate_record,
                generate_nonce_challenge, fingerprint_nonce, attempt_nonce_corroboration,
                evaluate_authorization_with_opr,
                _require_human_decision_channel, _require_adapter_not_applicable,
            )
        )
        for forbidden in ("socket.", "urllib.request", "http.client", "requests.", "transport("):
            self.assertNotIn(forbidden, source)


if __name__ == "__main__":
    unittest.main(verbosity=2)
