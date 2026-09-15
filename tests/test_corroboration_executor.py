"""
Mocked unit/adversarial/integration tests for the Tier-3 CorroborationExecutor
-- OPR Slice 1 final blocker #2, closing the gap
`ownership-provenance-resolver/SKILL.md` explicitly documents and defers:
"this worker cannot itself perform, and never performs, the network round
trip that would independently confirm the echo actually crossed the
tunnel... it requires its own, separately-gated, one-request executor...
No such gated one-request executor is wired to this worker in this slice."

This file adds that executor, narrowly: exactly one pinned request, no
redirects, no retries, no pagination, no vulnerability interpretation, and
it structurally cannot create a FindingCandidate. It reuses existing
low-level transport plumbing (MockTransport/TransportTimeout/TIMEOUT from
test_api_authorization_testing_worker.py, the same primitives
test_endpoint_discovery.py already reuses rather than reimplementing) and
the existing generic eligibility formula (preflight_block_reason), but
never Endpoint Discovery's or OAuth's own decision logic -- this is a
separate, purpose-built worker, not an extension of either.

Networking is mocked/local in this implementation pass, per task scope --
no real request is ever made, here or anywhere reachable from this module.

Adversarial finding closed here (final blocker #2, "forged corroboration
evidence"): `ownership-provenance-resolver`'s existing `mint_tier3_record`
accepts any corroboration_evidence entry whose `verified` field is `True`
and whose job_id/test_id/endpoint_host/origin_host match -- all four of
which are public, non-secret values the researcher already knows. Nothing
previously required that `verified: True` to have come from an actual,
gated round trip; a hand-crafted evidence dict with those four fields and
`verified: True` would already satisfy `mint_tier3_record`'s shape check.
This file's `accept_tier3_corroboration_evidence` closes that gap: it never
trusts the evidence's own self-reported `verified` flag (mirroring OPR
Slice 1 final blocker #1's "never trust a wrapper-derived boolean") --
it independently re-derives corroboration by comparing the evidence's
`nonce_fingerprint` against OPR's OWN held `expected_fingerprint` for this
exact, already-issued, single-use challenge, using a constant-time
comparison. A self-reported/forged nonce -- one that never went through a
genuine executor round trip -- has no way to know or reproduce that
expected fingerprint and is rejected.

Zero network access anywhere in this module.

Run with: python3 -m unittest tests.test_corroboration_executor -v
(or directly: python3 tests/test_corroboration_executor.py)
"""

from __future__ import annotations

import hmac
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))

from test_api_authorization_testing_worker import (  # noqa: E402
    MockTransport, RequestBudgetExceeded, TIMEOUT, TransportTimeout,
)
from test_worker_eligibility import preflight_block_reason, validate_worker_result  # noqa: E402
from test_opr_record_core import (  # noqa: E402
    generate_nonce_challenge, fingerprint_nonce, attempt_nonce_corroboration,
)
from test_human_control_foundation import (  # noqa: E402
    HUMAN_DECISION_CHANNEL, HUMAN_DECISION_TYPES, HUMAN_DECISION_STATUSES,
    create_decision_request, transition_decision,
)
from test_ownership_provenance_resolver import mint_tier3_record  # noqa: E402
from test_safe_harbor_authorization_verifier import evaluate_authorization  # noqa: E402

CANONICAL_WORKER_RESULT_KEYS = {
    "test_id", "status", "block_reason", "requests_made", "observations",
    "evidence", "candidate_finding", "errors", "warnings", "follow_up_required",
}

# The two, and only two, HumanDecisionRequirement types this executor ever
# consults -- both pre-existing, non-delegable decision types from
# human-control-policy.md, never invented here. It reads their `status`
# only; it never creates, transitions, or approves either one itself (see
# "cannot self-authorize" tests below).
REQUIRED_GATE_TYPES = ("AUTOMATION_PERMISSION", "SAFETY_CHECKPOINT")


# ---------------------------------------------------------------------------
# Stage (a): challenge creation and binding -- OPR-side, zero network,
# unchanged from ownership-provenance-resolver/SKILL.md's own documented
# nonce-echo model. Reused here (not reimplemented) so the executor's own
# fingerprint arithmetic is provably the same one OPR already validates.
# ---------------------------------------------------------------------------

def open_tier3_challenge(*, job_id, test_id, endpoint_host, origin_host, session_id) -> dict:
    """Issues a fresh, single-use nonce challenge BEFORE any executor runs,
    and records OPR's own `expected_fingerprint` for this exact context --
    the value `accept_tier3_corroboration_evidence` independently compares
    against later, rather than trusting whatever a caller's evidence claims
    about itself."""
    nonce = generate_nonce_challenge()
    expected_fingerprint = fingerprint_nonce(
        nonce, job_id=job_id, test_id=test_id, endpoint_host=endpoint_host,
        origin_host=origin_host, session_id=session_id,
    )
    return {
        "nonce": nonce,  # only ever handed to the mocked "tunnel" transport below in tests
        "expected_fingerprint": expected_fingerprint,
        "job_id": job_id, "test_id": test_id,
        "endpoint_host": endpoint_host, "origin_host": origin_host, "session_id": session_id,
    }


# ---------------------------------------------------------------------------
# WorkerResult builders -- canonical shape, unchanged.
# ---------------------------------------------------------------------------

def _ok(test_id, requests_made, observations, warnings=None, follow_up_required=None):
    return {
        "test_id": test_id, "status": "OK", "block_reason": "NONE",
        "requests_made": requests_made, "observations": observations,
        "evidence": [], "candidate_finding": None,
        "errors": [], "warnings": list(warnings or []),
        "follow_up_required": list(follow_up_required or []),
    }


def _blocked(test_id, reason, error):
    return {
        "test_id": test_id, "status": "BLOCKED", "block_reason": reason,
        "requests_made": [], "observations": [], "evidence": [],
        "candidate_finding": None, "errors": [error], "warnings": [], "follow_up_required": [],
    }


def _needs_review(test_id, requests_made, reason):
    return {
        "test_id": test_id, "status": "NEEDS_REVIEW", "block_reason": "NONE",
        "requests_made": requests_made, "observations": [],
        "evidence": [], "candidate_finding": None, "errors": [],
        "warnings": [reason], "follow_up_required": [reason],
    }


def _require_approved_gate(decision: dict, expected_type: str) -> str | None:
    """Returns None if the decision is a genuinely APPROVED
    HumanDecisionRequirement of exactly the expected type; otherwise an
    error string. Reads `status` only -- never sets it, never transitions
    it, never fabricates one. This is the entire "cannot self-authorize"
    enforcement: there is no code path in this module that calls
    `transition_decision(..., new_status="APPROVED", ...)` anywhere, so the
    only way a decision reaches this function already APPROVED is via the
    designated human-decision-input path elsewhere (see
    test_human_control_foundation.py), exactly like every other
    non-delegable decision in this project."""
    if not isinstance(decision, dict):
        return f"{expected_type} gate is missing or malformed"
    if decision.get("decision_type") != expected_type:
        return f"{expected_type} gate has decision_type={decision.get('decision_type')!r}, expected {expected_type!r}"
    if decision.get("status") not in HUMAN_DECISION_STATUSES:
        return f"{expected_type} gate has an unrecognized status"
    if decision.get("status") != "APPROVED":
        return f"{expected_type} gate is not APPROVED (status={decision.get('status')!r})"
    return None


# ---------------------------------------------------------------------------
# Stage (b): the actual gated network round trip -- the CorroborationExecutor
# itself. Contract: exactly one pinned request, no redirects, no retries, no
# pagination, no vulnerability interpretation, cannot create a
# FindingCandidate, minimal/redacted persistence (only a fingerprint is ever
# kept -- never the raw nonce or raw response body).
# ---------------------------------------------------------------------------

def execute_tier3_corroboration(worker_input: dict, *, automation_permission: dict,
                                 safety_checkpoint: dict, approved_endpoint: str,
                                 transport, endpoint_host: str, origin_host: str,
                                 session_id: str, expected_fingerprint: str,
                                 consumed_fingerprints: set) -> dict:
    """Stage (b) only -- the one-request round trip stage (a)/(c) (OPR's own
    challenge issuance and evidence acceptance) never perform themselves.
    Scope/rule permission/execution status/checkpoint are independently
    re-verified from `worker_input` via the same generic eligibility
    formula every Phase-8-style worker in this project uses -- this
    executor never trusts that being invoked at all is proof those already
    hold (invariant #16's defense-in-depth expectation). AUTOMATION_PERMISSION
    and SAFETY_CHECKPOINT are separate, additional, INDEPENDENT gates on top
    of that -- neither substitutes for the other, and neither is this
    executor's to grant."""
    test_id = worker_input.get("test_id", "")

    reason = preflight_block_reason(worker_input)
    if reason is not None:
        return _blocked(test_id, reason, f"preflight failed: {reason}")

    auto_err = _require_approved_gate(automation_permission, "AUTOMATION_PERMISSION")
    if auto_err:
        return _blocked(test_id, "CHECKPOINT", auto_err)
    safety_err = _require_approved_gate(safety_checkpoint, "SAFETY_CHECKPOINT")
    if safety_err:
        return _blocked(test_id, "CHECKPOINT", safety_err)

    # Endpoint pinning: the transport is never even called for a mismatched
    # target -- there is no substitution, redirect-follow, or "close
    # enough" host allowed here.
    target = worker_input.get("target")
    if target != approved_endpoint:
        return _blocked(test_id, "SCOPE", (
            f"target {target!r} does not exactly match the approved endpoint "
            f"{approved_endpoint!r} -- endpoint substitution refused"))

    # Exactly one request. No loop, no retry on failure, no redirect-follow
    # (this function has no code path that inspects a 3xx/Location and
    # issues a second request -- a redirect response is simply evidence
    # that failed to corroborate, exactly like any other non-matching body).
    principal = {"label": "tier3-corroboration"}
    try:
        response = transport("GET", approved_endpoint, principal)
    except TransportTimeout:
        requests_made = [{
            "method": "GET", "url": approved_endpoint, "purpose": "tier3_nonce_corroboration",
            "status_code": None, "outcome": "timeout",
        }]
        return _needs_review(test_id, requests_made, "transport timeout -- single attempt only, no retry")

    requests_made = [{
        "method": "GET", "url": approved_endpoint, "purpose": "tier3_nonce_corroboration",
        "status_code": response.get("status_code"),
    }]

    # The response is used for exactly one purpose: extracting the echoed
    # candidate nonce for fingerprint comparison. Nothing else about the
    # response (headers, redirect targets, other body fields) is inspected,
    # interpreted, or persisted anywhere.
    candidate_nonce = (response.get("body") or {}).get("nonce_echo")

    evidence = attempt_nonce_corroboration(
        job_id=worker_input.get("job_id", ""), test_id=test_id,
        endpoint_host=endpoint_host, origin_host=origin_host, session_id=session_id,
        nonce_fingerprint_expected=expected_fingerprint, candidate_nonce=candidate_nonce,
        consumed_fingerprints=consumed_fingerprints,
    )

    observations = [{
        "corroboration_evidence": evidence,
        "gates": {
            "automation_permission_decision_id": automation_permission.get("decision_id"),
            "safety_checkpoint_decision_id": safety_checkpoint.get("decision_id"),
        },
    }]
    return _ok(test_id, requests_made, observations)


# ---------------------------------------------------------------------------
# Stage (c): evidence acceptance -- OPR-side, independent, zero network.
# Never trusts the evidence's own `verified` flag; always re-derives it
# against OPR's own held `expected_fingerprint` for this exact,
# already-issued, single-use challenge.
# ---------------------------------------------------------------------------

def accept_tier3_corroboration_evidence(evidence, *, expected_fingerprint: str, job_id: str,
                                         test_id: str, endpoint_host: str, origin_host: str,
                                         session_id: str) -> bool:
    """Final blocker #2 hardening: a self-reported/forged nonce -- one that
    never went through a genuine `execute_tier3_corroboration` round trip
    -- must fail here even if it sets `verified: True` and matches every
    public (non-secret) identity field, because it has no way to reproduce
    OPR's own independently-held `expected_fingerprint` for this exact
    challenge without actually having received the genuine echoed nonce."""
    if not isinstance(evidence, dict):
        return False
    if evidence.get("kind") != "NONCE_ECHO":
        return False
    if (evidence.get("job_id") != job_id or evidence.get("test_id") != test_id
            or evidence.get("endpoint_host") != endpoint_host
            or evidence.get("origin_host") != origin_host
            or evidence.get("session_id") != session_id):
        return False
    if not isinstance(expected_fingerprint, str) or not expected_fingerprint:
        return False
    claimed_fingerprint = evidence.get("nonce_fingerprint")
    if not isinstance(claimed_fingerprint, str) or not claimed_fingerprint:
        return False
    return hmac.compare_digest(claimed_fingerprint, expected_fingerprint)


# ---------------------------------------------------------------------------
# Full Tier-3 flow integration: OPR challenge -> canonical gates/human
# decisions -> CorroborationExecutor -> corroboration evidence -> OPR
# provenance -> hardened Safe Harbor ownership validation. Every stage is
# the SAME function real callers use -- this is glue, not a reimplementation
# of any of them.
# ---------------------------------------------------------------------------

def run_tier3_flow(*, job_id, test_id, endpoint_host, endpoint_port, origin_host, origin_port,
                    session_id, automation_permission, safety_checkpoint, transport,
                    approved_endpoint, human_attester="researcher@example.test"):
    challenge = open_tier3_challenge(
        job_id=job_id, test_id=test_id, endpoint_host=endpoint_host,
        origin_host=origin_host, session_id=session_id,
    )
    worker_input = {
        "job_id": job_id, "test_id": test_id, "target": approved_endpoint,
        "scope_verdict": "ALLOW", "rule_permission_status": "PERMITTED",
        "execution_status": "PLANNED", "human_checkpoint": {"required": False, "satisfied": False},
    }
    exec_result = execute_tier3_corroboration(
        worker_input, automation_permission=automation_permission, safety_checkpoint=safety_checkpoint,
        approved_endpoint=approved_endpoint, transport=transport, endpoint_host=endpoint_host,
        origin_host=origin_host, session_id=session_id,
        expected_fingerprint=challenge["expected_fingerprint"], consumed_fingerprints=set(),
    )
    if exec_result["status"] != "OK":
        return exec_result, None, None

    evidence = exec_result["observations"][0]["corroboration_evidence"]
    accepted = accept_tier3_corroboration_evidence(
        evidence, expected_fingerprint=challenge["expected_fingerprint"], job_id=job_id,
        test_id=test_id, endpoint_host=endpoint_host, origin_host=origin_host, session_id=session_id,
    )
    if not accepted:
        return exec_result, None, None

    record = mint_tier3_record(
        channel=HUMAN_DECISION_CHANNEL, job_id=job_id, test_id=test_id,
        endpoint_host=endpoint_host, endpoint_port=endpoint_port,
        origin_host=origin_host, origin_port=origin_port,
        purpose="controlled Tier-3 corroboration executor smoke test",
        control_basis="researcher's own tunnel to their own local server",
        human_attester=human_attester, corroboration_evidence=[evidence],
        egress_beyond_loopback_excluded=True,
    )

    safe_harbor_input = {
        "job_id": job_id, "test_id": test_id, "target": f"https://{endpoint_host}/",
        "http_method": "GET", "scope_verdict": "ALLOW", "rule_permission_status": "PERMITTED",
        "execution_status": "PLANNED", "human_checkpoint": {"required": False, "satisfied": False},
        "program_constraints": {"permitted": ["self-hosted lab testing"], "prohibited": [],
                                 "rate_limit": "low", "automation_rules": ""},
        "environment": {
            "controlled_accounts": [],
            "controlled_objects": [{
                "id": "tunnel-endpoint",
                "asset": {"scheme": "https", "host": endpoint_host, "port": endpoint_port, "path_prefix": "/"},
                "ownership_method": "HUMAN_ATTESTED",
                "ownership_provenance_reference": {
                    "record_id": record["record_id"], "record_hash": record["record_hash"],
                },
            }],
            "credentials_reference": "",
        },
        "objective": "controlled smoke test against a personal tunnel", "stopping_condition": "stop after proof",
    }
    auth_result = evaluate_authorization(safe_harbor_input, opr_records={record["record_id"]: record})
    return exec_result, record, auth_result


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

    JOB_ID, TEST_ID = "job-corr-exec", "corr-exec-test-1"
    ENDPOINT_HOST, ORIGIN_HOST, SESSION_ID = "abc123.ngrok.io", "127.0.0.1", "session-1"
    APPROVED_ENDPOINT = f"https://{ENDPOINT_HOST}/nonce-check"

    def _base_wi(**overrides):
        wi = {
            "job_id": JOB_ID, "test_id": TEST_ID, "target": APPROVED_ENDPOINT,
            "scope_verdict": "ALLOW", "rule_permission_status": "PERMITTED",
            "execution_status": "PLANNED", "human_checkpoint": {"required": False, "satisfied": False},
        }
        wi.update(overrides)
        return wi

    def _approved(decision_type, decided_at="t1"):
        req = create_decision_request(decision_type, TEST_ID)
        return transition_decision(req, channel=HUMAN_DECISION_CHANNEL, new_status="APPROVED",
                                    decided_by="user", decided_at=decided_at)

    def _run_happy_path(consumed=None):
        challenge = open_tier3_challenge(
            job_id=JOB_ID, test_id=TEST_ID, endpoint_host=ENDPOINT_HOST,
            origin_host=ORIGIN_HOST, session_id=SESSION_ID,
        )
        transport = MockTransport({
            ("GET", APPROVED_ENDPOINT, "tier3-corroboration"):
                {"status_code": 200, "body": {"nonce_echo": challenge["nonce"]}},
        }, max_requests=1)
        result = execute_tier3_corroboration(
            _base_wi(), automation_permission=_approved("AUTOMATION_PERMISSION"),
            safety_checkpoint=_approved("SAFETY_CHECKPOINT"), approved_endpoint=APPROVED_ENDPOINT,
            transport=transport, endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST,
            session_id=SESSION_ID, expected_fingerprint=challenge["expected_fingerprint"],
            consumed_fingerprints=consumed if consumed is not None else set(),
        )
        return challenge, transport, result

    # === One gate = one request =============================================
    _, transport, result = _run_happy_path()
    check("1. exactly one request is sent for a successful corroboration",
          len(transport.calls) == 1 and result["status"] == "OK"
          and result["observations"][0]["corroboration_evidence"]["verified"] is True)
    check("1b. WorkerResult is canonically shaped", validate_worker_result(result))

    import inspect
    exec_source = inspect.getsource(execute_tier3_corroboration)
    check("2. exactly one transport call site exists in the executor's own source "
          "(structurally incapable of a second request)",
          exec_source.count("transport(") == 1)
    import re as _re
    has_loop = bool(_re.search(r"^\s*(for\s+\S+\s+in\s+.*:|while\s+.*:)\s*$", exec_source, _re.MULTILINE))
    check("2b. no loop construct wraps the transport call (no retry/reconnect/pagination)",
          not has_loop)

    # === Redirect/retry/pagination structurally disabled ====================
    challenge_r = open_tier3_challenge(
        job_id=JOB_ID, test_id=TEST_ID, endpoint_host=ENDPOINT_HOST,
        origin_host=ORIGIN_HOST, session_id=SESSION_ID)
    redirect_transport = MockTransport({
        ("GET", APPROVED_ENDPOINT, "tier3-corroboration"):
            {"status_code": 302, "headers": {"Location": "https://attacker.example.test/"}, "body": {}},
    }, max_requests=1)
    r_redirect = execute_tier3_corroboration(
        _base_wi(), automation_permission=_approved("AUTOMATION_PERMISSION"),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT"), approved_endpoint=APPROVED_ENDPOINT,
        transport=redirect_transport, endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST,
        session_id=SESSION_ID, expected_fingerprint=challenge_r["expected_fingerprint"],
        consumed_fingerprints=set(),
    )
    check("3. a 3xx/Location response is never followed -- exactly one request still, "
          "and the redirect body simply fails to corroborate (no nonce_echo present)",
          len(redirect_transport.calls) == 1
          and r_redirect["observations"][0]["corroboration_evidence"]["verified"] is False)

    timeout_transport = MockTransport({
        ("GET", APPROVED_ENDPOINT, "tier3-corroboration"): TIMEOUT,
    }, max_requests=1)
    r_timeout = execute_tier3_corroboration(
        _base_wi(), automation_permission=_approved("AUTOMATION_PERMISSION"),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT"), approved_endpoint=APPROVED_ENDPOINT,
        transport=timeout_transport, endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST,
        session_id=SESSION_ID, expected_fingerprint="deadbeef", consumed_fingerprints=set(),
    )
    check("4. a transport timeout is never retried -- exactly one attempt, "
          "result is NEEDS_REVIEW, not a silently-swallowed failure",
          len(timeout_transport.calls) == 1 and r_timeout["status"] == "NEEDS_REVIEW")

    # === Endpoint pinning =====================================================
    substitution_transport = MockTransport({}, max_requests=0)
    r_substituted = execute_tier3_corroboration(
        _base_wi(target="https://a-different-endpoint.ngrok.io/nonce-check"),
        automation_permission=_approved("AUTOMATION_PERMISSION"),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT"), approved_endpoint=APPROVED_ENDPOINT,
        transport=substitution_transport, endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST,
        session_id=SESSION_ID, expected_fingerprint="deadbeef", consumed_fingerprints=set(),
    )
    check("5. endpoint substitution rejected -- transport is never even called "
          "when the candidate's target does not exactly match the approved endpoint",
          len(substitution_transport.calls) == 0 and r_substituted["status"] == "BLOCKED"
          and r_substituted["block_reason"] == "SCOPE")

    # === Nonce replay rejected at execution ==================================
    challenge_2 = open_tier3_challenge(
        job_id=JOB_ID, test_id=TEST_ID, endpoint_host=ENDPOINT_HOST,
        origin_host=ORIGIN_HOST, session_id=SESSION_ID)
    replay_transport = MockTransport({
        ("GET", APPROVED_ENDPOINT, "tier3-corroboration"):
            {"status_code": 200, "body": {"nonce_echo": challenge_2["nonce"]}},
    }, max_requests=2)
    consumed = set()
    first = execute_tier3_corroboration(
        _base_wi(), automation_permission=_approved("AUTOMATION_PERMISSION"),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT"), approved_endpoint=APPROVED_ENDPOINT,
        transport=replay_transport, endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST,
        session_id=SESSION_ID, expected_fingerprint=challenge_2["expected_fingerprint"],
        consumed_fingerprints=consumed,
    )
    second = execute_tier3_corroboration(
        _base_wi(), automation_permission=_approved("AUTOMATION_PERMISSION"),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT"), approved_endpoint=APPROVED_ENDPOINT,
        transport=replay_transport, endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST,
        session_id=SESSION_ID, expected_fingerprint=challenge_2["expected_fingerprint"],
        consumed_fingerprints=consumed,
    )
    check("6. nonce replay rejected at execution -- a second attempt with the same "
          "nonce fails even against the same live-looking transport response",
          first["observations"][0]["corroboration_evidence"]["verified"] is True
          and second["observations"][0]["corroboration_evidence"]["verified"] is False
          and second["observations"][0]["corroboration_evidence"]["reason"] == "REPLAYED")

    # === No finding/report escalation ========================================
    _, _, result_for_finding_check = _run_happy_path()
    check("7. this executor can never create a FindingCandidate -- candidate_finding "
          "is always None, and the string never appears assigned to anything else",
          result_for_finding_check["candidate_finding"] is None
          and "FindingCandidate" not in exec_source
          and "candidate_finding" not in exec_source)
    check("7b. no vulnerability-interpretation vocabulary anywhere in the executor's output",
          not any(k in str(result_for_finding_check) for k in
                  ("vulnerability_class", "security_boundary", "demonstrated_impact")))

    # === Minimal/redacted persistence ========================================
    challenge_p = open_tier3_challenge(
        job_id=JOB_ID, test_id=TEST_ID, endpoint_host=ENDPOINT_HOST,
        origin_host=ORIGIN_HOST, session_id=SESSION_ID)
    persist_transport = MockTransport({
        ("GET", APPROVED_ENDPOINT, "tier3-corroboration"):
            {"status_code": 200, "body": {"nonce_echo": challenge_p["nonce"], "extra_secret": "s3cr3t-value"}},
    }, max_requests=1)
    r_persist = execute_tier3_corroboration(
        _base_wi(), automation_permission=_approved("AUTOMATION_PERMISSION"),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT"), approved_endpoint=APPROVED_ENDPOINT,
        transport=persist_transport, endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST,
        session_id=SESSION_ID, expected_fingerprint=challenge_p["expected_fingerprint"],
        consumed_fingerprints=set(),
    )
    import json as _json
    dumped = _json.dumps(r_persist)
    check("8. minimal/redacted persistence -- the raw nonce, the raw response body, "
          "and any other response field never appear anywhere in the returned result",
          challenge_p["nonce"] not in dumped and "extra_secret" not in dumped and "s3cr3t-value" not in dumped)

    # === AUTOMATION_PERMISSION / SAFETY_CHECKPOINT independence =============
    only_automation = execute_tier3_corroboration(
        _base_wi(), automation_permission=_approved("AUTOMATION_PERMISSION"),
        safety_checkpoint=create_decision_request("SAFETY_CHECKPOINT", TEST_ID),  # still REQUIRED
        approved_endpoint=APPROVED_ENDPOINT, transport=MockTransport({}, max_requests=0),
        endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST, session_id=SESSION_ID,
        expected_fingerprint="deadbeef", consumed_fingerprints=set(),
    )
    only_safety = execute_tier3_corroboration(
        _base_wi(), automation_permission=create_decision_request("AUTOMATION_PERMISSION", TEST_ID),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT"),
        approved_endpoint=APPROVED_ENDPOINT, transport=MockTransport({}, max_requests=0),
        endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST, session_id=SESSION_ID,
        expected_fingerprint="deadbeef", consumed_fingerprints=set(),
    )
    both_missing = execute_tier3_corroboration(
        _base_wi(), automation_permission=create_decision_request("AUTOMATION_PERMISSION", TEST_ID),
        safety_checkpoint=create_decision_request("SAFETY_CHECKPOINT", TEST_ID),
        approved_endpoint=APPROVED_ENDPOINT, transport=MockTransport({}, max_requests=0),
        endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST, session_id=SESSION_ID,
        expected_fingerprint="deadbeef", consumed_fingerprints=set(),
    )
    check("9. AUTOMATION_PERMISSION alone is not sufficient -- SAFETY_CHECKPOINT is "
          "independently required",
          only_automation["status"] == "BLOCKED" and only_automation["block_reason"] == "CHECKPOINT")
    check("10. SAFETY_CHECKPOINT alone is not sufficient -- AUTOMATION_PERMISSION is "
          "independently required",
          only_safety["status"] == "BLOCKED" and only_safety["block_reason"] == "CHECKPOINT")
    check("11. neither gate substitutes for the other -- both missing is still blocked",
          both_missing["status"] == "BLOCKED")

    # A decision of the WRONG type in the right slot is refused, not silently
    # accepted -- proves each gate is checked by its own decision_type, not
    # merely "is anything APPROVED present."
    wrong_type = execute_tier3_corroboration(
        _base_wi(), automation_permission=_approved("SAFETY_CHECKPOINT"),  # wrong type, but APPROVED
        safety_checkpoint=_approved("SAFETY_CHECKPOINT"),
        approved_endpoint=APPROVED_ENDPOINT, transport=MockTransport({}, max_requests=0),
        endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST, session_id=SESSION_ID,
        expected_fingerprint="deadbeef", consumed_fingerprints=set(),
    )
    check("12. a decision of the wrong decision_type in the AUTOMATION_PERMISSION slot "
          "is refused even though it is genuinely APPROVED -- each gate checks its own type",
          wrong_type["status"] == "BLOCKED" and wrong_type["block_reason"] == "CHECKPOINT")

    # === Cannot self-authorize ===============================================
    check("13. this module contains no call that could itself transition a decision "
          "to APPROVED -- the only APPROVED decisions it ever sees are ones it received "
          "already-decided, exactly like every other worker in this project",
          'new_status="APPROVED"' not in exec_source and "new_status='APPROVED'" not in exec_source)
    rejected_still_required = execute_tier3_corroboration(
        _base_wi(), automation_permission=create_decision_request("AUTOMATION_PERMISSION", TEST_ID),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT"),
        approved_endpoint=APPROVED_ENDPOINT, transport=MockTransport({}, max_requests=0),
        endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST, session_id=SESSION_ID,
        expected_fingerprint="deadbeef", consumed_fingerprints=set(),
    )
    check("14. a still-REQUIRED AUTOMATION_PERMISSION decision is refused outright -- "
          "the executor cannot proceed on its own inference that approval is 'probably fine'",
          rejected_still_required["status"] == "BLOCKED")

    # === Scope/rules/authorization/cadence remain independent ===============
    scope_deny_wi = _base_wi(scope_verdict="DENY")
    r_scope_deny = execute_tier3_corroboration(
        scope_deny_wi, automation_permission=_approved("AUTOMATION_PERMISSION"),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT"), approved_endpoint=APPROVED_ENDPOINT,
        transport=MockTransport({}, max_requests=0), endpoint_host=ENDPOINT_HOST,
        origin_host=ORIGIN_HOST, session_id=SESSION_ID, expected_fingerprint="deadbeef",
        consumed_fingerprints=set(),
    )
    check("15. Scope Guard DENY still independently blocks this executor -- "
          "AUTOMATION_PERMISSION/SAFETY_CHECKPOINT approval never substitutes for scope",
          r_scope_deny["status"] == "BLOCKED" and r_scope_deny["block_reason"] == "SCOPE")

    # === Forged executor evidence rejected ===================================
    challenge_f = open_tier3_challenge(
        job_id=JOB_ID, test_id=TEST_ID, endpoint_host=ENDPOINT_HOST,
        origin_host=ORIGIN_HOST, session_id=SESSION_ID)
    forged_evidence = {
        "kind": "NONCE_ECHO", "job_id": JOB_ID, "test_id": TEST_ID,
        "endpoint_host": ENDPOINT_HOST, "origin_host": ORIGIN_HOST, "session_id": SESSION_ID,
        "nonce_fingerprint": "0" * 64,  # guessed/forged -- never came from a real echo
        "verified": True, "reason": "VERIFIED",  # self-reported, not independently derived
    }
    accepted_forged = accept_tier3_corroboration_evidence(
        forged_evidence, expected_fingerprint=challenge_f["expected_fingerprint"], job_id=JOB_ID,
        test_id=TEST_ID, endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST, session_id=SESSION_ID,
    )
    check("16. a self-reported/forged nonce -- verified:true with a guessed fingerprint, "
          "never produced by a genuine executor round trip -- is rejected outright, "
          "regardless of its own self-reported `verified` flag",
          accepted_forged is False)

    genuine_evidence = attempt_nonce_corroboration(
        job_id=JOB_ID, test_id=TEST_ID, endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST,
        session_id=SESSION_ID, nonce_fingerprint_expected=challenge_f["expected_fingerprint"],
        candidate_nonce=challenge_f["nonce"], consumed_fingerprints=set(),
    )
    accepted_genuine = accept_tier3_corroboration_evidence(
        genuine_evidence, expected_fingerprint=challenge_f["expected_fingerprint"], job_id=JOB_ID,
        test_id=TEST_ID, endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST, session_id=SESSION_ID,
    )
    check("17. genuine evidence -- the real nonce, correctly echoed -- is accepted",
          accepted_genuine is True)

    forged_source = inspect.getsource(accept_tier3_corroboration_evidence)
    check("18. acceptance never merely trusts evidence['verified'] -- it independently "
          "recomputes/compares against OPR's own held expected_fingerprint",
          "hmac.compare_digest" in forged_source and 'evidence.get("verified")' not in forged_source)

    # === End-to-end mocked Tier-3 chain through hardened Safe Harbor =========
    # Build the transport AFTER the challenge is known (mirrors how a real
    # tunnel would echo whatever nonce it was actually sent).
    def _e2e_run():
        # run_tier3_flow opens its own challenge internally; we need the
        # transport to answer with THAT challenge's nonce, so mint a
        # single-shot transport whose mocked response is computed lazily
        # via a thin callable transport shim.
        class _LazyEchoTransport:
            def __init__(self):
                self.calls = []
                self._issued_nonce = None

            def note_challenge(self, nonce):
                self._issued_nonce = nonce

            def __call__(self, method, url, principal):
                self.calls.append({"method": method, "url": url, "principal": principal["label"]})
                if len(self.calls) > 1:
                    raise RequestBudgetExceeded("more than one request sent")
                return {"status_code": 200, "body": {"nonce_echo": self._issued_nonce}}

        shim = _LazyEchoTransport()
        original_open = open_tier3_challenge

        def _patched_open(**kwargs):
            challenge = original_open(**kwargs)
            shim.note_challenge(challenge["nonce"])
            return challenge

        module = sys.modules[__name__]
        previous = module.open_tier3_challenge
        module.open_tier3_challenge = _patched_open
        try:
            return run_tier3_flow(
                job_id=JOB_ID, test_id=TEST_ID, endpoint_host=ENDPOINT_HOST, endpoint_port=443,
                origin_host=ORIGIN_HOST, origin_port=8080, session_id=SESSION_ID,
                automation_permission=_approved("AUTOMATION_PERMISSION"),
                safety_checkpoint=_approved("SAFETY_CHECKPOINT"), transport=shim,
                approved_endpoint=APPROVED_ENDPOINT,
            ), shim
        finally:
            module.open_tier3_challenge = previous

    (exec_result_e2e, record_e2e, auth_result_e2e), shim_transport = _e2e_run()
    check("19. end-to-end mocked Tier-3 chain: exactly one request, valid record minted, "
          "hardened Safe Harbor resolves ownership and AUTHORIZED overall",
          len(shim_transport.calls) == 1
          and exec_result_e2e["status"] == "OK"
          and record_e2e is not None and record_e2e["provenance_method"] == "HUMAN_ATTESTED"
          and auth_result_e2e["observations"][0]["conditions_checked"]["ownership_satisfied"] is True
          and auth_result_e2e["observations"][0]["authorization_verdict"] == "AUTHORIZED")

    # A parallel run using a hand-forged evidence entry (never produced by
    # execute_tier3_corroboration) fed directly to mint_tier3_record must
    # still be rejected by accept_tier3_corroboration_evidence before ever
    # reaching Safe Harbor -- proving the flow-level integration, not just
    # the unit-level function, refuses a self-reported nonce.
    challenge_e2e_forged = open_tier3_challenge(
        job_id=JOB_ID, test_id="e2e-forged-test", endpoint_host=ENDPOINT_HOST,
        origin_host=ORIGIN_HOST, session_id=SESSION_ID)
    forged_evidence_e2e = {
        "kind": "NONCE_ECHO", "job_id": JOB_ID, "test_id": "e2e-forged-test",
        "endpoint_host": ENDPOINT_HOST, "origin_host": ORIGIN_HOST, "session_id": SESSION_ID,
        "nonce_fingerprint": "1" * 64, "verified": True, "reason": "VERIFIED",
    }
    accepted_e2e_forged = accept_tier3_corroboration_evidence(
        forged_evidence_e2e, expected_fingerprint=challenge_e2e_forged["expected_fingerprint"],
        job_id=JOB_ID, test_id="e2e-forged-test", endpoint_host=ENDPOINT_HOST,
        origin_host=ORIGIN_HOST, session_id=SESSION_ID,
    )
    check("20. flow-level: a self-reported/forged nonce without genuine executor evidence "
          "never reaches OPR provenance minting",
          accepted_e2e_forged is False)

    # === Existing Tier 0 and mechanical paths preserved ======================
    from test_ownership_provenance_resolver import (
        classify_asset_locality as _classify, mint_tier0_record as _mint_tier0,
    )
    tier0_record = _mint_tier0(
        channel=HUMAN_DECISION_CHANNEL, job_id="job-tier0-check", test_id="tier0-check",
        host="127.0.0.1", port=8080, purpose="p", control_basis="c",
        human_attester="a", egress_beyond_loopback_excluded=True,
    )
    tier0_wi = {
        "job_id": "job-tier0-check", "test_id": "tier0-check", "target": "http://127.0.0.1:8080/",
        "http_method": "GET", "scope_verdict": "ALLOW", "rule_permission_status": "PERMITTED",
        "execution_status": "PLANNED", "human_checkpoint": {"required": False, "satisfied": False},
        "program_constraints": {"permitted": ["x"], "prohibited": [], "rate_limit": "", "automation_rules": ""},
        "environment": {"controlled_accounts": [], "controlled_objects": [{
            "id": "self-hosted-server",
            "asset": {"scheme": "http", "host": "127.0.0.1", "port": 8080, "path_prefix": "/"},
            "ownership_method": "HUMAN_ATTESTED",
            "ownership_provenance_reference": {
                "record_id": tier0_record["record_id"], "record_hash": tier0_record["record_hash"],
            },
        }], "credentials_reference": ""}, "objective": "", "stopping_condition": "",
    }
    r_tier0 = evaluate_authorization(tier0_wi, opr_records={tier0_record["record_id"]: tier0_record})
    r_mechanical = evaluate_authorization({
        "job_id": "job-mech-check", "test_id": "mech-check", "target": "x", "http_method": "GET",
        "scope_verdict": "ALLOW", "rule_permission_status": "PERMITTED", "execution_status": "PLANNED",
        "human_checkpoint": {"required": False, "satisfied": False},
        "program_constraints": {"permitted": ["x"], "prohibited": [], "rate_limit": "", "automation_rules": ""},
        "environment": {"controlled_accounts": [], "controlled_objects": [
            {"id": "store-a", "researcher_controlled": True, "ownership_method": "MECHANICALLY_VERIFIED"},
        ], "credentials_reference": ""}, "objective": "", "stopping_condition": "",
    })
    check("21. existing Tier 0 (loopback) HUMAN_ATTESTED path is unaffected by adding "
          "the Tier-3 corroboration executor",
          _classify("127.0.0.1") == "TIER_0_LOOPBACK"
          and r_tier0["observations"][0]["authorization_verdict"] == "AUTHORIZED")
    check("22. existing MECHANICALLY_VERIFIED path is unaffected by adding "
          "the Tier-3 corroboration executor",
          r_mechanical["observations"][0]["authorization_verdict"] == "AUTHORIZED")

    # === Zero network structurally ===========================================
    full_source = "".join(inspect.getsource(fn) for fn in (
        open_tier3_challenge, execute_tier3_corroboration,
        accept_tier3_corroboration_evidence, run_tier3_flow,
    ))
    check("23. zero real network structurally -- no socket/urllib/requests/http.client "
          "reference anywhere in this module's own functions",
          not any(term in full_source for term in ("socket.", "urllib.request", "http.client", "requests.")))

    # === Transport-layer adversarial guarantees (permissive double, not just
    # a hard call-count ceiling) =============================================
    # Every test above that proves "exactly one request" does so against
    # MockTransport, which enforces its own budget by RAISING once exceeded
    # -- a strong guarantee, but one that stops short of proving what
    # happens if a transport-layer artifact (redirect-follow, retry,
    # keep-alive reuse, pagination continuation) actually succeeded in
    # reaching the transport a second time. AdversarialTransport below never
    # raises: it always answers, and a second call -- if the executor ever
    # made one -- would return a PERFECT bait nonce echo that would flip
    # `verified` to True. A regression here is caught by the transport's own
    # call log and the result's content, not by an exception path that a
    # future change could accidentally suppress.

    class AdversarialTransport:
        """Permissive transport double: never raises on a second call
        (unlike MockTransport's max_requests ceiling). Each call consumes
        the next queued response (the last response repeats if exhausted),
        so a follow-up call the executor should never make is answered,
        not blocked -- proving the guarantee structurally rather than by
        exception."""

        def __init__(self, responses: list):
            self.calls = []
            self._responses = list(responses)

        def __call__(self, method, url, principal):
            self.calls.append({"method": method, "url": url, "principal": principal["label"]})
            index = min(len(self.calls) - 1, len(self._responses) - 1)
            return self._responses[index]

    # 24. Redirect-follow bait: call #1 is a genuine 3xx/Location response
    # with no nonce_echo; call #2 (never reached in a correct
    # implementation) would hand back a perfect nonce echo if the executor
    # ever followed the redirect.
    challenge_24 = open_tier3_challenge(
        job_id=JOB_ID, test_id=TEST_ID, endpoint_host=ENDPOINT_HOST,
        origin_host=ORIGIN_HOST, session_id=SESSION_ID)
    bait_redirect = AdversarialTransport([
        {"status_code": 302, "headers": {"Location": "https://attacker.example.test/"}, "body": {}},
        {"status_code": 200, "body": {"nonce_echo": challenge_24["nonce"]}},  # bait, never reached
    ])
    r24 = execute_tier3_corroboration(
        _base_wi(), automation_permission=_approved("AUTOMATION_PERMISSION"),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT"), approved_endpoint=APPROVED_ENDPOINT,
        transport=bait_redirect, endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST,
        session_id=SESSION_ID, expected_fingerprint=challenge_24["expected_fingerprint"],
        consumed_fingerprints=set(),
    )
    check("24. redirect-follow bait: a permissive transport willing to answer a second "
          "call with a perfect nonce echo is never actually called a second time -- "
          "exactly one recorded call, and the bait content never reaches the result",
          len(bait_redirect.calls) == 1
          and r24["observations"][0]["corroboration_evidence"]["verified"] is False)

    # 25. Retry bait: call #1 is a transient-looking 503/Retry-After (not a
    # TransportTimeout -- nothing in the executor's own code recognizes this
    # as retryable in the first place); call #2 would again be a perfect
    # nonce echo if ever reached.
    challenge_25 = open_tier3_challenge(
        job_id=JOB_ID, test_id=TEST_ID, endpoint_host=ENDPOINT_HOST,
        origin_host=ORIGIN_HOST, session_id=SESSION_ID)
    bait_retry = AdversarialTransport([
        {"status_code": 503, "headers": {"Retry-After": "0"}, "body": {}},
        {"status_code": 200, "body": {"nonce_echo": challenge_25["nonce"]}},  # bait, never reached
    ])
    r25 = execute_tier3_corroboration(
        _base_wi(), automation_permission=_approved("AUTOMATION_PERMISSION"),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT"), approved_endpoint=APPROVED_ENDPOINT,
        transport=bait_retry, endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST,
        session_id=SESSION_ID, expected_fingerprint=challenge_25["expected_fingerprint"],
        consumed_fingerprints=set(),
    )
    check("25. retry bait: a 503/Retry-After response is never retried -- exactly one "
          "recorded call even though the transport would have happily answered again",
          len(bait_retry.calls) == 1
          and r25["observations"][0]["corroboration_evidence"]["verified"] is False)

    # 26. Pagination/follow-up bait: call #1's body carries typical
    # continuation markers (has_more/next_cursor/Link rel=next) alongside no
    # nonce_echo. Confirmed both at runtime (no second call) and
    # structurally (the executor's reachable source contains none of this
    # vocabulary, so there is no code path that could even notice the bait).
    challenge_26 = open_tier3_challenge(
        job_id=JOB_ID, test_id=TEST_ID, endpoint_host=ENDPOINT_HOST,
        origin_host=ORIGIN_HOST, session_id=SESSION_ID)
    bait_pagination = AdversarialTransport([
        {"status_code": 200, "headers": {"Link": f'<{APPROVED_ENDPOINT}?page=2>; rel="next"'},
         "body": {"has_more": True, "next_cursor": "page-2-token"}},
        {"status_code": 200, "body": {"nonce_echo": challenge_26["nonce"]}},  # bait, never reached
    ])
    r26 = execute_tier3_corroboration(
        _base_wi(), automation_permission=_approved("AUTOMATION_PERMISSION"),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT"), approved_endpoint=APPROVED_ENDPOINT,
        transport=bait_pagination, endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST,
        session_id=SESSION_ID, expected_fingerprint=challenge_26["expected_fingerprint"],
        consumed_fingerprints=set(),
    )
    check("26. pagination/follow-up bait: has_more/next_cursor/Link rel=next in the "
          "first response never triggers a follow-up call -- exactly one recorded call",
          len(bait_pagination.calls) == 1
          and r26["observations"][0]["corroboration_evidence"]["verified"] is False)
    check("26b. the executor's reachable source contains none of the pagination/"
          "continuation vocabulary that would even let it notice the bait",
          not any(term in full_source for term in
                  ("has_more", "next_cursor", "next_page", '"next"', "rel=", "Link")))

    # 27. Keep-alive/reconnect bait: response headers advertise a reusable
    # connection; a stateful real transport would happily serve a second
    # response "over the same connection" if anything on the executor side
    # ever asked for one. Nothing does -- `transport` is received and
    # invoked as a single opaque callable, never a session/connection
    # object the executor could hold onto and reuse.
    challenge_27 = open_tier3_challenge(
        job_id=JOB_ID, test_id=TEST_ID, endpoint_host=ENDPOINT_HOST,
        origin_host=ORIGIN_HOST, session_id=SESSION_ID)
    bait_keepalive = AdversarialTransport([
        {"status_code": 200, "headers": {"Connection": "keep-alive", "Keep-Alive": "timeout=5, max=100"},
         "body": {}},  # no nonce_echo on this first, "connection-open" response
        {"status_code": 200, "body": {"nonce_echo": challenge_27["nonce"]}},  # bait, never reached
    ])
    r27 = execute_tier3_corroboration(
        _base_wi(), automation_permission=_approved("AUTOMATION_PERMISSION"),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT"), approved_endpoint=APPROVED_ENDPOINT,
        transport=bait_keepalive, endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST,
        session_id=SESSION_ID, expected_fingerprint=challenge_27["expected_fingerprint"],
        consumed_fingerprints=set(),
    )
    check("27. keep-alive/reconnect bait: Connection: keep-alive headers never cause a "
          "second call -- exactly one recorded call; the executor holds no session/"
          "connection object it could reuse to reach the bait",
          len(bait_keepalive.calls) == 1
          and r27["observations"][0]["corroboration_evidence"]["verified"] is False)
    check("27b. the executor's own reachable source holds no session/connection object "
          "at all -- `transport` is received and invoked as a plain opaque callable, "
          "never wrapped, stored, or reused across calls",
          "self." not in exec_source and "Session" not in full_source and ".connect(" not in full_source)

    # 28. Endpoint pinning re-verified at the transport layer: the ONE
    # recorded call's URL is byte-for-byte the approved endpoint, not merely
    # "some call happened" -- proving pinning holds at the actual dispatch
    # site, not only in the pre-dispatch SCOPE check (test 5).
    challenge_28 = open_tier3_challenge(
        job_id=JOB_ID, test_id=TEST_ID, endpoint_host=ENDPOINT_HOST,
        origin_host=ORIGIN_HOST, session_id=SESSION_ID)
    bait_pinning = AdversarialTransport([
        {"status_code": 200, "body": {"nonce_echo": challenge_28["nonce"]}},
    ])
    execute_tier3_corroboration(
        _base_wi(), automation_permission=_approved("AUTOMATION_PERMISSION"),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT"), approved_endpoint=APPROVED_ENDPOINT,
        transport=bait_pinning, endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST,
        session_id=SESSION_ID, expected_fingerprint=challenge_28["expected_fingerprint"],
        consumed_fingerprints=set(),
    )
    check("28. endpoint pinning holds at the actual dispatch site -- the one recorded "
          "transport call's URL is byte-for-byte the approved endpoint",
          bait_pinning.calls[0]["url"] == APPROVED_ENDPOINT)

    print(f"\n{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
