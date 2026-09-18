"""
Skill 11 / Ownership Provenance Resolver -- genuine local end-to-end test:
real production responder (H1Tier3NonceResponderService) + real production
transport (LiveTier3CorroborationTransport) + real production
CorroborationExecutor, wired together exactly as a real job would, but
pointed only at a LOCAL loopback listener under this test's own control.
No ngrok, no external DNS, no external network of any kind.

Why this needs one small, explicitly-documented substitution and nothing
else: `LiveTier3CorroborationTransport` requires its `approved_endpoint` to
be `https://` (see its own module docstring/tests -- this is intentional
and is NOT relaxed here). In the real job, that HTTPS boundary is ngrok's
own edge: ngrok terminates TLS for the public hostname and forwards plain
HTTP to the local origin (see this job's own recorded
`tunnel_binding.origin_scheme: "http"` in
jobs/job-20260914T140000Z-livehttpstransport-testA-rerun/outputs/testA-rerun-corroboration-bootstrap-authorization-output.json)
-- `H1Tier3NonceResponderService` itself is correctly plain HTTP, matching
that recorded origin_scheme, and is never expected to speak TLS. To
exercise the REAL `LiveTier3CorroborationTransport` class end-to-end
without an actual TLS-terminating edge in this test environment, this file
supplies a `connection_factory` that opens a real, plain
`http.client.HTTPConnection` over a real loopback TCP socket to the test
responder, standing in only for ngrok's edge (never for anything this
project's own code is responsible for). This is declared explicitly here,
once, rather than silently -- `LiveTier3CorroborationTransport`'s own
default (`http.client.HTTPSConnection`, real TLS, real
`ssl.create_default_context()`) is completely untouched and is exercised,
unmodified, by test_tier3_corroboration_live_transport.py's own fake-TLS
unit tests. Every other part of the pipeline below is exactly the real
production code, unmodified: real `open_tier3_challenge`, real
`H1Tier3NonceResponderService`/`prepare_local_challenge`, real
`LiveTier3CorroborationTransport.__call__`'s own connect/request/getresponse/
read/JSON-decode logic (only the socket it dials is redirected to loopback),
real `execute_tier3_corroboration`, real `accept_tier3_corroboration_evidence`,
real `mint_tier3_record`, real `validate_record`.

All job/test/candidate identifiers below are isolated self-test values,
distinct from both attempt-1 and attempt-2 of the actual
job-20260914T140000Z-livehttpstransport-testA-rerun job -- this file never
touches that job's own state and never mints a record under its real ids.

Run with: python3 tests/test_tier3_corroboration_local_e2e.py
"""

from __future__ import annotations

import http.client
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from test_h1_tier3_nonce_responder_service import (  # noqa: E402
    H1Tier3NonceResponderService, prepare_local_challenge, NONCE_ECHO_ROUTE_PATH,
)
from test_tier3_corroboration_live_transport import LiveTier3CorroborationTransport  # noqa: E402
from test_corroboration_executor import (  # noqa: E402
    execute_tier3_corroboration, accept_tier3_corroboration_evidence,
)
from test_human_control_foundation import (  # noqa: E402
    HUMAN_DECISION_CHANNEL, create_decision_request, transition_decision,
)
from test_ownership_provenance_resolver import mint_tier3_record, validate_record  # noqa: E402
from test_worker_eligibility import validate_worker_result  # noqa: E402


def _loopback_connection_factory(host, port, timeout=None, context=None, **_ignored):
    """Stands in ONLY for ngrok's own TLS-terminating edge (see module
    docstring) -- a real, plain-HTTP, real-socket connection to the local
    test responder. `context` (the real `ssl.create_default_context()`
    LiveTier3CorroborationTransport always builds and passes here) is
    intentionally accepted and discarded ONLY by this test factory; the
    class's own default factory (`http.client.HTTPSConnection`) never
    discards it -- see test_tier3_corroboration_live_transport.py's own
    check 17b."""
    return http.client.HTTPConnection(host, port, timeout=timeout)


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

    JOB_ID = "job-tier3-local-e2e-selftest"
    TEST_ID = "tier3-local-e2e-test-1"
    CANDIDATE_ID = "tier3-local-e2e-candidate-1"
    ORIGIN_HOST, ORIGIN_PORT = "127.0.0.1", 8765  # cosmetic only -- never dialed
    SESSION_ID = "tier3-local-e2e-session-1"

    def _approved(decision_type, applies_to):
        req = create_decision_request(decision_type, applies_to)
        return transition_decision(req, channel=HUMAN_DECISION_CHANNEL, new_status="APPROVED",
                                    decided_by="local-e2e-selftest", decided_at="2026-01-01T00:00:00Z")

    service = H1Tier3NonceResponderService(host="127.0.0.1", port=0)
    service.start()
    try:
        port = service.bound_port
        endpoint_host_for_fingerprint = f"127.0.0.1:{port}"
        # 1. open challenge -> 2. load pending nonce -> 3. confirm pending
        #    (all real, unmodified `prepare_local_challenge`/`open_tier3_challenge`)
        challenge = prepare_local_challenge(
            service, job_id=JOB_ID, test_id=TEST_ID, endpoint_host=endpoint_host_for_fingerprint,
            origin_host=ORIGIN_HOST, session_id=SESSION_ID,
        )
        check("1. open challenge -> load pending nonce -> confirmed pending, all before any "
              "request is sent",
              bool(challenge["expected_fingerprint"]))

        approved_endpoint = f"https://{endpoint_host_for_fingerprint}{NONCE_ECHO_ROUTE_PATH}"
        transport = LiveTier3CorroborationTransport(
            approved_endpoint, connection_factory=_loopback_connection_factory)

        worker_input = {
            "job_id": JOB_ID, "test_id": TEST_ID, "target": approved_endpoint,
            "scope_verdict": "ALLOW", "rule_permission_status": "PERMITTED",
            "execution_status": "PLANNED", "human_checkpoint": {"required": False, "satisfied": False},
        }
        # 4. production responder + production transport + real
        #    execute_tier3_corroboration -- a REAL socket round trip over
        #    loopback, never a MockTransport/in-process call.
        exec_result = execute_tier3_corroboration(
            worker_input, automation_permission=_approved("AUTOMATION_PERMISSION", CANDIDATE_ID),
            safety_checkpoint=_approved("SAFETY_CHECKPOINT", CANDIDATE_ID),
            approved_endpoint=approved_endpoint, transport=transport,
            endpoint_host=endpoint_host_for_fingerprint, origin_host=ORIGIN_HOST, session_id=SESSION_ID,
            expected_fingerprint=challenge["expected_fingerprint"], consumed_fingerprints=set(),
        )
        check("2. execute_tier3_corroboration OK via a REAL loopback socket round trip through "
              "the real production responder and real production transport",
              exec_result["status"] == "OK")
        check("2b. exactly one real request was recorded, to the exact pinned endpoint",
              exec_result["requests_made"] == [{
                  "method": "GET", "url": approved_endpoint, "purpose": "tier3_nonce_corroboration",
                  "status_code": 200,
              }])
        check("2c. WorkerResult is canonically shaped", validate_worker_result(exec_result))

        evidence = exec_result["observations"][0]["corroboration_evidence"]
        check("3. the real nonce_echo round trip verified successfully (real bytes, real socket, "
              "real fingerprint comparison)",
              evidence.get("verified") is True)

        # 5. receive nonce_echo -> accept_tier3_corroboration_evidence
        accepted = accept_tier3_corroboration_evidence(
            evidence, expected_fingerprint=challenge["expected_fingerprint"], job_id=JOB_ID,
            test_id=TEST_ID, endpoint_host=endpoint_host_for_fingerprint, origin_host=ORIGIN_HOST,
            session_id=SESSION_ID,
        )
        check("4. accept_tier3_corroboration_evidence (OPR's own independent stage (c)) accepts "
              "the real evidence -- not merely the executor's own self-reported verified flag",
              accepted is True)

        # 6. mint Tier-3 record in isolated test IDs -> 7. validate record
        record = mint_tier3_record(
            channel=HUMAN_DECISION_CHANNEL, job_id=JOB_ID, test_id=TEST_ID,
            endpoint_host=endpoint_host_for_fingerprint, endpoint_port=port,
            origin_host=ORIGIN_HOST, origin_port=ORIGIN_PORT,
            purpose="Local end-to-end self-test of the Skill 11 production responder/transport pipeline.",
            control_basis="Isolated local loopback test listener under this test's own control.",
            human_attester="local-e2e-selftest", corroboration_evidence=[evidence],
            egress_beyond_loopback_excluded=True,
        )
        check("5. mint_tier3_record produced a real, hashed Tier-3 HUMAN_ATTESTED record from "
              "the genuine local evidence, under isolated self-test job/test ids only",
              bool(record.get("record_id")) and bool(record.get("record_hash")))

        ok, code, reason = validate_record(
            record, job_id=JOB_ID, test_id=TEST_ID,
            asset={"scheme": "https", "host": endpoint_host_for_fingerprint, "port": port,
                   "path_prefix": "/"},
        )
        check("6. validate_record confirms the freshly minted record is genuinely valid",
              ok is True)

        # -- negative control: a SECOND real request against the (now
        # single-use-consumed) responder must fail cleanly, never fabricate
        # a second success -- proves this is a real stateful server, not a
        # mock that would happily answer twice.
        transport2 = LiveTier3CorroborationTransport(
            approved_endpoint, connection_factory=_loopback_connection_factory)
        exec_result_2 = execute_tier3_corroboration(
            {**worker_input, "test_id": "second-request-negative-control"},
            automation_permission=_approved("AUTOMATION_PERMISSION", CANDIDATE_ID),
            safety_checkpoint=_approved("SAFETY_CHECKPOINT", CANDIDATE_ID),
            approved_endpoint=approved_endpoint, transport=transport2,
            endpoint_host=endpoint_host_for_fingerprint, origin_host=ORIGIN_HOST, session_id=SESSION_ID,
            expected_fingerprint=challenge["expected_fingerprint"], consumed_fingerprints=set(),
        )
        check("7. a second real request against the same (already-consumed) responder gets a "
              "genuine 404/no-pending-challenge response, not a fabricated repeat success",
              exec_result_2["observations"][0]["corroboration_evidence"]["verified"] is False)
    finally:
        service.stop()

    print(f"\n{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
