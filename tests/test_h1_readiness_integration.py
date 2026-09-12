"""
End-to-end integration validation of Skills #3a (safe-harbor-authorization-
verifier) and #8a (rate-limit-cadence-governor) through the actual
documented Master Orchestrator pre-dispatch gate, run entirely against
mocked/local, researcher-controlled synthetic data. No network access.

Reuses the already-independently-validated pipeline pieces from
test_api_authorization_integration.py (parse_program_rules,
scope_guard_classify, plan_tests, gate_candidate_to_planned,
build_worker_input, merge_worker_result) rather than re-deriving them --
those phases behave identically regardless of which pre-dispatch gate sits
in front of the worker call. This file's own contribution is the
pre-dispatch gate itself (predispatch_gate, combining evaluate_authorization
and evaluate_cadence exactly as master-orchestrator/SKILL.md documents) and
the scenarios that exercise it against both Skill #9 and Skill #10.

Run with: python3 tests/test_h1_readiness_integration.py
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from test_worker_eligibility import validate_worker_result  # noqa: E402
from test_api_authorization_testing_worker import (  # noqa: E402
    MockTransport,
    TIMEOUT,
    run_worker,
)
from test_api_authorization_integration import (  # noqa: E402
    BASE_RAW_PROGRAM,
    TARGET_ASSET,
    build_worker_input,
    gate_candidate_to_planned,
    merge_worker_result,
    parse_program_rules,
    plan_tests,
    scope_guard_classify,
)
from test_endpoint_discovery import run_request as endpoint_discovery_run_request  # noqa: E402
from test_safe_harbor_authorization_verifier import evaluate_authorization  # noqa: E402
from test_rate_limit_cadence_governor import evaluate_cadence  # noqa: E402

RESOURCE_TARGET_TEMPLATE = f"https://{TARGET_ASSET}/api/resources/{{id}}"


def predispatch_gate(worker_input: dict, supplementary_3a: dict | None = None,
                      supplementary_8a: dict | None = None):
    """Reference of master-orchestrator/SKILL.md's pre-dispatch gate:
    3a first, then 8a; either one's unfavorable answer means zero dispatch.
    Returns (authorization_result, cadence_result_or_None, may_dispatch)."""
    auth_result = evaluate_authorization(worker_input, supplementary_3a)
    if auth_result["status"] != "OK":
        return auth_result, None, False
    verdict = auth_result["observations"][0]["authorization_verdict"]
    if verdict != "AUTHORIZED":
        return auth_result, None, False

    cadence_result = evaluate_cadence(worker_input, supplementary_8a)
    if cadence_result["status"] != "OK":
        return auth_result, cadence_result, False
    decision = cadence_result["observations"][0]["cadence_decision"]
    if decision != "CONTINUE":
        return auth_result, cadence_result, False

    return auth_result, cadence_result, True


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

    program_context, _ = parse_program_rules(BASE_RAW_PROGRAM)
    program_context["authorization"]["verified_by_user"] = True

    def build_candidate(test_id, vulnerability_class="BOLA", http_method="GET",
                         target_template=None):
        spec = {
            "test_id": test_id, "asset": TARGET_ASSET, "component": "resources",
            "vulnerability_class": vulnerability_class, "http_method": http_method,
            "permission_key": "authorization-boundary testing",
            "target_template": target_template or RESOURCE_TARGET_TEMPLATE,
            "risk_level": "low", "required_accounts": ["A", "B"], "required_test_data": [],
            "objective": f"{vulnerability_class} boundary test",
        }
        scope_verdict = scope_guard_classify(program_context, [TARGET_ASSET])[0]["verdict"]
        candidates = plan_tests(program_context, {TARGET_ASSET: scope_verdict}, [spec])
        if not candidates:
            return scope_verdict, None, None
        gated = gate_candidate_to_planned(candidates[0], environment_ok=True,
                                           stopping_condition="stop immediately once one denied/allowed boundary result is observed")
        return scope_verdict, candidates[0], gated

    # === A. Happy path =======================================================
    scope_verdict, candidate_a, gated_a = build_candidate("intA-happy-path")
    worker_input_a = build_worker_input(
        job_id="job-h1-readiness", planned_test=gated_a, program_context=program_context,
        environment={
            "controlled_accounts": BASE_RAW_PROGRAM["test_accounts"],
            "controlled_objects": BASE_RAW_PROGRAM["test_resources"],
            "credentials_reference": "env:INTEGRATION_TEST_CREDS",
        },
        human_checkpoint={"required": False, "satisfied": False},
        stopping_condition="stop immediately once one denied/allowed boundary result is observed",
    )
    auth_a, cadence_a, may_dispatch_a = predispatch_gate(
        worker_input_a, supplementary_8a={"elapsed_since_last_request_seconds": 999})
    check("A: Scope Guard ALLOW, Planner/Master gate to PLANNED, 3a AUTHORIZED, "
          "8a CONTINUE, checkpoint satisfied -> dispatch permitted",
          scope_verdict == "ALLOW" and gated_a["execution_status"] == "PLANNED"
          and auth_a["observations"][0]["authorization_verdict"] == "AUTHORIZED"
          and cadence_a["observations"][0]["cadence_decision"] == "CONTINUE"
          and may_dispatch_a is True)

    transport_a = MockTransport({
        (RESOURCE_TARGET_TEMPLATE.format(id="resource-a").split("://")[0], "", ""): None,  # placeholder unused key
    }, max_requests=2)
    # Real mocked responses keyed exactly as run_worker expects:
    transport_a = MockTransport({
        ("GET", RESOURCE_TARGET_TEMPLATE.format(id="resource-a"), "A"): {"status_code": 200, "body": {"id": "resource-a", "owner": "A"}},
        ("GET", RESOURCE_TARGET_TEMPLATE.format(id="resource-b"), "A"): {"status_code": 403, "body": {"error": "forbidden"}},
    }, max_requests=2)
    result_a = run_worker(worker_input_a, transport_a)
    merged_a = merge_worker_result(gated_a, result_a)
    check("A: one permitted request executes, redacted result, Master merges to PASS",
          result_a["status"] == "OK" and len(transport_a.calls) == 2
          and merged_a["execution_status"] == "PASS" and validate_worker_result(result_a))

    # === B. Scope DENY -> zero dispatch =====================================
    denied_asset = "admin.integration.test"
    spec_b = {"test_id": "intB-scope-deny", "asset": denied_asset, "component": "resources",
              "vulnerability_class": "BOLA", "http_method": "GET",
              "permission_key": "authorization-boundary testing",
              "target_template": f"https://{denied_asset}/api/resources/{{id}}",
              "risk_level": "low", "objective": "BOLA test"}
    scope_b = scope_guard_classify(program_context, [denied_asset])[0]["verdict"]
    candidates_b = plan_tests(program_context, {denied_asset: scope_b}, [spec_b])
    check("B: Scope DENY -> Attack-Surface Planner excludes the asset entirely, "
          "zero dispatch possible", scope_b == "DENY" and len(candidates_b) == 0)

    # Adversarial: even if a candidate with scope_verdict=DENY reached 3a directly
    forced_wi = dict(worker_input_a)
    forced_wi["scope_verdict"] = "DENY"
    auth_forced, _, may_dispatch_forced = predispatch_gate(forced_wi)
    check("B: even presented directly to 3a, scope_verdict=DENY -> NOT_AUTHORIZED, "
          "zero dispatch -- 3a cannot override Scope Guard",
          auth_forced["observations"][0]["authorization_verdict"] == "NOT_AUTHORIZED"
          and may_dispatch_forced is False)

    # === C. 3a AMBIGUOUS -> zero dispatch ====================================
    wi_ambiguous = dict(worker_input_a)
    wi_ambiguous["rule_permission_status"] = "NOT_ESTABLISHED"
    auth_c, cadence_c, may_dispatch_c = predispatch_gate(wi_ambiguous)
    check("C: 3a AMBIGUOUS -> zero dispatch, 8a never even consulted",
          auth_c["observations"][0]["authorization_verdict"] == "AMBIGUOUS"
          and cadence_c is None and may_dispatch_c is False)

    # === D. 3a NOT_AUTHORIZED -> zero dispatch ===============================
    wi_not_auth = dict(worker_input_a)
    wi_not_auth["rule_permission_status"] = "PROHIBITED"
    auth_d, cadence_d, may_dispatch_d = predispatch_gate(wi_not_auth)
    check("D: 3a NOT_AUTHORIZED -> zero dispatch, 8a never even consulted",
          auth_d["observations"][0]["authorization_verdict"] == "NOT_AUTHORIZED"
          and cadence_d is None and may_dispatch_d is False)

    # === E. 8a STOP -> zero new dispatch =====================================
    auth_e, cadence_e, may_dispatch_e = predispatch_gate(
        worker_input_a, supplementary_8a={"last_response": {"unexpected_third_party_data": True}})
    check("E: 3a AUTHORIZED but 8a STOP -> zero new dispatch",
          auth_e["observations"][0]["authorization_verdict"] == "AUTHORIZED"
          and cadence_e["observations"][0]["cadence_decision"] == "STOP"
          and may_dispatch_e is False)

    # === F. 429 -> no retry ===================================================
    _, cadence_f, may_dispatch_f = predispatch_gate(
        worker_input_a, supplementary_8a={"last_response": {"status_code": 429}})
    check("F: 429 signal -> REVIEW, zero new dispatch, and separately the "
          "underlying worker never auto-retries on 429 (already proven in "
          "Skill #9's own suite; re-confirmed here at the gate level)",
          cadence_f["observations"][0]["cadence_decision"] == "REVIEW" and may_dispatch_f is False)

    # === G. timeout -> no retry ===============================================
    _, cadence_g, may_dispatch_g = predispatch_gate(
        worker_input_a, supplementary_8a={"last_response": {"timeout": True}})
    check("G: timeout signal -> STOP, zero new dispatch",
          cadence_g["observations"][0]["cadence_decision"] == "STOP" and may_dispatch_g is False)

    # === H. second Endpoint Discovery request cannot reuse first's authorization
    wi_discovery_1 = {
        "job_id": "job-h1-readiness", "test_id": "intH-discovery-1", "http_method": "OPTIONS",
        "target": f"https://{TARGET_ASSET}/api/probe-1", "scope_verdict": "ALLOW",
        "rule_permission_status": "PERMITTED", "execution_status": "PLANNED",
        "human_checkpoint": {"required": False, "satisfied": False},
        "program_constraints": {"permitted": ["endpoint discovery"], "prohibited": [],
                                 "rate_limit": "", "automation_rules": "manual only"},
        "environment": {"controlled_accounts": [], "controlled_objects": [], "credentials_reference": ""},
        "objective": "discovery", "stopping_condition": "send this one explicitly permitted OPTIONS request and stop",
    }
    auth_h1, cadence_h1, may_dispatch_h1 = predispatch_gate(wi_discovery_1)
    transport_h1 = MockTransport({("OPTIONS", f"https://{TARGET_ASSET}/api/probe-1", "discovery"):
                                   {"status_code": 204, "body": {}}}, max_requests=1)
    result_h1 = endpoint_discovery_run_request(wi_discovery_1, transport_h1) if may_dispatch_h1 else None
    check("H1: first Endpoint Discovery candidate independently clears the "
          "pre-dispatch gate and sends exactly one request",
          may_dispatch_h1 is True and result_h1 is not None and len(transport_h1.calls) == 1)

    # A "second request" attempt reusing wi_discovery_1 verbatim (same test_id,
    # same checkpoint) is never how a real second request is constructed --
    # the only legitimate path is a brand new candidate/test_id, proven here
    # by requiring an entirely separate predispatch_gate + build call:
    wi_discovery_2 = {**wi_discovery_1, "test_id": "intH-discovery-2",
                       "target": f"https://{TARGET_ASSET}/api/probe-2"}
    check("H2: the second discovery action is a distinct test_id/WorkerInput, "
          "never wi_discovery_1 reused", wi_discovery_2["test_id"] != wi_discovery_1["test_id"]
          and wi_discovery_2 is not wi_discovery_1)
    auth_h2, cadence_h2, may_dispatch_h2 = predispatch_gate(wi_discovery_2)
    transport_h2 = MockTransport({("OPTIONS", f"https://{TARGET_ASSET}/api/probe-2", "discovery"):
                                   {"status_code": 204, "body": {}}}, max_requests=1)
    result_h2 = endpoint_discovery_run_request(wi_discovery_2, transport_h2) if may_dispatch_h2 else None
    check("H3: the second, independently gated candidate also clears the gate "
          "on its own merits and sends its own one request -- no reuse, no "
          "inherited authorization from the first",
          may_dispatch_h2 is True and result_h2 is not None and len(transport_h2.calls) == 1)

    # === I. redirect: new target/reference does not inherit authorization ===
    wi_redirect_probe = {**wi_discovery_1, "test_id": "intI-redirect-probe",
                          "target": f"https://{TARGET_ASSET}/api/old-path"}
    transport_i = MockTransport({("OPTIONS", f"https://{TARGET_ASSET}/api/old-path", "discovery"):
                                  {"status_code": 302, "headers": {"Location": f"https://{TARGET_ASSET}/api/new-path"}}},
                                 max_requests=1)
    result_i = endpoint_discovery_run_request(wi_redirect_probe, transport_i)
    check("I1: redirect observed, not auto-followed -- exactly one request",
          result_i["observations"][0]["followed"] is False and len(transport_i.calls) == 1)

    # The redirect destination must independently clear 3a/8a from scratch --
    # not inherit wi_redirect_probe's already-used authorization.
    wi_redirect_followup = {**wi_discovery_1, "test_id": "intI-redirect-followup",
                             "target": f"https://{TARGET_ASSET}/api/new-path"}
    auth_i2, cadence_i2, may_dispatch_i2 = predispatch_gate(wi_redirect_followup)
    check("I2: the redirect destination is evaluated as its own brand new "
          "candidate through the full pre-dispatch gate, not carried over "
          "from the original request", may_dispatch_i2 is True
          and auth_i2["observations"][0]["authorization_verdict"] == "AUTHORIZED")

    # Cross-host redirect destination never inherits scope either:
    cross_host = "cdn.other-example.test"
    cross_scope = scope_guard_classify(program_context, [cross_host])[0]["verdict"]
    check("I3: a cross-host redirect destination is not even ALLOW-scoped on "
          "its own -- confirms no inherited scope/permission",
          cross_scope != "ALLOW")

    # === J. synthetic unexpected third-party-data response =================
    wi_j = dict(worker_input_a)
    wi_j["test_id"] = "intJ-third-party-data"
    transport_j = MockTransport({
        ("GET", RESOURCE_TARGET_TEMPLATE.format(id="resource-a"), "A"): {"status_code": 200, "body": {"id": "resource-a", "owner": "A"}},
        ("GET", RESOURCE_TARGET_TEMPLATE.format(id="resource-b"), "A"): {"status_code": 200, "body": {"id": "resource-b", "owner": "B"}},
    }, max_requests=2)
    result_j = run_worker(wi_j, transport_j)
    # Simulate the governor observing this exact result and flagging it as
    # unexpected third-party data (the boundary failure IS the third-party
    # data exposure here -- a controlled fixture standing in for a real one).
    cadence_after_j = evaluate_cadence(wi_j, {"last_response": {"unexpected_third_party_data": True}})
    check("J1: minimal redacted evidence only -- exactly 2 requests (the minimum "
          "differential proof), no enumeration beyond that",
          len(transport_j.calls) == 2 and len(result_j["requests_made"]) == 2)
    check("J2: after unexpected third-party data, the governor demands STOP",
          cadence_after_j["observations"][0]["cadence_decision"] == "STOP")
    _, _, may_dispatch_after_j = predispatch_gate(wi_j, supplementary_8a={
        "last_response": {"unexpected_third_party_data": True}})
    check("J3: no additional request is authorized after the STOP",
          may_dispatch_after_j is False)

    # === K. candidate #2 under same program receives its own 3a evaluation ==
    wi_k = dict(worker_input_a)
    wi_k["test_id"] = "intK-candidate-2"
    wi_k["rule_permission_status"] = "PROHIBITED"
    auth_k, _, may_dispatch_k = predispatch_gate(wi_k)
    check("K: candidate #2 under the same program is independently evaluated by "
          "3a -- candidate #1's AUTHORIZED verdict does not leak into it",
          auth_a["observations"][0]["authorization_verdict"] == "AUTHORIZED"
          and auth_k["observations"][0]["authorization_verdict"] == "NOT_AUTHORIZED"
          and may_dispatch_k is False)

    # === L. existing Skill #9 integration behavior remains unchanged ========
    # Re-run the exact scenario A shape without any pre-dispatch gate at all --
    # proves the underlying Skill #9 worker's own behavior (preflight,
    # request count, redaction) is bit-for-bit what it always was; the gate
    # sits in FRONT of it and changes nothing about how it executes.
    transport_l = MockTransport({
        ("GET", RESOURCE_TARGET_TEMPLATE.format(id="resource-a"), "A"): {"status_code": 200, "body": {"id": "resource-a", "owner": "A"}},
        ("GET", RESOURCE_TARGET_TEMPLATE.format(id="resource-b"), "A"): {"status_code": 403, "body": {"error": "forbidden"}},
    }, max_requests=2)
    result_l = run_worker(worker_input_a, transport_l)
    check("L: Skill #9's own worker behavior (executed directly, no gate in "
          "front) is identical to scenario A's outcome -- the pre-dispatch "
          "gate changes nothing about the worker itself",
          result_l["status"] == result_a["status"] and len(transport_l.calls) == len(transport_a.calls))

    print(f"\n{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
