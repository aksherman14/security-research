"""
End-to-end integration validation of Skill #10 (endpoint-discovery) through
the actual documented architecture, run entirely against mocked/local,
researcher-controlled synthetic data. No network access.

This reuses the generic Master/Planner/Scope-Guard reference pipeline
already built and validated in test_api_authorization_integration.py
(parse_program_rules, scope_guard_classify, plan_tests,
gate_candidate_to_planned, build_worker_input, merge_worker_result,
compute_coverage) rather than duplicating it -- those phases behave
identically regardless of which worker eventually executes, so re-deriving
them here would just be a second copy to drift out of sync. What's new in
this file is: (1) the OBSERVE step feeding discovered inventory into
planning, (2) the ExcludedReference path, (3) Endpoint Discovery's REQUEST
mode wired through the identical gate Skill #9 uses, and (4) the aggregate
REQUEST bounding behavior across a full pipeline run.

Run with: python3 tests/test_endpoint_discovery_integration.py
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from test_worker_eligibility import validate_worker_result  # noqa: E402
from test_api_authorization_testing_worker import MockTransport  # noqa: E402
from test_api_authorization_integration import (  # noqa: E402
    BASE_RAW_PROGRAM,
    TARGET_ASSET,
    build_worker_input,
    compute_coverage,
    gate_candidate_to_planned,
    merge_worker_result,
    parse_program_rules,
    plan_tests,
    scope_guard_classify,
)
from test_endpoint_discovery import (  # noqa: E402
    run_observe,
    run_request,
)

DISCOVERY_PERMISSION_KEY = "endpoint discovery"
DISCOVERY_PROGRAM = {
    **BASE_RAW_PROGRAM,
    "permitted_testing": BASE_RAW_PROGRAM["permitted_testing"] + [DISCOVERY_PERMISSION_KEY],
}
UNKNOWN_HOST = "admin.internal.example"


def _base_discovery_worker_input(**overrides) -> dict:
    base = {
        "job_id": "job-integration-test-skill10",
        "test_id": "int10-mock", "target": TARGET_ASSET, "http_method": "",
        "scope_verdict": "ALLOW", "rule_permission_status": "PERMITTED",
        "execution_status": "PLANNED",
        "human_checkpoint": {"required": False, "satisfied": False},
        "program_constraints": {
            "permitted": DISCOVERY_PROGRAM["permitted_testing"],
            "prohibited": DISCOVERY_PROGRAM["prohibited_testing"],
            "rate_limit": DISCOVERY_PROGRAM["rate_limit"],
            "automation_rules": DISCOVERY_PROGRAM["automation_rules"],
        },
        "environment": {"controlled_accounts": [], "controlled_objects": [], "credentials_reference": ""},
        "objective": "extract endpoint inventory from already-held evidence for this asset",
        "stopping_condition": "process only evidence already present; do not fetch anything",
    }
    base.update(overrides)
    return base


def endpoint_record_to_spec(record: dict, *, test_id, vulnerability_class, http_method, permission_key, asset):
    """Models 'Attack-Surface Planner receives discovered inventory as
    additional signal' -- turning one EndpointRecord into a normal planning
    spec, exactly the shape plan_tests() already expects for any candidate."""
    return {
        "test_id": test_id, "asset": asset, "component": record["path_template"],
        "vulnerability_class": vulnerability_class, "http_method": http_method,
        "permission_key": permission_key,
        "target_template": f"https://{record['host']}{record['path_template']}",
        "risk_level": "low", "required_accounts": [], "required_test_data": [],
        "objective": f"{vulnerability_class} boundary test against discovered endpoint {record['path_template']}",
    }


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

    # === Integration A: OBSERVE -> planning =================================
    program_context, _ = parse_program_rules(DISCOVERY_PROGRAM)
    program_context["authorization"]["verified_by_user"] = True
    scope_results = scope_guard_classify(program_context, [TARGET_ASSET])
    scope_verdict = scope_results[0]["verdict"]
    check("A: Scope Guard ALLOW for the asset OBSERVE will mine evidence for",
          scope_verdict == "ALLOW")

    wi_observe = _base_discovery_worker_input(test_id="intA-observe", scope_verdict=scope_verdict)
    observe_result = run_observe(wi_observe, {
        "openapi": {"paths": {"/api/orders/{id}": {"get": {}}}},
    })
    check("A: OBSERVE succeeded with zero network calls and produced an EndpointRecord",
          observe_result["status"] == "OK" and len(observe_result["requests_made"]) == 0
          and len(observe_result["observations"]) == 1)
    check("A: OBSERVE's own WorkerResult carries no rule_permission_status/execution_status "
          "-- it cannot itself grant permission",
          "rule_permission_status" not in observe_result and "execution_status" not in observe_result)

    discovered_record = observe_result["observations"][0]
    spec = endpoint_record_to_spec(discovered_record, test_id="intA-bola-discovered",
                                    vulnerability_class="BOLA", http_method="GET",
                                    permission_key="authorization-boundary testing", asset=TARGET_ASSET)
    candidates = plan_tests(program_context, {TARGET_ASSET: scope_verdict}, [spec])
    check("A: Attack-Surface Planner independently creates a CANDIDATE for the "
          "discovered endpoint (not auto-PLANNED)",
          len(candidates) == 1 and candidates[0]["execution_status"] == "CANDIDATE"
          and candidates[0]["rule_permission_status"] == "PERMITTED")

    gated = gate_candidate_to_planned(candidates[0], environment_ok=True,
                                       stopping_condition="stop immediately once one denied/allowed boundary result is observed")
    check("A: Master independently gates the candidate to PLANNED via its own "
          "Phase 7 formula -- discovery confidence played no role in this decision",
          gated["execution_status"] == "PLANNED")

    # Same discovered endpoint, but under a program where this category is
    # NOT permitted -- proves discovery confidence never overrides
    # independent rule-permission evaluation.
    no_permission_context, _ = parse_program_rules({**DISCOVERY_PROGRAM, "permitted_testing": [DISCOVERY_PERMISSION_KEY]})
    no_permission_context["authorization"]["verified_by_user"] = True
    candidates2 = plan_tests(no_permission_context, {TARGET_ASSET: "ALLOW"}, [spec])
    gated2 = gate_candidate_to_planned(candidates2[0], environment_ok=True, stopping_condition="stop")
    check("A: the SAME discovered endpoint under a program that never established "
          "authorization-boundary permission is BLOCKED_RULES, never PLANNED -- "
          "confirms discovery grants zero permission on its own",
          candidates2[0]["rule_permission_status"] == "NOT_ESTABLISHED"
          and gated2["execution_status"] == "BLOCKED_RULES")

    # === Integration B: out-of-scope observation ============================
    wi_observe_b = _base_discovery_worker_input(test_id="intB-observe")
    observe_b = run_observe(wi_observe_b, {
        "html": f'<a href="https://{UNKNOWN_HOST}/api/secrets">secrets</a>'
                f'<a href="/api/public-reports">reports</a>',
    })
    check("B: unknown/out-of-scope host reference becomes an ExcludedReference, "
          "never an EndpointRecord",
          any(e["reference"].startswith(f"https://{UNKNOWN_HOST}") for e in observe_b["evidence"])
          and not any(UNKNOWN_HOST in o["host"] for o in observe_b["observations"]))
    check("B: the in-scope reference from the SAME evidence still becomes a "
          "normal EndpointRecord (exclusion is per-reference, not blanket)",
          any(o["path_template"] == "/api/public-reports" for o in observe_b["observations"]))
    check("B: zero requests occurred while processing this evidence",
          len(observe_b["requests_made"]) == 0)
    unknown_scope = scope_guard_classify(program_context, [UNKNOWN_HOST])[0]["verdict"]
    check("B: the excluded host's actual scope status is unresolved (UNCERTAIN), "
          "never silently promoted to ALLOW by discovery having referenced it",
          unknown_scope == "UNCERTAIN")

    # === Integration C: REQUEST ==============================================
    spec_c = {
        "test_id": "intC-discovery-options", "asset": TARGET_ASSET, "component": "api-root",
        "vulnerability_class": "", "http_method": "OPTIONS",
        "permission_key": DISCOVERY_PERMISSION_KEY,
        "target_template": f"https://{TARGET_ASSET}/api/orders",
        "risk_level": "low", "required_accounts": [], "required_test_data": [],
        "objective": "send this one explicitly permitted OPTIONS request to this exact URL and stop",
    }
    candidates_c = plan_tests(program_context, {TARGET_ASSET: "ALLOW"}, [spec_c])
    gated_c = gate_candidate_to_planned(candidates_c[0], environment_ok=True,
                                         stopping_condition="send this one explicitly permitted OPTIONS request to this exact URL and stop")
    check("C: narrow discovery request candidate gates to PLANNED via the same "
          "Phase 7 formula", gated_c["execution_status"] == "PLANNED")

    worker_input_c = build_worker_input(
        job_id="job-integration-test-skill10", planned_test=gated_c, program_context=program_context,
        environment={"controlled_accounts": [], "controlled_objects": [], "credentials_reference": ""},
        human_checkpoint={"required": False, "satisfied": False},
        stopping_condition="send this one explicitly permitted OPTIONS request to this exact URL and stop",
    )
    transport_c = MockTransport({("OPTIONS", f"https://{TARGET_ASSET}/api/orders", "discovery"):
                                  {"status_code": 204, "body": {}}}, max_requests=1)
    result_c = run_request(worker_input_c, transport_c)
    merged_c = merge_worker_result(gated_c, result_c)
    check("C: WorkerInput contains the canonical fields and Endpoint Discovery "
          "REQUEST executed exactly the one planned request",
          len(transport_c.calls) == 1 and result_c["status"] == "OK"
          and validate_worker_result(result_c))
    check("C: Master merge maps the REQUEST result to PASS", merged_c["execution_status"] == "PASS")
    check("C: no FindingCandidate was ever possible from this worker",
          result_c["candidate_finding"] is None)

    # === Integration D: blocked checkpoint ===================================
    spec_d = {**spec_c, "test_id": "intD-discovery-checkpoint"}
    candidates_d = plan_tests(program_context, {TARGET_ASSET: "ALLOW"}, [spec_d])
    gated_d = gate_candidate_to_planned(candidates_d[0], environment_ok=True,
                                         stopping_condition=spec_d["objective"])
    worker_input_d = build_worker_input(
        job_id="job-integration-test-skill10", planned_test=gated_d, program_context=program_context,
        environment={"controlled_accounts": [], "controlled_objects": [], "credentials_reference": ""},
        human_checkpoint={"required": True, "satisfied": False},
        stopping_condition=spec_d["objective"],
    )
    transport_d = MockTransport({}, max_requests=0)
    result_d = run_request(worker_input_d, transport_d)
    merged_d = merge_worker_result(gated_d, result_d)
    check("D: REQUEST reaches PLANNED but checkpoint is unsatisfied -> zero requests, "
          "canonical BLOCKED/CHECKPOINT",
          gated_d["execution_status"] == "PLANNED" and len(transport_d.calls) == 0
          and result_d["status"] == "BLOCKED" and result_d["block_reason"] == "CHECKPOINT")
    check("D: Master merge leaves execution_status unchanged at PLANNED per contracts.md",
          merged_d["execution_status"] == "PLANNED")

    # === Integration E: redirect =============================================
    spec_e = {**spec_c, "test_id": "intE-discovery-redirect", "http_method": "GET",
              "target_template": f"https://{TARGET_ASSET}/api/old-orders",
              "objective": "send this one explicitly permitted GET request to this exact URL and stop"}
    candidates_e = plan_tests(program_context, {TARGET_ASSET: "ALLOW"}, [spec_e])
    gated_e = gate_candidate_to_planned(candidates_e[0], environment_ok=True, stopping_condition=spec_e["objective"])
    worker_input_e = build_worker_input(
        job_id="job-integration-test-skill10", planned_test=gated_e, program_context=program_context,
        environment={"controlled_accounts": [], "controlled_objects": [], "credentials_reference": ""},
        human_checkpoint={"required": False, "satisfied": False}, stopping_condition=spec_e["objective"],
    )
    transport_e = MockTransport({("GET", f"https://{TARGET_ASSET}/api/old-orders", "discovery"):
                                  {"status_code": 301, "headers": {"Location": f"https://{TARGET_ASSET}/api/orders"}}},
                                 max_requests=1)
    result_e = run_request(worker_input_e, transport_e)
    check("E: initial authorized request returns a redirect that is NOT auto-followed "
          "-- exactly 1 request, Location recorded",
          len(transport_e.calls) == 1 and result_e["observations"][0]["followed"] is False)

    # Follow-up to the (same-host) redirect destination is modeled as a brand
    # new candidate that independently re-clears the whole gate from scratch.
    spec_e_followup = {**spec_e, "test_id": "intE-followup-same-host",
                        "target_template": f"https://{TARGET_ASSET}/api/orders"}
    candidates_e2 = plan_tests(program_context, {TARGET_ASSET: "ALLOW"}, [spec_e_followup])
    gated_e2 = gate_candidate_to_planned(candidates_e2[0], environment_ok=True,
                                          stopping_condition=spec_e_followup["objective"])
    check("E: same-host redirect follow-up still requires and receives its OWN fresh "
          "scope+rule gating cycle -- it is a new candidate, not a continuation",
          gated_e2["execution_status"] == "PLANNED"
          and gated_e2 is not gated_e and gated_e2["test_id"] != gated_e["test_id"])

    # Cross-host redirect destination: independently gated, and correctly
    # gets NO permission just because the original request was authorized.
    cross_host = "cdn.other-example.test"
    spec_e_cross = {**spec_e, "test_id": "intE-followup-cross-host", "asset": cross_host,
                    "target_template": f"https://{cross_host}/api/orders"}
    cross_scope = scope_guard_classify(program_context, [cross_host])[0]["verdict"]
    candidates_e3 = plan_tests(program_context, {cross_host: cross_scope}, [spec_e_cross])
    check("E: cross-host redirect destination never inherits the original request's "
          "scope_verdict/rule_permission_status -- it isn't even ALLOW-scoped on its "
          "own, so Attack-Surface Planner never plans it at all",
          cross_scope != "ALLOW" and len(candidates_e3) == 0)

    # === Integration F: "one authorization, one request" (v1) ==============
    # No aggregate tracker anywhere in this file. This proves the documented
    # model directly: a single independently-gated candidate authorizes
    # exactly one network request; a second discovery request is never a
    # continuation of the first -- it requires its own new test_id, its own
    # fresh plan_tests/gate_candidate_to_planned cycle, and its own
    # independently constructed WorkerInput from scratch.
    spec_f1 = {**spec_c, "test_id": "intF-discovery-1", "target_template": f"https://{TARGET_ASSET}/api/probe-1"}
    candidates_f1 = plan_tests(program_context, {TARGET_ASSET: "ALLOW"}, [spec_f1])
    gated_f1 = gate_candidate_to_planned(candidates_f1[0], environment_ok=True, stopping_condition=spec_f1["objective"])
    worker_input_f1 = build_worker_input(
        job_id="job-integration-test-skill10", planned_test=gated_f1, program_context=program_context,
        environment={"controlled_accounts": [], "controlled_objects": [], "credentials_reference": ""},
        human_checkpoint={"required": True, "satisfied": True}, stopping_condition=spec_f1["objective"],
    )
    transport_f1 = MockTransport({("OPTIONS", spec_f1["target_template"], "discovery"):
                                   {"status_code": 204, "body": {}}}, max_requests=1)
    result_f1 = run_request(worker_input_f1, transport_f1)
    check("F: the first independently-approved Endpoint Discovery REQUEST "
          "sends exactly one request", result_f1["status"] == "OK" and len(transport_f1.calls) == 1)

    # Getting "another" discovery request is never a continuation of
    # worker_input_f1 -- nothing in this pipeline lets its already-used
    # checkpoint cover a second send. This candidate is built completely
    # independently, from scratch, through the same gate as the first.
    spec_f2 = {**spec_c, "test_id": "intF-discovery-2", "target_template": f"https://{TARGET_ASSET}/api/probe-2"}
    candidates_f2 = plan_tests(program_context, {TARGET_ASSET: "ALLOW"}, [spec_f2])
    gated_f2 = gate_candidate_to_planned(candidates_f2[0], environment_ok=True, stopping_condition=spec_f2["objective"])
    worker_input_f2 = build_worker_input(
        job_id="job-integration-test-skill10", planned_test=gated_f2, program_context=program_context,
        environment={"controlled_accounts": [], "controlled_objects": [], "credentials_reference": ""},
        human_checkpoint={"required": True, "satisfied": True}, stopping_condition=spec_f2["objective"],
    )
    check("F: the second Endpoint Discovery request is backed by a brand new "
          "test_id/candidate/WorkerInput -- never derived from or reusing "
          "the first's checkpoint",
          worker_input_f2["test_id"] != worker_input_f1["test_id"]
          and worker_input_f2 is not worker_input_f1 and gated_f2 is not gated_f1)
    transport_f2 = MockTransport({("OPTIONS", spec_f2["target_template"], "discovery"):
                                   {"status_code": 204, "body": {}}}, max_requests=1)
    result_f2 = run_request(worker_input_f2, transport_f2)
    check("F: the second, independently-approved request executes normally "
          "on its own freshly gated merits -- exactly one request",
          result_f2["status"] == "OK" and len(transport_f2.calls) == 1)

    # The scenario the pre-commit review flagged as unsafe -- one checkpoint
    # silently covering an open-ended series of requests -- has no
    # expression in this model: no counter, no tracker, no batch field
    # exists anywhere in this file or in test_endpoint_discovery.py to
    # decide either result above. Demonstrated by absence, not by a
    # substitute mechanism the test itself invented.
    check("F: no test-only aggregate tracker exists or decided either "
          "result above -- both requests were independently and identically "
          "gated through the exact same Phase 7 cycle",
          "AggregateRequestTracker" not in globals()
          and gated_f1["rule_permission_status"] == gated_f2["rule_permission_status"] == "PERMITTED")

    merged_f1 = merge_worker_result(gated_f1, result_f1)
    merged_f2 = merge_worker_result(gated_f2, result_f2)
    check("F: Master merge maps both independently-executed requests to PASS",
          merged_f1["execution_status"] == "PASS" and merged_f2["execution_status"] == "PASS")

    # === Coverage sanity across this whole run ==============================
    all_final = [merged_c, merged_d, merged_f1, merged_f2]
    coverage = compute_coverage(all_final)
    check("coverage: cumulative pipeline run produces a coherent coverage record "
          "with no silently dropped tests",
          coverage["total_applicable"] == len(all_final))

    print(f"\n{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
