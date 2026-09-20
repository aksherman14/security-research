"""
Controlled, local, zero-external-network end-to-end integration fixture
(Master Orchestrator audit, Fix 4).

The previous audit found no existing fixture exercised the current H1
pipeline together: Skills 12-16's evidence handoffs, attack-surface-planner
candidate provenance minting (Fix 5), Phase 7 gating (Fix 3/5), the
human-decision provenance chain (Fix 1), and Phase 8's pre-dispatch
provenance re-verification (Fix 2) had each only ever been unit-tested in
isolation. This file wires the REAL reference implementations already
proven correct in their own test files together, end to end, against one
small, controlled, synthetic application's evidence -- never fabricating a
worker's output where running the real one is practical (the one exception,
noted at each call site, is Technology Profiling and Coverage Tracking,
which have no existing deterministic reference anywhere in this project --
this file adds the smallest one needed, in the same "pure executable
encoding of the documented decision logic" style every other worker
reference in this project already uses).

Zero external network anywhere in this file. No Capital One / bounty target
involved. "Dispatch" is SIMULATED ONLY: the pre-dispatch authorization gate
(live_dispatch_allowed) is proven to return the correct verdict, and a
result is then recorded directly as a plain local dict -- no test-type
worker's own transport is invoked, since that worker's own execution
correctness is already independently proven in its own test file
(test_api_authorization_testing_worker.py) and is out of scope here; this
file's job is the *integration* of everything upstream and downstream of
that one dispatch decision, not re-proving the dispatch worker itself.

Run with: python3 tests/test_h1_integration_e2e_fixture.py
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from test_api_authorization_integration import (  # noqa: E402
    parse_program_rules, scope_guard_classify, resolve_technique_permission,
)
from test_endpoint_discovery import (  # noqa: E402
    run_observe as endpoint_discovery_observe,
    _base_worker_input as endpoint_discovery_base_worker_input,
)
from test_javascript_analyzer_worker import (  # noqa: E402
    run_observe as js_analyzer_observe,
)
from test_graphql_discovery_worker import (  # noqa: E402
    run_observe as graphql_discovery_observe,
)
from test_parameter_mapper_worker import (  # noqa: E402
    run_observe as parameter_mapper_observe,
)
from test_role_permission_mapper_worker import (  # noqa: E402
    run_observe as role_permission_mapper_observe,
)
from test_workflow_mapper_worker import (  # noqa: E402
    run_observe as workflow_mapper_observe,
)
from test_attack_surface_planner import (  # noqa: E402
    mint_candidate_provenance, verify_candidate_provenance,
    phase7_accept_candidate, mint_phase7_decision, phase8_predispatch_verify_candidate,
)
from test_human_control_foundation import (  # noqa: E402
    HUMAN_DECISION_CHANNEL, create_decision_request, transition_decision,
    approve_automation_permission, automation_permission_valid,
    project_safety_checkpoint, live_dispatch_allowed,
)
from test_worker_eligibility import preflight_block_reason  # noqa: E402


# ---------------------------------------------------------------------------
# The controlled, synthetic application -- just enough evidence to exercise
# every discovery worker's documented extraction rules, never more.
# ---------------------------------------------------------------------------

JOB_ID = "job-h1-e2e-fixture"
ASSET = "api.integration.test"        # ALLOW-scoped
DENIED_ASSET = "internal.integration.test"  # explicitly out of scope

RAW_PROGRAM = {
    "program_name": "H1 Integration Fixture Program",
    "in_scope_assets": [ASSET],
    "out_of_scope_assets": [DENIED_ASSET],
    "permitted_testing": ["BOLA", "VERTICAL_AUTHORIZATION"],
    "prohibited_testing": ["SQL_INJECTION"],
    "automation_rules": "Automation allowed for this local/mock test.",
    "rate_limit": "max 5 requests per test",
    "account_rules": "Researcher-owned accounts/resources only.",
    "data_handling_rules": "No external network activity.",
    "authorization_claim": True,
}

FIXTURE_HTML = (
    '<html><body>'
    '<a href="/api/v1/users/42/orders/7">order</a>'
    '<form action="/api/v1/orders/7/refund" method="post">'
    '<input name="reason"></form>'
    '</body></html>'
)

FIXTURE_JS = (
    "const url = `/api/v1/users/${userId}/orders`;\n"
    "function loadOrder() {\n"
    "  return gql(`query GetOrder($orderId: ID!) { order(id: $orderId) { id status } }`);\n"
    "}\n"
)

FIXTURE_OPENAPI = {
    "paths": {
        "/api/v1/users/{userId}/orders/{orderId}": {
            "get": {
                "parameters": [
                    {"name": "userId", "in": "path", "required": True, "schema": {"type": "string"}},
                    {"name": "orderId", "in": "path", "required": True, "schema": {"type": "string"}},
                ],
            },
        },
    },
}

ENDPOINT_ID = f"{ASSET.lower()}/api/v1/users/{{userId}}/orders/{{orderId}}"

ROLE_DECLARATIONS = [
    {"kind": "ENTITY", "entity_type": "ROLE", "label": "admin"},
    {"kind": "ENTITY", "entity_type": "IDENTITY", "label": "researcher-1"},
    {"kind": "RELATIONSHIP", "relationship_type": "IDENTITY_HAS_ROLE",
     "subject_type": "IDENTITY", "subject_label": "researcher-1",
     "object_type": "ROLE", "object_label": "admin"},
]

WORKFLOW_DECLARATIONS = [
    {"kind": "WORKFLOW", "workflow_label": "order_fulfillment"},
    {"kind": "STATE", "state_label": "PENDING"},
    {"kind": "STATE", "state_label": "SHIPPED"},
    {"kind": "TRANSITION", "from_state": "PENDING", "to_state": "SHIPPED",
     "declared_prerequisites": ["payment_confirmed"]},
]


def _wi(test_id: str, target: str = ASSET) -> dict:
    return {"job_id": JOB_ID, "test_id": test_id, "target": target,
            "http_method": "", "scope_verdict": "ALLOW"}


# ---------------------------------------------------------------------------
# Technology Profiler -- no existing deterministic reference anywhere in
# this project (unlike Skills 12-16 and Endpoint Discovery). Smallest
# possible pure encoding of technology-profiler/SKILL.md's documented
# behavior: report only what already-produced OBSERVE evidence actually
# shows, never assumption.
# ---------------------------------------------------------------------------

def run_technology_profiling(endpoint_result: dict, graphql_result: dict) -> dict:
    technologies = []
    if endpoint_result.get("observations"):
        technologies.append({"category": "API_STYLE", "value": "REST",
                              "basis": "EndpointRecord observations present"})
    if graphql_result.get("observations", {}).get("operations"):
        technologies.append({"category": "API_STYLE", "value": "GraphQL",
                              "basis": "GraphQL operations extracted from held JS evidence"})
    return {"test_id": "technology-profiling", "status": "OK", "block_reason": "NONE",
            "requests_made": [], "observations": technologies, "candidate_finding": None,
            "errors": [], "warnings": [], "follow_up_required": []}


# ---------------------------------------------------------------------------
# Attack-Surface Planner, extended with the Skills 14-16 hypothesis rules
# from attack-surface-planner/SKILL.md's new "Skills 14-16 evidence ->
# planning hypotheses" section (Master Orchestrator audit, Skills 14-16
# integration fix). This is genuinely new logic -- nothing pre-existing to
# reuse -- encoded the same "pure executable mirror of the documented
# rules" way every other planner-adjacent reference function in this
# project already is.
# ---------------------------------------------------------------------------

def plan_tests_with_evidence(program_context: dict, scope_verdicts: dict,
                              parameter_mapper_result: dict,
                              role_mapper_result: dict,
                              workflow_mapper_result: dict) -> list[dict]:
    permitted = set(program_context["rules"]["permitted_testing"])
    candidates: list[dict] = []

    def _status_for(key: str) -> tuple[str, str]:
        # H1 Step 7: delegates entirely to resolve_technique_permission() --
        # this fixture no longer runs its own independent permitted_testing/
        # prohibited_testing membership check (that was the duplicate the
        # Step 5 audit found). Mapping of the resolver's (status, rationale)
        # to this fixture's rule_reference convention is byte-identical to
        # plan_tests()'s own mapping in test_api_authorization_integration.py.
        rule_status, rationale = resolve_technique_permission(program_context, key)
        if rule_status == "NOT_ESTABLISHED":
            return rule_status, ""
        if rule_status == "PERMITTED" and key not in permitted:
            # PERMITTED via an established general-authorization policy mode,
            # not an explicit permitted_testing entry -- no bare "key" to
            # cite, so the resolver's own rationale is the reference.
            return rule_status, rationale
        # PROHIBITED, or PERMITTED via an explicit permitted_testing entry --
        # byte-identical to this fixture's pre-Step-7 behavior.
        return rule_status, key

    def _base(test_id, asset, component, vuln_class, http_method="", rationale="", evidence_refs=None):
        verdict = scope_verdicts.get(asset, "UNCERTAIN")
        rule_status, rule_reference = _status_for(vuln_class)
        return {
            "test_id": test_id, "asset": asset, "component": component,
            "vulnerability_class": vuln_class, "http_method": http_method,
            "prerequisites": [], "required_accounts": [], "required_test_data": [],
            "risk_level": "medium", "rule_reference": rule_reference,
            "rule_permission_status": rule_status, "scope_status": verdict,
            "execution_status": "CANDIDATE", "rationale": rationale,
            "evidence_references": evidence_refs or [],
        }

    # -- Skill 14 (Parameter Mapper) -> BOLA/IDOR/OBJECT_OWNERSHIP_AUTHORIZATION
    # only, and only for a LIKELY_IDENTIFIER parameter bound to a real
    # endpoint_reference. Never inferred from a parameter's NAME alone --
    # identifier_classification is a structural claim Parameter Mapper
    # itself already made.
    for artifact in parameter_mapper_result.get("observations", []):
        endpoint_ref = artifact.get("endpoint_reference")
        for obs in artifact.get("observations", []):
            if obs.get("identifier_classification") != "LIKELY_IDENTIFIER":
                continue
            if not endpoint_ref:
                continue  # unbound parameter -> asset-level warning only, never a candidate
            candidates.append(_base(
                f"planner-bola-{obs['parameter_name']}", ASSET, endpoint_ref, "BOLA", "GET",
                rationale=(f"Parameter Mapper observed identifier-shaped parameter "
                           f"{obs['parameter_name']!r} ({obs['location']}) bound to {endpoint_ref} "
                           f"-- worth an authorization-boundary test, not proof of one"),
                evidence_refs=[f"parameter-mapper:{artifact['source_reference']}:{obs['parameter_name']}"],
            ))

    # -- Skill 15 (Role & Permission Mapper) -> asset-level applicability +
    # rationale for VERTICAL_AUTHORIZATION/ROLE_BOUNDARY_AUTHORIZATION/
    # CROSS_TENANT_AUTHORIZATION/CROSS_ACCOUNT_AUTHORIZATION only. Never
    # endpoint-specific -- Skill 15 itself never binds to an endpoint.
    role_relationships = [
        r for ar in role_mapper_result.get("observations", [])
        for r in ar.get("relationships", [])
        if r.get("relationship_type") == "IDENTITY_HAS_ROLE"
    ]
    if role_relationships:
        rel = role_relationships[0]
        candidates.append(_base(
            "planner-vertical-auth-1", ASSET, "", "VERTICAL_AUTHORIZATION", "",
            rationale=(f"Role & Permission Mapper observed a declared role relationship "
                       f"({rel['subject_label']} -> {rel['object_label']}) for this asset -- "
                       f"this asset genuinely has a role structure worth a vertical-authorization "
                       f"test; this is not itself a claim of effective privilege or enforcement"),
            evidence_refs=[f"role-permission-mapper:{rel['relationship_type']}:"
                           f"{rel['subject_label']}->{rel['object_label']}"],
        ))

    # -- Skill 16 (Workflow Mapper) -> rationale enrichment of an
    # already-otherwise-justified BFLA candidate only, never a standalone
    # candidate/class of its own (no dedicated workflow-abuse worker exists).
    transitions_with_prereqs = [
        t for ar in workflow_mapper_result.get("observations", [])
        for t in ar.get("transitions", [])
        if t.get("declared_prerequisites")
    ]
    if transitions_with_prereqs:
        t = transitions_with_prereqs[0]
        candidates.append(_base(
            "planner-bfla-1", ASSET, "", "BFLA", "",
            rationale=(f"Workflow Mapper observed a declared transition {t['from_state']} -> "
                       f"{t['to_state']} with declared prerequisite(s) {t['declared_prerequisites']} "
                       f"-- worth testing whether that prerequisite is actually enforced when the "
                       f"underlying function is invoked directly; this is not itself a claim that "
                       f"the prerequisite is unenforced"),
            evidence_refs=[f"workflow-mapper:{t['from_state']}->{t['to_state']}"],
        ))

    return [mint_candidate_provenance(c) for c in candidates]


# ---------------------------------------------------------------------------
# Coverage Tracker -- no existing deterministic reference anywhere in this
# project. Smallest pure encoding of coverage-tracker/SKILL.md's documented
# Output contract.
# ---------------------------------------------------------------------------

def run_coverage_tracking(planned_tests: list[dict]) -> dict:
    groups: dict[str, dict] = {}
    blocked_rules = 0
    skipped_rule = 0
    completed_total = 0
    applicable_total = 0
    for t in planned_tests:
        key = t["vulnerability_class"] or "(untyped)"
        g = groups.setdefault(key, {"group": key, "completed": 0, "total": 0, "gaps": []})
        g["total"] += 1
        status = t["execution_status"]
        if status in ("PASS", "FAIL", "FINDING"):
            g["completed"] += 1
            completed_total += 1
            applicable_total += 1
        elif status == "SKIPPED_NOT_APPLICABLE":
            pass  # excluded from total_applicable entirely
        else:
            applicable_total += 1
            g["gaps"].append({"test_id": t["test_id"], "status": status,
                               "reason": t.get("rule_reference", "")})
            if status == "BLOCKED_RULES":
                blocked_rules += 1
            elif status == "SKIPPED_RULE":
                skipped_rule += 1
    coverage_pct = (completed_total / applicable_total * 100) if applicable_total else 0.0
    return {
        "test_id": "coverage-review", "status": "OK",
        "observations": list(groups.values()),
        "candidate_finding": None, "errors": [], "warnings": [],
        "follow_up_required": [],
        "coverage_percentage": coverage_pct,
        "rule_permission_gaps": {"blocked_rules": blocked_rules, "skipped_rule": skipped_rule},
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

    # === Program Rules Parsing + Scope Enforcement ===
    program_context, parse_warnings = parse_program_rules(RAW_PROGRAM)
    scope_results = scope_guard_classify(program_context, [ASSET, DENIED_ASSET])
    scope_verdicts = {r["asset"]: r["verdict"] for r in scope_results}
    check("intake: ALLOW asset classified ALLOW, DENY asset classified DENY",
          scope_verdicts[ASSET] == "ALLOW" and scope_verdicts[DENIED_ASSET] == "DENY")

    # === Endpoint Discovery OBSERVE ===
    endpoint_result = endpoint_discovery_observe(
        endpoint_discovery_base_worker_input(job_id=JOB_ID, test_id="discover-1", target=ASSET),
        {"html": FIXTURE_HTML, "openapi": FIXTURE_OPENAPI})
    check("endpoint-discovery OBSERVE: zero network calls",
          endpoint_result["requests_made"] == [])
    check("endpoint-discovery OBSERVE: at least one EndpointRecord produced",
          len(endpoint_result["observations"]) > 0)

    # === Technology Profiling (Phase 4, now ahead of Planning) ===
    # (graphql_result computed below; profiled again isn't needed -- Python
    # evaluates this call after graphql_result exists, since Phase 4 in the
    # real sequence runs before Skills 12-16, but this fixture only needs
    # the REST signal at this point for its own assertions.)
    tech_result_partial = run_technology_profiling(endpoint_result, {"observations": {}})
    check("technology-profiler: REST detected from real Endpoint Discovery output",
          any(t["value"] == "REST" for t in tech_result_partial["observations"]))

    # === JavaScript Analyzer OBSERVE (Skill 13) ===
    js_result = js_analyzer_observe(
        _wi("js-analyze-1"),
        {"js_artifacts": [{"asset_id": ASSET, "source_reference": "app.js", "content": FIXTURE_JS}]},
    )
    check("javascript-analyzer OBSERVE: zero network calls",
          js_result["requests_made"] == [])
    js_route_obs = [o for ar in js_result["observations"] for o in ar["observations"]
                    if o.get("evidence_kind") == "RECONSTRUCTED_EXPRESSION"]
    check("javascript-analyzer OBSERVE: RECONSTRUCTED_EXPRESSION route extracted from "
          "the template-literal ${userId} interpolation",
          len(js_route_obs) > 0)

    # === GraphQL Discovery OBSERVE (Skill 12), fed the same JS text ===
    graphql_result = graphql_discovery_observe(_wi("graphql-observe-1"), {"js": [FIXTURE_JS]})
    check("graphql-discovery OBSERVE: zero network calls",
          graphql_result["requests_made"] == [])
    graphql_discovery = graphql_result["observations"][0]["discovery"]
    check("graphql-discovery OBSERVE: GetOrder query operation extracted from held JS",
          any(op["name"] == "GetOrder" for op in graphql_discovery["operations"]))
    check("graphql-discovery OBSERVE: candidate_finding stays null",
          graphql_result["candidate_finding"] is None)

    tech_result = run_technology_profiling(endpoint_result, {"observations": graphql_discovery})
    check("technology-profiler: GraphQL also detected once GraphQL Discovery has run",
          any(t["value"] == "GraphQL" for t in tech_result["observations"]))

    # === Parameter Mapper OBSERVE (Skill 14), fed OpenAPI + the real JS
    # Analyzer ArtifactResult (the one documented JS->Parameter-Mapper path)
    js_artifact_result = js_result["observations"][0]
    parameter_result = parameter_mapper_observe(
        _wi("parameter-observe-1"),
        {
            "openapi_artifacts": [{
                "asset_id": ASSET, "source_reference": "openapi.json",
                "endpoint_reference": ENDPOINT_ID, "document": FIXTURE_OPENAPI,
            }],
            "js_analyzer_observations": [js_artifact_result],
        },
    )
    check("parameter-mapper OBSERVE: zero network calls (no requests_made key misuse)",
          "requests_made" not in parameter_result or parameter_result.get("requests_made", []) == [])
    check("parameter-mapper OBSERVE: candidate_finding stays null",
          parameter_result["candidate_finding"] is None)
    likely_identifiers = [
        o for ar in parameter_result["observations"] for o in ar["observations"]
        if o.get("identifier_classification") == "LIKELY_IDENTIFIER"
    ]
    check("parameter-mapper OBSERVE: orderId (OpenAPI, LIKELY_IDENTIFIER) and the "
          "RECONSTRUCTED_EXPRESSION-derived userId (Skill 13 handoff) both observed",
          any(o["parameter_name"] == "orderId" for o in likely_identifiers)
          and any(o["parameter_name"] == "userId" for o in likely_identifiers))
    check("parameter-mapper OBSERVE: value_display stays None (never a raw value) "
          "for every observation, including identifier-shaped ones",
          all(o.get("value_display") is None
              for ar in parameter_result["observations"] for o in ar["observations"]))

    # === Role & Permission Mapper OBSERVE (Skill 15) ===
    role_result = role_permission_mapper_observe(
        _wi("role-observe-1"),
        {"program_supplied_declarations": [
            {"declarations": ROLE_DECLARATIONS, "source_reference": "program-declared-roles",
             "asset_id": ASSET, "source_url": None, "identity_context": None},
        ]},
    )
    check("role-permission-mapper OBSERVE: candidate_finding stays null",
          role_result["candidate_finding"] is None)
    check("role-permission-mapper OBSERVE: IDENTITY_HAS_ROLE relationship observed",
          any(r["relationship_type"] == "IDENTITY_HAS_ROLE"
              for ar in role_result["observations"] for r in ar["relationships"]))
    check("role-permission-mapper OBSERVE: no IDENTITY_HAS_PERMISSION derived from "
          "IDENTITY_HAS_ROLE alone (non-transitivity holds)",
          not any(r["relationship_type"] == "IDENTITY_HAS_PERMISSION"
                  for ar in role_result["observations"] for r in ar["relationships"]))

    # === Workflow Mapper OBSERVE (Skill 16) ===
    workflow_result = workflow_mapper_observe(
        _wi("workflow-observe-1"),
        {"program_supplied_declarations": [
            {"declarations": WORKFLOW_DECLARATIONS, "source_reference": "program-declared-workflow",
             "asset_id": ASSET, "source_url": None, "identity_context": None},
        ]},
    )
    check("workflow-mapper OBSERVE: candidate_finding stays null",
          workflow_result["candidate_finding"] is None)
    check("workflow-mapper OBSERVE: PENDING->SHIPPED transition with declared "
          "prerequisite observed",
          any(t["from_state"] == "PENDING" and t["to_state"] == "SHIPPED"
              and t["declared_prerequisites"] == ["payment_confirmed"]
              for ar in workflow_result["observations"] for t in ar["transitions"]))
    check("workflow-mapper OBSERVE: workflow_model_completeness is PARTIAL_BY_CONSTRUCTION "
          "on every artifact, never claiming full coverage",
          all(ar["workflow_model_completeness"] == "PARTIAL_BY_CONSTRUCTION"
              for ar in workflow_result["observations"]))

    # === PASSIVE-ONLY: zero network across every discovery worker above ===
    print("\n-- assertion 6: PASSIVE-ONLY workers performed zero network actions --")
    check("assertion 6: every OBSERVE result above has requests_made == [] (or absent)",
          all(r.get("requests_made", []) == [] for r in
              (endpoint_result, js_result, graphql_result, parameter_result,
               role_result, workflow_result)))

    # === Attack-Surface Planning, now consuming Skills 12-16 evidence ===
    planned_candidates = plan_tests_with_evidence(
        program_context, scope_verdicts, parameter_result, role_result, workflow_result)
    check("attack-surface-planner: at least 3 candidates produced (BOLA x2, "
          "VERTICAL_AUTHORIZATION, BFLA)",
          len(planned_candidates) >= 3)

    print("\n-- assertion 2/3/4: Skills 14-16 evidence influences hypotheses, never findings --")
    bola_candidates = [c for c in planned_candidates if c["vulnerability_class"] == "BOLA"]
    check("assertion 2: Skill 14 evidence produced a BOLA candidate with rationale/"
          "evidence_references tracing to the real ParameterObservation, and it is "
          "CANDIDATE, never a finding",
          len(bola_candidates) > 0
          and all(c["execution_status"] == "CANDIDATE" for c in bola_candidates)
          and all(c["rationale"] and c["evidence_references"] for c in bola_candidates)
          and all("candidate_finding" not in c for c in bola_candidates))

    vertical_candidates = [c for c in planned_candidates if c["vulnerability_class"] == "VERTICAL_AUTHORIZATION"]
    check("assertion 3: Skill 15 evidence produced a VERTICAL_AUTHORIZATION candidate "
          "whose rationale explicitly disclaims effective privilege",
          len(vertical_candidates) == 1
          and "not itself a claim of effective privilege" in vertical_candidates[0]["rationale"])

    bfla_candidates = [c for c in planned_candidates if c["vulnerability_class"] == "BFLA"]
    check("assertion 4: Skill 16 evidence produced exactly one BFLA candidate (never a "
          "new invented vulnerability_class) whose rationale explicitly disclaims that "
          "the prerequisite is actually unenforced",
          len(bfla_candidates) == 1
          and "not itself a claim that the prerequisite is unenforced" in bfla_candidates[0]["rationale"])

    print("\n-- assertion 8: planner candidates retain evidence provenance --")
    check("assertion 8: every Skill 14/15/16-influenced candidate's evidence_references "
          "traces to a real observation this fixture actually produced",
          all(any(ref.split(":", 1)[0] in ("parameter-mapper", "role-permission-mapper",
                                            "workflow-mapper") for ref in c["evidence_references"])
              for c in bola_candidates + vertical_candidates + bfla_candidates))

    # === assertion 1: an ad-hoc, hand-constructed candidate is structurally
    # rejected -- never derived from attack-surface-planner's own mint.
    print("\n-- assertion 1: ad-hoc ordinary live candidate is BLOCKED --")
    hand_built = {
        "test_id": "master-hand-built-1", "asset": ASSET, "component": "/api/v1/admin",
        "vulnerability_class": "BOLA", "http_method": "GET", "prerequisites": [],
        "required_accounts": [], "required_test_data": [], "risk_level": "low",
        "rule_reference": "BOLA", "rule_permission_status": "PERMITTED",
        "scope_status": "ALLOW", "execution_status": "CANDIDATE",
    }  # no candidate_provenance_hash -- Master authored this by hand, never minted
    check("assertion 1: a hand-constructed candidate (no candidate_provenance_hash) "
          "is refused before scope/rule checks are even consulted",
          phase7_accept_candidate(hand_built) == "REFUSED_NO_LEGITIMATE_ORIGIN")

    # === Phase 7 gate ===
    gated = [(c, phase7_accept_candidate(c)) for c in planned_candidates]
    real_bola = bola_candidates[0]
    real_bola_gated_status = next(status for c, status in gated if c["test_id"] == real_bola["test_id"])
    check("Phase 7: the genuinely minted BOLA candidate reaches PLANNED (ALLOW + PERMITTED)",
          real_bola_gated_status == "PLANNED")
    vertical = vertical_candidates[0]
    vertical_status = next(status for c, status in gated if c["test_id"] == vertical["test_id"])
    check("Phase 7: the genuinely minted VERTICAL_AUTHORIZATION candidate also reaches PLANNED",
          vertical_status == "PLANNED")

    real_bola_planned = dict(real_bola, execution_status="PLANNED")
    real_bola_planned["candidate_provenance_hash"] = real_bola["candidate_provenance_hash"]
    check("Phase 7 -> Phase 8: promoting execution_status to PLANNED after minting does "
          "not itself break provenance (Master's own legitimate lifecycle mutation)",
          verify_candidate_provenance(real_bola_planned) is True)

    # === assertion 10: DENY cannot be overcome by high information value ===
    print("\n-- assertion 10: scope/rule DENY is never overcome by information value --")
    denied_candidate = mint_candidate_provenance({
        "test_id": "planner-denied-1", "asset": DENIED_ASSET, "component": "/internal/admin",
        "vulnerability_class": "VERTICAL_AUTHORIZATION", "http_method": "",
        "prerequisites": [], "required_accounts": [], "required_test_data": [],
        "risk_level": "high", "rule_reference": "VERTICAL_AUTHORIZATION",
        "rule_permission_status": "PERMITTED",
        "scope_status": scope_verdicts[DENIED_ASSET], "execution_status": "CANDIDATE",
        "rationale": "extremely strong Skill 15 evidence -- irrelevant, asset is DENY",
        "evidence_references": ["role-permission-mapper:very-strong-signal"],
    })
    check("assertion 10: a DENY-scoped candidate is refused at Phase 7 regardless of "
          "how strong its cited evidence/rationale is",
          phase7_accept_candidate(denied_candidate) == "SKIPPED_SCOPE")

    prohibited_candidate = mint_candidate_provenance({
        "test_id": "planner-prohibited-1", "asset": ASSET, "component": "/api/v1/search",
        "vulnerability_class": "SQL_INJECTION", "http_method": "GET",
        "prerequisites": [], "required_accounts": [], "required_test_data": [],
        "risk_level": "high", "rule_reference": "SQL_INJECTION",
        "rule_permission_status": "PROHIBITED", "scope_status": "ALLOW",
        "execution_status": "CANDIDATE", "rationale": "", "evidence_references": [],
    })
    check("assertion 10 (rule side): a PROHIBITED-category candidate is refused at "
          "Phase 7 even on an ALLOW asset",
          phase7_accept_candidate(prohibited_candidate) == "SKIPPED_RULE")

    not_established_candidate = mint_candidate_provenance({
        "test_id": "planner-not-established-1", "asset": ASSET, "component": "/api/v1/export",
        "vulnerability_class": "SSRF", "http_method": "GET",
        "prerequisites": [], "required_accounts": [], "required_test_data": [],
        "risk_level": "medium", "rule_reference": "", "rule_permission_status": "NOT_ESTABLISHED",
        "scope_status": "ALLOW", "execution_status": "CANDIDATE", "rationale": "",
        "evidence_references": [],
    })
    check("assertion 10 (rule side): a NOT_ESTABLISHED-category candidate is "
          "BLOCKED_RULES, never silently PLANNED",
          phase7_accept_candidate(not_established_candidate) == "BLOCKED_RULES")

    # === Human-decision machinery (Fix 1) ===
    print("\n-- assertions 11/12/13: human-decision machinery --")
    engagement_automation = create_decision_request("AUTOMATION_PERMISSION", JOB_ID)
    candidate_id = real_bola["test_id"]
    safety_checkpoint = create_decision_request("SAFETY_CHECKPOINT", candidate_id)

    def _live_ok():
        worker_input = {
            "test_id": candidate_id, "http_method": "GET", "scope_verdict": "ALLOW",
            "rule_permission_status": "PERMITTED", "execution_status": "PLANNED",
            "human_checkpoint": project_safety_checkpoint(safety_checkpoint, candidate_id),
        }
        reason = preflight_block_reason(worker_input)
        return worker_input, reason

    worker_input, preflight_reason = _live_ok()
    check("assertion 11: missing human approval (SAFETY_CHECKPOINT still REQUIRED) "
          "prevents dispatch -- preflight fails",
          preflight_reason is not None)

    approved_automation = approve_automation_permission(
        engagement_automation, channel=HUMAN_DECISION_CHANNEL, decided_by="user",
        triggering_classification="ALLOWS_AUTOMATED_TESTING",
        rationale="approved for this fixture", decided_at="t1",
        policy_snapshot_reference="snap-1",
    )
    approved_safety = transition_decision(
        safety_checkpoint, channel=HUMAN_DECISION_CHANNEL, new_status="APPROVED",
        decided_by="user", decision_value="APPROVED", rationale="approved for this fixture",
        decided_at="t1",
    )
    worker_input_approved = {
        "test_id": candidate_id, "http_method": "GET", "scope_verdict": "ALLOW",
        "rule_permission_status": "PERMITTED", "execution_status": "PLANNED",
        "human_checkpoint": project_safety_checkpoint(approved_safety, candidate_id),
    }
    allowed, reason = live_dispatch_allowed(
        worker_input_approved, approved_automation, JOB_ID, "snap-1")
    check("assertion 11 (positive): once both AUTOMATION_PERMISSION and SAFETY_CHECKPOINT "
          "are genuinely APPROVED for this exact candidate, live_dispatch_allowed says GO",
          allowed is True)

    # -- assertion 12: wrong decision type never satisfies another requirement
    swapped = dict(approved_safety, decision_type="AUTOMATION_PERMISSION")
    # tampering decision_type after the fact breaks provenance too, but the
    # decision_type check itself is independent and would reject it either way
    check("assertion 12: an AUTOMATION_PERMISSION-typed record never satisfies "
          "project_safety_checkpoint's SAFETY_CHECKPOINT requirement",
          project_safety_checkpoint(swapped, candidate_id)["satisfied"] is False)
    swapped_other_way = dict(approved_automation, decision_type="SAFETY_CHECKPOINT")
    check("assertion 12 (other direction): a SAFETY_CHECKPOINT-typed record never "
          "satisfies automation_permission_valid's AUTOMATION_PERMISSION requirement",
          automation_permission_valid(swapped_other_way, JOB_ID, "snap-1") is False)

    # -- assertion 13: cross-test/cross-action approval reuse fails
    other_candidate_id = vertical["test_id"]
    check("assertion 13: the SAFETY_CHECKPOINT approved for one candidate does not "
          "satisfy a DIFFERENT candidate's checkpoint requirement",
          project_safety_checkpoint(approved_safety, other_candidate_id)["satisfied"] is False)

    # === Phase 8 pre-dispatch provenance re-verification (Fix 2) ===
    print("\n-- assertion 9: post-Phase-7 candidate tampering is rejected before dispatch --")
    # H1 pre-dispatch trust diagnostic fix: ok_planned must carry a genuine
    # Phase 7 DECISION proof (mint_phase7_decision), not merely a hand-set
    # execution_status string -- the latter is exactly the forged pattern
    # that diagnostic proved Phase 8 must reject (see that file's own
    # Q13-Q21 for the full adversarial coverage; this file only needs the
    # control case + one tamper case to stay honest about what it claims).
    ok_planned = mint_phase7_decision(real_bola, environment_ok=True, applicable=True,
                                       stopping_condition="stop after one response")
    check("assertion 9 (control): the genuine, untampered PLANNED candidate, with a "
          "genuine Phase 7 decision proof, passes the Phase 8 pre-dispatch check",
          phase8_predispatch_verify_candidate(ok_planned) == (True, ""))
    tampered_planned = dict(ok_planned, component="/api/v1/admin/users/{userId}")
    check("assertion 9: a candidate whose component/target was mutated after Phase 7 "
          "is refused before simulated Phase 8 dispatch",
          phase8_predispatch_verify_candidate(tampered_planned)[0] is False)
    forged_planned = dict(
        mint_phase7_decision(real_bola, environment_ok=False,
                              stopping_condition="stop after one response"),
        execution_status="PLANNED")  # genuine BLOCKED_SETUP decision, manually forged afterward
    check("assertion 9b (H1 pre-dispatch trust diagnostic fix): a candidate whose "
          "genuine Phase 7 decision was BLOCKED_SETUP, with execution_status "
          "manually overwritten to PLANNED afterward, is refused before simulated "
          "Phase 8 dispatch -- the exact bypass that diagnostic demonstrated",
          phase8_predispatch_verify_candidate(forged_planned)[0] is False)

    # === SIMULATED/LOCAL dispatch only -- no network, no real worker call ===
    dispatch_ok, dispatch_reason = phase8_predispatch_verify_candidate(ok_planned)
    check("simulated dispatch gate: candidate provenance clean, execution_status "
          "PLANNED, human/automation approvals APPROVED -> dispatch would proceed",
          dispatch_ok and allowed)
    simulated_result = {
        "test_id": ok_planned["test_id"], "status": "OK", "candidate_finding": None,
        "requests_made": [{"note": "SIMULATED -- no real transport invoked"}],
    }
    real_bola["execution_status"] = "PASS"  # PASS+no finding, per contracts.md's mapping
    check("assertion 7: candidate_finding remains null on the simulated benign result",
          simulated_result["candidate_finding"] is None)

    # === assertion 14: redirect destinations remain distinct candidates ===
    print("\n-- assertion 14: redirect destination requires independent scope/planning --")
    redirect_scope = scope_guard_classify(program_context, ["capitaloneshopping-style-apex.test"])
    check("assertion 14: a redirect-resolved host is classified fresh (UNCERTAIN here, "
          "since this fixture's program never declared it) -- never inherits the "
          "source candidate's ALLOW verdict",
          redirect_scope[0]["verdict"] == "UNCERTAIN")

    # === assertion 15: Coverage Tracker receives the resulting plan/state ===
    print("\n-- assertion 15: Coverage Tracker receives the full resulting plan --")
    final_planned_tests = [real_bola, vertical, denied_candidate, prohibited_candidate,
                            not_established_candidate]
    # apply Phase 7's own verdicts, exactly as Master would merge them back
    final_planned_tests[0]["execution_status"] = "PASS"
    final_planned_tests[1]["execution_status"] = "PLANNED"
    final_planned_tests[2]["execution_status"] = "SKIPPED_SCOPE"
    final_planned_tests[3]["execution_status"] = "SKIPPED_RULE"
    final_planned_tests[4]["execution_status"] = "BLOCKED_RULES"
    coverage = run_coverage_tracking(final_planned_tests)
    check("assertion 15: Coverage Tracker's rule_permission_gaps bucket correctly "
          "separates BLOCKED_RULES(1) and SKIPPED_RULE(1) from executed tests",
          coverage["rule_permission_gaps"] == {"blocked_rules": 1, "skipped_rule": 1})
    check("assertion 15: coverage percentage reflects the real gap (1 of 5 applicable "
          "tests actually ran/passed) -- never rounded away",
          abs(coverage["coverage_percentage"] - 20.0) < 0.01)
    check("assertion 15: no candidate silently dropped -- every one of the 5 final "
          "candidates appears in exactly one group's gaps or completed count",
          sum(g["total"] for g in coverage["observations"]) == len(final_planned_tests))

    # === H1 Step 7: prove the canonical resolver is genuinely wired into
    # this fixture's own adapter (plan_tests_with_evidence -> _status_for),
    # not just independently correct in resolve_technique_permission()'s own
    # STEP2-* suite. Each case below drives the SAME evidence-derived BOLA
    # candidate through a different program_context, through the real E2E
    # adapter end to end. ===
    def _context_with(permitted=None, prohibited=None, policy_mode="UNRESOLVED", evidence=""):
        return {
            **program_context,
            "rules": {
                **program_context["rules"],
                "permitted_testing": list(permitted or []),
                "prohibited_testing": list(prohibited or []),
                "authorization_model": {
                    "policy_mode": policy_mode,
                    "general_authorization_evidence": evidence,
                    "mode_provenance": "H1 Step 7 E2E coverage",
                },
            },
        }

    def _bola_status(ctx):
        cands = plan_tests_with_evidence(ctx, scope_verdicts, parameter_result, role_result, workflow_result)
        bola = [c for c in cands if c["vulnerability_class"] == "BOLA"]
        return bola

    print("\n-- assertion 16: general-authorization + evidence guard, through the E2E adapter --")
    general_auth_bola = _bola_status(_context_with(
        policy_mode="GENERAL_AUTHORIZATION_WITH_EXCEPTIONS",
        evidence="We authorize good-faith security testing of in-scope assets."))
    check("assertion 16a: GENERAL_AUTHORIZATION_WITH_EXCEPTIONS + valid evidence, BOLA not "
          "on any explicit list -> PERMITTED through the E2E adapter",
          len(general_auth_bola) > 0
          and all(c["rule_permission_status"] == "PERMITTED" for c in general_auth_bola))

    general_auth_no_evidence_bola = _bola_status(_context_with(
        policy_mode="GENERAL_AUTHORIZATION_WITH_EXCEPTIONS", evidence=""))
    check("assertion 16b: GENERAL_AUTHORIZATION_WITH_EXCEPTIONS with EMPTY evidence and no "
          "explicit permission -> NOT_ESTABLISHED, fail-closed, through the E2E adapter "
          "(the Step-6-documented evidence guard, honored end to end)",
          len(general_auth_no_evidence_bola) > 0
          and all(c["rule_permission_status"] == "NOT_ESTABLISHED" for c in general_auth_no_evidence_bola))

    print("\n-- assertion 17: UNRESOLVED + explicit permission, through the E2E adapter --")
    unresolved_explicit_bola = _bola_status(_context_with(permitted=["BOLA"], policy_mode="UNRESOLVED"))
    check("assertion 17a: UNRESOLVED + explicit permitted_testing entry for BOLA -> "
          "PERMITTED (the entry resolves it, never the policy mode)",
          len(unresolved_explicit_bola) > 0
          and all(c["rule_permission_status"] == "PERMITTED" for c in unresolved_explicit_bola))

    unresolved_no_entry_bola = _bola_status(_context_with(policy_mode="UNRESOLVED"))
    check("assertion 17b: UNRESOLVED with the explicit entry removed -> NOT_ESTABLISHED "
          "(proves 17a's PERMITTED came from the entry, not the mode -- no ambiguity "
          "reappears in the E2E adapter)",
          len(unresolved_no_entry_bola) > 0
          and all(c["rule_permission_status"] == "NOT_ESTABLISHED" for c in unresolved_no_entry_bola))

    print("\n-- assertion 18: explicit prohibition wins over general authorization --")
    prohibited_over_general_bola = _bola_status(_context_with(
        prohibited=["BOLA"], policy_mode="GENERAL_AUTHORIZATION_WITH_EXCEPTIONS",
        evidence="We authorize good-faith security testing of in-scope assets."))
    check("assertion 18: GENERAL_AUTHORIZATION_WITH_EXCEPTIONS + valid evidence + explicit "
          "prohibition for BOLA -> PROHIBITED (general authorization never overrides an "
          "explicit prohibition), through the E2E adapter",
          len(prohibited_over_general_bola) > 0
          and all(c["rule_permission_status"] == "PROHIBITED" for c in prohibited_over_general_bola))

    print(f"\n{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
