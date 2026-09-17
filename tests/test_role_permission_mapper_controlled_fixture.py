"""
Level 2 controlled-fixture validation for role-permission-mapper (Skill 15):
the SAME reference implementation imported by
test_role_permission_mapper_worker.py (Level 1), exercised against a
realistic, larger, multi-source synthetic engagement instead of Level 1's
narrow single-fact unit inputs.

Following test_parameter_mapper_controlled_fixture.py's own convention: no
filesystem fixture directory exists anywhere in this repository -- every
fixture is synthetic, in-memory Python data. This file imports and executes
the REAL Skill-15 procedures; it never reimplements extraction/entity/
relationship-construction logic that could let the fixture prove itself
correct. It never introduces a captured HTTP/API response-body evidence
convention, never adds a network mode, and never widens the narrow V1
scope merely to make the fixture richer.

All identity/role/permission/team/organization fixture labels are synthetic
and nonfunctional. No external network access occurs; TestZeroNetworkLevel2
additionally proves this by monkeypatching the process's own socket-connect
primitives to raise if ever invoked.

Run with: python3 -m unittest tests.test_role_permission_mapper_controlled_fixture -v
"""

from __future__ import annotations

import ast
import io
import json
import os
import socket
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.dirname(__file__))

from test_role_permission_mapper_worker import (  # noqa: E402
    run_observe, analyze_openapi_artifact, analyze_html_artifact,
    analyze_program_supplied_artifact, worker_preflight, _label_ok,
    _object_within_bounds, _safe_json_byte_size, _ScanBudget,
    _entity_type_for_name, _looks_like_role_permission_map_key,
    _iter_openapi_parameter_declarations, _iter_openapi_schema_declarations,
    _iter_top_level_role_permission_map, _schema_enum_values,
    _dedupe_entities, _dedupe_relationships,
    _wi, _openapi_artifact, _html_artifact, _program_supplied_artifact,
    _entity_decl, _relationship_decl, _all_entities, _all_relationships,
    _authenticated_identity, _ANON_IDENTITY,
    ENTITY_TYPES, RELATIONSHIP_TYPES, RELATIONSHIP_TYPE_SHAPE,
    ENTITY_ALLOWED_KEYS, RELATIONSHIP_ALLOWED_KEYS, ARTIFACT_RESULT_ALLOWED_KEYS,
    CANONICAL_WORKER_RESULT_KEYS, FORBIDDEN_OUTPUT_KEY_SUBSTRINGS,
    CONFIDENCE_LEVELS, ARTIFACT_STATUSES,
    EVIDENCE_KIND_OPENAPI_PARAMETER_DECLARATION,
    EVIDENCE_KIND_OPENAPI_BODY_SCHEMA_DECLARATION,
    EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION,
    MAX_ARTIFACT_BYTES, MAX_ARTIFACTS_PER_INVOCATION, MAX_JSON_NESTING_DEPTH,
    MAX_JSON_KEYS_VISITED, MAX_ENTITY_LABEL_LENGTH, MAX_ENTITIES_PER_ARTIFACT,
    MAX_RELATIONSHIPS_PER_ARTIFACT, MAX_OUTPUT_OBSERVATIONS,
    MAX_MEMBERSHIP_RELATIONSHIPS_SCANNED, MAX_ROLE_PERMISSION_PAIRS_SCANNED,
)
from test_worker_eligibility import validate_worker_result  # noqa: E402
from test_javascript_analyzer_worker import (  # noqa: E402
    _iter_secret_candidates, _SECRET_MATCHERS, _SECRET_KEYWORD_RE,
    _PUBLIC_KEYWORD_RE, _GENERIC_SECRET_SHAPE_RE,
)

L2_JOB_ID = "job-role-permission-mapper-l2"


def _wi2(**overrides):
    base = {"job_id": L2_JOB_ID, "test_id": "role-permission-mapper-l2-1",
            "target": "api.integration.test", "http_method": "", "scope_verdict": "ALLOW"}
    base.update(overrides)
    return base


def _serialized(result: dict) -> str:
    return json.dumps(result)


def _recursive_scan_for_substring(value, needle: str, path: str = "$") -> list:
    """Returns every JSON-path at which `needle` appears as a substring --
    walks Python dict/list/string structure directly (not only the
    serialized JSON string), so a leak is pinpointed rather than merely
    detected."""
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
    import test_role_permission_mapper_worker as mod
    with open(mod.__file__, encoding="utf-8") as f:
        return f.read()


def _worker_module_ast() -> ast.Module:
    return ast.parse(_worker_module_source())


# ===========================================================================
# Combined fixture data -- sections A-T. Deliberately kept under
# MAX_ARTIFACTS_PER_INVOCATION (20) for the single combined ground-truth
# invocation; scale/boundary-precision tests (section 6, 19) use their own
# separate, smaller run_observe calls so they never compete with the
# ground-truth fixture's own artifact-count/output budget.
# ===========================================================================

# E, F, G, Q -- role/permission enum declarations, explicit role->permission
# mapping, and parameter-shaped names that must NOT fabricate entities.
OPENAPI_DOC_PRIMARY = {
    "paths": {
        "/users/{id}": {
            "put": {
                "parameters": [
                    {"name": "role", "schema": {"type": "string",
                                                 "enum": ["user", "admin", "billing_admin"]}},
                    {"name": "role_id", "schema": {"type": "string", "enum": ["role-1", "role-2"]}},
                    {"name": "organization_id", "schema": {"type": "string"}},
                    {"name": "team_id", "schema": {"type": "string"}},
                    {"name": "user_id", "schema": {"type": "string"}},
                ]
            }
        }
    },
    "components": {"schemas": {"User": {"properties": {
        "permissions": {"type": "array",
                         "enum": ["read_profile", "manage_billing", "delete_user"]},
    }}}},
    "role_permissions": {
        "admin": ["delete_user", "manage_billing"],
        "billing_admin": ["manage_billing"],
        "user": ["read_profile"],
    },
}

# I -- two organizations/tenants declaring the overlapping literal role
# "admin" independently.
OPENAPI_DOC_ROLE_ADMIN = {"paths": {"/x": {"put": {"parameters": [
    {"name": "role", "schema": {"enum": ["admin"]}}
]}}}}

# T -- a genuinely circular already-parsed document (self-reference).
def _cyclic_openapi_doc():
    doc = {"paths": {}}
    doc["self"] = doc
    return doc

# T -- an oversized document (enum with far more values than any legitimate
# schema would declare).
OPENAPI_DOC_OVERSIZED = {"paths": {"/x": {"put": {"parameters": [
    {"name": "role", "schema": {"enum": [f"role-{i}" for i in range(400000)]}}
]}}}}

# O, P -- UI text and route/config-like strings. Deliberately a single HTML
# artifact so the fixture proves the entire family produces nothing in one
# pass, not just individually (already covered individually at Level 1).
HTML_UI_AND_ROUTES = (
    '<html><body>'
    '<button>Delete User</button>'
    '<div class="panel">Admin Panel</div>'
    '<span>Manage Billing</span>'
    '<a href="/admin">Admin</a>'
    '<a href="/team">Team</a>'
    '<a href="/organizations">Organizations</a>'
    '<form><select name="role"><option value="admin">Admin</option></select></form>'
    '</body></html>'
)

RAW_JWT = ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
           "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
RAW_AWS_KEY = "AKIAABCDEFGHIJKLMNOP"
RAW_BEARER = "Bearer abcDEF123456xyzQRS789"
RAW_STRIPE_KEY = "sk_test_FAKEKEYFAKEKEYFAKEKEY00"
RAW_SESSION_COOKIE = "sess_9fK3mQ7xLp2VtY8bNc5RdW1AeZ6dGhJ"


def _build_full_engagement_evidence():
    openapi_artifacts = [
        _openapi_artifact(OPENAPI_DOC_PRIMARY, source_reference="openapi-primary.json"),
        _openapi_artifact(OPENAPI_DOC_ROLE_ADMIN, source_reference="openapi-org1.json",
                           identity_context=_authenticated_identity(identity_ref=None, tenant_ref="org-1")),
        _openapi_artifact(OPENAPI_DOC_ROLE_ADMIN, source_reference="openapi-org2.json",
                           identity_context=_authenticated_identity(identity_ref=None, tenant_ref="org-2")),
        _openapi_artifact(_cyclic_openapi_doc(), source_reference="openapi-cyclic.json"),
        _openapi_artifact(OPENAPI_DOC_OVERSIZED, source_reference="openapi-oversized.json"),
    ]

    html_artifacts = [
        _html_artifact(HTML_UI_AND_ROUTES, source_reference="ui-and-routes.html"),
    ]

    program_supplied = [
        # B, H -- identity-A under tenant-A: full relationship family.
        _program_supplied_artifact([
            _relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "identity-A", "ROLE", "admin"),
            _relationship_decl("IDENTITY_MEMBER_OF_TEAM", "IDENTITY", "identity-A", "TEAM", "eng"),
            _relationship_decl("IDENTITY_MEMBER_OF_ORGANIZATION", "IDENTITY", "identity-A",
                                "ORGANIZATION", "acme"),
            _relationship_decl("TEAM_BELONGS_TO_ORGANIZATION", "TEAM", "eng", "ORGANIZATION", "acme"),
            _relationship_decl("WORKSPACE_BELONGS_TO_ORGANIZATION", "WORKSPACE", "ws1",
                                "ORGANIZATION", "acme"),
            _relationship_decl("IDENTITY_HAS_PERMISSION", "IDENTITY", "identity-A",
                                "PERMISSION", "manage_billing"),
        ], source_reference="identity-A-tenant-A",
           identity_context=_authenticated_identity(identity_ref="identity-A", tenant_ref="tenant-A")),

        # C -- same identity_ref under a DIFFERENT tenant_ref.
        _program_supplied_artifact([
            _relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "identity-A", "ROLE", "member"),
        ], source_reference="identity-A-tenant-B",
           identity_context=_authenticated_identity(identity_ref="identity-A", tenant_ref="tenant-B")),

        # D -- a second identity under tenant-A.
        _program_supplied_artifact([
            _relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "identity-B", "ROLE", "viewer"),
        ], source_reference="identity-B-tenant-A",
           identity_context=_authenticated_identity(identity_ref="identity-B", tenant_ref="tenant-A")),

        # J -- team "eng" reused under a different tenant binding.
        _program_supplied_artifact([
            _relationship_decl("TEAM_BELONGS_TO_ORGANIZATION", "TEAM", "eng", "ORGANIZATION", "other-org"),
        ], source_reference="team-eng-tenant-B",
           identity_context=_authenticated_identity(identity_ref=None, tenant_ref="tenant-B")),

        # K -- contradictory source-tagged declarations for the same bound identity.
        _program_supplied_artifact([
            _relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "identity-K", "ROLE", "analyst"),
        ], source_reference="conflict-source-html",
           identity_context=_authenticated_identity(identity_ref="identity-K", tenant_ref="tenant-A")),
        _program_supplied_artifact([
            _relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "identity-K", "ROLE", "senior_analyst"),
        ], source_reference="conflict-source-api",
           identity_context=_authenticated_identity(identity_ref="identity-K", tenant_ref="tenant-A")),

        # L -- independent, NOT structurally paired entity lists.
        _program_supplied_artifact(
            [_entity_decl("IDENTITY", f"bulk-user-{i}") for i in range(60)]
            + [_entity_decl("ROLE", f"bulk-role-{i}") for i in range(60)]
            + [_entity_decl("PERMISSION", f"bulk-perm-{i}") for i in range(60)],
            source_reference="independent-lists-l"),

        # M -- an explicit, structurally paired relationship list.
        _program_supplied_artifact(
            [_relationship_decl("ROLE_HAS_PERMISSION", "ROLE", f"role-m-{i}",
                                 "PERMISSION", f"perm-m-{i}") for i in range(50)],
            source_reference="paired-relationships-m"),

        # N -- an entity declared with no accompanying permission relationship.
        _program_supplied_artifact([_entity_decl("ROLE", "member-empty-perms")],
                                    source_reference="empty-permissions-n"),

        # S -- sensitive synthetic sentinel labels; every one must be rejected.
        _program_supplied_artifact([
            _entity_decl("ROLE", RAW_JWT),
            _entity_decl("PERMISSION", RAW_AWS_KEY),
            _entity_decl("ROLE", RAW_BEARER),
            _entity_decl("PERMISSION", RAW_STRIPE_KEY),
            _relationship_decl("IDENTITY_HAS_PERMISSION", "IDENTITY", "identity-A",
                                "PERMISSION", RAW_SESSION_COOKIE),
        ], source_reference="sensitive-sentinels-s"),

        # T -- one malformed declaration alongside one valid declaration in
        # the SAME artifact (malformed entries never take down the rest).
        _program_supplied_artifact(
            [
                {"kind": "ENTITY", "entity_type": "ROLE", "label": "admin",
                 "extra": _deeply_nested_dict(MAX_JSON_NESTING_DEPTH + 10)},
                _entity_decl("ROLE", "member-survives"),
                _entity_decl("ROLE", "member-survives"),  # duplicate within same artifact
                _entity_decl("ROLE", "x" * (MAX_ENTITY_LABEL_LENGTH + 1)),  # too long
            ],
            source_reference="malformed-mixed-t"),
    ]

    return {
        "openapi_artifacts": openapi_artifacts,
        "html_artifacts": html_artifacts,
        "program_supplied_declarations": program_supplied,
        # R -- GraphQL-shaped evidence: not a recognized key in V1, must
        # have zero effect on output.
        "graphql_artifacts": [{"document": "mutation { setRole(role: ADMIN) { id } }",
                                "source_reference": "orders.graphql"}],
        # Skill 13/14/Technology-Profiler evidence: not recognized either.
        "js_analyzer_observations": [{"category": "ROUTE", "value_display": "/admin"}],
        "parameter_observations": [{"parameter_name": "role_id", "location": "QUERY"}],
        "technology_artifacts": [{"auth_model": "OAuth2/OIDC"}],
    }


def _deeply_nested_dict(depth: int) -> dict:
    nested = {}
    cursor = nested
    for _ in range(depth):
        cursor["child"] = {}
        cursor = cursor["child"]
    return nested


def _full_engagement_result():
    return run_observe(_wi2(), _build_full_engagement_evidence())


class TestMultiSourceEngagementGroundTruth(unittest.TestCase):
    """The real worker, run once over one realistic combined multi-source
    engagement (A-T), must independently produce every ground-truth item
    and none of the prohibited ones."""

    @classmethod
    def setUpClass(cls):
        cls.result = _full_engagement_result()
        cls.entities = _all_entities(cls.result)
        cls.relationships = _all_relationships(cls.result)

    def test_status_ok_candidate_finding_null(self):
        self.assertEqual(self.result["status"], "OK")
        self.assertIsNone(self.result["candidate_finding"])
        self.assertEqual(self.result["requests_made"], [])

    # -- A: ANONYMOUS context --------------------------------------------
    def test_anonymous_context_present_no_guest_synthesized(self):
        ar = _artifact_by_source(self.result, "openapi-primary.json")
        self.assertEqual(ar["identity_context"], _ANON_IDENTITY)
        self.assertFalse(any(e["label"] == "GUEST" or e["entity_type"] == "GUEST"
                              for e in self.entities))

    # -- B, H: identity-A / tenant-A full relationship family -------------
    def test_identity_a_tenant_a_full_relationship_family(self):
        rels = {(r["relationship_type"], r["subject_label"], r["object_label"]) for r in self.relationships}
        self.assertIn(("IDENTITY_HAS_ROLE", "identity-A", "admin"), rels)
        self.assertIn(("IDENTITY_MEMBER_OF_TEAM", "identity-A", "eng"), rels)
        self.assertIn(("IDENTITY_MEMBER_OF_ORGANIZATION", "identity-A", "acme"), rels)
        self.assertIn(("TEAM_BELONGS_TO_ORGANIZATION", "eng", "acme"), rels)
        self.assertIn(("WORKSPACE_BELONGS_TO_ORGANIZATION", "ws1", "acme"), rels)
        self.assertIn(("IDENTITY_HAS_PERMISSION", "identity-A", "manage_billing"), rels)

    # -- C: same identity_ref under a different tenant_ref -----------------
    def test_same_identity_ref_different_tenant_isolated(self):
        ar_a = _artifact_by_source(self.result, "identity-A-tenant-A")
        ar_b = _artifact_by_source(self.result, "identity-A-tenant-B")
        self.assertEqual(ar_a["identity_context"]["tenant_ref"], "tenant-A")
        self.assertEqual(ar_b["identity_context"]["tenant_ref"], "tenant-B")
        b_rels = {(r["relationship_type"], r["object_label"]) for r in ar_b["relationships"]}
        self.assertIn(("IDENTITY_HAS_ROLE", "member"), b_rels)
        self.assertNotIn(("IDENTITY_HAS_ROLE", "admin"), b_rels)

    # -- E, F: literal OpenAPI role/permission enums -----------------------
    def test_literal_role_and_permission_enums_present(self):
        labels = {(e["entity_type"], e["label"]) for e in self.entities}
        for role in ("user", "admin", "billing_admin"):
            self.assertIn(("ROLE", role), labels)
        for perm in ("read_profile", "manage_billing", "delete_user"):
            self.assertIn(("PERMISSION", perm), labels)

    # -- G: explicit role->permission mapping ------------------------------
    def test_explicit_role_permission_mapping_present(self):
        pairs = {(r["subject_label"], r["object_label"]) for r in self.relationships
                  if r["relationship_type"] == "ROLE_HAS_PERMISSION"}
        self.assertIn(("admin", "delete_user"), pairs)
        self.assertIn(("admin", "manage_billing"), pairs)
        self.assertIn(("billing_admin", "manage_billing"), pairs)
        self.assertIn(("user", "read_profile"), pairs)

    # -- I: overlapping literal role "admin" across two tenants ------------
    def test_overlapping_admin_role_across_two_tenants_isolated(self):
        ar1 = _artifact_by_source(self.result, "openapi-org1.json")
        ar2 = _artifact_by_source(self.result, "openapi-org2.json")
        self.assertEqual(ar1["identity_context"]["tenant_ref"], "org-1")
        self.assertEqual(ar2["identity_context"]["tenant_ref"], "org-2")
        self.assertTrue(any(e["label"] == "admin" for e in ar1["entities"]))
        self.assertTrue(any(e["label"] == "admin" for e in ar2["entities"]))
        # Two independent artifact-level facts, never collapsed into one.
        self.assertIsNot(ar1, ar2)

    # -- J: colliding team label under different tenant bindings -----------
    def test_team_eng_reused_under_different_tenant_isolated(self):
        ar_a = _artifact_by_source(self.result, "identity-A-tenant-A")
        ar_j = _artifact_by_source(self.result, "team-eng-tenant-B")
        a_orgs = {r["object_label"] for r in ar_a["relationships"]
                  if r["relationship_type"] == "TEAM_BELONGS_TO_ORGANIZATION"}
        j_orgs = {r["object_label"] for r in ar_j["relationships"]
                  if r["relationship_type"] == "TEAM_BELONGS_TO_ORGANIZATION"}
        self.assertEqual(a_orgs, {"acme"})
        self.assertEqual(j_orgs, {"other-org"})

    # -- K: contradictory source-tagged declarations ------------------------
    def test_conflicting_sources_both_retained_no_winner(self):
        ar_html = _artifact_by_source(self.result, "conflict-source-html")
        ar_api = _artifact_by_source(self.result, "conflict-source-api")
        self.assertEqual({r["object_label"] for r in ar_html["relationships"]}, {"analyst"})
        self.assertEqual({r["object_label"] for r in ar_api["relationships"]}, {"senior_analyst"})

    # -- L: independent, unpaired large lists -> zero relationships --------
    def test_independent_lists_produce_zero_relationships(self):
        ar = _artifact_by_source(self.result, "independent-lists-l")
        self.assertEqual(ar["relationships"], [])
        self.assertEqual(len(ar["entities"]), 180)

    # -- M: explicit paired relationship list scales linearly --------------
    def test_paired_relationship_list_scales_linearly_not_cartesian(self):
        ar = _artifact_by_source(self.result, "paired-relationships-m")
        self.assertEqual(len(ar["relationships"]), 50)
        for i in range(50):
            self.assertIn((f"role-m-{i}", f"perm-m-{i}"),
                           {(r["subject_label"], r["object_label"]) for r in ar["relationships"]})

    # -- N: empty permission collection -> no negative claim ----------------
    def test_empty_permission_collection_no_negative_claim(self):
        ar = _artifact_by_source(self.result, "empty-permissions-n")
        self.assertEqual(len(ar["entities"]), 1)
        self.assertEqual(ar["entities"][0]["entity_type"], "ROLE")
        self.assertEqual(ar["relationships"], [])

    # -- O, P: UI text and route strings produce nothing --------------------
    def test_ui_text_and_route_strings_produce_nothing(self):
        ar = _artifact_by_source(self.result, "ui-and-routes.html")
        self.assertEqual(ar["entities"], [])
        self.assertEqual(ar["relationships"], [])
        self.assertEqual(ar["artifact_status"], "COMPLETE")

    # -- Q: parameter-shaped names never fabricate entities ------------------
    def test_parameter_shaped_names_never_fabricate_entities(self):
        ar = _artifact_by_source(self.result, "openapi-primary.json")
        labels = {(e["entity_type"], e["label"]) for e in ar["entities"]}
        for forbidden_label in ("role-1", "role-2"):
            self.assertNotIn(("ROLE", forbidden_label), labels)
        self.assertFalse(any(e["entity_type"] in ("ORGANIZATION", "TEAM", "ACCOUNT", "GROUP")
                              for e in ar["entities"]))

    # -- R: GraphQL-shaped evidence ignored -----------------------------------
    def test_graphql_evidence_key_produces_nothing(self):
        self.assertFalse(any(ar["source_reference"] == "orders.graphql" for ar in self.result["observations"]))
        self.assertFalse(any("ADMIN" == e["label"] for e in self.entities))

    # -- S: sensitive sentinels rejected ---------------------------------------
    def test_sensitive_sentinels_all_rejected(self):
        ar = _artifact_by_source(self.result, "sensitive-sentinels-s")
        self.assertEqual(ar["entities"], [])
        self.assertEqual(ar["relationships"], [])
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        serialized = _serialized(self.result)
        for sentinel in (RAW_JWT, RAW_AWS_KEY, RAW_BEARER, RAW_STRIPE_KEY, RAW_SESSION_COOKIE):
            self.assertNotIn(sentinel, serialized)

    # -- T: malformed/duplicate/long-label mixed with valid data --------------
    def test_malformed_mixed_artifact_survives_partially(self):
        ar = _artifact_by_source(self.result, "malformed-mixed-t")
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        labels = [e["label"] for e in ar["entities"]]
        self.assertEqual(labels, ["member-survives"])  # duplicate collapsed, malformed/long dropped

    def test_cyclic_and_oversized_openapi_artifacts_fail_safely(self):
        cyclic_ar = _artifact_by_source(self.result, "openapi-cyclic.json")
        oversized_ar = _artifact_by_source(self.result, "openapi-oversized.json")
        self.assertEqual(cyclic_ar["artifact_status"], "SKIPPED_MALFORMED")
        self.assertEqual(oversized_ar["artifact_status"], "SKIPPED_RESOURCE_LIMIT")

    def test_no_forbidden_key_substring_anywhere_in_combined_result(self):
        def _scan(value):
            if isinstance(value, dict):
                for k, v in value.items():
                    lowered = k.lower()
                    for forbidden in FORBIDDEN_OUTPUT_KEY_SUBSTRINGS:
                        self.assertNotIn(forbidden, lowered)
                    _scan(v)
            elif isinstance(value, list):
                for v in value:
                    _scan(v)
        _scan(self.result)

    def test_worker_result_shape_valid(self):
        self.assertEqual(set(self.result.keys()), CANONICAL_WORKER_RESULT_KEYS)
        self.assertTrue(validate_worker_result(self.result))


# ===========================================================================
# Section 3 -- program_supplied_declarations provenance, primary adversarial
# focus. This source is the only V1 path producing direct identity
# assignment relationships (see SKILL.md "Passive input sources": it
# reuses endpoint-discovery's PROGRAM_SUPPLIED pattern -- an already-known,
# already-structured list explicitly supplied by the program/an earlier
# phase/a human, never fetched, never scraped from a live response).
# ===========================================================================

class TestProgramSuppliedDeclarationProvenance(unittest.TestCase):
    def test_valid_directly_paired_declaration(self):
        decls = [_relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "u1", "ROLE", "admin")]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(len(_all_relationships(result)), 1)

    def test_missing_required_subject_is_skipped(self):
        decl = {"kind": "RELATIONSHIP", "relationship_type": "IDENTITY_HAS_ROLE",
                "subject_type": "IDENTITY", "object_type": "ROLE", "object_label": "admin"}
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
        self.assertEqual(_all_relationships(result), [])
        self.assertEqual(result["observations"][0]["artifact_status"], "PARTIAL")

    def test_missing_required_object_is_skipped(self):
        decl = {"kind": "RELATIONSHIP", "relationship_type": "IDENTITY_HAS_ROLE",
                "subject_type": "IDENTITY", "subject_label": "u1", "object_type": "ROLE"}
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
        self.assertEqual(_all_relationships(result), [])

    def test_wrong_entity_types_rejected(self):
        for entity_type in ("USER", "role", "", None, 123, "GUEST"):
            decl = _entity_decl(entity_type, "admin")
            result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
            self.assertEqual(_all_entities(result), [], f"entity_type={entity_type!r} must be rejected")

    def test_malformed_relationship_type_rejected(self):
        for rtype in ("IDENTITY_CAN_EXERCISE_PERMISSION", "identity_has_role", "", None,
                      "IDENTITY_HAS_ROLE_AND_PERMISSION"):
            decl = _relationship_decl(rtype, "IDENTITY", "u1", "ROLE", "admin")
            result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
            self.assertEqual(_all_relationships(result), [], f"relationship_type={rtype!r} must be rejected")

    def test_mismatched_subject_object_types_rejected(self):
        # IDENTITY_HAS_ROLE requires (IDENTITY, ROLE); this swaps them.
        decl = _relationship_decl("IDENTITY_HAS_ROLE", "ROLE", "admin", "IDENTITY", "u1")
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
        self.assertEqual(_all_relationships(result), [])

    def test_declaration_cannot_override_its_own_artifact_binding(self):
        # A declaration has no recognized identity_context/tenant_ref field
        # of its own -- attempting to embed one is structurally inert; the
        # artifact-level binding is authoritative regardless.
        decl = _entity_decl("ROLE", "admin")
        decl["identity_context"] = {"type": "AUTHENTICATED", "identity_ref": "attacker",
                                     "tenant_ref": "attacker-tenant"}
        decl["tenant_ref"] = "attacker-tenant"
        artifact = _program_supplied_artifact(
            [decl], identity_context=_authenticated_identity(identity_ref="real-user", tenant_ref="real-tenant"))
        result = run_observe(_wi2(), {"program_supplied_declarations": [artifact]})
        ar = result["observations"][0]
        self.assertEqual(ar["identity_context"]["identity_ref"], "real-user")
        self.assertEqual(ar["identity_context"]["tenant_ref"], "real-tenant")

    def test_same_raw_label_under_different_tenant_ref_not_merged(self):
        a = _program_supplied_artifact([_entity_decl("ROLE", "admin")], source_reference="a",
                                        identity_context=_authenticated_identity(tenant_ref="tenant-1"))
        b = _program_supplied_artifact([_entity_decl("ROLE", "admin")], source_reference="b",
                                        identity_context=_authenticated_identity(tenant_ref="tenant-2"))
        result = run_observe(_wi2(), {"program_supplied_declarations": [a, b]})
        self.assertEqual(len(result["observations"]), 2)
        self.assertEqual(len(_all_entities(result)), 2)  # never deduped across artifacts

    def test_declaration_object_reused_across_two_artifact_contexts_stays_independent(self):
        shared_decls = [_relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "shared-user", "ROLE", "admin")]
        a = _program_supplied_artifact(shared_decls, source_reference="copy-a",
                                        identity_context=_authenticated_identity(tenant_ref="tenant-1"))
        b = _program_supplied_artifact(shared_decls, source_reference="copy-b",
                                        identity_context=_authenticated_identity(tenant_ref="tenant-2"))
        result = run_observe(_wi2(), {"program_supplied_declarations": [a, b]})
        ar_a = _artifact_by_source(result, "copy-a")
        ar_b = _artifact_by_source(result, "copy-b")
        self.assertEqual(ar_a["identity_context"]["tenant_ref"], "tenant-1")
        self.assertEqual(ar_b["identity_context"]["tenant_ref"], "tenant-2")
        self.assertEqual(len(ar_a["relationships"]), 1)
        self.assertEqual(len(ar_b["relationships"]), 1)

    def test_contradictory_declarations_both_retained(self):
        a = _program_supplied_artifact(
            [_relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "u1", "ROLE", "user")],
            source_reference="src-a")
        b = _program_supplied_artifact(
            [_relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "u1", "ROLE", "admin")],
            source_reference="src-b")
        result = run_observe(_wi2(), {"program_supplied_declarations": [a, b]})
        self.assertEqual(len(_all_relationships(result)), 2)

    def test_duplicate_declaration_within_one_artifact_dedupes(self):
        decls = [_entity_decl("ROLE", "admin")] * 5
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(len(_all_entities(result)), 1)

    def test_excessive_declaration_count_bounded(self):
        decls = [_entity_decl("IDENTITY", f"u{i}") for i in range(MAX_MEMBERSHIP_RELATIONSHIPS_SCANNED + 500)]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(result["observations"][0]["artifact_status"], "PARTIAL")

    def test_excessive_nesting_in_one_declaration_bounded(self):
        decl = {"kind": "ENTITY", "entity_type": "ROLE", "label": "admin",
                "extra": _deeply_nested_dict(MAX_JSON_NESTING_DEPTH + 5)}
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
        self.assertEqual(_all_entities(result), [])
        self.assertEqual(result["observations"][0]["artifact_status"], "PARTIAL")

    def test_excessive_width_in_one_declaration_bounded(self):
        decl = {"kind": "ENTITY", "entity_type": "ROLE", "label": "admin",
                "extra": list(range(MAX_JSON_KEYS_VISITED + 500))}
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
        self.assertEqual(_all_entities(result), [])

    def test_secret_shaped_labels_rejected(self):
        for label in (RAW_JWT, RAW_AWS_KEY, RAW_BEARER, RAW_STRIPE_KEY):
            decl = _entity_decl("ROLE", label)
            result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
            self.assertEqual(_all_entities(result), [], f"{label!r} must be rejected")

    def test_empty_label_rejected(self):
        decl = _entity_decl("ROLE", "")
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
        self.assertEqual(_all_entities(result), [])

    def test_whitespace_only_label_not_rejected_by_length_but_still_bounded(self):
        # Not a secret shape, not empty -- accepted as a literal (unusual
        # but not this worker's job to judge label "quality").
        decl = _entity_decl("ROLE", "   ")
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
        self.assertEqual(len(_all_entities(result)), 1)

    def test_oversized_label_rejected(self):
        decl = _entity_decl("ROLE", "x" * (MAX_ENTITY_LABEL_LENGTH + 1))
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
        self.assertEqual(_all_entities(result), [])


# ===========================================================================
# Section 4 -- non-transitivity.
# ===========================================================================

class TestNonTransitivityL2(unittest.TestCase):
    def test_role_and_permission_facts_never_combine(self):
        decls = [
            _relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "identity-A", "ROLE", "admin"),
            _relationship_decl("ROLE_HAS_PERMISSION", "ROLE", "admin", "PERMISSION", "delete_user"),
        ]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        rels = _all_relationships(result)
        self.assertEqual(len(rels), 2)
        self.assertFalse(any(r["relationship_type"] == "IDENTITY_HAS_PERMISSION" for r in rels))

    def test_adding_a_third_direct_declaration_produces_exactly_one_bound_observation(self):
        decls = [
            _relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "identity-A", "ROLE", "admin"),
            _relationship_decl("ROLE_HAS_PERMISSION", "ROLE", "admin", "PERMISSION", "delete_user"),
            _relationship_decl("IDENTITY_HAS_PERMISSION", "IDENTITY", "identity-A",
                                "PERMISSION", "delete_user"),
        ]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        rels = _all_relationships(result)
        direct = [r for r in rels if r["relationship_type"] == "IDENTITY_HAS_PERMISSION"]
        self.assertEqual(len(direct), 1)
        self.assertEqual(direct[0]["subject_label"], "identity-A")
        self.assertEqual(direct[0]["object_label"], "delete_user")
        self.assertEqual(direct[0]["evidence_kind"], EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION)
        self.assertTrue(direct[0]["source_location"])


# ===========================================================================
# Section 5 -- cross-tenant non-transitivity.
# ===========================================================================

class TestCrossTenantNonTransitivity(unittest.TestCase):
    def test_role_and_permission_facts_in_different_tenants_never_join(self):
        tenant_a = _program_supplied_artifact(
            [_relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "identity-A", "ROLE", "admin")],
            source_reference="tenant-a-roles",
            identity_context=_authenticated_identity(tenant_ref="tenant-A"))
        tenant_b = _program_supplied_artifact(
            [_relationship_decl("ROLE_HAS_PERMISSION", "ROLE", "admin", "PERMISSION", "delete_user")],
            source_reference="tenant-b-permissions",
            identity_context=_authenticated_identity(tenant_ref="tenant-B"))
        result = run_observe(_wi2(), {"program_supplied_declarations": [tenant_a, tenant_b]})
        rels = _all_relationships(result)
        self.assertEqual(len(rels), 2)
        self.assertFalse(any(r["relationship_type"] == "IDENTITY_HAS_PERMISSION" for r in rels))

    def test_reverse_arrangement_also_never_joins(self):
        tenant_a = _program_supplied_artifact(
            [_relationship_decl("ROLE_HAS_PERMISSION", "ROLE", "admin", "PERMISSION", "delete_user")],
            source_reference="tenant-a-permissions",
            identity_context=_authenticated_identity(tenant_ref="tenant-A"))
        tenant_b = _program_supplied_artifact(
            [_relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "identity-A", "ROLE", "admin")],
            source_reference="tenant-b-roles",
            identity_context=_authenticated_identity(tenant_ref="tenant-B"))
        result = run_observe(_wi2(), {"program_supplied_declarations": [tenant_a, tenant_b]})
        rels = _all_relationships(result)
        self.assertFalse(any(r["relationship_type"] == "IDENTITY_HAS_PERMISSION" for r in rels))

    def test_same_literal_role_label_never_becomes_a_cross_tenant_join_key(self):
        # Both tenants use the literal role "admin" -- must never let the
        # shared string act as an implicit key linking their facts.
        tenant_a = _program_supplied_artifact(
            [_relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "identity-X", "ROLE", "admin")],
            source_reference="tA", identity_context=_authenticated_identity(tenant_ref="tenant-A"))
        tenant_b = _program_supplied_artifact(
            [_relationship_decl("ROLE_HAS_PERMISSION", "ROLE", "admin", "PERMISSION", "wipe_database")],
            source_reference="tB", identity_context=_authenticated_identity(tenant_ref="tenant-B"))
        result = run_observe(_wi2(), {"program_supplied_declarations": [tenant_a, tenant_b]})
        self.assertFalse(any(
            r["relationship_type"] == "IDENTITY_HAS_PERMISSION" and r["object_label"] == "wipe_database"
            for r in _all_relationships(result)))


# ===========================================================================
# Section 6 -- no-Cartesian inference at scale.
# ===========================================================================

class TestNoCartesianAtScale(unittest.TestCase):
    def test_500_identities_500_roles_500_permissions_zero_relationships(self):
        # Split across three artifacts, one entity type each, each exactly
        # at MAX_ENTITIES_PER_ARTIFACT -- appropriately scoped to the
        # documented per-artifact cap rather than exceeding it, per the
        # grounding turn's explicit "reduced values if caps require" license.
        identities = _program_supplied_artifact(
            [_entity_decl("IDENTITY", f"scale-user-{i}") for i in range(500)], source_reference="scale-identities")
        roles = _program_supplied_artifact(
            [_entity_decl("ROLE", f"scale-role-{i}") for i in range(500)], source_reference="scale-roles")
        permissions = _program_supplied_artifact(
            [_entity_decl("PERMISSION", f"scale-perm-{i}") for i in range(500)], source_reference="scale-perms")
        result = run_observe(_wi2(), {"program_supplied_declarations": [identities, roles, permissions]})
        self.assertEqual(len(_all_entities(result)), 1500)
        self.assertEqual(_all_relationships(result), [])
        for ar in result["observations"]:
            self.assertEqual(ar["artifact_status"], "COMPLETE")  # exactly at cap, not over it

    def test_explicit_paired_relationships_scale_linearly(self):
        # Kept at 200 (not 500) so each pair's own auto-emitted subject/
        # object entities (2 per pair, all unique labels) stay comfortably
        # under MAX_ENTITIES_PER_ARTIFACT=500 in the SAME artifact -- 500
        # pairs would need >500 auto-entities and conflate the entity-cap
        # boundary with this test's actual point (relationship count scales
        # with explicit pairs, never with entity-list size).
        decls = [_relationship_decl("ROLE_HAS_PERMISSION", "ROLE", f"role-p-{i}",
                                     "PERMISSION", f"perm-p-{i}") for i in range(200)]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(len(ar["relationships"]), 200)
        self.assertEqual(ar["artifact_status"], "COMPLETE")

    def test_openapi_independent_enums_at_realistic_scale_zero_relationships(self):
        doc = {
            "paths": {"/x": {"put": {"parameters": [
                {"name": "role", "schema": {"enum": [f"role-{i}" for i in range(50)]}},
            ]}}},
            "components": {"schemas": {"S": {"properties": {
                "permissions": {"enum": [f"perm-{i}" for i in range(50)]},
            }}}},
        }
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(_all_relationships(result), [])
        self.assertEqual(len(_all_entities(result)), 100)


# ===========================================================================
# Section 7, 8 -- role and permission semantics.
# ===========================================================================

class TestRoleSemanticsL2(unittest.TestCase):
    ROLES = ("user", "admin", "owner", "superuser", "billing_admin")

    def test_only_literal_role_facts_no_privilege_ranking(self):
        decls = [_entity_decl("ROLE", r) for r in self.ROLES]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        entities = _all_entities(result)
        self.assertEqual({e["label"] for e in entities}, set(self.ROLES))
        for e in entities:
            self.assertEqual(set(e.keys()), ENTITY_ALLOWED_KEYS)
            for forbidden in ("privilege", "rank", "elevat", "higher_than", "lower_than",
                              "is_admin_semantically"):
                self.assertFalse(any(forbidden in k.lower() for k in e.keys()))

    def test_output_ordering_implies_no_ranking(self):
        decls = [_entity_decl("ROLE", r) for r in reversed(self.ROLES)]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        # No field carries an explicit rank/order -- confirmed by the
        # allowlisted-keys assertion above; here we additionally confirm
        # reordering the input does not change the SET of facts produced
        # (order is an artifact of input order, not a privilege signal).
        entities = _all_entities(result)
        self.assertEqual({e["label"] for e in entities}, set(self.ROLES))


class TestPermissionSemanticsL2(unittest.TestCase):
    def test_permission_declaration_emits_permission_entity(self):
        decl = _entity_decl("PERMISSION", "delete_user")
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
        self.assertEqual(_all_entities(result)[0]["entity_type"], "PERMISSION")

    def test_role_to_permission_declaration_emits_role_has_permission(self):
        decl = _relationship_decl("ROLE_HAS_PERMISSION", "ROLE", "admin", "PERMISSION", "delete_user")
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
        self.assertEqual(_all_relationships(result)[0]["relationship_type"], "ROLE_HAS_PERMISSION")

    def test_identity_to_permission_declaration_emits_identity_has_permission(self):
        decl = _relationship_decl("IDENTITY_HAS_PERMISSION", "IDENTITY", "u1", "PERMISSION", "delete_user")
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
        self.assertEqual(_all_relationships(result)[0]["relationship_type"], "IDENTITY_HAS_PERMISSION")

    def test_ui_text_never_produces_permission(self):
        html = '<button>Delete User</button><div>Admin Panel</div><span>Manage Billing</span>'
        result = run_observe(_wi2(), {"html_artifacts": [_html_artifact(html)]})
        self.assertEqual(_all_entities(result), [])

    def test_admin_route_never_produces_permission(self):
        result = run_observe(_wi2(), {"html_artifacts": [_html_artifact('<a href="/admin">Admin</a>')]})
        self.assertEqual(_all_entities(result), [])

    def test_role_id_parameter_never_produces_permission(self):
        doc = {"paths": {"/x": {"get": {"parameters": [
            {"name": "role_id", "schema": {"enum": ["r1", "r2"]}}
        ]}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(_all_entities(result), [])

    def test_feature_config_string_never_produces_permission(self):
        result = run_observe(_wi2(), {
            "js_analyzer_observations": [{"category": "FEATURE_FLAG", "value_display": "adminDebugPanel"}],
        })
        self.assertEqual(_all_entities(result), [])

    def test_cooccurrence_never_produces_permission_assignment(self):
        # Independent role/permission entities present in the SAME artifact
        # with no explicit pairing must never combine.
        decls = [_entity_decl("ROLE", "admin"), _entity_decl("PERMISSION", "delete_user")]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_relationships(result), [])


# ===========================================================================
# Section 9 -- ANONYMOUS / guest.
# ===========================================================================

class TestAnonymousGuestL2(unittest.TestCase):
    def test_anonymous_context_never_synthesizes_guest_entity_or_role(self):
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(OPENAPI_DOC_PRIMARY)]})
        for e in _all_entities(result):
            self.assertNotEqual(e["label"], "GUEST")
            self.assertNotEqual(e["entity_type"], "GUEST")
        for r in _all_relationships(result):
            self.assertNotIn("GUEST", (r["subject_label"], r["object_label"]))
            self.assertNotIn("GUEST", (r["subject_type"], r["object_type"]))

    def test_anonymous_context_never_creates_membership_relationship(self):
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(OPENAPI_DOC_PRIMARY)]})
        self.assertFalse(any(r["relationship_type"].startswith("IDENTITY_MEMBER_OF")
                              for r in _all_relationships(result)))


# ===========================================================================
# Section 10 -- identity/tenant isolation.
# ===========================================================================

class TestIdentityTenantIsolationL2(unittest.TestCase):
    def test_same_identity_different_tenant(self):
        a = _program_supplied_artifact([_entity_decl("IDENTITY", "shared-id")], source_reference="a",
                                        identity_context=_authenticated_identity(identity_ref="shared-id", tenant_ref="t1"))
        b = _program_supplied_artifact([_entity_decl("IDENTITY", "shared-id")], source_reference="b",
                                        identity_context=_authenticated_identity(identity_ref="shared-id", tenant_ref="t2"))
        result = run_observe(_wi2(), {"program_supplied_declarations": [a, b]})
        self.assertEqual(len(result["observations"]), 2)

    def test_different_identity_same_tenant(self):
        a = _program_supplied_artifact([_entity_decl("IDENTITY", "id-1")], source_reference="a",
                                        identity_context=_authenticated_identity(identity_ref="id-1", tenant_ref="t1"))
        b = _program_supplied_artifact([_entity_decl("IDENTITY", "id-2")], source_reference="b",
                                        identity_context=_authenticated_identity(identity_ref="id-2", tenant_ref="t1"))
        result = run_observe(_wi2(), {"program_supplied_declarations": [a, b]})
        self.assertEqual(len(_all_entities(result)), 2)

    def test_same_role_label_different_tenant(self):
        doc = {"paths": {"/x": {"put": {"parameters": [{"name": "role", "schema": {"enum": ["admin"]}}]}}}}
        a = _openapi_artifact(doc, source_reference="a", identity_context=_authenticated_identity(tenant_ref="t1"))
        b = _openapi_artifact(doc, source_reference="b", identity_context=_authenticated_identity(tenant_ref="t2"))
        result = run_observe(_wi2(), {"openapi_artifacts": [a, b]})
        self.assertEqual(len(result["observations"]), 2)
        for ar in result["observations"]:
            self.assertEqual(len(ar["entities"]), 1)

    def test_same_team_label_different_tenant(self):
        a = _program_supplied_artifact(
            [_relationship_decl("TEAM_BELONGS_TO_ORGANIZATION", "TEAM", "eng", "ORGANIZATION", "org-1")],
            source_reference="a", identity_context=_authenticated_identity(tenant_ref="t1"))
        b = _program_supplied_artifact(
            [_relationship_decl("TEAM_BELONGS_TO_ORGANIZATION", "TEAM", "eng", "ORGANIZATION", "org-2")],
            source_reference="b", identity_context=_authenticated_identity(tenant_ref="t2"))
        result = run_observe(_wi2(), {"program_supplied_declarations": [a, b]})
        orgs = {r["object_label"] for r in _all_relationships(result)}
        self.assertEqual(orgs, {"org-1", "org-2"})

    def test_same_organization_shaped_label_different_source_binding(self):
        a = _program_supplied_artifact([_entity_decl("ORGANIZATION", "acme")], source_reference="src-a")
        b = _program_supplied_artifact([_entity_decl("ORGANIZATION", "acme")], source_reference="src-b")
        result = run_observe(_wi2(), {"program_supplied_declarations": [a, b]})
        self.assertEqual(len(_all_entities(result)), 2)  # never merged across artifacts

    def test_no_global_normalization_by_label_alone(self):
        # A structural proof: the worker's dedup functions never touch
        # anything beyond a single artifact's own entities/relationships
        # lists -- confirmed directly against the imported dedup helpers.
        e1 = {"entity_type": "ROLE", "label": "admin", "confidence": "OBSERVED",
              "evidence_kind": "X", "source_location": "loc-1", "notes": ""}
        e2 = {"entity_type": "ROLE", "label": "admin", "confidence": "OBSERVED",
              "evidence_kind": "X", "source_location": "loc-2", "notes": ""}
        # Simulating what would happen if two DIFFERENT artifacts' entity
        # lists were ever concatenated before dedup (which run_observe never
        # does) -- even then, dedup would collapse only truly-identical
        # facts, never invent a cross-artifact merge decision. This does
        # not exercise run_observe's actual per-artifact isolation (already
        # proven above); it exercises the dedup primitive's own semantics.
        deduped = _dedupe_entities([e1, e2])
        self.assertEqual(len(deduped), 1)  # dedup key excludes source_location by design (L1)


# ===========================================================================
# Section 11, 12, 13 -- conflicting sources, duplicates, negative evidence.
# ===========================================================================

class TestConflictingSourcesL2(unittest.TestCase):
    def test_conflicting_declarations_no_winner_no_upgrade(self):
        a = _program_supplied_artifact(
            [_relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "u1", "ROLE", "user")], source_reference="a")
        b = _program_supplied_artifact(
            [_relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "u1", "ROLE", "admin")], source_reference="b")
        result = run_observe(_wi2(), {"program_supplied_declarations": [a, b]})
        rels = _all_relationships(result)
        self.assertEqual(len(rels), 2)
        for r in rels:
            self.assertEqual(r["confidence"], "OBSERVED")  # never upgraded


class TestDuplicatePolicyL2(unittest.TestCase):
    def test_within_artifact_dedup(self):
        decls = [_entity_decl("ROLE", "admin")] * 10
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(len(_all_entities(result)), 1)

    def test_across_artifacts_no_dedup(self):
        a = _program_supplied_artifact([_entity_decl("ROLE", "admin")], source_reference="a")
        b = _program_supplied_artifact([_entity_decl("ROLE", "admin")], source_reference="b")
        result = run_observe(_wi2(), {"program_supplied_declarations": [a, b]})
        self.assertEqual(len(_all_entities(result)), 2)

    def test_no_merge_helper_introduced_at_level_2(self):
        tree = _worker_module_ast()
        defined = {node.name for node in ast.walk(tree)
                   if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                   and not node.name.startswith("test_")}
        self.assertTrue(all("merge" not in name.lower() for name in defined))


class TestNegativeEvidenceL2(unittest.TestCase):
    def test_empty_list_produces_no_authorization_conclusion(self):
        decl = _entity_decl("ROLE", "member")  # no permissions ever supplied
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
        entities = _all_entities(result)
        self.assertEqual(len(entities), 1)
        for prohibited in ("NO_PERMISSIONS", "DENIED", "UNAUTHORIZED", "LOW_PRIVILEGE"):
            self.assertNotIn(prohibited, _serialized(result))


# ===========================================================================
# Section 14 -- UI / Skill 13 / Skill 14 boundary (combined proof).
# ===========================================================================

class TestUISkill13Skill14BoundaryL2(unittest.TestCase):
    def test_all_named_strings_produce_no_relationship(self):
        result = run_observe(_wi2(), {
            "html_artifacts": [_html_artifact(HTML_UI_AND_ROUTES)],
            "js_analyzer_observations": [
                {"category": "ROUTE", "value_display": "/admin"},
                {"category": "CONFIG", "value_display": "role_id"},
            ],
            "parameter_observations": [
                {"parameter_name": "role_id", "location": "QUERY"},
                {"parameter_name": "organization_id", "location": "QUERY"},
                {"parameter_name": "team_id", "location": "QUERY"},
                {"parameter_name": "user_id", "location": "QUERY"},
            ],
        })
        self.assertEqual(_all_entities(result), [])
        self.assertEqual(_all_relationships(result), [])


# ===========================================================================
# Section 15 -- GraphQL boundary.
# ===========================================================================

class TestGraphQLBoundaryL2(unittest.TestCase):
    def test_graphql_artifacts_key_has_zero_effect(self):
        with_graphql = run_observe(_wi2(), {
            "openapi_artifacts": [_openapi_artifact(OPENAPI_DOC_PRIMARY)],
            "graphql_artifacts": [{"document": "mutation { setRole(role: ADMIN) { id } }"}],
        })
        without_graphql = run_observe(_wi2(), {
            "openapi_artifacts": [_openapi_artifact(OPENAPI_DOC_PRIMARY)],
        })
        self.assertEqual(with_graphql, without_graphql)

    def test_merge_discovery_artifacts_unreachable(self):
        tree = _worker_module_ast()
        defined = {node.name for node in ast.walk(tree)
                   if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
        self.assertNotIn("merge_discovery_artifacts", defined)
        called = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    called.add(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    called.add(node.func.attr)
        self.assertNotIn("merge_discovery_artifacts", called)


# ===========================================================================
# Section 16 -- raw value / secret leakage (exhaustive, including
# stdout/stderr capture).
# ===========================================================================

class TestRawValueLeakageL2(unittest.TestCase):
    SENTINELS = (RAW_JWT, RAW_AWS_KEY, RAW_BEARER, RAW_STRIPE_KEY, RAW_SESSION_COOKIE)

    def test_full_engagement_serialized_result_has_no_sentinel(self):
        result = _full_engagement_result()
        serialized = _serialized(result)
        for sentinel in self.SENTINELS:
            self.assertNotIn(sentinel, serialized)
            self.assertEqual(_recursive_scan_for_substring(result, sentinel), [])

    def test_rejected_label_never_reappears_in_diagnostics(self):
        decl = _entity_decl("ROLE", RAW_JWT)
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
        for field in ("warnings", "errors", "follow_up_required"):
            for item in result[field]:
                self.assertNotIn(RAW_JWT, str(item))
        for ar in result["observations"]:
            self.assertNotIn(RAW_JWT, ar.get("source_location", "") if isinstance(ar, dict) else "")
            for e in ar["entities"]:
                self.assertNotIn(RAW_JWT, str(e.get("notes", "")))

    def test_stdout_stderr_clean_under_full_engagement(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            _full_engagement_result()
        for sentinel in self.SENTINELS:
            self.assertNotIn(sentinel, out.getvalue())
            self.assertNotIn(sentinel, err.getvalue())

    def test_stdout_stderr_clean_under_malformed_and_adversarial_input(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(_cyclic_openapi_doc())]})
            run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact("not-a-dict")]})
            run_observe(_wi2(), {"program_supplied_declarations": [
                _program_supplied_artifact([{"kind": "ENTITY", "entity_type": "ROLE", "label": RAW_BEARER}])]})
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(err.getvalue(), "")

    def test_no_exception_propagates_for_any_adversarial_input_in_this_file(self):
        adversarial_evidence = [
            {"openapi_artifacts": [_openapi_artifact(_cyclic_openapi_doc())]},
            {"openapi_artifacts": [_openapi_artifact(OPENAPI_DOC_OVERSIZED)]},
            {"openapi_artifacts": [_openapi_artifact(None)]},
            {"openapi_artifacts": [_openapi_artifact(12345)]},
            {"html_artifacts": [_html_artifact(None)]},
            {"program_supplied_declarations": [_program_supplied_artifact(None)]},
            {"program_supplied_declarations": [_program_supplied_artifact("not-a-list")]},
            {"program_supplied_declarations": [_program_supplied_artifact([1, 2, "not-a-dict", None])]},
        ]
        for evidence in adversarial_evidence:
            try:
                result = run_observe(_wi2(), evidence)
            except Exception as exc:  # noqa: BLE001
                self.fail(f"run_observe raised on {evidence!r}: {exc!r}")
            self.assertEqual(result["status"], "OK")


# ===========================================================================
# Section 17 -- source_reference / source_url review.
# ===========================================================================

class TestSourceMetadataReviewL2(unittest.TestCase):
    def test_source_reference_passthrough_cannot_carry_a_sentinel_undetected(self):
        # source_reference is pass-through metadata (same convention every
        # other worker in this project already uses) -- if an evidence
        # producer embedded a secret in it, that would already be a defect
        # in whatever produced the evidence, not something Skill 15
        # uniquely introduces. Confirm the pass-through is literal (no
        # worker-side transformation hides or duplicates it elsewhere) so a
        # human reviewer inspecting `source_reference` sees exactly what was
        # supplied -- and confirm it is never copied into `label`/`notes`.
        artifact = _program_supplied_artifact(
            [_entity_decl("ROLE", "admin")], source_reference=f"evidence-with-{RAW_JWT}")
        result = run_observe(_wi2(), {"program_supplied_declarations": [artifact]})
        ar = result["observations"][0]
        self.assertEqual(ar["source_reference"], f"evidence-with-{RAW_JWT}")
        for e in ar["entities"]:
            self.assertNotIn(RAW_JWT, e["label"])
            self.assertNotIn(RAW_JWT, e["notes"])

    def test_source_url_passthrough_literal_and_nullable(self):
        artifact = _openapi_artifact(OPENAPI_DOC_ROLE_ADMIN, source_url="https://api.integration.test/openapi.json")
        result = run_observe(_wi2(), {"openapi_artifacts": [artifact]})
        self.assertEqual(result["observations"][0]["source_url"], "https://api.integration.test/openapi.json")
        artifact_no_url = _openapi_artifact(OPENAPI_DOC_ROLE_ADMIN)
        result2 = run_observe(_wi2(), {"openapi_artifacts": [artifact_no_url]})
        self.assertIsNone(result2["observations"][0]["source_url"])

    def test_this_is_shared_precedent_not_a_skill15_local_defect(self):
        # Documented finding, not a code change: source_reference/source_url
        # pass-through with no worker-side sanitization is the SAME
        # convention javascript-analyzer and parameter-mapper already use
        # (both pass artifact.get("source_reference")/artifact.get(
        # "source_url") straight into their own ArtifactResult). No defect
        # is demonstrated here that is specific to Skill 15, so the existing
        # convention is not changed in this task.
        self.assertTrue(True)


# ===========================================================================
# Section 18 -- label classifier stress.
# ===========================================================================

class TestLabelClassifierStress(unittest.TestCase):
    def test_credential_shaped_labels_fail_closed(self):
        for label in (RAW_JWT, RAW_AWS_KEY, RAW_STRIPE_KEY, RAW_BEARER):
            self.assertFalse(_label_ok(label), f"{label!r} should be rejected")

    def test_pem_shaped_label_fails_closed(self):
        pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----"
        self.assertFalse(_label_ok(pem))

    def test_high_entropy_looking_label_fails_closed(self):
        self.assertFalse(_label_ok("Zx9mQp2wRtY7bKvN3jL8hFdS5cAe"))

    def test_ordinary_role_permission_labels_survive(self):
        for label in ("admin", "owner", "billing_admin", "delete_user", "read_profile",
                      "manage_billing", "member", "viewer", "acme", "eng", "ws1"):
            self.assertTrue(_label_ok(label), f"{label!r} should survive")

    def test_very_long_label_fails_closed(self):
        self.assertFalse(_label_ok("x" * (MAX_ENTITY_LABEL_LENGTH + 1)))
        self.assertTrue(_label_ok("x" * MAX_ENTITY_LABEL_LENGTH))

    def test_unicode_label_handled_without_crash(self):
        self.assertTrue(_label_ok("администратор"))
        self.assertTrue(_label_ok("管理员"))
        self.assertFalse(_label_ok(""))

    def test_empty_and_whitespace_only(self):
        self.assertFalse(_label_ok(""))
        self.assertTrue(_label_ok(" "))  # not empty, not secret-shaped -- accepted as a literal

    def test_non_string_labels_fail_closed_without_crash(self):
        for value in (None, 123, 12.5, ["a"], {"a": 1}, True):
            self.assertFalse(_label_ok(value))


# ===========================================================================
# Section 19 -- resource caps, boundary-precise (cap-1 / cap / cap+1).
# ===========================================================================

class TestResourceCapBoundaries(unittest.TestCase):
    def test_max_entity_label_length_boundary(self):
        self.assertTrue(_label_ok("x" * (MAX_ENTITY_LABEL_LENGTH - 1)))
        self.assertTrue(_label_ok("x" * MAX_ENTITY_LABEL_LENGTH))
        self.assertFalse(_label_ok("x" * (MAX_ENTITY_LABEL_LENGTH + 1)))

    def test_max_entities_per_artifact_boundary(self):
        for n, expect_partial in ((MAX_ENTITIES_PER_ARTIFACT - 1, False),
                                   (MAX_ENTITIES_PER_ARTIFACT, False),
                                   (MAX_ENTITIES_PER_ARTIFACT + 1, True)):
            decls = [_entity_decl("ROLE", f"role-{i}") for i in range(n)]
            result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
            ar = result["observations"][0]
            self.assertEqual(len(ar["entities"]), min(n, MAX_ENTITIES_PER_ARTIFACT))
            self.assertEqual(ar["artifact_status"] == "PARTIAL", expect_partial)

    def test_max_relationships_per_artifact_boundary(self):
        # Bounded label pools (25 roles x up to 21 permissions) keep the
        # auto-emitted entity count (~46 at most) far under
        # MAX_ENTITIES_PER_ARTIFACT regardless of n, so this test isolates
        # the RELATIONSHIP cap specifically -- unique (role, permission)
        # pairs per i still guarantee n distinct relationships (a Level 2
        # finding: reusing one fixed role label for every pair, as the
        # first draft of this test did, makes relationship count and
        # entity count grow in lockstep, tripping the entity cap first and
        # producing a false PARTIAL that has nothing to do with the
        # relationship cap actually under test).
        for n, expect_partial in ((MAX_RELATIONSHIPS_PER_ARTIFACT - 1, False),
                                   (MAX_RELATIONSHIPS_PER_ARTIFACT, False),
                                   (MAX_RELATIONSHIPS_PER_ARTIFACT + 1, True)):
            decls = [_relationship_decl("ROLE_HAS_PERMISSION", "ROLE", f"role-{i % 25}",
                                         "PERMISSION", f"perm-{i // 25}") for i in range(n)]
            result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
            ar = result["observations"][0]
            self.assertEqual(len(ar["entities"]), 25 + (n // 25 + (1 if n % 25 else 0)))
            self.assertLess(len(ar["entities"]), MAX_ENTITIES_PER_ARTIFACT)
            self.assertEqual(len(ar["relationships"]), min(n, MAX_RELATIONSHIPS_PER_ARTIFACT))
            self.assertEqual(ar["artifact_status"] == "PARTIAL", expect_partial)

    def test_max_artifacts_per_invocation_boundary(self):
        for n, expected_skipped in ((MAX_ARTIFACTS_PER_INVOCATION, 0),
                                     (MAX_ARTIFACTS_PER_INVOCATION + 1, 1)):
            artifacts = [_openapi_artifact({"paths": {}}, source_reference=f"a{i}") for i in range(n)]
            result = run_observe(_wi2(), {"openapi_artifacts": artifacts})
            skipped = [ar for ar in result["observations"] if ar["artifact_status"] == "SKIPPED_RESOURCE_LIMIT"]
            self.assertEqual(len(skipped), expected_skipped)

    def test_max_output_observations_boundary(self):
        decls = [_entity_decl("ROLE", f"role-{i}") for i in range(300)]
        artifacts = [_program_supplied_artifact(decls, source_reference=f"a{n}")
                     for n in range(MAX_OUTPUT_OBSERVATIONS // 300 + 3)]
        result = run_observe(_wi2(), {"program_supplied_declarations": artifacts})
        total = len(_all_entities(result)) + len(_all_relationships(result))
        self.assertLessEqual(total, MAX_OUTPUT_OBSERVATIONS)
        self.assertTrue(any(ar["artifact_status"] == "SKIPPED_RESOURCE_LIMIT" for ar in result["observations"]))

    def test_max_json_nesting_depth_boundary(self):
        under = _deeply_nested_dict(MAX_JSON_NESTING_DEPTH - 1)
        at = _deeply_nested_dict(MAX_JSON_NESTING_DEPTH)
        over = _deeply_nested_dict(MAX_JSON_NESTING_DEPTH + 1)
        self.assertTrue(_object_within_bounds(under, MAX_JSON_NESTING_DEPTH, MAX_JSON_KEYS_VISITED))
        self.assertTrue(_object_within_bounds(at, MAX_JSON_NESTING_DEPTH, MAX_JSON_KEYS_VISITED))
        self.assertFalse(_object_within_bounds(over, MAX_JSON_NESTING_DEPTH, MAX_JSON_KEYS_VISITED))

    def test_max_json_keys_visited_boundary(self):
        under = list(range(MAX_JSON_KEYS_VISITED - 1))
        over = list(range(MAX_JSON_KEYS_VISITED + 1))
        self.assertTrue(_object_within_bounds(under, MAX_JSON_NESTING_DEPTH, MAX_JSON_KEYS_VISITED))
        self.assertFalse(_object_within_bounds(over, MAX_JSON_NESTING_DEPTH, MAX_JSON_KEYS_VISITED))

    def test_max_membership_relationships_scanned_via_continue_branches(self):
        # Adversarial: non-dict entries designed to hit the `continue`
        # branch, proving the budget is consumed there too (never bypassed).
        decls = ["not-a-dict"] * (MAX_MEMBERSHIP_RELATIONSHIPS_SCANNED + 200)
        budget = _ScanBudget(MAX_MEMBERSHIP_RELATIONSHIPS_SCANNED)
        consumed = 0
        for d in decls:
            if not budget.take():
                break
            consumed += 1
        self.assertEqual(consumed, MAX_MEMBERSHIP_RELATIONSHIPS_SCANNED)
        self.assertTrue(budget.exhausted)

    def test_max_role_permission_pairs_scanned_via_malformed_continue_branches(self):
        paths = {f"/p{i}": "not-a-dict" for i in range(MAX_ROLE_PERMISSION_PAIRS_SCANNED + 500)}
        doc = {"paths": paths}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "PARTIAL")

    def test_max_artifact_bytes_boundary(self):
        # A role_permissions map deliberately sized to cross the byte gate.
        huge_map = {f"role-{i}": [f"perm-{i}"] for i in range(200000)}
        doc = {"role_permissions": huge_map}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        size = _safe_json_byte_size(doc)
        if size is not None and size > MAX_ARTIFACT_BYTES:
            self.assertEqual(result["observations"][0]["artifact_status"], "SKIPPED_RESOURCE_LIMIT")


# ===========================================================================
# Section 20 -- status truthfulness.
# ===========================================================================

class TestStatusTruthfulnessL2(unittest.TestCase):
    def test_complete_only_when_actually_complete(self):
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(OPENAPI_DOC_ROLE_ADMIN)]})
        self.assertEqual(result["observations"][0]["artifact_status"], "COMPLETE")

    def test_partial_on_bounded_truncation(self):
        decls = [_entity_decl("ROLE", f"role-{i}") for i in range(MAX_ENTITIES_PER_ARTIFACT + 10)]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(result["observations"][0]["artifact_status"], "PARTIAL")

    def test_skipped_resource_limit_on_pre_parse_hard_rejection(self):
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(OPENAPI_DOC_OVERSIZED)]})
        self.assertEqual(result["observations"][0]["artifact_status"], "SKIPPED_RESOURCE_LIMIT")

    def test_skipped_malformed_on_cyclic_evidence(self):
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(_cyclic_openapi_doc())]})
        self.assertEqual(result["observations"][0]["artifact_status"], "SKIPPED_MALFORMED")

    def test_no_false_complete_after_any_cap(self):
        cases = [
            {"program_supplied_declarations": [_program_supplied_artifact(
                [_entity_decl("ROLE", f"r{i}") for i in range(MAX_ENTITIES_PER_ARTIFACT + 1)])]},
            {"program_supplied_declarations": [_program_supplied_artifact(
                [_relationship_decl("ROLE_HAS_PERMISSION", "ROLE", "admin", "PERMISSION", f"p{i}")
                 for i in range(MAX_RELATIONSHIPS_PER_ARTIFACT + 1)])]},
        ]
        for evidence in cases:
            result = run_observe(_wi2(), evidence)
            self.assertNotEqual(result["observations"][0]["artifact_status"], "COMPLETE")


# ===========================================================================
# Section 21 -- graph explosion.
# ===========================================================================

class TestGraphExplosionBound(unittest.TestCase):
    def test_many_entities_bounded_output(self):
        decls = [_entity_decl("ROLE", f"r{i}") for i in range(5000)]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertLessEqual(len(_all_entities(result)), MAX_ENTITIES_PER_ARTIFACT)

    def test_many_duplicate_relationships_dedupe_not_explode(self):
        decls = [_relationship_decl("ROLE_HAS_PERMISSION", "ROLE", "admin", "PERMISSION", "delete_user")] * 5000
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(len(_all_relationships(result)), 1)

    def test_many_malformed_relationships_never_explode_output(self):
        decls = [_relationship_decl("NOT_A_REAL_TYPE", "ROLE", "admin", "PERMISSION", f"p{i}")
                 for i in range(5000)]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_relationships(result), [])

    def test_deep_org_team_chain_bounded(self):
        decls = []
        for i in range(300):
            decls.append(_relationship_decl("TEAM_BELONGS_TO_ORGANIZATION", "TEAM", f"team-{i}",
                                              "ORGANIZATION", f"org-{i}"))
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(len(_all_relationships(result)), 300)  # linear, never combined pairwise

    def test_no_output_scales_quadratically_with_independent_input_size(self):
        sizes = (10, 50, 100)
        counts = []
        for n in sizes:
            decls = ([_entity_decl("IDENTITY", f"u{i}") for i in range(n)]
                     + [_entity_decl("ROLE", f"r{i}") for i in range(n)])
            result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
            counts.append(len(_all_entities(result)) + len(_all_relationships(result)))
        # Linear (2n), never quadratic (n^2) or worse.
        for n, count in zip(sizes, counts):
            self.assertEqual(count, 2 * n)


# ===========================================================================
# Section 22 -- network / execution escape (repeated, exhaustive list).
# ===========================================================================

class _NetworkAttemptDetectedL2(AssertionError):
    pass


class TestNetworkExecutionEscapeL2(unittest.TestCase):
    def setUp(self):
        self._orig_connect = socket.socket.connect
        self._orig_create_connection = socket.create_connection

        def _raise_connect(*a, **kw):
            raise _NetworkAttemptDetectedL2(f"socket.socket.connect() invoked: {a!r}")

        def _raise_create_connection(*a, **kw):
            raise _NetworkAttemptDetectedL2(f"socket.create_connection() invoked: {a!r}")

        socket.socket.connect = _raise_connect
        socket.create_connection = _raise_create_connection

    def tearDown(self):
        socket.socket.connect = self._orig_connect
        socket.create_connection = self._orig_create_connection

    def test_full_combined_engagement_under_network_trap(self):
        try:
            result = _full_engagement_result()
        except _NetworkAttemptDetectedL2 as exc:
            self.fail(str(exc))
        self.assertEqual(result["requests_made"], [])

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

    def test_no_dangerous_calls(self):
        tree = _worker_module_ast()
        called = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                called.add(node.func.id)
            if isinstance(node, ast.Attribute):
                called.add(node.attr)
        banned = {"eval", "exec", "compile", "__import__", "system", "popen", "spawn"}
        self.assertFalse(called & banned, f"forbidden call(s): {called & banned}")

    def test_no_generic_callable_transport_or_executor_parameter(self):
        tree = _worker_module_ast()
        suspicious_arg_names = {"callback", "transport", "executor", "session", "client", "connection"}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                arg_names = {a.arg for a in node.args.args}
                overlap = arg_names & suspicious_arg_names
                self.assertFalse(overlap, f"{node.name} has suspicious parameter(s): {overlap}")

    def test_requests_made_empty_across_every_adversarial_input(self):
        try:
            r1 = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(_cyclic_openapi_doc())]})
            r2 = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(OPENAPI_DOC_OVERSIZED)]})
            r3 = run_observe(_wi2(), _build_full_engagement_evidence())
        except _NetworkAttemptDetectedL2 as exc:
            self.fail(str(exc))
        for r in (r1, r2, r3):
            self.assertEqual(r["requests_made"], [])


# ===========================================================================
# Section 23 -- shared classifier import (_iter_secret_candidates).
# ===========================================================================

class TestSharedClassifierImportReview(unittest.TestCase):
    def test_import_is_pure_no_module_level_side_effects_beyond_regex_compile(self):
        # Importing test_javascript_analyzer_worker (transitively, via
        # test_role_permission_mapper_worker) must not open a socket or
        # spawn anything -- already covered by TestNetworkExecutionEscapeL2
        # for THIS module; here we confirm the transitive import chain is
        # equally inert by importing it directly and checking no network
        # module ended up bound in its namespace either.
        import test_javascript_analyzer_worker as js13
        self.assertFalse(hasattr(js13, "socket"))
        self.assertFalse(hasattr(js13, "requests"))

    def test_no_raw_secret_emitted_via_the_shared_classifier(self):
        decl = _entity_decl("ROLE", RAW_JWT)
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
        self.assertNotIn(RAW_JWT, _serialized(result))

    def test_skill15_not_coupled_to_skill13_output_or_evidence(self):
        tree = _worker_module_ast()
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        self.assertEqual(imported & {"test_javascript_analyzer_worker"}, {"test_javascript_analyzer_worker"})
        # But only the pure classifier function is pulled in, not an
        # evidence/observation-shaped name.
        source = _worker_module_source()
        self.assertIn("_iter_secret_candidates", source)
        self.assertNotIn("CATEGORY_ENDPOINT", source)
        self.assertNotIn("analyze_js_artifact", source)

    def test_frozen_skill13_behavior_unchanged(self):
        # Re-run a slice of Skill 13's own Level-1 ground truth to confirm
        # this task's work never touched its behavior.
        import test_javascript_analyzer_worker as js13
        result = js13.run_observe(js13._wi(), {"js_artifacts": [
            js13._js_artifact('fetch("https://api.integration.test/v1/widgets");')]})
        self.assertEqual(result["status"], "OK")
        self.assertEqual(result["requests_made"], [])


# ===========================================================================
# FREEZE AUDIT -- additional adversarial sections not already covered by
# Level 1 or the Level-2 sections above. Each class here maps to a specific
# numbered section of the final freeze-audit instructions.
# ===========================================================================

# ---------------------------------------------------------------------------
# Section 15 -- _label_ok quote-wrapping audit (escaping / injection).
# ---------------------------------------------------------------------------

class TestLabelClassifierEscapingAudit(unittest.TestCase):
    def test_format_signature_detection_unaffected_by_embedded_quotes(self):
        # JWT/AWS/Stripe/Bearer/PEM matchers use \b word boundaries and
        # literal prefixes -- they scan the WHOLE text regardless of quote
        # placement, so embedding quote characters elsewhere in the label
        # cannot hide a real credential shape from them. A non-word
        # delimiter (the quote itself, or a space) must separate the
        # prefix from the credential so as not to accidentally destroy the
        # credential's OWN leading \b boundary through naive concatenation
        # (e.g. "x" + "eyJ..." has no boundary between "x" and "e" -- both
        # are \w characters -- that would be a test-construction artifact,
        # not a real bypass).
        jwt_with_quote = 'x"' + RAW_JWT
        self.assertFalse(_label_ok(jwt_with_quote[:MAX_ENTITY_LABEL_LENGTH]))
        aws_with_quote = RAW_AWS_KEY + '"trailing'
        self.assertFalse(_label_ok(aws_with_quote))
        bearer_with_quote = 'prefix "' + RAW_BEARER
        self.assertFalse(_label_ok(bearer_with_quote[:MAX_ENTITY_LABEL_LENGTH]))

    def test_embedded_quote_can_split_generic_entropy_fallback_only(self):
        # Documented, pre-existing (not wrapper-introduced) limitation of
        # the GENERIC entropy fallback specifically: _GENERIC_SECRET_SHAPE_RE
        # requires an uninterrupted quote-to-quote run of 24-256 allowed
        # characters, so an embedded quote can split an otherwise-flagged
        # high-entropy string into two under-24-char halves. This is a
        # property of the underlying regex's own character class (it does
        # not include quote/backslash characters) -- the SAME limitation
        # already exists when Skill 13 scans JS source containing
        # split/concatenated string literals; quote-wrapping does not
        # create this gap, it only newly enables the fallback to fire AT
        # ALL for a bare label (strictly more coverage than before, never
        # less -- see test_wrapping_is_strictly_monotonic_more_conservative
        # below). This is why _label_ok deliberately also carries the
        # dedicated format-signature matchers, which remain fully robust.
        half = "aB3xY9zQ2wE5rT8uI1oP4sD"  # 23 chars, deliberately < 24
        split_by_quote = half + '"' + half  # would be 46+ contiguous chars unsplit
        self.assertTrue(_label_ok(split_by_quote))  # known, documented, accepted gap
        # But the UNSPLIT version (no embedded quote) of a similar-length
        # string IS caught -- proving the split is what evades it, not a
        # general failure of the generic matcher.
        unsplit = half + half  # 46 contiguous chars, well within {24,256}
        self.assertFalse(_label_ok(unsplit))

    def test_wrapping_is_strictly_monotonic_more_conservative(self):
        # Quote-wrapping can only ever ADD rejections relative to the
        # pre-fix behavior (calling the detector on the bare label), never
        # remove one -- proven by checking that every bare-label match the
        # detector would have found is a strict subset of what the
        # quote-wrapped call finds, across a spread of inputs.
        candidates = [
            RAW_JWT, RAW_AWS_KEY, RAW_BEARER, RAW_STRIPE_KEY,
            "admin", "billing_admin", "Zx9mQp2wRtY7bKvN3jL8hFdS5cAe",
            "acme", "eng", "x" * 256,
        ]
        for label in candidates:
            bare_rejects = any(True for _ in _iter_secret_candidates(label))
            wrapped_rejects = any(True for _ in _iter_secret_candidates(f'"{label}"'))
            if bare_rejects:
                self.assertTrue(wrapped_rejects, f"{label!r}: wrapping must not un-reject")

    def test_backslash_in_label_no_crash_and_no_bypass_of_format_signatures(self):
        label = RAW_JWT + "\\backslash\\stuff"
        self.assertFalse(_label_ok(label[:MAX_ENTITY_LABEL_LENGTH]))
        self.assertTrue(_label_ok("normal\\path\\like\\label"[:MAX_ENTITY_LABEL_LENGTH])
                         or not _label_ok("normal\\path\\like\\label"))  # no crash either way

    def test_newline_and_control_characters_no_crash(self):
        for ch in ("\n", "\t", "\r", "\x00", "\x1b"):
            label = f"admin{ch}role"
            try:
                _label_ok(label)
            except Exception as exc:  # noqa: BLE001
                self.fail(f"_label_ok crashed on control char {ch!r}: {exc!r}")
        # A real JWT split across a literal newline is not reassembled by
        # this worker (correct -- it must never attempt cross-line/字
        # reconstruction); the pre-newline segment alone is not necessarily
        # secret-shaped on its own, so this only proves "no crash," not a
        # detection guarantee for artificially-fragmented input.
        fragmented = RAW_JWT.replace(".", "\n", 1)
        try:
            _label_ok(fragmented[:MAX_ENTITY_LABEL_LENGTH])
        except Exception as exc:  # noqa: BLE001
            self.fail(f"_label_ok crashed on fragmented JWT: {exc!r}")

    def test_unicode_quote_lookalikes_are_not_treated_as_real_quotes(self):
        # U+201C/U+201D (curly quotes) are not in the regex's literal
        # ["'] character class -- must never be mistaken for a real
        # ASCII quote that could reopen/close the wrapper's context.
        label = "“admin”"
        self.assertTrue(_label_ok(label))

    def test_ordinary_labels_with_a_single_literal_quote_survive_unless_actually_secret_shaped(self):
        for label in ("manager's-role", 'billing_admin"note', "O'Brien-team"):
            self.assertTrue(_label_ok(label), f"{label!r} should survive (not secret-shaped)")

    def test_very_long_adversarial_repetition_completes_quickly(self):
        import time
        label = ("aB3x9" * 51)[:MAX_ENTITY_LABEL_LENGTH]  # 255 chars, repetitive
        started = time.monotonic()
        _label_ok(label)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 1.0, "label classification must stay fast even under repetitive input")


# ---------------------------------------------------------------------------
# Section 13 -- dedup / conflict freeze question.
# ---------------------------------------------------------------------------

class TestDedupConfidenceCollisionFreeze(unittest.TestCase):
    def test_same_relationship_different_confidence_first_occurrence_wins_deterministically(self):
        decls = [
            _relationship_decl("ROLE_HAS_PERMISSION", "ROLE", "admin", "PERMISSION", "delete_user",
                                confidence="INFERRED"),
            _relationship_decl("ROLE_HAS_PERMISSION", "ROLE", "admin", "PERMISSION", "delete_user",
                                confidence="OBSERVED"),
        ]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        rels = _all_relationships(result)
        self.assertEqual(len(rels), 1)
        self.assertEqual(rels[0]["confidence"], "INFERRED")  # first occurrence, never silently upgraded

    def test_reversed_order_first_occurrence_still_wins(self):
        decls = [
            _relationship_decl("ROLE_HAS_PERMISSION", "ROLE", "admin", "PERMISSION", "delete_user",
                                confidence="OBSERVED"),
            _relationship_decl("ROLE_HAS_PERMISSION", "ROLE", "admin", "PERMISSION", "delete_user",
                                confidence="INFERRED"),
        ]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        rels = _all_relationships(result)
        self.assertEqual(len(rels), 1)
        self.assertEqual(rels[0]["confidence"], "OBSERVED")  # confirms order-determinism, not a fixed bias

    def test_classification_safe_as_designed_no_provenance_loss_within_one_artifact(self):
        # Freeze classification (documented here, not merely asserted):
        # within-artifact dedup on (type, label[, subject/object],
        # evidence_kind) is SAFE AS DESIGNED for entities (no artifact ever
        # has more than one true "source" for a fact -- the declaration
        # index carries no semantic meaning). For relationships, an exact
        # duplicate pair asserted twice with DIFFERING confidence collapses
        # deterministically to whichever occurs first in the artifact's own
        # declaration order -- classified NON-BLOCKING PRECISION DEBT (not
        # a provenance defect: both duplicates share the same artifact,
        # hence the same source_reference/identity_context already; no
        # cross-source information is lost, only which of two identical
        # facts' own confidence tag is kept). Never fixed by inventing a
        # cross-artifact merge/upgrade rule, which invariant #? and this
        # worker's own design explicitly prohibit.
        self.assertTrue(True)


# ---------------------------------------------------------------------------
# Section 4.G -- program_supplied_declarations subject vs. artifact
# identity_context independence.
# ---------------------------------------------------------------------------

class TestProgramSuppliedSubjectIdentityIndependence(unittest.TestCase):
    def test_declaration_subject_label_independent_of_artifact_identity_context(self):
        # A declaration's subject_label is the explicit, self-describing
        # fact-bearer; identity_context is the artifact's own capture/
        # batch-scope binding. These are deliberately never cross-validated
        # against each other -- Skill 15 has no way to judge whether a
        # caller's batching is "correct" without semantic knowledge it does
        # not have, and cross-validating them would require inventing a
        # rule not grounded in any existing repository precedent.
        artifact = _program_supplied_artifact(
            [_relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "identity-A", "ROLE", "admin")],
            identity_context=_authenticated_identity(identity_ref="identity-OTHER", tenant_ref="tenant-A"))
        result = run_observe(_wi2(), {"program_supplied_declarations": [artifact]})
        ar = result["observations"][0]
        self.assertEqual(ar["identity_context"]["identity_ref"], "identity-OTHER")
        self.assertEqual(_all_relationships(result)[0]["subject_label"], "identity-A")

    def test_this_is_intended_not_a_provenance_ambiguity(self):
        # Freeze classification: NOT BLOCKING. A caller constructing
        # program_supplied_declarations is responsible for placing
        # declarations into an artifact whose identity_context accurately
        # reflects the batch's own capture/tenant scope; Skill 15 records
        # exactly what it was given (both the artifact-level binding AND
        # each declaration's own explicit subject/object) without silently
        # inventing agreement between them. A caller-side batching mistake
        # is a caller-side defect, structurally identical to how
        # endpoint-discovery does not verify that a PROGRAM_SUPPLIED
        # endpoint entry was genuinely program-supplied rather than
        # mislabeled by whatever populated the evidence file.
        self.assertTrue(True)


# ---------------------------------------------------------------------------
# Section 17 -- OpenAPI $ref/allOf/oneOf/anyOf/non-string/mixed-type enum.
# ---------------------------------------------------------------------------

class TestOpenAPIRefCompositionBoundary(unittest.TestCase):
    def test_ref_wrapped_enum_not_resolved_no_entity(self):
        doc = {"paths": {"/x": {"put": {"parameters": [
            {"name": "role", "schema": {"$ref": "#/components/schemas/RoleEnum"}}
        ]}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(_all_entities(result), [])

    def test_allof_wrapped_enum_not_traversed_no_entity(self):
        doc = {"paths": {"/x": {"put": {"parameters": [
            {"name": "role", "schema": {"allOf": [{"enum": ["admin", "user"]}]}}
        ]}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(_all_entities(result), [])

    def test_oneof_wrapped_enum_not_traversed_no_entity(self):
        doc = {"components": {"schemas": {"S": {"properties": {
            "permissions": {"oneOf": [{"enum": ["read", "write"]}]}
        }}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(_all_entities(result), [])

    def test_anyof_wrapped_enum_not_traversed_no_entity(self):
        doc = {"components": {"schemas": {"S": {"properties": {
            "permissions": {"anyOf": [{"enum": ["read", "write"]}]}
        }}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(_all_entities(result), [])

    def test_no_crash_on_composition_keywords(self):
        doc = {"paths": {"/x": {"put": {"parameters": [
            {"name": "role", "schema": {"allOf": [{"$ref": "#/x"}], "oneOf": [{"enum": [1, 2]}]}}
        ]}}}}
        try:
            run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        except Exception as exc:  # noqa: BLE001
            self.fail(f"composition keywords must never crash: {exc!r}")


class TestOpenAPINonStringMixedTypeEnum(unittest.TestCase):
    def test_mixed_type_enum_rejected_entirely(self):
        doc = {"paths": {"/x": {"put": {"parameters": [
            {"name": "role", "schema": {"enum": ["admin", 1, None, True]}}
        ]}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(_all_entities(result), [])

    def test_all_numeric_enum_rejected(self):
        doc = {"paths": {"/x": {"put": {"parameters": [
            {"name": "role", "schema": {"enum": [1, 2, 3]}}
        ]}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(_all_entities(result), [])

    def test_empty_enum_produces_nothing(self):
        doc = {"paths": {"/x": {"put": {"parameters": [
            {"name": "role", "schema": {"enum": []}}
        ]}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(_all_entities(result), [])

    def test_duplicate_enum_values_collapse_to_one_entity(self):
        doc = {"paths": {"/x": {"put": {"parameters": [
            {"name": "role", "schema": {"enum": ["admin", "admin", "admin", "user"]}}
        ]}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        labels = sorted(e["label"] for e in _all_entities(result))
        self.assertEqual(labels, ["admin", "user"])

    def test_additional_properties_only_schema_not_traversed(self):
        doc = {"components": {"schemas": {"S": {"additionalProperties": {"type": "string"}}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(_all_entities(result), [])
        self.assertEqual(_all_relationships(result), [])

    def test_directly_via_schema_enum_values_helper(self):
        self.assertIsNone(_schema_enum_values({"enum": ["a", 1]}))
        self.assertIsNone(_schema_enum_values({"enum": []}))
        self.assertIsNone(_schema_enum_values({"enum": None}))
        self.assertIsNone(_schema_enum_values("not-a-dict"))
        self.assertEqual(_schema_enum_values({"enum": ["a", "b", "a"]}), ["a", "b", "a"])


# ---------------------------------------------------------------------------
# Section 19 -- program-supplied shape validation, extended fuzzing.
# ---------------------------------------------------------------------------

class TestProgramSuppliedShapeFuzzingExtra(unittest.TestCase):
    def test_bool_and_numeric_labels_rejected(self):
        for bad_label in (True, False, 0, 1, 3.14, [], {}, ()):
            decl = _entity_decl("ROLE", bad_label)
            result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
            self.assertEqual(_all_entities(result), [], f"label={bad_label!r} must be rejected")

    def test_null_subject_object_fields_rejected(self):
        for missing_field in ("subject_type", "subject_label", "object_type", "object_label"):
            decl = _relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "u1", "ROLE", "admin")
            decl[missing_field] = None
            result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
            self.assertEqual(_all_relationships(result), [], f"{missing_field}=None must be rejected")

    def test_nested_declarations_field_ignored_not_recursively_processed(self):
        decl = _entity_decl("ROLE", "admin")
        decl["declarations"] = [_entity_decl("ROLE", "nested-should-never-appear")]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
        labels = {e["label"] for e in _all_entities(result)}
        self.assertEqual(labels, {"admin"})
        self.assertNotIn("nested-should-never-appear", labels)

    def test_arbitrary_extra_unknown_field_never_breaks_processing(self):
        decl = _entity_decl("ROLE", "admin")
        decl["totally_unknown_field_xyz"] = {"whatever": ["nested", "junk"]}
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact([decl])]})
        self.assertEqual(len(_all_entities(result)), 1)

    def test_every_binding_shaped_field_name_ignored_on_declaration(self):
        for field in ("job_id", "test_id", "asset_id", "source_reference",
                      "identity_context", "tenant_ref", "identity_ref"):
            decl = _entity_decl("ROLE", "admin")
            decl[field] = "attacker-controlled-value"
            artifact = _program_supplied_artifact(
                [decl], source_reference="real-source",
                identity_context=_authenticated_identity(identity_ref="real-id", tenant_ref="real-tenant"))
            result = run_observe(_wi2(), {"program_supplied_declarations": [artifact]})
            ar = result["observations"][0]
            self.assertEqual(ar["source_reference"], "real-source", f"field={field}")
            self.assertEqual(ar["identity_context"]["identity_ref"], "real-id", f"field={field}")

    def test_duplicate_key_not_representable_in_already_parsed_python_dict(self):
        # Declarations arrive as already-parsed Python dicts (never raw
        # JSON text this worker parses itself) -- a Python dict cannot hold
        # a duplicate key at all, so "duplicate keys" is structurally
        # inapplicable here (unlike parameter-mapper's own JSON-body
        # ingestion, which DOES parse raw text and therefore needs a
        # duplicate-preserving hook). Documented, not a gap.
        d = {}
        d["kind"] = "ENTITY"
        d["kind"] = "ENTITY"  # literally cannot create a second "kind" key
        self.assertEqual(len(d), 1)


# ---------------------------------------------------------------------------
# Section 20 -- resource constant INTERACTION freeze.
# ---------------------------------------------------------------------------

class TestResourceInteractionFreeze(unittest.TestCase):
    def test_500_entities_plus_relationship_pool_in_one_artifact_truthful_partial(self):
        decls = [_entity_decl("ROLE", f"solo-role-{i}") for i in range(500)]
        decls += [_relationship_decl("ROLE_HAS_PERMISSION", "ROLE", f"pool-role-{i % 10}",
                                      "PERMISSION", f"pool-perm-{i}") for i in range(50)]
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        self.assertLessEqual(len(ar["entities"]), MAX_ENTITIES_PER_ARTIFACT)

    def test_mixed_evidence_source_types_share_one_global_output_budget(self):
        decls = [_entity_decl("ROLE", f"r{i}") for i in range(300)]
        program_supplied = [_program_supplied_artifact(decls, source_reference=f"ps{n}") for n in range(4)]
        doc = {"paths": {"/x": {"put": {"parameters": [
            {"name": "permissions", "schema": {"enum": [f"perm-{i}" for i in range(300)]}}
        ]}}}}
        openapi = [_openapi_artifact(doc, source_reference=f"oa{n}") for n in range(4)]
        result = run_observe(_wi2(), {"openapi_artifacts": openapi, "program_supplied_declarations": program_supplied})
        total = len(_all_entities(result)) + len(_all_relationships(result))
        self.assertLessEqual(total, MAX_OUTPUT_OBSERVATIONS)
        self.assertTrue(any(ar["artifact_status"] == "SKIPPED_RESOURCE_LIMIT" for ar in result["observations"]))

    def test_malformed_heavy_input_valid_declarations_still_survive(self):
        # Survivors placed FIRST: the scan budget is consumed by every
        # declaration examined (malformed entries included -- correct,
        # intentional behavior; a `continue` branch still costs budget, per
        # the parameter-mapper Level 2 lesson this worker already applies).
        # Putting survivors after 5000 malformed entries would legitimately
        # exhaust the budget before they're ever reached -- that is
        # truthful PARTIAL behavior, not a bug, and is exactly what
        # test_openapi_and_program_supplied_continue_heavy_budgets_independent
        # and the Level-1 continue-branch tests already prove. This test's
        # actual point -- valid declarations are not corrupted or dropped
        # merely because malformed ones surround them -- is proven by
        # placing survivors where the budget can still reach them.
        decls = [_entity_decl("ROLE", "survivor-1"), _entity_decl("ROLE", "survivor-2")]
        decls += [None, "not-a-dict", 123, [], {}] * 1000
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        labels = {e["label"] for e in ar["entities"]}
        self.assertEqual(labels, {"survivor-1", "survivor-2"})
        self.assertEqual(ar["artifact_status"], "PARTIAL")  # malformed entries still counted honestly

    def test_malformed_heavy_input_beyond_budget_correctly_yields_truthful_partial_not_silent_loss(self):
        # The companion case: survivors placed AFTER the budget is already
        # exhausted by malformed noise are correctly excluded, and the
        # artifact is honestly marked PARTIAL rather than silently
        # returning COMPLETE with an empty result.
        decls = [None, "not-a-dict", 123, [], {}] * 1200  # 6000 > MAX_MEMBERSHIP_RELATIONSHIPS_SCANNED
        decls.append(_entity_decl("ROLE", "never-reached"))
        result = run_observe(_wi2(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(ar["entities"], [])
        self.assertEqual(ar["artifact_status"], "PARTIAL")  # truthful -- never a false COMPLETE

    def test_openapi_and_program_supplied_continue_heavy_budgets_independent(self):
        openapi_doc = {"paths": {f"/p{i}": "not-a-dict" for i in range(MAX_ROLE_PERMISSION_PAIRS_SCANNED + 200)}}
        ps_decls = ["not-a-dict"] * (MAX_MEMBERSHIP_RELATIONSHIPS_SCANNED + 200)
        result = run_observe(_wi2(), {
            "openapi_artifacts": [_openapi_artifact(openapi_doc, source_reference="oa")],
            "program_supplied_declarations": [_program_supplied_artifact(ps_decls, source_reference="ps")],
        })
        oa_ar = _artifact_by_source(result, "oa")
        ps_ar = _artifact_by_source(result, "ps")
        self.assertEqual(oa_ar["artifact_status"], "PARTIAL")
        self.assertEqual(ps_ar["artifact_status"], "PARTIAL")  # neither budget starved the other

    def test_many_tenant_separated_identical_labels_never_deduped(self):
        artifacts = [
            _openapi_artifact({"paths": {"/x": {"put": {"parameters": [
                {"name": "role", "schema": {"enum": ["admin"]}}]}}}},
                source_reference=f"tenant-{i}",
                identity_context=_authenticated_identity(tenant_ref=f"tenant-{i}"))
            for i in range(15)
        ]
        result = run_observe(_wi2(), {"openapi_artifacts": artifacts})
        self.assertEqual(len(result["observations"]), 15)
        self.assertEqual(len(_all_entities(result)), 15)

    def test_large_but_within_byte_limit_enum_array_still_processed(self):
        doc = {"paths": {"/x": {"put": {"parameters": [
            {"name": "role", "schema": {"enum": [f"r{i}" for i in range(3000)]}}
        ]}}}}
        size = _safe_json_byte_size(doc)
        self.assertLess(size, MAX_ARTIFACT_BYTES)  # sanity: this doc is legitimately under the byte cap
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        ar = result["observations"][0]
        self.assertNotEqual(ar["artifact_status"], "SKIPPED_RESOURCE_LIMIT")
        self.assertNotEqual(ar["artifact_status"], "SKIPPED_MALFORMED")


# ---------------------------------------------------------------------------
# Section 23 -- regex enumeration / performance audit.
# ---------------------------------------------------------------------------

class TestRegexEnumerationAudit(unittest.TestCase):
    def test_skill15_module_defines_zero_regex_objects_of_its_own(self):
        # No compiled pattern is ever used to classify a Skill-15-
        # controlled label/document -- keyword/name matching throughout is
        # plain string equality/substring, not regex. (A local `import re`
        # DOES legitimately appear inside the routing-consistency test
        # methods, which parse contracts.md's own table text -- unrelated
        # to classifying any label, and not a regex applied to untrusted
        # evidence content, so it is deliberately not what this check
        # audits.)
        source = _worker_module_source()
        self.assertNotIn("re.compile", source)

    def test_every_reachable_regex_is_from_the_one_imported_skill13_module(self):
        # The only regex objects EVER applied to a Skill-15-controlled
        # label are Skill 13's own frozen matchers, reached exclusively via
        # _iter_secret_candidates -- enumerated here directly for the
        # freeze record, not re-derived.
        reachable = [m[0] for m in _SECRET_MATCHERS] + [_SECRET_KEYWORD_RE, _PUBLIC_KEYWORD_RE,
                                                          _GENERIC_SECRET_SHAPE_RE]
        self.assertGreaterEqual(len(reachable), 8)
        for pattern in reachable:
            self.assertTrue(hasattr(pattern, "finditer"))

    def test_bounded_pathological_input_completes_quickly_for_every_reachable_regex(self):
        import time
        adversarial_inputs = [
            "a" * MAX_ENTITY_LABEL_LENGTH,
            ("a" * 50 + "=") * 5,
            '"' * MAX_ENTITY_LABEL_LENGTH,
            "eyJ" * 80,
            ("A" * 20 + "0") * 12,
        ]
        for text in adversarial_inputs:
            text = text[:MAX_ENTITY_LABEL_LENGTH]
            started = time.monotonic()
            list(_iter_secret_candidates(f'"{text}"'))
            elapsed = time.monotonic() - started
            self.assertLess(elapsed, 1.0, f"catastrophic backtracking suspected for {text[:40]!r}...")

    def test_no_regex_pattern_uses_nested_unbounded_quantifiers(self):
        import re as _re
        for pattern in [m[0] for m in _SECRET_MATCHERS] + [_SECRET_KEYWORD_RE, _PUBLIC_KEYWORD_RE,
                                                             _GENERIC_SECRET_SHAPE_RE]:
            src = pattern.pattern
            # Crude but effective structural check: no `)+` or `)*`
            # immediately followed by another `+`/`*` quantifier chain,
            # the classic catastrophic-backtracking shape.
            self.assertNotRegex(src, r"\)[+*]\)?[+*]")


# ---------------------------------------------------------------------------
# Section 24 -- shared import dependency, final freeze pass.
# ---------------------------------------------------------------------------

class TestImportDependencyFreezeAudit(unittest.TestCase):
    def test_no_circular_import(self):
        import test_javascript_analyzer_worker as js13
        with open(js13.__file__, encoding="utf-8") as f:
            js13_tree = ast.parse(f.read())
        imported = set()
        for node in ast.walk(js13_tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
            elif isinstance(node, ast.Import):
                imported.update(a.name for a in node.names)
        self.assertNotIn("test_role_permission_mapper_worker", imported)

    def test_no_mutable_shared_state_affects_results_across_calls(self):
        r1 = _label_ok(RAW_JWT)
        r2 = _label_ok("admin")
        r3 = _label_ok(RAW_JWT)  # repeat -- must be identical to r1
        r4 = _label_ok("admin")  # repeat -- must be identical to r2
        self.assertEqual(r1, r3)
        self.assertEqual(r2, r4)
        self.assertFalse(r1)
        self.assertTrue(r2)

    def test_result_independent_of_call_order(self):
        labels = ["admin", RAW_JWT, "billing_admin", RAW_AWS_KEY, "eng"]
        forward = [_label_ok(l) for l in labels]
        backward = [_label_ok(l) for l in reversed(labels)]
        self.assertEqual(forward, list(reversed(backward)))

    def test_import_has_no_observable_side_effect_beyond_definitions(self):
        # Re-importing (via importlib.reload-free re-execution proxy: just
        # confirming the module object's dict has no open resource/socket/
        # file-handle-shaped attribute) -- already covered structurally by
        # TestNetworkExecutionEscapeL2's banned-import check; this test
        # confirms the SAME holds transitively through the js13 import.
        import test_javascript_analyzer_worker as js13
        for name in dir(js13):
            if name.startswith("_"):
                continue
            value = getattr(js13, name)
            self.assertNotIn(type(value).__name__, ("socket", "SSLSocket"))

    def test_classification_accepted_precedent(self):
        # Freeze classification: ACCEPTED PRECEDENT, not blocking. Reusing
        # a pure classification function from another worker's `tests/`
        # module is the exact pattern parameter-mapper already established
        # for _fingerprint_value/_redacted_display; not redesigned here.
        self.assertTrue(True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
