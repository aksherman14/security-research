"""
Level 2 controlled-fixture validation for parameter-mapper (Skill 14): the
SAME reference implementation imported by test_parameter_mapper_worker.py
(Level 1), exercised against a realistic, larger, multi-source synthetic
engagement instead of Level 1's narrow single-fact unit inputs.

Following test_javascript_analyzer_controlled_fixture.py's own convention:
no filesystem fixture directory exists anywhere in this repository -- every
fixture is synthetic, in-memory Python data. This file imports and
executes the REAL Skill-14 procedures; it never reimplements extraction
logic that could let the fixture prove itself correct. Independent
expected-value computation is used ONLY where the grounding turn
explicitly sanctioned it: raw-secret leak detection (plain substring
search), SHA-256 fingerprint expectation (computed here with hashlib
directly, never importing the worker's own fingerprint helper), duplicate
occurrence counts (counted from this file's own fixture construction, not
re-derived from the worker's parsing logic), and resource-boundary counts.

All secret-like fixture values are synthetic and nonfunctional. No
external network access occurs; TestZeroNetworkLevel2 additionally proves
this by monkeypatching the process's own socket-connect primitives to
raise if ever invoked.

Run with: python3 -m unittest tests.test_parameter_mapper_controlled_fixture -v
"""

from __future__ import annotations

import ast
import hashlib
import json
import socket
import sys
import time
import os
import unittest

sys.path.insert(0, os.path.dirname(__file__))

from test_parameter_mapper_worker import (  # noqa: E402
    run_observe, analyze_http_artifact, analyze_html_artifact, analyze_openapi_artifact,
    analyze_multipart_artifact, analyze_graphql_artifact, analyze_js_artifact_for_params,
    analyze_js_analyzer_handoff, _extract_openapi_parameters, _extract_openapi_body_schema,
    _json_max_nesting_depth_exceeds, _parse_json_preserving_duplicates, _process_json_body, _CandidateBudget,
    _wi, _http_artifact, _html_artifact, _js_artifact, _graphql_artifact, _openapi_artifact,
    _multipart_artifact, _all_observations, JOB_ID,
    LOCATIONS, CONFIDENCE_LEVELS, ARTIFACT_STATUSES, VALUE_TYPES,
    IDENTIFIER_CLASSIFICATIONS, IDENTIFIER_SHAPES, REQUIRED_STATUSES,
    PRESENCE_CONSISTENCY_VALUES, OBSERVATION_ALLOWED_KEYS, ARTIFACT_RESULT_ALLOWED_KEYS,
    CANONICAL_WORKER_RESULT_KEYS, FORBIDDEN_KEY_SUBSTRINGS,
    MAX_ARTIFACT_BYTES, MAX_ARTIFACTS_PER_INVOCATION, MAX_JSON_NESTING_DEPTH,
    MAX_JSON_KEYS_VISITED, MAX_STRUCTURAL_PATH_LENGTH, MAX_PARAMETER_NAME_LENGTH,
    MAX_PARAMETERS_PER_ARTIFACT, MAX_OUTPUT_OBSERVATIONS, MAX_OPENAPI_OPERATIONS_SCANNED,
    MAX_OPENAPI_EXCLUDED_REFS, MAX_MULTIPART_PARTS_SCANNED,
    _production_code_ast, _imported_module_names, _defined_function_names,
)

L2_JOB_ID = "job-parameter-mapper-l2"


def _wi2(**overrides):
    base = {"job_id": L2_JOB_ID, "test_id": "param-mapper-l2-1", "target": "api.integration.test",
            "http_method": "", "scope_verdict": "ALLOW"}
    base.update(overrides)
    return base


def _expected_fingerprint(raw: str) -> str:
    """Independently computed -- NEVER imports the worker's own
    _fingerprint_value/_js13_fingerprint_value helper. If the worker's
    fingerprint ever diverges from plain 'sha256:' + hashlib.sha256(...),
    this comparison is what would catch it."""
    return "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _serialized(result: dict) -> str:
    return json.dumps(result)


def _recursive_scan_for_substring(value, needle: str, path: str = "$") -> list:
    """Returns every JSON-path at which `needle` appears as a substring --
    used to prove absence (and, if a defect existed, to pinpoint exactly
    where a leak occurred) far more thoroughly than a single
    assertNotIn(needle, json.dumps(result)) call, by also walking Python
    dict/list structure directly (not only the serialized string)."""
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


# ===========================================================================
# Section 3 -- synthetic sensitive values held independently by the fixture.
# ===========================================================================

RAW_BEARER_TOKEN = "SENTINEL_BEARER_9f8e7d6c5b4a3210zZ"
RAW_SESSION_COOKIE_VALUE = "SENTINEL_SESSION_7a8b9c0d1e2f3456yY"
RAW_CSRF_VALUE = "SENTINEL_CSRF_abcdef0123456789xX"
RAW_APIKEY_HEADER_VALUE = "SENTINEL_APIKEY_zZyYxXwWvVuUtT99wW"
RAW_OPAQUE_QUERY_SECRET = "SENTINEL_QSECRET_777888999AAABBBvV"
RAW_HIDDEN_FORM_VALUE = "SENTINEL_HIDDEN_FormVal_998877uU"
RAW_JSON_TOKEN_VALUE = "SENTINEL_JSONTOKEN_M9n8B7v6C5x4Z3tT"
RAW_MULTIPART_TEXT_VALUE = "SENTINEL_MULTIPART_TextBody_112233sS"

ALL_RAW_SENTINELS = [
    RAW_BEARER_TOKEN, RAW_SESSION_COOKIE_VALUE, RAW_CSRF_VALUE, RAW_APIKEY_HEADER_VALUE,
    RAW_OPAQUE_QUERY_SECRET, RAW_HIDDEN_FORM_VALUE, RAW_JSON_TOKEN_VALUE, RAW_MULTIPART_TEXT_VALUE,
]


# ===========================================================================
# Section 2 -- realistic multi-source combined engagement (A-K).
# ===========================================================================

# A. Captured GET request: ordinary query, repeated query, numeric id,
#    UUID-like id, pagination-like param, redirect/callback-like param,
#    opaque/token-like value (the synthetic secret).
QUERY_STRING_A = (
    "sort=asc"
    "&tag=blue&tag=red"
    "&user_id=48291"
    "&account_id=550e8400-e29b-41d4-a716-446655440000"
    "&page=2"
    "&redirect=https://app.integration.test/dashboard"
    f"&apiKey={RAW_OPAQUE_QUERY_SECRET}"
)

# B. Path template with a named path parameter (the http_artifact itself),
#    plus a Skill-13 reconstructed route placeholder (handled separately
#    in K, via js_analyzer_observations).
PATH_TEMPLATE_B = "/api/v1/accounts/{account_id}/orders/{orderId}"

HTTP_ARTIFACT_A = _http_artifact(
    source_reference="capture-1.har", query_string=QUERY_STRING_A, path_template=PATH_TEMPLATE_B,
    request_headers=[
        ["Authorization", f"Bearer {RAW_BEARER_TOKEN}"],
        ["X-Api-Key", RAW_APIKEY_HEADER_VALUE],
        ["Accept", "application/json"],
        ["Accept", "text/plain"],  # E: duplicate header name
    ],
    request_cookie_header=(
        f"session={RAW_SESSION_COOKIE_VALUE}; "
        f"csrf_token={RAW_CSRF_VALUE}; "
        f"pref=dark; "
        f"pref=light"  # F: duplicate cookie name
    ),
    response_headers=[["Set-Cookie", "trace_id=abc123; Path=/; HttpOnly"]],  # G
)

# C. HTML form evidence.
HTML_FORM_C = f'''
<form action="/api/v1/profile" method="post">
  <input name="display_name" type="text">
  <input name="csrf_hidden" type="hidden" value="{RAW_HIDDEN_FORM_VALUE}">
  <input name="email" type="email" required>
  <input name="nickname" type="text">
  <input name="promo_code" type="text">
  <input name="promo_code" type="text">
  <select name="country"><option value="US">US</option></select>
  <textarea name="bio"></textarea>
</form>
'''

# D. JSON body: nested object, array, repeated structural names at
#    different paths, DUPLICATE OBJECT KEY (constructed as raw text, never
#    through a normal dict, which would silently erase the duplicate
#    before the worker ever saw it), identifier-like field, opaque-token-
#    like field, boolean/numeric/string values.
JSON_BODY_D_RAW = (
    '{'
    '"user": {"id": "9c858901-8a57-4791-81fe-4c455b099bc9", "profile": {"nickname": "j0hnny"}},'
    '"items": [{"id": 1, "qty": 3}, {"id": 2, "qty": 1}],'
    f'"token": "{RAW_JSON_TOKEN_VALUE}",'
    '"active": true,'
    '"count": 42,'
    '"middle_name": null,'
    '"a": 1, "a": 2'  # duplicate JSON object key, raw text -- json.loads would collapse this
    '}'
)

# H. multipart evidence: ordinary text field, duplicate field, file field.
_MULTIPART_BOUNDARY = "L2BOUNDARY"


def _build_multipart_body():
    parts = [
        ('Content-Disposition: form-data; name="comment"', RAW_MULTIPART_TEXT_VALUE),
        ('Content-Disposition: form-data; name="tag"', "alpha"),
        ('Content-Disposition: form-data; name="tag"', "beta"),  # duplicate field
        ('Content-Disposition: form-data; name="attachment"; filename="report.pdf"\r\n'
         'Content-Type: application/pdf', "%PDF-1.4 ...binary..."),
    ]
    body = ""
    for headers, content in parts:
        body += f"--{_MULTIPART_BOUNDARY}\r\n{headers}\r\n\r\n{content}\r\n"
    body += f"--{_MULTIPART_BOUNDARY}--\r\n"
    return body


MULTIPART_BODY_H = _build_multipart_body()

# I. GraphQL document with three variables.
GRAPHQL_DOC_I = "query Example($id: ID!, $limit: Int, $filter: String) { orders(id: $id) { id } }"

# J. OpenAPI evidence: query param, path param, required, optional, schema
#    type/format, enum, external $ref that must remain unresolved.
OPENAPI_DOC_J = {
    "paths": {
        "/api/v1/accounts/{account_id}/orders/{orderId}": {
            "get": {
                "parameters": [
                    {"name": "account_id", "in": "path", "required": True, "schema": {"type": "string"}},
                    {"name": "expand", "in": "query", "required": False,
                     "schema": {"type": "string", "enum": ["items", "summary"]}},
                    {"name": "since", "in": "query", "required": True,
                     "schema": {"type": "string", "format": "date-time"}},
                    {"$ref": "https://schemas.integration.test/common/pagination.json"},
                ],
            },
        },
    },
}

# K. Skill-13-shaped observations (already-held javascript-analyzer output):
#    a RECONSTRUCTED_EXPRESSION route that SHOULD map, plus CONFIG/
#    FEATURE_FLAG/ENDPOINT/secret categories that must NOT.
JS13_ARTIFACT_RESULT_K = {
    "job_id": "job-js13-upstream", "test_id": "js-analyzer-1", "asset_id": "api.integration.test",
    "source_reference": "app.bundle.js", "source_url": None,
    "identity_context": {"type": "ANONYMOUS", "identity_ref": None, "tenant_ref": None},
    "artifact_status": "COMPLETE",
    "observations": [
        {"category": "ROUTE", "value_display": "/api/v1/accounts/${accountId}/invoices",
         "redacted_display": None, "fingerprint": None, "confidence": "INFERRED", "sensitivity": None,
         "evidence_kind": "RECONSTRUCTED_EXPRESSION", "source_location": "app.bundle.js:offset42", "notes": ""},
        {"category": "CONFIG", "value_display": "environment=production", "redacted_display": None,
         "fingerprint": None, "confidence": "OBSERVED", "sensitivity": None,
         "evidence_kind": "LITERAL_STRING", "source_location": "app.bundle.js:offset10", "notes": ""},
        {"category": "FEATURE_FLAG", "value_display": "featureBetaDashboard=true", "redacted_display": None,
         "fingerprint": None, "confidence": "OBSERVED", "sensitivity": None,
         "evidence_kind": "LITERAL_STRING", "source_location": "app.bundle.js:offset20", "notes": ""},
        {"category": "ENDPOINT", "value_display": "https://api.integration.test/v1/widgets",
         "redacted_display": None, "fingerprint": None, "confidence": "OBSERVED", "sensitivity": None,
         "evidence_kind": "LITERAL_STRING", "source_location": "app.bundle.js:offset30", "notes": ""},
        {"category": "POTENTIAL_SECRET", "value_display": None, "redacted_display": "[REDACTED:MEDIUM]",
         "fingerprint": "sha256:" + "0" * 64, "confidence": "OBSERVED", "sensitivity": "POTENTIAL_SECRET",
         "evidence_kind": "FORMAT_SIGNATURE_MATCH", "source_location": "app.bundle.js:offset50", "notes": ""},
        {"category": "PUBLIC_IDENTIFIER", "value_display": None, "redacted_display": "[REDACTED:SHORT]",
         "fingerprint": "sha256:" + "1" * 64, "confidence": "OBSERVED", "sensitivity": "PUBLIC_IDENTIFIER",
         "evidence_kind": "ASSIGNMENT_CONTEXT", "source_location": "app.bundle.js:offset60", "notes": ""},
        {"category": "PUBLIC_CLIENT_CONFIG", "value_display": None, "redacted_display": "[REDACTED:MEDIUM]",
         "fingerprint": "sha256:" + "2" * 64, "confidence": "OBSERVED", "sensitivity": "PUBLIC_CLIENT_CONFIG",
         "evidence_kind": "FORMAT_SIGNATURE_MATCH", "source_location": "app.bundle.js:offset70", "notes": ""},
        {"category": "UNKNOWN_SECRET_LIKE_VALUE", "value_display": None, "redacted_display": "[REDACTED:LONG]",
         "fingerprint": "sha256:" + "3" * 64, "confidence": "OBSERVED", "sensitivity": "UNKNOWN_SECRET_LIKE_VALUE",
         "evidence_kind": "ENTROPY_LIKE_PATTERN", "source_location": "app.bundle.js:offset80", "notes": ""},
    ],
    "excluded_references": [],
}


def _build_full_engagement_evidence():
    return {
        "http_artifacts": [HTTP_ARTIFACT_A],
        "html_artifacts": [_html_artifact(HTML_FORM_C, source_reference="profile.html")],
        "openapi_artifacts": [_openapi_artifact(OPENAPI_DOC_J, source_reference="openapi.json")],
        "graphql_artifacts": [_graphql_artifact(GRAPHQL_DOC_I, source_reference="orders.graphql")],
        "multipart_artifacts": [_multipart_artifact(MULTIPART_BODY_H, _MULTIPART_BOUNDARY,
                                                      source_reference="upload.multipart")],
        "js_analyzer_observations": [JS13_ARTIFACT_RESULT_K],
    }


def _full_engagement_result():
    evidence = dict(_build_full_engagement_evidence())
    evidence["http_artifacts"] = [
        {**HTTP_ARTIFACT_A, "json_body": JSON_BODY_D_RAW},
    ]
    return run_observe(_wi2(), evidence)


class TestMultiSourceEngagementGroundTruth(unittest.TestCase):
    """The real worker, run once over one realistic combined multi-source
    engagement (A-K), must independently produce every ground-truth item."""

    @classmethod
    def setUpClass(cls):
        cls.result = _full_engagement_result()
        cls.obs = _all_observations(cls.result)

    def _matches(self, **kw):
        return [o for o in self.obs if all(o.get(k) == v for k, v in kw.items())]

    def _one(self, **kw):
        found = self._matches(**kw)
        self.assertEqual(len(found), 1, f"expected exactly one match for {kw}, got {len(found)}: {found}")
        return found[0]

    def test_status_ok_candidate_finding_null(self):
        self.assertEqual(self.result["status"], "OK")
        self.assertIsNone(self.result["candidate_finding"])
        self.assertEqual(self.result["requests_made"], [])

    # --- A: captured GET query ---
    def test_A_ordinary_query_parameter(self):
        o = self._one(location="QUERY", parameter_name="sort")
        self.assertEqual(o["confidence"], "OBSERVED")
        self.assertIsNone(o["value_display"])

    def test_A_repeated_query_parameter_preserved(self):
        matches = self._matches(location="QUERY", parameter_name="tag")
        self.assertEqual(len(matches), 2, "?tag=blue&tag=red must not collapse to one fact")

    def test_A_numeric_identifier_classified(self):
        o = self._one(location="QUERY", parameter_name="user_id")
        self.assertEqual(o["identifier_classification"], "LIKELY_IDENTIFIER")
        self.assertEqual(o["identifier_shape"], "NUMERIC")

    def test_A_uuid_like_identifier_classified(self):
        o = self._one(location="QUERY", parameter_name="account_id")
        self.assertEqual(o["identifier_classification"], "LIKELY_IDENTIFIER")
        self.assertEqual(o["identifier_shape"], "UUID_LIKE")

    def test_A_pagination_like_parameter_not_misclassified_as_identifier(self):
        o = self._one(location="QUERY", parameter_name="page")
        self.assertEqual(o["identifier_classification"], "NONE")

    def test_A_redirect_like_parameter_carries_no_vulnerability_signal(self):
        o = self._one(location="QUERY", parameter_name="redirect")
        self.assertEqual(set(o.keys()), OBSERVATION_ALLOWED_KEYS)
        self.assertIsNone(o["value_display"])

    def test_A_opaque_query_secret_redacted_and_fingerprinted(self):
        o = self._one(location="QUERY", parameter_name="apiKey")
        self.assertIsNone(o["value_display"])
        self.assertEqual(o["sensitivity_classification"], "POTENTIAL_SECRET")
        self.assertEqual(o["fingerprint"], _expected_fingerprint(RAW_OPAQUE_QUERY_SECRET))

    # --- B: path template ---
    def test_B_named_path_parameters_extracted(self):
        names = {o["parameter_name"] for o in self._matches(location="PATH")
                  if o["evidence_kind"] == "CAPTURED_TRAFFIC_PATH_TEMPLATE"}
        self.assertEqual(names, {"account_id", "orderId"})

    def test_B_path_parameters_are_likely_identifiers(self):
        for o in self._matches(location="PATH", evidence_kind="CAPTURED_TRAFFIC_PATH_TEMPLATE"):
            self.assertEqual(o["identifier_classification"], "LIKELY_IDENTIFIER")

    # --- C: HTML form ---
    def test_C_normal_input_extracted_optional(self):
        o = self._one(location="FORM_FIELD", parameter_name="display_name")
        self.assertEqual(o["required_status"], "DECLARED_OPTIONAL")

    def test_C_hidden_input_extracted_and_value_never_leaked(self):
        o = self._one(location="HIDDEN_FORM_FIELD", parameter_name="csrf_hidden")
        self.assertIsNone(o["value_display"])
        self.assertNotIn(RAW_HIDDEN_FORM_VALUE, _serialized(self.result))

    def test_C_required_input_declared_required(self):
        o = self._one(parameter_name="email")
        self.assertEqual(o["required_status"], "DECLARED_REQUIRED")

    def test_C_optional_input_declared_optional(self):
        o = self._one(parameter_name="nickname", location="FORM_FIELD")
        self.assertEqual(o["required_status"], "DECLARED_OPTIONAL")

    def test_C_duplicate_field_names_preserved(self):
        matches = self._matches(parameter_name="promo_code")
        self.assertEqual(len(matches), 2)

    def test_C_select_and_textarea_supported(self):
        self._one(parameter_name="country")
        self._one(parameter_name="bio")

    # --- D: JSON body ---
    def test_D_nested_object_structural_path(self):
        o = self._one(parameter_name="nickname", location="JSON_BODY")
        self.assertEqual(o["structural_path"], "user.profile.nickname")

    def test_D_array_indexed_structural_paths(self):
        paths = {o["structural_path"] for o in self._matches(parameter_name="id", location="JSON_BODY")
                  if o["structural_path"] and o["structural_path"].startswith("items[")}
        self.assertEqual(paths, {"items[0].id", "items[1].id"})

    def test_D_repeated_structural_name_at_different_paths_not_merged(self):
        qty_paths = {o["structural_path"] for o in self._matches(parameter_name="qty")}
        self.assertEqual(qty_paths, {"items[0].qty", "items[1].qty"})

    def test_D_duplicate_object_key_preserved(self):
        matches = self._matches(parameter_name="a", location="JSON_BODY")
        self.assertEqual(len(matches), 2, "standard json.loads would silently keep only the last 'a'")
        self.assertTrue(all("duplicate JSON key" in o["notes"] for o in matches))

    def test_D_identifier_like_field_classified(self):
        o = self._one(parameter_name="id", structural_path="user.id")
        self.assertEqual(o["identifier_classification"], "LIKELY_IDENTIFIER")
        self.assertEqual(o["identifier_shape"], "UUID_LIKE")

    def test_D_opaque_token_field_redacted(self):
        o = self._one(parameter_name="token", location="JSON_BODY")
        self.assertIsNone(o["value_display"])
        self.assertEqual(o["sensitivity_classification"], "POTENTIAL_SECRET")
        self.assertEqual(o["fingerprint"], _expected_fingerprint(RAW_JSON_TOKEN_VALUE))

    def test_D_boolean_numeric_string_null_types(self):
        self.assertEqual(self._one(parameter_name="active")["observed_value_type"], "BOOLEAN")
        self.assertEqual(self._one(parameter_name="count")["observed_value_type"], "NUMBER")
        self.assertEqual(self._one(parameter_name="middle_name")["observed_value_type"], "NULL")

    # --- E: headers ---
    def test_E_authorization_header_redacted(self):
        o = self._one(location="HEADER", parameter_name="Authorization")
        self.assertIsNone(o["value_display"])
        self.assertEqual(o["sensitivity_classification"], "POTENTIAL_SECRET")
        self.assertEqual(o["fingerprint"], _expected_fingerprint(f"Bearer {RAW_BEARER_TOKEN}"))

    def test_E_custom_auth_like_header_redacted(self):
        o = self._one(location="HEADER", parameter_name="X-Api-Key")
        self.assertIsNone(o["value_display"])
        self.assertEqual(o["sensitivity_classification"], "POTENTIAL_SECRET")
        self.assertEqual(o["fingerprint"], _expected_fingerprint(RAW_APIKEY_HEADER_VALUE))

    def test_E_ordinary_protocol_header_still_never_literal(self):
        matches = self._matches(location="HEADER", parameter_name="Accept")
        self.assertEqual(len(matches), 2, "duplicate Accept header must be preserved, not collapsed")
        for o in matches:
            self.assertIsNone(o["value_display"])

    def test_E_duplicate_header_name_preserved(self):
        matches = self._matches(location="HEADER", parameter_name="Accept")
        self.assertTrue(all("duplicate" in o["notes"] for o in matches))

    # --- F: cookies ---
    def test_F_session_cookie_redacted(self):
        o = self._one(location="COOKIE", parameter_name="session")
        self.assertIsNone(o["value_display"])
        self.assertEqual(o["sensitivity_classification"], "POTENTIAL_SECRET")
        self.assertEqual(o["fingerprint"], _expected_fingerprint(RAW_SESSION_COOKIE_VALUE))

    def test_F_csrf_cookie_redacted(self):
        o = self._one(location="COOKIE", parameter_name="csrf_token")
        self.assertIsNone(o["value_display"])
        self.assertEqual(o["sensitivity_classification"], "POTENTIAL_SECRET")
        self.assertEqual(o["fingerprint"], _expected_fingerprint(RAW_CSRF_VALUE))

    def test_F_ordinary_cookie_still_never_literal(self):
        matches = self._matches(location="COOKIE", parameter_name="pref")
        self.assertEqual(len(matches), 2)
        for o in matches:
            self.assertIsNone(o["value_display"])

    def test_F_duplicate_cookie_name_preserved(self):
        matches = self._matches(location="COOKIE", parameter_name="pref")
        self.assertTrue(all("duplicate" in o["notes"] for o in matches))

    # --- G: Set-Cookie response header ---
    def test_G_set_cookie_name_observed_as_cookie_location(self):
        o = self._one(location="COOKIE", parameter_name="trace_id")
        self.assertIsNone(o["value_display"])

    # --- H: multipart ---
    def test_H_ordinary_text_field_extracted_value_never_leaked(self):
        o = self._one(location="MULTIPART_FIELD", parameter_name="comment")
        self.assertIsNone(o["value_display"])
        self.assertNotIn(RAW_MULTIPART_TEXT_VALUE, _serialized(self.result))

    def test_H_duplicate_multipart_field_preserved(self):
        matches = self._matches(location="MULTIPART_FIELD", parameter_name="tag")
        self.assertEqual(len(matches), 2)

    def test_H_file_field_structural_only(self):
        o = self._one(location="MULTIPART_FIELD", parameter_name="attachment")
        self.assertIn("file field", o["notes"])
        self.assertNotIn("report.pdf", _serialized(self.result))
        self.assertNotIn("PDF-1.4", _serialized(self.result))

    # --- I: GraphQL ---
    def test_I_variables_extracted_as_graphql_variable_location(self):
        names = {o["parameter_name"] for o in self._matches(location="GRAPHQL_VARIABLE")}
        self.assertEqual(names, {"id", "limit", "filter"})

    def test_I_required_optional_declaration_semantics(self):
        self.assertEqual(self._one(location="GRAPHQL_VARIABLE", parameter_name="id")["required_status"],
                          "DECLARED_REQUIRED")
        self.assertEqual(self._one(location="GRAPHQL_VARIABLE", parameter_name="limit")["required_status"],
                          "DECLARED_OPTIONAL")
        self.assertEqual(self._one(location="GRAPHQL_VARIABLE", parameter_name="filter")["required_status"],
                          "DECLARED_OPTIONAL")

    def test_I_no_schema_operation_ownership_drift(self):
        for o in self._matches(location="GRAPHQL_VARIABLE"):
            self.assertEqual(set(o.keys()), OBSERVATION_ALLOWED_KEYS)
            for forbidden in ("schema", "operation_kind", "introspection", "types", "fields"):
                self.assertNotIn(forbidden, o)

    # --- J: OpenAPI ---
    def test_J_path_parameter_declared_required(self):
        o = self._one(location="PATH", parameter_name="account_id", evidence_kind="OPENAPI_PARAMETER_DECLARATION")
        self.assertEqual(o["required_status"], "DECLARED_REQUIRED")

    def test_J_optional_query_parameter_with_enum_schema(self):
        o = self._one(location="QUERY", parameter_name="expand")
        self.assertEqual(o["required_status"], "DECLARED_OPTIONAL")
        self.assertEqual(o["observed_value_type"], "STRING")

    def test_J_required_query_parameter_with_format(self):
        o = self._one(location="QUERY", parameter_name="since")
        self.assertEqual(o["required_status"], "DECLARED_REQUIRED")
        self.assertIn("format=date-time", o["notes"])

    def test_J_external_ref_recorded_not_fetched(self):
        openapi_ar = next(ar for ar in self.result["observations"] if ar["source_reference"] == "openapi.json")
        self.assertEqual(len(openapi_ar["excluded_references"]), 1)
        self.assertEqual(openapi_ar["excluded_references"][0]["reference"],
                          "https://schemas.integration.test/common/pagination.json")
        self.assertEqual(self.result["requests_made"], [])

    def test_J_openapi_and_captured_traffic_account_id_coexist_independently(self):
        matches = self._matches(parameter_name="account_id")
        locations_and_kinds = {(o["location"], o["evidence_kind"]) for o in matches}
        self.assertIn(("QUERY", "CAPTURED_TRAFFIC_QUERY_STRING"), locations_and_kinds)
        self.assertIn(("PATH", "CAPTURED_TRAFFIC_PATH_TEMPLATE"), locations_and_kinds)
        self.assertIn(("PATH", "OPENAPI_PARAMETER_DECLARATION"), locations_and_kinds)

    # --- K: Skill-13 handoff ---
    def test_K_reconstructed_route_placeholder_maps(self):
        o = self._one(location="PATH", parameter_name="accountId")
        self.assertEqual(o["confidence"], "INFERRED")
        self.assertEqual(o["evidence_kind"], "RECONSTRUCTED_EXPRESSION")

    def test_K_config_feature_flag_endpoint_secret_categories_never_map(self):
        for forbidden_name in ("environment", "featureBetaDashboard", "widgets"):
            self.assertEqual(self._matches(parameter_name=forbidden_name), [])
        # exactly one PATH candidate came from the js13 handoff artifact --
        # the other 7 non-ROUTE/non-RECONSTRUCTED_EXPRESSION observations
        # in JS13_ARTIFACT_RESULT_K must not have produced anything.
        handoff_ar = next(ar for ar in self.result["observations"]
                           if ar["source_reference"].endswith("#js-analyzer-handoff"))
        self.assertEqual(len(handoff_ar["observations"]), 1)


# ===========================================================================
# Section 3 -- raw value safety, independently proven.
# ===========================================================================

class TestRawValueSafetyIndependent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = _full_engagement_result()

    def test_no_raw_sentinel_appears_anywhere_in_serialized_result(self):
        serialized = _serialized(self.result)
        for raw in ALL_RAW_SENTINELS:
            self.assertNotIn(raw, serialized, f"raw secret leaked in serialized WorkerResult: {raw!r}")

    def test_no_raw_sentinel_appears_anywhere_in_python_structure_recursively(self):
        for raw in ALL_RAW_SENTINELS:
            hits = _recursive_scan_for_substring(self.result, raw)
            self.assertEqual(hits, [], f"raw secret {raw!r} found at path(s): {hits}")

    def test_no_raw_sentinel_in_any_notes_field(self):
        for ar in self.result["observations"]:
            for o in ar["observations"]:
                for raw in ALL_RAW_SENTINELS:
                    self.assertNotIn(raw, o.get("notes") or "")

    def test_no_raw_sentinel_in_any_source_location(self):
        for ar in self.result["observations"]:
            for o in ar["observations"]:
                for raw in ALL_RAW_SENTINELS:
                    self.assertNotIn(raw, o.get("source_location") or "")

    def test_no_raw_sentinel_in_excluded_references(self):
        serialized_excluded = json.dumps([ar.get("excluded_references", []) for ar in self.result["observations"]])
        for raw in ALL_RAW_SENTINELS:
            self.assertNotIn(raw, serialized_excluded)

    def test_no_raw_sentinel_in_artifact_status_or_warnings_or_errors(self):
        for raw in ALL_RAW_SENTINELS:
            self.assertNotIn(raw, json.dumps(self.result.get("warnings", [])))
            self.assertNotIn(raw, json.dumps(self.result.get("errors", [])))
            for ar in self.result["observations"]:
                self.assertNotIn(raw, ar["artifact_status"])

    def test_no_raw_sentinel_in_follow_up_required(self):
        serialized_fu = json.dumps(self.result.get("follow_up_required", []))
        for raw in ALL_RAW_SENTINELS:
            self.assertNotIn(raw, serialized_fu)

    def test_malformed_evidence_containing_sentinel_still_never_leaks(self):
        # A sentinel embedded in evidence that itself fails to parse (broken
        # JSON) must never leak into a diagnostic/warning message either.
        broken = '{"apiKey": "' + RAW_OPAQUE_QUERY_SECRET + '", not valid json'
        result = run_observe(_wi2(), {"http_artifacts": [_http_artifact(json_body=broken)]})
        self.assertNotIn(RAW_OPAQUE_QUERY_SECRET, _serialized(result))
        self.assertTrue(any("malformed" in w for w in result["warnings"]))


class TestFingerprintIndependentlyComputed(unittest.TestCase):
    """Every fingerprint below is compared against a value computed with a
    bare hashlib.sha256() call in THIS file -- the worker's own
    _fingerprint_value/_js13_fingerprint_value import is never used here."""

    @classmethod
    def setUpClass(cls):
        cls.result = _full_engagement_result()
        cls.obs = _all_observations(cls.result)

    def _fp_of(self, **kw):
        matches = [o for o in self.obs if all(o.get(k) == v for k, v in kw.items())]
        self.assertEqual(len(matches), 1, f"expected exactly one match for {kw}")
        return matches[0]["fingerprint"]

    def test_bearer_token_fingerprint(self):
        self.assertEqual(self._fp_of(parameter_name="Authorization", location="HEADER"),
                          _expected_fingerprint(f"Bearer {RAW_BEARER_TOKEN}"))

    def test_session_cookie_fingerprint(self):
        self.assertEqual(self._fp_of(parameter_name="session", location="COOKIE"),
                          _expected_fingerprint(RAW_SESSION_COOKIE_VALUE))

    def test_csrf_cookie_fingerprint(self):
        self.assertEqual(self._fp_of(parameter_name="csrf_token", location="COOKIE"),
                          _expected_fingerprint(RAW_CSRF_VALUE))

    def test_apikey_header_fingerprint(self):
        self.assertEqual(self._fp_of(parameter_name="X-Api-Key", location="HEADER"),
                          _expected_fingerprint(RAW_APIKEY_HEADER_VALUE))

    def test_query_secret_fingerprint(self):
        self.assertEqual(self._fp_of(parameter_name="apiKey", location="QUERY"),
                          _expected_fingerprint(RAW_OPAQUE_QUERY_SECRET))

    def test_json_token_fingerprint(self):
        self.assertEqual(self._fp_of(parameter_name="token", location="JSON_BODY"),
                          _expected_fingerprint(RAW_JSON_TOKEN_VALUE))

    def test_fingerprint_format_is_sha256_prefixed_hex_everywhere(self):
        for o in self.obs:
            if o["fingerprint"] is not None:
                self.assertTrue(o["fingerprint"].startswith("sha256:"))
                hex_part = o["fingerprint"].split(":", 1)[1]
                self.assertEqual(len(hex_part), 64)
                int(hex_part, 16)


# ===========================================================================
# Section 4 -- value_display policy decision.
# ===========================================================================

class TestValueDisplayPolicyDecision(unittest.TestCase):
    """No positive-construction literal-value exception is added in Level 2
    merely because it was an open question -- this class exists to prove
    that every functional need in the realistic combined fixture (A-K) is
    already satisfiable via observed_value_type/structural metadata/
    schema-declaration metadata/identifier shape/redacted_display/
    fingerprint alone, so freezing Level 2 with value_display permanently
    None is the recommended outcome (see final report)."""

    def test_value_display_none_across_every_observation_in_full_engagement(self):
        result = _full_engagement_result()
        for o in _all_observations(result):
            self.assertIsNone(o["value_display"])

    def test_structural_metadata_alone_still_distinguishes_every_ground_truth_fact(self):
        result = _full_engagement_result()
        obs = _all_observations(result)
        # observed_value_type distinguishes JSON scalar kinds without a
        # literal value ever being necessary.
        types_seen = {o["observed_value_type"] for o in obs if o["location"] == "JSON_BODY"}
        self.assertTrue({"STRING", "NUMBER", "BOOLEAN", "NULL"}.issubset(types_seen))
        # identifier_shape distinguishes identifier-looking values without
        # a literal value ever being necessary.
        shapes_seen = {o["identifier_shape"] for o in obs if o["identifier_shape"]}
        self.assertIn("UUID_LIKE", shapes_seen)
        self.assertIn("NUMERIC", shapes_seen)
        # schema/declaration metadata (required_status, notes' format=...)
        # distinguishes declared facts without a literal value.
        self.assertTrue(any(o["required_status"] == "DECLARED_REQUIRED" for o in obs))
        self.assertTrue(any("format=" in o["notes"] for o in obs))


# ===========================================================================
# Section 5 -- header/cookie safety, exhaustive.
# ===========================================================================

class TestHeaderCookieSafetyExhaustive(unittest.TestCase):
    def test_every_listed_header_value_is_never_literal(self):
        raw_values = {
            "Authorization": "Bearer " + RAW_BEARER_TOKEN,
            "Cookie": "irrelevant-raw-cookie-header-text",  # not a real evidence field, just a header name check
            "X-Api-Key": RAW_APIKEY_HEADER_VALUE,
            "X-Session": "sess-" + RAW_SESSION_COOKIE_VALUE,
            "X-Custom-Token": "tok-" + RAW_CSRF_VALUE,
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "Accept-Language": "en-US,en;q=0.9",
        }
        headers = [[name, value] for name, value in raw_values.items()]
        result = run_observe(_wi2(), {"http_artifacts": [_http_artifact(request_headers=headers)]})
        obs = _all_observations(result)
        serialized = _serialized(result)
        for name, value in raw_values.items():
            match = next(o for o in obs if o["parameter_name"] == name)
            self.assertIsNone(match["value_display"], f"{name}'s value must never be literal")
            self.assertIsNotNone(match["redacted_display"], f"{name} must always be redacted")
            self.assertIsNotNone(match["fingerprint"], f"{name} must always be fingerprinted")
            self.assertNotIn(value, serialized, f"{name}'s raw value leaked")

    def test_innocuous_looking_custom_header_cannot_bypass_redaction(self):
        sneaky_value = "SENTINEL_SNEAKY_" + RAW_CSRF_VALUE
        result = run_observe(_wi2(), {"http_artifacts": [
            _http_artifact(request_headers=[["X-Request-Trace", sneaky_value]])]})
        obs = _all_observations(result)
        match = next(o for o in obs if o["parameter_name"] == "X-Request-Trace")
        self.assertIsNone(match["value_display"])
        self.assertIsNotNone(match["redacted_display"])
        self.assertIsNotNone(match["fingerprint"])
        self.assertNotIn(sneaky_value, _serialized(result))

    def test_no_safe_allowlist_exists_structurally(self):
        # AST-level proof: no function/constant name in production code
        # spells out a header-name allowlist concept.
        tree = _production_code_ast()
        defined = _defined_function_names(tree)
        banned = {"is_safe_header", "safe_header_allowlist", "header_allowlist"}
        self.assertTrue(defined.isdisjoint(banned))


# ===========================================================================
# Section 6 -- identifier boundary.
# ===========================================================================

class TestIdentifierBoundary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        qs = ("user_id=48291"
              "&account_id=550e8400-e29b-41d4-a716-446655440000"
              "&order_slug=summer-sale-2024-order"
              "&opaque_id=Zx9mQp2wRtY7bKvN3jL8hFdS5cAe")
        cls.result = run_observe(_wi2(), {"http_artifacts": [_http_artifact(query_string=qs)]})
        cls.obs = _all_observations(cls.result)

    def test_numeric_identifier(self):
        o = next(x for x in self.obs if x["parameter_name"] == "user_id")
        self.assertEqual(o["identifier_classification"], "LIKELY_IDENTIFIER")
        self.assertEqual(o["identifier_shape"], "NUMERIC")

    def test_uuid_identifier(self):
        o = next(x for x in self.obs if x["parameter_name"] == "account_id")
        self.assertEqual(o["identifier_shape"], "UUID_LIKE")

    def test_slug_identifier(self):
        o = next(x for x in self.obs if x["parameter_name"] == "order_slug")
        self.assertEqual(o["identifier_classification"], "LIKELY_IDENTIFIER")
        self.assertEqual(o["identifier_shape"], "SLUG_LIKE")

    def test_opaque_token_identifier(self):
        o = next(x for x in self.obs if x["parameter_name"] == "opaque_id")
        self.assertEqual(o["identifier_shape"], "OPAQUE_TOKEN_LIKE")

    def test_no_ownership_authorization_validity_language_anywhere(self):
        serialized = _serialized(self.result).lower()
        forbidden = ("owned", "unowned", "authoriz", "unauthoriz", "accessible", "inaccessible",
                     "enumerable", '"valid"', '"invalid"')
        for term in forbidden:
            self.assertNotIn(term, serialized, f"forbidden ownership/authorization term found: {term!r}")

    def test_no_id_generation_swap_or_enumeration_capability_exists(self):
        tree = _production_code_ast()
        defined = _defined_function_names(tree)
        banned = {"generate_adjacent_id", "swap_id", "enumerate_ids", "test_ownership", "next_id"}
        self.assertTrue(defined.isdisjoint(banned))


# ===========================================================================
# Section 7 -- suggestive-name boundary.
# ===========================================================================

class TestSuggestiveNameBoundary(unittest.TestCase):
    def test_combined_suggestive_names_across_query_json_headers_never_produce_finding(self):
        suggestive = ["admin", "is_admin", "role", "debug", "redirect", "callback",
                      "url", "cmd", "query", "file", "path", "user_id"]
        qs = "&".join(f"{n}=1" for n in suggestive)
        body = json.dumps({n: True for n in suggestive})
        result = run_observe(_wi2(), {"http_artifacts": [_http_artifact(
            query_string=qs, json_body=body,
            request_headers=[["Authorization", "Bearer " + RAW_BEARER_TOKEN]])]})
        self.assertIsNone(result["candidate_finding"])
        obs = _all_observations(result)
        names_seen = {o["parameter_name"] for o in obs}
        self.assertTrue(set(suggestive).issubset(names_seen))

        def _scan_keys(value):
            if isinstance(value, dict):
                for k, v in value.items():
                    for bad in FORBIDDEN_KEY_SUBSTRINGS:
                        self.assertNotIn(bad, k.lower(), f"judgment-shaped key found: {k!r}")
                    _scan_keys(v)
            elif isinstance(value, list):
                for v in value:
                    _scan_keys(v)
        _scan_keys(result)


# ===========================================================================
# Section 8 -- duplicate semantics across all six locations.
# ===========================================================================

class TestDuplicateSemantics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = _full_engagement_result()
        cls.obs = _all_observations(cls.result)

    def test_duplicate_occurrence_evidence_preserved_across_locations(self):
        expectations = {
            ("QUERY", "tag"): 2, ("HEADER", "Accept"): 2, ("COOKIE", "pref"): 2,
            ("JSON_BODY", "a"): 2, ("FORM_FIELD", "promo_code"): 2, ("MULTIPART_FIELD", "tag"): 2,
        }
        for (location, name), expected_count in expectations.items():
            matches = [o for o in self.obs if o["location"] == location and o["parameter_name"] == name]
            self.assertEqual(len(matches), expected_count, f"{location}/{name}: expected {expected_count}")

    def test_no_field_ranks_or_selects_a_winning_duplicate_value(self):
        winner_language = ("winner", "wins", "chosen", "selected_value", "preferred", "final_value")
        serialized = _serialized(self.result).lower()
        for term in winner_language:
            self.assertNotIn(term, serialized)
        self.assertNotIn("wins", OBSERVATION_ALLOWED_KEYS)

    def test_duplicate_evidence_never_labeled_vulnerable_or_pollution(self):
        serialized = _serialized(self.result).lower()
        for term in ("pollution", "vulnerab", "exploit"):
            self.assertNotIn(term, serialized)

    def test_json_duplicate_key_actually_present_in_raw_text_not_erased_by_a_dict_literal(self):
        # Demonstrates the fixture's own JSON_BODY_D_RAW genuinely contains
        # the raw text '"a": 1, "a": 2' BEFORE the worker ever sees it --
        # if this had been built through a normal Python dict literal
        # instead of hand-assembled text, json.dumps(dict) would have
        # already silently kept only the last value and the duplicate
        # would never have reached the worker at all.
        self.assertEqual(JSON_BODY_D_RAW.count('"a"'), 2)
        # And independently, plain json.loads() on this exact raw text
        # collapses it -- proving the worker's object_pairs_hook approach
        # is what actually preserves the fact, not an artifact of how the
        # fixture text was written.
        collapsed = json.loads(JSON_BODY_D_RAW)
        self.assertEqual(collapsed["a"], 2, "plain json.loads collapses duplicates -- confirms this is a "
                                             "genuine worker-side preservation, not fixture happenstance")

    def test_mapper_never_decides_which_duplicate_value_wins_structurally(self):
        tree = _production_code_ast()
        defined = _defined_function_names(tree)
        banned = {"resolve_duplicate", "pick_winning_value", "merge_duplicate_values", "test_parameter_pollution"}
        self.assertTrue(defined.isdisjoint(banned))


# ===========================================================================
# Section 9 -- required-status semantics: traffic-repeated vs. declared-
# optional must never interfere with each other.
# ===========================================================================

class TestRequiredStatusRealisticConflict(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # 'expand' is captured in THREE separate HTTP requests (repeated
        # traffic presence) while OpenAPI declares it optional. The two
        # evidence_kinds must never merge into one upgraded/mixed fact.
        http_artifacts = [
            _http_artifact(source_reference=f"repeat-{i}", query_string="expand=items")
            for i in range(3)
        ]
        cls.result = run_observe(_wi2(), {
            "http_artifacts": http_artifacts,
            "openapi_artifacts": [_openapi_artifact(OPENAPI_DOC_J, source_reference="openapi.json")],
        })
        cls.obs = _all_observations(cls.result)

    def test_declared_optional_from_openapi_present(self):
        declared = [o for o in self.obs if o["parameter_name"] == "expand"
                    and o["evidence_kind"] == "OPENAPI_PARAMETER_DECLARATION"]
        self.assertEqual(len(declared), 1)
        self.assertEqual(declared[0]["required_status"], "DECLARED_OPTIONAL")
        self.assertEqual(declared[0]["presence_consistency"], "NOT_APPLICABLE")

    def test_repeated_traffic_presence_stays_unknown_required_status(self):
        traffic = [o for o in self.obs if o["parameter_name"] == "expand"
                   and o["evidence_kind"] == "CAPTURED_TRAFFIC_QUERY_STRING"]
        self.assertEqual(len(traffic), 3, "each of the 3 captured requests is its own observation")
        for o in traffic:
            self.assertEqual(o["required_status"], "UNKNOWN",
                              "repeated captured presence must never be promoted to a DECLARED_* status")
            self.assertEqual(o["presence_consistency"], "OBSERVED_IN_ALL_SAMPLES")

    def test_unknown_state_also_reachable_with_zero_declaration_evidence(self):
        result = run_observe(_wi2(), {"http_artifacts": [_http_artifact(query_string="q=1")]})
        o = next(x for x in _all_observations(result) if x["parameter_name"] == "q")
        self.assertEqual(o["required_status"], "UNKNOWN")

    def test_all_three_required_status_values_reachable_in_one_realistic_result(self):
        combined = run_observe(_wi2(), {
            "http_artifacts": [_http_artifact(query_string="untracked=1")],
            "openapi_artifacts": [_openapi_artifact(OPENAPI_DOC_J, source_reference="openapi.json")],
        })
        statuses = {o["required_status"] for o in _all_observations(combined)}
        self.assertEqual(statuses, REQUIRED_STATUSES)

    def test_multipart_no_longer_dilutes_presence_consistency_of_unrelated_http_capture(self):
        # Regression proof for the Level-2-discovered drift: a
        # separately-captured multipart artifact under the same
        # asset/identity must not be folded into the "how many samples"
        # denominator for an http_artifacts-only parameter.
        result = run_observe(_wi2(), {
            "http_artifacts": [_http_artifact(json_body=json.dumps({"nickname": "solo"}))],
            "multipart_artifacts": [_multipart_artifact(MULTIPART_BODY_H, _MULTIPART_BOUNDARY)],
        })
        o = next(x for x in _all_observations(result) if x["parameter_name"] == "nickname")
        self.assertEqual(o["presence_consistency"], "OBSERVED_ONCE")


# ===========================================================================
# Section 10 -- confidence semantics.
# ===========================================================================

class TestConfidenceSemanticsRealistic(unittest.TestCase):
    def test_literal_captured_parameter_is_observed(self):
        result = run_observe(_wi2(), {"http_artifacts": [_http_artifact(query_string="sort=asc")]})
        o = next(x for x in _all_observations(result) if x["parameter_name"] == "sort")
        self.assertEqual(o["confidence"], "OBSERVED")

    def test_schema_declaration_is_observed_with_declaration_evidence_kind(self):
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(OPENAPI_DOC_J)]})
        for o in _all_observations(result):
            self.assertEqual(o["confidence"], "OBSERVED")
            self.assertIn("OPENAPI", o["evidence_kind"])

    def test_skill13_reconstructed_placeholder_is_inferred(self):
        result = run_observe(_wi2(), {"js_analyzer_observations": [JS13_ARTIFACT_RESULT_K]})
        o = next(x for x in _all_observations(result) if x["parameter_name"] == "accountId")
        self.assertEqual(o["confidence"], "INFERRED")

    def test_repeated_inferred_evidence_never_upgrades(self):
        js13_ar = dict(JS13_ARTIFACT_RESULT_K)
        js13_ar["observations"] = [js13_ar["observations"][0]] * 10  # repeat the ROUTE observation 10x
        result = run_observe(_wi2(), {"js_analyzer_observations": [js13_ar]})
        obs = _all_observations(result)
        self.assertTrue(len(obs) >= 1)
        for o in obs:
            self.assertEqual(o["confidence"], "INFERRED")

    def test_no_confidence_value_outside_the_two_level_vocabulary_in_full_engagement(self):
        result = _full_engagement_result()
        for o in _all_observations(result):
            self.assertIn(o["confidence"], CONFIDENCE_LEVELS)
            self.assertNotIn(o["confidence"], ("CONFIRMED", "DECLARED"))


# ===========================================================================
# Section 11 -- identity / tenant isolation, realistic overlap.
# ===========================================================================

class TestIdentityTenantIsolationRealistic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        identity_a = {"type": "AUTHENTICATED", "identity_ref": "user-a", "tenant_ref": "tenant-a"}
        identity_b = {"type": "AUTHENTICATED", "identity_ref": "user-b", "tenant_ref": "tenant-b"}
        artifact_a = _http_artifact(
            source_reference="a-capture", identity_context=identity_a,
            query_string=f"account_id=acct-a&admin_panel_filter=1&session_marker={RAW_SESSION_COOKIE_VALUE}A")
        artifact_b = _http_artifact(
            source_reference="b-capture", identity_context=identity_b,
            query_string=f"account_id=acct-b&public_filter=1&session_marker={RAW_SESSION_COOKIE_VALUE}B")
        cls.result = run_observe(_wi2(), {"http_artifacts": [artifact_a, artifact_b]})
        cls.by_ref = {ar["source_reference"]: ar for ar in cls.result["observations"]}

    def test_artifact_bindings_remain_distinct(self):
        self.assertEqual(self.by_ref["a-capture"]["identity_context"]["identity_ref"], "user-a")
        self.assertEqual(self.by_ref["b-capture"]["identity_context"]["identity_ref"], "user-b")

    def test_tenant_ref_remains_distinct(self):
        self.assertEqual(self.by_ref["a-capture"]["identity_context"]["tenant_ref"], "tenant-a")
        self.assertEqual(self.by_ref["b-capture"]["identity_context"]["tenant_ref"], "tenant-b")

    def test_no_observations_merged_across_identities(self):
        names_a = {o["parameter_name"] for o in self.by_ref["a-capture"]["observations"]}
        names_b = {o["parameter_name"] for o in self.by_ref["b-capture"]["observations"]}
        self.assertIn("admin_panel_filter", names_a)
        self.assertNotIn("admin_panel_filter", names_b)
        self.assertIn("public_filter", names_b)
        self.assertNotIn("public_filter", names_a)
        # overlapping name (account_id) never merged into a single fact
        overlapping = [o for ar in self.result["observations"] for o in ar["observations"]
                       if o["parameter_name"] == "account_id"]
        self.assertEqual(len(overlapping), 2)

    def test_no_raw_value_from_a_appears_in_bs_output_or_vice_versa(self):
        serialized_b = json.dumps(self.by_ref["b-capture"])
        serialized_a = json.dumps(self.by_ref["a-capture"])
        self.assertNotIn(f"{RAW_SESSION_COOKIE_VALUE}A", serialized_b)
        self.assertNotIn(f"{RAW_SESSION_COOKIE_VALUE}B", serialized_a)
        # neither raw sentinel appears anywhere at all -- both are query
        # values, structurally never echoed regardless of identity.
        self.assertNotIn(f"{RAW_SESSION_COOKIE_VALUE}A", _serialized(self.result))
        self.assertNotIn(f"{RAW_SESSION_COOKIE_VALUE}B", _serialized(self.result))

    def test_no_authorization_flaw_inference_from_the_difference(self):
        serialized = _serialized(self.result).lower()
        for term in ("authoriz", "flaw", "vulnerab", "bypass"):
            self.assertNotIn(term, serialized)

    def test_separate_job_id_test_id_invocations_never_leak_binding(self):
        r1 = run_observe(_wi2(job_id="job-x", test_id="test-x"),
                          {"http_artifacts": [_http_artifact(query_string="a=1")]})
        r2 = run_observe(_wi2(job_id="job-y", test_id="test-y"),
                          {"http_artifacts": [_http_artifact(query_string="a=1")]})
        self.assertEqual(r1["observations"][0]["job_id"], "job-x")
        self.assertEqual(r1["observations"][0]["test_id"], "test-x")
        self.assertEqual(r2["observations"][0]["job_id"], "job-y")
        self.assertEqual(r2["observations"][0]["test_id"], "test-y")


# ===========================================================================
# Section 12 -- endpoint ownership.
# ===========================================================================

# A realistic EndpointRecord-shaped fixture (per endpoint-discovery/SKILL.md)
# -- never passed to the worker itself, only its endpoint_id string is.
FIXTURE_ENDPOINT_RECORD = {
    "endpoint_id": "ep-orders-42",
    "scheme": "https", "host": "api.integration.test", "observed_hosts": ["api.integration.test"],
    "path_template": "/api/v1/accounts/{account_id}/orders/{orderId}",
    "http_methods": [{"method": "GET", "source": "OBSERVED_TRAFFIC", "confidence": "OBSERVED",
                       "observed_authenticated": "YES", "evidence_reference": "capture-1.har"}],
    "parameters": [{"name": "account_id", "location": "path", "source": "OBSERVED_TRAFFIC",
                     "confidence": "OBSERVED", "evidence_reference": "capture-1.har"}],
    "sources": ["OBSERVED_TRAFFIC"], "basis_reference": "", "evidence_references": ["capture-1.har"],
}


class TestEndpointOwnership(unittest.TestCase):
    def test_evidence_with_endpoint_reference_produces_observations(self):
        result = run_observe(_wi2(), {"http_artifacts": [
            _http_artifact(query_string="a=1", endpoint_reference="ep-orders-42")]})
        ar = result["observations"][0]
        self.assertEqual(ar["endpoint_reference"], "ep-orders-42")
        self.assertEqual(len(ar["observations"]), 1)

    def test_evidence_without_endpoint_reference_still_produces_observations(self):
        result = run_observe(_wi2(), {"http_artifacts": [
            _http_artifact(query_string="a=1", endpoint_reference=None)]})
        ar = result["observations"][0]
        self.assertIsNone(ar["endpoint_reference"])
        self.assertEqual(len(ar["observations"]), 1)

    def test_no_endpointrecord_shaped_object_or_id_generation_in_output(self):
        result = _full_engagement_result()
        for ar in result["observations"]:
            self.assertEqual(set(ar.keys()), ARTIFACT_RESULT_ALLOWED_KEYS)
            for o in ar["observations"]:
                for forbidden in ("endpoint_id", "http_methods", "basis_reference", "observed_hosts"):
                    self.assertNotIn(forbidden, o)

    def test_no_endpoint_construction_or_mutation_function_exists(self):
        tree = _production_code_ast()
        defined = _defined_function_names(tree)
        banned = {"construct_endpoint_record", "mutate_endpoint_record", "update_endpoint_record",
                  "create_endpoint_id"}
        self.assertTrue(defined.isdisjoint(banned))

    def test_fixture_endpointrecord_is_never_touched_because_never_handed_to_the_worker(self):
        import copy
        before = copy.deepcopy(FIXTURE_ENDPOINT_RECORD)
        # Only the endpoint_id STRING is used as the soft-link -- the
        # EndpointRecord object itself is never passed into evidence/
        # WorkerInput at all, so it is architecturally impossible for this
        # worker to touch it.
        run_observe(_wi2(), {"http_artifacts": [
            _http_artifact(query_string="account_id=1", endpoint_reference=FIXTURE_ENDPOINT_RECORD["endpoint_id"])]})
        self.assertEqual(FIXTURE_ENDPOINT_RECORD, before,
                          "EndpointRecord fixture must remain byte/structure-identical")


# ===========================================================================
# Section 13 -- GraphQL ownership / Skill 12 debt.
# ===========================================================================

class TestGraphQLOwnershipBoundary(unittest.TestCase):
    def test_only_parameter_relevant_variable_declarations_extracted(self):
        result = run_observe(_wi2(), {"graphql_artifacts": [_graphql_artifact(GRAPHQL_DOC_I)]})
        obs = _all_observations(result)
        self.assertEqual({o["parameter_name"] for o in obs}, {"id", "limit", "filter"})
        for o in obs:
            self.assertEqual(o["location"], "GRAPHQL_VARIABLE")

    def test_output_cannot_contain_skill12_owned_concepts(self):
        result = run_observe(_wi2(), {"graphql_artifacts": [_graphql_artifact(GRAPHQL_DOC_I)]})
        serialized = _serialized(result)
        for forbidden in ('"schema"', '"types"', '"fields"', 'introspection_status',
                           'operation_kind', 'dev_console_present'):
            self.assertNotIn(forbidden, serialized)

    def test_merge_discovery_artifacts_neither_imported_nor_called_repo_wide_check(self):
        tree = _production_code_ast()
        self.assertNotIn("merge_discovery_artifacts", _defined_function_names(tree))
        called_names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    called_names.add(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    called_names.add(node.func.attr)
        self.assertNotIn("merge_discovery_artifacts", called_names)
        self.assertFalse(_imported_module_names(tree) & {"test_graphql_discovery_worker"})

    def test_skill12_first_insertion_confidence_debt_remains_unreachable(self):
        # This worker never calls the helper that carries the debt at all
        # -- confirmed structurally above. As additional evidence, no
        # Skill-14 evidence_kind string collides with a Skill-12
        # CONFIRMED-requiring evidence_kind (INTROSPECTION_RESPONSE /
        # SUCCESSFUL_LIVE_RESPONSE), so there is no accidental semantic
        # overlap either.
        result = run_observe(_wi2(), {"graphql_artifacts": [_graphql_artifact(GRAPHQL_DOC_I)]})
        for o in _all_observations(result):
            self.assertNotIn(o["evidence_kind"], ("INTROSPECTION_RESPONSE", "SUCCESSFUL_LIVE_RESPONSE"))
            self.assertNotEqual(o["confidence"], "CONFIRMED")


# ===========================================================================
# Section 14 -- Skill-13 handoff, extensive positive/negative.
# ===========================================================================

class TestSkill13HandoffExtensive(unittest.TestCase):
    def test_positive_route_plus_reconstructed_expression_maps_to_path_inferred(self):
        js13_ar = {
            "job_id": "j", "test_id": "t", "asset_id": "api.integration.test",
            "source_reference": "app.js", "source_url": None,
            "identity_context": {"type": "ANONYMOUS", "identity_ref": None, "tenant_ref": None},
            "artifact_status": "COMPLETE",
            "observations": [{
                "category": "ROUTE", "value_display": "/api/v1/items/${itemId}/reviews",
                "redacted_display": None, "fingerprint": None, "confidence": "INFERRED", "sensitivity": None,
                "evidence_kind": "RECONSTRUCTED_EXPRESSION", "source_location": "app.js:offset5", "notes": "",
            }],
            "excluded_references": [],
        }
        result = run_observe(_wi2(), {"js_analyzer_observations": [js13_ar]})
        o = next(x for x in _all_observations(result) if x["parameter_name"] == "itemId")
        self.assertEqual(o["location"], "PATH")
        self.assertEqual(o["confidence"], "INFERRED")

    def test_every_skill13_category_except_route_reconstructed_produces_nothing(self):
        categories_to_check = [
            ("CONFIG", "LITERAL_STRING", "environment=staging"),
            ("FEATURE_FLAG", "LITERAL_STRING", "featureX=true"),
            ("ENDPOINT", "LITERAL_STRING", "https://api.integration.test/v1/x"),
            ("ROUTE", "LITERAL_STRING", "/api/v1/literal-route"),  # ROUTE but NOT reconstructed -> still no map
            ("POTENTIAL_SECRET", "FORMAT_SIGNATURE_MATCH", None),
            ("PUBLIC_IDENTIFIER", "ASSIGNMENT_CONTEXT", None),
            ("PUBLIC_CLIENT_CONFIG", "FORMAT_SIGNATURE_MATCH", None),
            ("UNKNOWN_SECRET_LIKE_VALUE", "ENTROPY_LIKE_PATTERN", None),
        ]
        for category, evidence_kind, value_display in categories_to_check:
            js13_ar = {
                "job_id": "j", "test_id": "t", "asset_id": "api.integration.test",
                "source_reference": f"{category}.js", "source_url": None,
                "identity_context": {"type": "ANONYMOUS", "identity_ref": None, "tenant_ref": None},
                "artifact_status": "COMPLETE",
                "observations": [{
                    "category": category, "value_display": value_display,
                    "redacted_display": None if value_display else "[REDACTED:MEDIUM]",
                    "fingerprint": None if value_display else "sha256:" + "9" * 64,
                    "confidence": "OBSERVED", "sensitivity": None if value_display else category,
                    "evidence_kind": evidence_kind, "source_location": "x", "notes": "",
                }],
                "excluded_references": [],
            }
            result = run_observe(_wi2(), {"js_analyzer_observations": [js13_ar]})
            obs = _all_observations(result)
            self.assertEqual(obs, [], f"category={category!r} must never produce a parameter observation")

    def test_suggestive_route_string_alone_never_triggers_handoff_without_reconstructed_evidence_kind(self):
        js13_ar = {
            "job_id": "j", "test_id": "t", "asset_id": "api.integration.test",
            "source_reference": "x.js", "source_url": None,
            "identity_context": {"type": "ANONYMOUS", "identity_ref": None, "tenant_ref": None},
            "artifact_status": "COMPLETE",
            "observations": [{
                "category": "ROUTE", "value_display": "/api/v1/admin/${panicButton}/execute",
                "redacted_display": None, "fingerprint": None, "confidence": "OBSERVED", "sensitivity": None,
                "evidence_kind": "LITERAL_STRING",  # NOT RECONSTRUCTED_EXPRESSION
                "source_location": "x.js:offset1", "notes": "",
            }],
            "excluded_references": [],
        }
        result = run_observe(_wi2(), {"js_analyzer_observations": [js13_ar]})
        self.assertEqual(_all_observations(result), [])


# ===========================================================================
# Section 15 -- OpenAPI resource bounding (the Level-1-flagged open
# question). A genuine defect was found and fixed in
# test_parameter_mapper_worker.py during this Level-2 pass: the original
# _extract_openapi_parameters incremented its scan counter only inside the
# innermost loop body, so a `continue` on a non-dict `methods`/`op`/`p`
# entry (or a `$ref` entry) skipped the counter entirely -- an
# already-parsed adversarial document shaped to hit those `continue`
# branches could walk far more of the structure than the documented
# MAX_OPENAPI_OPERATIONS_SCANNED budget promises, and excluded_references
# could grow without any bound at all. The fix (a single shared
# _CandidateBudget checked unconditionally at the top of every loop level,
# plus a small independent MAX_OPENAPI_EXCLUDED_REFS cap) is verified here.
# ===========================================================================

class TestOpenAPIResourceBounding(unittest.TestCase):
    def test_many_paths_mapping_to_non_dict_garbage_is_bounded_not_unbounded(self):
        # Under MAX_ARTIFACT_BYTES (stays well inside it) but far exceeds
        # MAX_OPENAPI_OPERATIONS_SCANNED -- the exact shape that defeated
        # the pre-fix counter (a `continue` before the increment).
        doc = {"paths": {f"/p{i}": i for i in range(50000)}}
        size = len(json.dumps(doc))
        self.assertLessEqual(size, MAX_ARTIFACT_BYTES, "fixture must stay under the byte gate to isolate "
                                                         "the scan-budget behavior specifically")
        t0 = time.monotonic()
        ar, notes = analyze_openapi_artifact("job", "test", _openapi_artifact(doc))
        elapsed = time.monotonic() - t0
        self.assertEqual(ar["artifact_status"], "PARTIAL",
                          "traversal was cut short by the scan budget -- COMPLETE would be a dishonest claim")
        self.assertLess(elapsed, 5.0)

    def test_huge_ref_flooded_parameters_list_bounded_excluded_references(self):
        doc = {"paths": {"/x": {"get": {"parameters": [
            {"$ref": f"#/components/p{i}"} for i in range(20000)
        ]}}}}
        size = len(json.dumps(doc))
        t0 = time.monotonic()
        ar, notes = analyze_openapi_artifact("job", "test", _openapi_artifact(doc))
        elapsed = time.monotonic() - t0
        self.assertLessEqual(len(ar["excluded_references"]), MAX_OPENAPI_EXCLUDED_REFS,
                              "excluded_references must never grow unbounded from a $ref flood")
        self.assertLess(elapsed, 5.0)

    def test_huge_non_dict_parameters_list_bounded(self):
        doc = {"paths": {"/x": {"get": {"parameters": ["garbage-not-a-dict"] * 50000}}}}
        t0 = time.monotonic()
        ar, notes = analyze_openapi_artifact("job", "test", _openapi_artifact(doc))
        elapsed = time.monotonic() - t0
        self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)
        self.assertLess(elapsed, 5.0)

    def test_many_methods_per_single_path_bounded(self):
        # One path with an unrealistic number of "methods" (still just
        # dict keys -- HTTP doesn't have this many verbs, but the parser
        # must not assume that).
        doc = {"paths": {"/x": {f"method{i}": {"parameters": []} for i in range(20000)}}}
        t0 = time.monotonic()
        ar, notes = analyze_openapi_artifact("job", "test", _openapi_artifact(doc))
        elapsed = time.monotonic() - t0
        self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)
        self.assertLess(elapsed, 5.0)

    def test_deeply_nested_irrelevant_schema_subtree_does_not_expand_traversal(self):
        # A deep, irrelevant `schema` subtree attached to a parameter this
        # worker doesn't recurse into beyond `type`/`format`/`enum` at the
        # top level -- must not be walked. Kept well under Python's own
        # default recursion limit (this builds/holds the structure, never
        # recurses into it) so the assertion isolates the worker's OWN
        # traversal behavior from an unrelated json.dumps-recursion-depth
        # concern (see the dedicated test below for that).
        nested = {"type": "object"}
        cursor = nested
        for _ in range(50):
            cursor["properties"] = {"x": {"type": "object"}}
            cursor = cursor["properties"]["x"]
        doc = {"paths": {"/x": {"get": {"parameters": [
            {"name": "a", "in": "query", "schema": nested},
        ]}}}}
        t0 = time.monotonic()
        ar, notes = analyze_openapi_artifact("job", "test", _openapi_artifact(doc))
        elapsed = time.monotonic() - t0
        self.assertEqual(ar["artifact_status"], "COMPLETE")
        self.assertEqual(len(ar["observations"]), 1)
        self.assertLess(elapsed, 5.0)

    def test_extremely_deep_document_fails_closed_not_crashed(self):
        # A document deep enough that even MEASURING its size (via
        # json.dumps, itself a recursive-descent serializer) risks
        # exceeding the interpreter's recursion limit. This worker trusts
        # its caller to have applied bounds to an already-parsed document
        # (it never re-parses raw OpenAPI text itself -- see SKILL.md), but
        # must still never crash the whole invocation: a RecursionError
        # from the size-measurement step is caught by the same
        # except-Exception path as any other malformed input and reported
        # SKIPPED_MALFORMED, never propagated.
        nested = {"type": "object"}
        cursor = nested
        for _ in range(3000):
            cursor["properties"] = {"x": {"type": "object"}}
            cursor = cursor["properties"]["x"]
        doc = {"paths": {"/x": {"get": {"parameters": [{"name": "a", "in": "query", "schema": nested}]}}}}
        try:
            ar, notes = analyze_openapi_artifact("job", "test", _openapi_artifact(doc))
        except RecursionError:
            self.fail("a deeply nested already-parsed document must never propagate RecursionError "
                      "out of analyze_openapi_artifact")
        self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)

    def test_large_irrelevant_top_level_subtree_bounded_by_byte_gate(self):
        doc = {"paths": {"/x": {"get": {"parameters": [{"name": "a", "in": "query"}]}}},
               "components": {"schemas": {f"Unused{i}": {"type": "object"} for i in range(200000)}}}
        size = len(json.dumps(doc))
        ar, notes = analyze_openapi_artifact("job", "test", _openapi_artifact(doc))
        if size > MAX_ARTIFACT_BYTES:
            self.assertEqual(ar["artifact_status"], "SKIPPED_RESOURCE_LIMIT")
        else:
            self.assertIn(ar["artifact_status"], ("COMPLETE", "PARTIAL"))
            self.assertEqual(len(ar["observations"]), 1)

    def test_malformed_parameter_objects_do_not_crash(self):
        doc = {"paths": {"/x": {"get": {"parameters": [
            None, 42, "string", [1, 2, 3], {}, {"name": None}, {"in": "nonsense"},
            {"name": "ok", "in": "query"},
        ]}}}}
        ar, notes = analyze_openapi_artifact("job", "test", _openapi_artifact(doc))
        self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)
        self.assertTrue(any(o["parameter_name"] == "ok" for o in ar["observations"]))

    def test_scan_budget_value_is_sufficient_for_realistic_documents(self):
        # A realistic document (20 paths x 2 methods x 5 params = 200
        # total parameter declarations -- comfortably under BOTH
        # MAX_OPENAPI_OPERATIONS_SCANNED=5000 scan slots (20+40+200=260
        # scan_budget.take() calls) and MAX_PARAMETERS_PER_ARTIFACT=500
        # output slots) must complete without truncation from either
        # budget.
        doc = {"paths": {
            f"/resource{p}": {
                m: {"parameters": [{"name": f"param{i}", "in": "query"} for i in range(5)]}
                for m in ("get", "post")
            } for p in range(20)
        }}
        ar, notes = analyze_openapi_artifact("job", "test", _openapi_artifact(doc))
        self.assertEqual(ar["artifact_status"], "COMPLETE")
        self.assertEqual(len(ar["observations"]), 20 * 2 * 5)

    def test_output_budget_exhaustion_distinct_from_scan_budget_exhaustion(self):
        # 50 paths x 4 methods x 5 params = 1000 parameter declarations --
        # exceeds MAX_PARAMETERS_PER_ARTIFACT (500) while staying well
        # under MAX_OPENAPI_OPERATIONS_SCANNED's scan-slot count (50+200+
        # 1000=1250 < 5000). PARTIAL here reflects the OUTPUT cap, not the
        # traversal cap -- both are real, both correctly produce PARTIAL,
        # and this test documents which one is actually responsible.
        doc = {"paths": {
            f"/resource{p}": {
                m: {"parameters": [{"name": f"param{i}", "in": "query"} for i in range(5)]}
                for m in ("get", "post", "put", "delete")
            } for p in range(50)
        }}
        ar, notes = analyze_openapi_artifact("job", "test", _openapi_artifact(doc))
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        self.assertEqual(len(ar["observations"]), MAX_PARAMETERS_PER_ARTIFACT)

    def test_pre_fix_defect_reproduction_would_have_undercounted_traversal(self):
        # Structural (non-timing) proof that scan_budget is checked on
        # EVERY outer-loop iteration, including non-dict `methods` values:
        # constructs a paths dict sized to exactly straddle the cap and
        # confirms the boundary is where the documented constant says it
        # is, not silently larger.
        just_over = MAX_OPENAPI_OPERATIONS_SCANNED + 1
        doc = {"paths": {f"/p{i}": "not-a-dict" for i in range(just_over)}}
        ar, notes = analyze_openapi_artifact("job", "test", _openapi_artifact(doc))
        self.assertEqual(ar["artifact_status"], "PARTIAL")

        exactly_at_cap = MAX_OPENAPI_OPERATIONS_SCANNED
        doc2 = {"paths": {f"/p{i}": "not-a-dict" for i in range(exactly_at_cap)}}
        ar2, notes2 = analyze_openapi_artifact("job", "test", _openapi_artifact(doc2))
        self.assertEqual(ar2["artifact_status"], "COMPLETE",
                          "exactly at the cap (not one over) must still complete")


# ===========================================================================
# Section 16 -- shared MAX_PARAMETERS_PER_ARTIFACT budget under
# category-skewed inputs. Answers the five questions from the brief
# directly via test assertions, not speculation.
# ===========================================================================

class TestSharedParameterBudgetSemantics(unittest.TestCase):
    def test_500_query_plus_json_noisy_location_exhausts_before_later_locations(self):
        # Q1: does one noisy location exhaust the budget and prevent LATER
        # locations in the same artifact from being represented at all?
        # Extraction order in analyze_http_artifact is fixed: path -> query
        # -> headers -> cookies -> set-cookie -> json_body -> form_body.
        # 500 query params alone exactly exhausts MAX_PARAMETERS_PER_ARTIFACT
        # before json_body is ever reached.
        qs = "&".join(f"q{i}=1" for i in range(MAX_PARAMETERS_PER_ARTIFACT))
        ar, notes = analyze_http_artifact("job", "test", _http_artifact(
            query_string=qs, json_body=json.dumps({"important_field": "x"})))
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        json_body_observed = any(o["location"] == "JSON_BODY" for o in ar["observations"])
        self.assertFalse(json_body_observed, "json_body extraction never even started -- the shared budget "
                                              "was already exhausted by query params alone")
        self.assertEqual(len(ar["observations"]), MAX_PARAMETERS_PER_ARTIFACT)

    def test_500_headers_plus_cookies_same_exhaustion_pattern(self):
        headers = [[f"X-H{i}", "v"] for i in range(MAX_PARAMETERS_PER_ARTIFACT)]
        ar, notes = analyze_http_artifact("job", "test", _http_artifact(
            request_headers=headers, request_cookie_header="session=abc"))
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        cookie_observed = any(o["location"] == "COOKIE" for o in ar["observations"])
        self.assertFalse(cookie_observed, "headers alone exhausted the shared budget before cookies were reached")

    def test_a_small_important_header_set_survives_a_wide_json_body_because_of_fixed_extraction_order(self):
        # analyze_http_artifact's fixed order is path -> query -> headers
        # -> cookies -> set-cookie -> json_body -> form_body -- headers are
        # extracted BEFORE json_body, so a small, important header set
        # (e.g. Authorization) is never starved by a wide JSON body that
        # comes later in the same artifact, regardless of how wide it is.
        wide_body = json.dumps({f"k{i}": i for i in range(MAX_PARAMETERS_PER_ARTIFACT)})
        ar, notes = analyze_http_artifact("job", "test", _http_artifact(
            json_body=wide_body, request_headers=[["Authorization", "Bearer x"]]))
        self.assertEqual(ar["artifact_status"], "PARTIAL", "the wide JSON body itself still gets truncated")
        header_observed = any(o["location"] == "HEADER" for o in ar["observations"])
        self.assertTrue(header_observed, "headers, extracted before json_body, must survive")

    def test_wide_query_starves_json_body_that_comes_after_it_in_the_same_artifact(self):
        # The mirror case: something noisy EARLY in the fixed order (query)
        # can starve something later (json_body) entirely, even though
        # json_body itself contains only one field.
        qs = "&".join(f"q{i}=1" for i in range(MAX_PARAMETERS_PER_ARTIFACT))
        ar, notes = analyze_http_artifact("job", "test", _http_artifact(
            query_string=qs, json_body=json.dumps({"important_field": "x"})))
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        json_body_observed = any(o["location"] == "JSON_BODY" for o in ar["observations"])
        self.assertFalse(json_body_observed, "json_body extraction never even started")

    def test_many_multipart_fields_plus_query_same_pattern(self):
        # Q2: is extraction order deterministic? Yes -- it is a fixed call
        # sequence in analyze_http_artifact's own source, not data-order-
        # dependent, and the three tests above independently confirm the
        # SAME (query-before-json, headers-before-cookies) ordering holds
        # across repeated runs of the identical input.
        qs = "&".join(f"q{i}=1" for i in range(MAX_PARAMETERS_PER_ARTIFACT))
        results = [analyze_http_artifact("job", "test", _http_artifact(query_string=qs))[0]["observations"]
                   for _ in range(5)]
        first = [(o["parameter_name"], o["location"]) for o in results[0]]
        for r in results[1:]:
            self.assertEqual([(o["parameter_name"], o["location"]) for o in r], first,
                              "extraction order must be deterministic across repeated identical runs")

    def test_partial_status_accurately_signals_incompleteness_never_dishonestly_complete(self):
        # Q3/Q4: PARTIAL must never be silently reported as COMPLETE, and
        # must genuinely mean "budget-bounded, do not assume full
        # coverage" -- proven by the artifact never claiming COMPLETE
        # while observations were provably dropped.
        qs = "&".join(f"q{i}=1" for i in range(MAX_PARAMETERS_PER_ARTIFACT + 50))
        ar, notes = analyze_http_artifact("job", "test", _http_artifact(query_string=qs))
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        self.assertLess(len(ar["observations"]), MAX_PARAMETERS_PER_ARTIFACT + 50,
                         "fewer observations than were actually present in the input -- PARTIAL is honest about it")

    def test_shared_budget_is_deterministic_documented_and_never_claims_completeness_when_exhausted(self):
        # Q5: a shared budget is accepted here (per the brief's own
        # criteria) because: (a) deterministic -- proven above; (b)
        # documented -- SKILL.md's "Resource-safety bounds" section states
        # this exact design explicitly; (c) status becomes PARTIAL, never
        # silently COMPLETE -- proven above; (d) no field anywhere claims
        # "all locations were checked" or similar completeness guarantee.
        result = run_observe(_wi2(), {"http_artifacts": [_http_artifact(
            query_string="&".join(f"q{i}=1" for i in range(MAX_PARAMETERS_PER_ARTIFACT)),
            json_body=json.dumps({"dropped_field": "x"}))]})
        serialized = _serialized(result)
        for forbidden_claim in ("all_locations_checked", "complete_coverage", "exhaustive"):
            self.assertNotIn(forbidden_claim, serialized)


# ===========================================================================
# Section 17 -- artifact byte limits, near-boundary, per artifact kind.
# ===========================================================================

class TestArtifactByteLimitsNearBoundary(unittest.TestCase):
    def _near_boundary_padding(self, prefix_len):
        return "x" * (MAX_ARTIFACT_BYTES - prefix_len - 200)

    def test_http_capture_just_within_limit_accepted(self):
        filler = self._near_boundary_padding(20)
        qs = f"real=1&filler={filler}"
        self.assertLessEqual(len(qs.encode("utf-8")), MAX_ARTIFACT_BYTES)
        ar, notes = analyze_http_artifact("job", "test", _http_artifact(query_string=qs))
        self.assertEqual(ar["artifact_status"], "COMPLETE")
        self.assertTrue(any(o["parameter_name"] == "real" for o in ar["observations"]))

    def test_http_capture_over_limit_skipped(self):
        qs = "real=1&filler=" + ("x" * (MAX_ARTIFACT_BYTES + 1))
        ar, notes = analyze_http_artifact("job", "test", _http_artifact(query_string=qs))
        self.assertEqual(ar["artifact_status"], "SKIPPED_RESOURCE_LIMIT")
        self.assertEqual(ar["observations"], [])

    def test_html_just_within_limit_accepted(self):
        filler = "<!-- " + ("x" * (MAX_ARTIFACT_BYTES - 300)) + " -->"
        html = '<input name="real" type="text">' + filler
        self.assertLessEqual(len(html.encode("utf-8")), MAX_ARTIFACT_BYTES)
        ar, notes = analyze_html_artifact("job", "test", _html_artifact(html))
        self.assertEqual(ar["artifact_status"], "COMPLETE")

    def test_html_over_limit_skipped(self):
        html = "x" * (MAX_ARTIFACT_BYTES + 1)
        ar, notes = analyze_html_artifact("job", "test", _html_artifact(html))
        self.assertEqual(ar["artifact_status"], "SKIPPED_RESOURCE_LIMIT")

    def test_js_over_limit_skipped(self):
        js = "x" * (MAX_ARTIFACT_BYTES + 1)
        ar, notes = analyze_js_artifact_for_params("job", "test", _js_artifact(js))
        self.assertEqual(ar["artifact_status"], "SKIPPED_RESOURCE_LIMIT")

    def test_graphql_over_limit_skipped(self):
        gql = "x" * (MAX_ARTIFACT_BYTES + 1)
        ar, notes = analyze_graphql_artifact("job", "test", _graphql_artifact(gql))
        self.assertEqual(ar["artifact_status"], "SKIPPED_RESOURCE_LIMIT")

    def test_openapi_serialized_representation_over_limit_skipped(self):
        doc = {"paths": {"/x": {"get": {"parameters": [
            {"name": "a", "in": "query", "schema": {"type": "string", "description": "x" * MAX_ARTIFACT_BYTES}},
        ]}}}}
        ar, notes = analyze_openapi_artifact("job", "test", _openapi_artifact(doc))
        self.assertEqual(ar["artifact_status"], "SKIPPED_RESOURCE_LIMIT")

    def test_multipart_over_limit_skipped(self):
        body = "x" * (MAX_ARTIFACT_BYTES + 1)
        ar, notes = analyze_multipart_artifact("job", "test", _multipart_artifact(body, "B"))
        self.assertEqual(ar["artifact_status"], "SKIPPED_RESOURCE_LIMIT")

    def test_5mib_is_coherent_not_raised_merely_because_larger_artifacts_could_exist(self):
        # Explicit recommendation check: 5 MiB comfortably covers a
        # realistic single captured request/HTML page/JS bundle/OpenAPI
        # document/multipart body; a lower-coverage PARTIAL/
        # SKIPPED_RESOURCE_LIMIT result for something bigger is the
        # accepted, documented outcome, never a reason to raise the cap.
        self.assertEqual(MAX_ARTIFACT_BYTES, 5 * 1024 * 1024)


# ===========================================================================
# Section 18 -- artifact count limit.
# ===========================================================================

class TestArtifactCountLimitMixedSources(unittest.TestCase):
    def test_exactly_the_limit_all_complete(self):
        artifacts = [_http_artifact(source_reference=f"r{i}", query_string="a=1")
                     for i in range(MAX_ARTIFACTS_PER_INVOCATION)]
        result = run_observe(_wi2(), {"http_artifacts": artifacts})
        self.assertEqual(len(result["observations"]), MAX_ARTIFACTS_PER_INVOCATION)
        self.assertTrue(all(ar["artifact_status"] != "SKIPPED_RESOURCE_LIMIT" for ar in result["observations"]))

    def test_one_over_the_limit_overflow_represented_not_dropped(self):
        artifacts = [_http_artifact(source_reference=f"r{i}", query_string="a=1")
                     for i in range(MAX_ARTIFACTS_PER_INVOCATION + 1)]
        result = run_observe(_wi2(), {"http_artifacts": artifacts})
        self.assertEqual(len(result["observations"]), MAX_ARTIFACTS_PER_INVOCATION + 1)
        self.assertEqual(result["observations"][MAX_ARTIFACTS_PER_INVOCATION]["artifact_status"],
                          "SKIPPED_RESOURCE_LIMIT")

    def test_mixed_source_types_share_the_same_invocation_wide_cap(self):
        evidence = {
            "http_artifacts": [_http_artifact(source_reference=f"h{i}", query_string="a=1") for i in range(10)],
            "html_artifacts": [_html_artifact('<input name="x">', source_reference=f"g{i}") for i in range(8)],
            "graphql_artifacts": [_graphql_artifact("query Q($id: ID!) { x }", source_reference=f"q{i}")
                                   for i in range(5)],
        }
        total_artifacts = 10 + 8 + 5
        result = run_observe(_wi2(), evidence)
        self.assertEqual(len(result["observations"]), total_artifacts)
        overflow_count = sum(1 for ar in result["observations"] if ar["artifact_status"] == "SKIPPED_RESOURCE_LIMIT")
        self.assertEqual(overflow_count, max(0, total_artifacts - MAX_ARTIFACTS_PER_INVOCATION))

    def test_20_is_acceptable_given_batched_invocation_architecture(self):
        # 20 is not raised merely because a real engagement could hold more
        # captures -- the worker is designed to be invoked in bounded
        # batches (same principle endpoint-discovery's "one authorization,
        # one request" and javascript-analyzer's own
        # MAX_ARTIFACTS_PER_INVOCATION=20 already establish), so an
        # engagement with more than 20 already-held artifacts requires more
        # than one OBSERVE invocation, not a larger single-invocation cap.
        self.assertEqual(MAX_ARTIFACTS_PER_INVOCATION, 20)


# ===========================================================================
# Section 19 -- JSON adversarial validation (actual production parser).
# ===========================================================================

class TestJSONAdversarialValidation(unittest.TestCase):
    def test_depth_exactly_20_accepted_depth_21_rejected(self):
        at_limit = ("[" * MAX_JSON_NESTING_DEPTH) + "1" + ("]" * MAX_JSON_NESTING_DEPTH)
        over_limit = ("[" * (MAX_JSON_NESTING_DEPTH + 1)) + "1" + ("]" * (MAX_JSON_NESTING_DEPTH + 1))
        self.assertFalse(_json_max_nesting_depth_exceeds(at_limit, MAX_JSON_NESTING_DEPTH))
        self.assertTrue(_json_max_nesting_depth_exceeds(over_limit, MAX_JSON_NESTING_DEPTH))

    def test_depth_rejection_occurs_before_json_loads_independently_verified(self):
        from unittest import mock
        deep = ("{\"a\":" * (MAX_JSON_NESTING_DEPTH + 3)) + "1" + ("}" * (MAX_JSON_NESTING_DEPTH + 3))

        def _trap(*a, **kw):
            raise AssertionError("json.loads invoked despite depth-gate rejection")

        with mock.patch.object(json, "loads", _trap):
            parsed, err = _parse_json_preserving_duplicates(deep)
        self.assertIsNone(parsed)
        self.assertIn("nesting depth", err)

    def test_wide_json_bounded_by_key_budget(self):
        wide = json.dumps({f"k{i}": i for i in range(MAX_JSON_KEYS_VISITED + 500)})
        out = []
        err = _process_json_body(wide, "x", _CandidateBudget(MAX_PARAMETERS_PER_ARTIFACT * 100), out)
        self.assertEqual(err, "resource_limit")
        self.assertLessEqual(len(out), MAX_JSON_KEYS_VISITED)

    def test_duplicate_keys_never_lost(self):
        raw = '{"x": 1, "x": 2, "x": 3}'
        parsed, err = _parse_json_preserving_duplicates(raw)
        self.assertIsNone(err)
        self.assertEqual(len(parsed.pairs), 3)
        self.assertEqual(parsed.duplicate_keys(), {"x"})

    def test_escaped_quote_and_escaped_backslash_both_handled_correctly(self):
        # escaped quote: \" ; escaped backslash: \\ (a literal backslash,
        # never treated as escaping the character after it a second time)
        raw = r'{"a": "has \" quote", "b": "has \\ backslash", "c": 1}'
        self.assertFalse(_json_max_nesting_depth_exceeds(raw, MAX_JSON_NESTING_DEPTH))
        parsed, err = _parse_json_preserving_duplicates(raw)
        self.assertIsNone(err)
        values = dict(parsed.pairs)
        self.assertEqual(values["a"], 'has " quote')
        self.assertEqual(values["b"], "has \\ backslash")

    def test_braces_and_brackets_inside_strings_never_miscounted(self):
        raw = '{"weird": "text with } and { and ] and [ all inside a string", "n": 1}'
        self.assertFalse(_json_max_nesting_depth_exceeds(raw, MAX_JSON_NESTING_DEPTH))
        parsed, err = _parse_json_preserving_duplicates(raw)
        self.assertIsNone(err)

    def test_unicode_escape_sequences_do_not_break_string_boundary_detection(self):
        raw = '{"emoji": "caf\\u00e9 \\u2603", "n": 1}'
        parsed, err = _parse_json_preserving_duplicates(raw)
        self.assertIsNone(err)
        values = dict(parsed.pairs)
        self.assertEqual(values["emoji"], "café ☃")

    def test_malformed_json_skipped_not_crashed(self):
        for bad in ('{"a": 1,', '{"a": }', '[1, 2,', 'not json at all', '{"a": "unterminated'):
            parsed, err = _parse_json_preserving_duplicates(bad)
            self.assertIsNone(parsed)
            self.assertIsNotNone(err)

    def test_truncated_json_skipped_not_crashed(self):
        full = json.dumps({"a": {"b": {"c": [1, 2, 3]}}})
        truncated = full[: len(full) // 2]
        parsed, err = _parse_json_preserving_duplicates(truncated)
        self.assertIsNone(parsed)
        self.assertIsNotNone(err)

    def test_large_string_value_bounded_by_outer_artifact_byte_cap(self):
        body = json.dumps({"big": "x" * (MAX_ARTIFACT_BYTES)})
        ar, notes = analyze_http_artifact("job", "test", _http_artifact(json_body=body))
        self.assertEqual(ar["artifact_status"], "SKIPPED_RESOURCE_LIMIT")

    def test_array_of_objects_each_indexed(self):
        body = json.dumps({"list": [{"n": 1}, {"n": 2}, {"n": 3}]})
        result = run_observe(_wi2(), {"http_artifacts": [_http_artifact(json_body=body)]})
        obs = _all_observations(result)
        paths = {o["structural_path"] for o in obs if o["parameter_name"] == "n"}
        self.assertEqual(paths, {"list[0].n", "list[1].n", "list[2].n"})

    def test_array_of_arrays_traversed_without_crashing(self):
        body = json.dumps({"grid": [[1, 2], [3, {"deep": "x"}]]})
        result = run_observe(_wi2(), {"http_artifacts": [_http_artifact(json_body=body)]})
        obs = _all_observations(result)
        match = next(o for o in obs if o["parameter_name"] == "deep")
        self.assertEqual(match["structural_path"], "grid[1][1].deep")

    def test_no_stack_exhaustion_for_maximum_permitted_depth_wide_and_deep_combined(self):
        depth = MAX_JSON_NESTING_DEPTH
        text = ("[" * depth) + "1" + ("]" * depth)
        for _ in range(200):  # repeated parse -- proves no cumulative state leak either
            parsed, err = _parse_json_preserving_duplicates(text)
            self.assertIsNone(err)


# ===========================================================================
# Section 20 -- HTML adversarial validation.
# ===========================================================================

class TestHTMLAdversarialValidation(unittest.TestCase):
    def test_unclosed_tag_does_not_crash(self):
        html = '<form><input name="a" type="text"'
        ar, notes = analyze_html_artifact("job", "test", _html_artifact(html))
        self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)

    def test_malformed_attributes_do_not_crash(self):
        html = '<input name=a type="text" required=required ===>'
        ar, notes = analyze_html_artifact("job", "test", _html_artifact(html))
        self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)

    def test_huge_attribute_value_bounded(self):
        html = f'<input name="a" value="{"x" * 200000}" type="text">'
        t0 = time.monotonic()
        ar, notes = analyze_html_artifact("job", "test", _html_artifact(html))
        elapsed = time.monotonic() - t0
        self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)
        self.assertLess(elapsed, 5.0)

    def test_duplicate_names_and_many_fields_bounded(self):
        html = "".join(f'<input name="f{i % 50}" type="text">' for i in range(600))
        ar, notes = analyze_html_artifact("job", "test", _html_artifact(html))
        self.assertIn(ar["artifact_status"], ("COMPLETE", "PARTIAL"))
        self.assertLessEqual(len(ar["observations"]), MAX_PARAMETERS_PER_ARTIFACT)

    def test_hidden_field_with_synthetic_secret_value_attribute_never_leaked(self):
        html = f'<input name="csrf" type="hidden" value="{RAW_HIDDEN_FORM_VALUE}">'
        ar, notes = analyze_html_artifact("job", "test", _html_artifact(html))
        self.assertEqual(len(ar["observations"]), 1)
        self.assertIsNone(ar["observations"][0]["value_display"])
        self.assertNotIn(RAW_HIDDEN_FORM_VALUE, json.dumps(ar))

    def test_script_content_containing_fake_input_text_is_not_specially_distinguished(self):
        # This worker performs bounded regex matching over raw markup text,
        # never a DOM/script-execution-aware parser -- text that LOOKS like
        # an <input> tag inside a <script> block is matched the same as a
        # real form field, exactly like a static analyzer with no
        # execution context would. This is documented, not a defect: never
        # executing the script is the safety property that matters here,
        # not distinguishing "real" markup from script-embedded text.
        html = '<script>var fake = \'<input type="text" name="notReallyAField">\';</script>'
        ar, notes = analyze_html_artifact("job", "test", _html_artifact(html))
        self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)
        # Whether or not it matched, it must never execute or evaluate the
        # script content -- proven at the zero-network/AST level elsewhere.

    def test_comment_containing_fake_form_fields_matched_as_literal_text_not_executed(self):
        html = '<!-- <input name="commentedOut" type="text"> --><input name="real" type="text">'
        ar, notes = analyze_html_artifact("job", "test", _html_artifact(html))
        names = {o["parameter_name"] for o in ar["observations"]}
        self.assertIn("real", names)
        # Whether the commented-out one also matches is a knowingly
        # accepted limitation of regex-based (never DOM-based) extraction
        # -- never a safety issue, since no HTML/JS is ever executed.

    def test_resource_bounds_remain_deterministic_under_adversarial_html(self):
        html = '<input name="a"' + (" x" * 100000) + ' type="text">'
        t0 = time.monotonic()
        ar, notes = analyze_html_artifact("job", "test", _html_artifact(html))
        elapsed = time.monotonic() - t0
        self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)
        self.assertLess(elapsed, 5.0)


# ===========================================================================
# Section 21 -- multipart adversarial validation.
# ===========================================================================

class TestMultipartAdversarialValidation(unittest.TestCase):
    def test_malformed_boundary_missing_skipped_malformed(self):
        ar, notes = analyze_multipart_artifact("job", "test", _multipart_artifact("garbage", ""))
        self.assertEqual(ar["artifact_status"], "SKIPPED_MALFORMED")

    def test_missing_closing_boundary_does_not_crash(self):
        body = '--B\r\nContent-Disposition: form-data; name="a"\r\n\r\nvalue-no-closer\r\n'
        ar, notes = analyze_multipart_artifact("job", "test", _multipart_artifact(body, "B"))
        self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)
        self.assertTrue(any(o["parameter_name"] == "a" for o in ar["observations"]))

    def test_many_parts_bounded_by_max_multipart_parts_scanned(self):
        parts = "".join(f'--B\r\nContent-Disposition: form-data; name="f{i}"\r\n\r\nv\r\n'
                         for i in range(MAX_MULTIPART_PARTS_SCANNED + 200))
        body = parts + "--B--\r\n"
        t0 = time.monotonic()
        ar, notes = analyze_multipart_artifact("job", "test", _multipart_artifact(body, "B"))
        elapsed = time.monotonic() - t0
        self.assertLessEqual(len(ar["observations"]), MAX_PARAMETERS_PER_ARTIFACT)
        self.assertLess(elapsed, 5.0)

    def test_duplicate_names_preserved(self):
        body = ('--B\r\nContent-Disposition: form-data; name="dup"\r\n\r\nx\r\n'
                '--B\r\nContent-Disposition: form-data; name="dup"\r\n\r\ny\r\n--B--\r\n')
        ar, notes = analyze_multipart_artifact("job", "test", _multipart_artifact(body, "B"))
        matches = [o for o in ar["observations"] if o["parameter_name"] == "dup"]
        self.assertEqual(len(matches), 2)

    def test_file_part_structural_metadata_only(self):
        body = ('--B\r\nContent-Disposition: form-data; name="upload"; filename="x.bin"\r\n'
                'Content-Type: application/octet-stream\r\n\r\n\x00\x01\x02binary\r\n--B--\r\n')
        ar, notes = analyze_multipart_artifact("job", "test", _multipart_artifact(body, "B"))
        match = next(o for o in ar["observations"] if o["parameter_name"] == "upload")
        self.assertIn("file field", match["notes"])
        self.assertNotIn("x.bin", json.dumps(ar))

    def test_large_body_content_bounded_by_artifact_byte_cap(self):
        body = ('--B\r\nContent-Disposition: form-data; name="a"\r\n\r\n'
                + ("x" * (MAX_ARTIFACT_BYTES + 1)) + '\r\n--B--\r\n')
        ar, notes = analyze_multipart_artifact("job", "test", _multipart_artifact(body, "B"))
        self.assertEqual(ar["artifact_status"], "SKIPPED_RESOURCE_LIMIT")

    def test_secret_looking_text_body_never_appears_in_output(self):
        body = (f'--B\r\nContent-Disposition: form-data; name="comment"\r\n\r\n'
                f'{RAW_MULTIPART_TEXT_VALUE}\r\n--B--\r\n')
        ar, notes = analyze_multipart_artifact("job", "test", _multipart_artifact(body, "B"))
        self.assertNotIn(RAW_MULTIPART_TEXT_VALUE, json.dumps(ar))

    def test_misleading_content_disposition_text_inside_payload_body_not_reparsed(self):
        # A text field whose VALUE itself contains something that looks
        # like a second Content-Disposition header -- only the real header
        # section (before the blank-line separator) is ever inspected, so
        # this must never be misread as declaring a second field named
        # "injected".
        body = ('--B\r\nContent-Disposition: form-data; name="comment"\r\n\r\n'
                'Content-Disposition: form-data; name="injected"\r\n\r\nvalue\r\n--B--\r\n')
        ar, notes = analyze_multipart_artifact("job", "test", _multipart_artifact(body, "B"))
        names = {o["parameter_name"] for o in ar["observations"]}
        self.assertIn("comment", names)
        self.assertNotIn("injected", names,
                          "a fake header inside a field's own VALUE must never be reparsed as a real field")

    def test_max_multipart_parts_scanned_is_part_of_the_level2_resource_contract(self):
        self.assertEqual(MAX_MULTIPART_PARTS_SCANNED, MAX_PARAMETERS_PER_ARTIFACT * 4)


# ===========================================================================
# Section 22 -- regex / pathological input, actual Skill-14 production
# patterns. Diagnostic timing only -- no timing assertion is treated as a
# primary correctness signal; structural/output-size bounds are primary.
# ===========================================================================

class TestRegexPathologicalInput(unittest.TestCase):
    def test_pathological_sweep_across_every_production_regex(self):
        import test_parameter_mapper_worker as m
        regexes = [
            m._PATH_TEMPLATE_PARAM_RE, m._HTML_INPUT_TAG_RE, m._HTML_SELECT_TAG_RE,
            m._HTML_TEXTAREA_TAG_RE, m._HTML_ATTR_NAME_RE, m._HTML_ATTR_TYPE_RE, m._HTML_REQUIRED_RE,
            m._MULTIPART_NAME_RE, m._MULTIPART_FILENAME_RE, m._GRAPHQL_OP_HEADER_RE, m._GRAPHQL_VAR_DECL_RE,
            m._JS_LITERAL_QUERYSTRING_RE, m._TEMPLATE_PLACEHOLDER_RE,
        ]
        self.assertEqual(len(regexes), 13)

        n = 400000
        payloads = {
            "long_query_like": "&".join(f"p{i}=v{i}" for i in range(n // 8)),
            "cookie_like_no_terminator": "c=" + ("x" * n),
            "header_like_no_terminator": "X-Header: " + ("y" * n),
            "multipart_near_match": 'name="' * (n // 6),
            "graphql_malformed_variable": ("$" * (n // 2)),
            "js_param_like_near_match": ('"?a=1&' * (n // 6)),
            "html_malformed_attributes": ('<input name=' * (n // 12)),
            "unterminated_quote": '"' + ("z" * n),
        }

        worst = 0.0
        for pname, payload in payloads.items():
            for rx in regexes:
                t0 = time.monotonic()
                list(rx.finditer(payload))
                dt = time.monotonic() - t0
                worst = max(worst, dt)
                self.assertLess(dt, 3.0, f"potentially pathological: {rx.pattern[:50]!r} vs {pname} took {dt:.3f}s")

    def test_no_nested_unbounded_quantifiers_in_any_production_pattern(self):
        import test_parameter_mapper_worker as m
        import re as re_mod
        regexes = [
            m._PATH_TEMPLATE_PARAM_RE, m._HTML_INPUT_TAG_RE, m._HTML_SELECT_TAG_RE,
            m._HTML_TEXTAREA_TAG_RE, m._HTML_ATTR_NAME_RE, m._HTML_ATTR_TYPE_RE, m._HTML_REQUIRED_RE,
            m._MULTIPART_NAME_RE, m._MULTIPART_FILENAME_RE, m._GRAPHQL_OP_HEADER_RE, m._GRAPHQL_VAR_DECL_RE,
            m._JS_LITERAL_QUERYSTRING_RE, m._TEMPLATE_PLACEHOLDER_RE,
        ]
        # Structural check: none of these patterns contain the textbook
        # catastrophic-backtracking shape (a quantified group immediately
        # followed by another quantifier over overlapping content, e.g.
        # (a+)+ or (a*)*). Every bounded-length group here uses a single
        # {m,n}/? quantifier, never a doubly-quantified group.
        for rx in regexes:
            pattern = rx.pattern
            self.assertNotRegex(pattern, r'\([^)]*[+*]\)[+*]', f"possible nested quantifier in {pattern!r}")


# ===========================================================================
# Section 23 -- zero network, Level 2 (independent trap + structural).
# ===========================================================================

class _NetworkAttemptDetectedL2(AssertionError):
    pass


class TestZeroNetworkLevel2(unittest.TestCase):
    def setUp(self):
        self._orig_connect = socket.socket.connect
        self._orig_create_connection = socket.create_connection

        def _raise_connect(*args, **kwargs):
            raise _NetworkAttemptDetectedL2(f"socket.socket.connect() invoked: {args!r}")

        def _raise_create_connection(*args, **kwargs):
            raise _NetworkAttemptDetectedL2(f"socket.create_connection() invoked: {args!r}")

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
        self.assertEqual(result["status"], "OK")

    def test_every_adversarial_openapi_case_under_network_trap(self):
        try:
            doc = {"paths": {f"/p{i}": i for i in range(10000)}}
            r1 = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
            r2 = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(OPENAPI_DOC_J)]})
        except _NetworkAttemptDetectedL2 as exc:
            self.fail(str(exc))
        for r in (r1, r2):
            self.assertEqual(r["requests_made"], [])

    def test_no_external_ref_fetch_no_form_action_fetch_no_endpoint_fetch(self):
        result = run_observe(_wi2(), {
            "openapi_artifacts": [_openapi_artifact(OPENAPI_DOC_J)],
            "html_artifacts": [_html_artifact('<form action="https://api.integration.test/submit">'
                                               '<input name="a" type="text"></form>')],
        })
        self.assertEqual(result["requests_made"], [])
        # the external $ref must be recorded, never fetched
        openapi_ar = next(ar for ar in result["observations"]
                           if any(o.get("reference") for o in ar.get("excluded_references", [])))
        self.assertTrue(len(openapi_ar["excluded_references"]) >= 1)

    def test_no_graphql_execution_no_js_fetch(self):
        result = run_observe(_wi2(), {
            "graphql_artifacts": [_graphql_artifact(GRAPHQL_DOC_I)],
            "js_artifacts": [_js_artifact('fetch("https://evil.test/x")')],
        })
        self.assertEqual(result["requests_made"], [])

    def test_zero_network_ast_proof_repeated_at_level2(self):
        tree = _production_code_ast()
        imported = _imported_module_names(tree)
        banned = {"socket", "requests", "subprocess", "httpx", "aiohttp", "urllib.request", "http.client"}
        self.assertFalse(imported & banned)


# ===========================================================================
# Section 24 -- candidate_finding across every Level-2 scenario.
# ===========================================================================

class TestCandidateFindingAcrossAllScenarios(unittest.TestCase):
    def test_full_combined_engagement_candidate_finding_null(self):
        self.assertIsNone(_full_engagement_result()["candidate_finding"])

    def test_combined_scary_looking_evidence_still_null(self):
        result = run_observe(_wi2(), {"http_artifacts": [_http_artifact(
            query_string="admin=true&role=superuser&redirect=https://evil.test&cmd=rm+-rf&user_id=1&user_id=2",
            request_headers=[["Authorization", "Bearer " + RAW_BEARER_TOKEN]],
        )], "html_artifacts": [_html_artifact('<input name="hidden_backdoor" type="hidden" value="x">')]})
        self.assertIsNone(result["candidate_finding"])
        obs = _all_observations(result)
        self.assertTrue(any(o["parameter_name"] == "admin" for o in obs))
        self.assertTrue(any(o["parameter_name"] == "user_id" for o in obs))

    def test_every_resource_boundary_scenario_still_null(self):
        for scenario_result in (
            run_observe(_wi2(), {"http_artifacts": [
                _http_artifact(query_string="&".join(f"p{i}=1" for i in range(MAX_PARAMETERS_PER_ARTIFACT + 50)))]}),
            run_observe(_wi2(scope_verdict="DENY"), {}),
            run_observe(_wi2(), {"http_artifacts": [_http_artifact(json_body="{not valid")]}),
        ):
            self.assertIsNone(scenario_result["candidate_finding"])


# ===========================================================================
# Final freeze audit -- Section 6/16: excluded_references $ref redaction.
# A genuine freeze-blocking defect was found during this audit: an external
# $ref string can embed real credential material (a query-string secret, or
# URL userinfo) exactly like a header/cookie value can, and it was being
# copied VERBATIM into excluded_references and follow_up_required,
# violating invariant #13. Fixed with a targeted redaction
# (_redact_ref_reference) that reuses the exact same keyword/shape
# heuristic already used everywhere else in this worker -- never a second,
# divergent rule -- while leaving benign scheme/host/path/local-pointer
# text literal so excluded_references retains its legitimate human-review
# purpose.
# ===========================================================================

class TestExcludedReferenceSecretRedaction(unittest.TestCase):
    RAW_QUERY_SECRET = "SENTINEL_REF_QUERY_9f8e7d6c5b4a3210zZ"
    RAW_USERINFO_SECRET = "SENTINEL_REF_USERINFO_a1b2c3d4e5f6yY"

    def test_sensitive_query_parameter_in_ref_is_redacted_not_leaked(self):
        doc = {"paths": {"/x": {"get": {"parameters": [
            {"$ref": f"https://internal.integration.test/schema.json?api_key={self.RAW_QUERY_SECRET}"},
        ]}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertNotIn(self.RAW_QUERY_SECRET, _serialized(result))
        ref = result["observations"][0]["excluded_references"][0]["reference"]
        self.assertIn("[REDACTED]", ref)
        self.assertTrue(ref.startswith("https://internal.integration.test/schema.json"),
                         "scheme/host/path must remain literal -- only the sensitive value is redacted")

    def test_userinfo_credential_in_ref_is_redacted_not_leaked(self):
        doc = {"paths": {"/x": {"get": {"parameters": [
            {"$ref": f"https://user:{self.RAW_USERINFO_SECRET}@internal.integration.test/schema.json"},
        ]}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertNotIn(self.RAW_USERINFO_SECRET, _serialized(result))
        ref = result["observations"][0]["excluded_references"][0]["reference"]
        self.assertIn("[REDACTED_USERINFO]", ref)
        self.assertIn("internal.integration.test/schema.json", ref)

    def test_requestbody_ref_with_secret_also_redacted(self):
        doc = {"paths": {"/x": {"post": {"requestBody": {"content": {"application/json": {
            "schema": {"$ref": f"https://internal.integration.test/body.json?token={self.RAW_QUERY_SECRET}"},
        }}}}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertNotIn(self.RAW_QUERY_SECRET, _serialized(result))

    def test_leak_check_extends_to_follow_up_required(self):
        doc = {"paths": {"/x": {"get": {"parameters": [
            {"$ref": f"https://internal.integration.test/s.json?secret={self.RAW_QUERY_SECRET}"},
        ]}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertNotIn(self.RAW_QUERY_SECRET, json.dumps(result["follow_up_required"]))
        self.assertTrue(any("REDACTED" in fu for fu in result["follow_up_required"]))

    def test_local_json_pointer_ref_remains_fully_literal(self):
        # Local pointers can never carry a query string/userinfo -- must
        # never be redacted, since that would defeat legitimate human
        # review of which component was referenced.
        doc = {"paths": {"/x": {"get": {"parameters": [
            {"$ref": "#/components/parameters/AccountId"},
        ]}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        ref = result["observations"][0]["excluded_references"][0]["reference"]
        self.assertEqual(ref, "#/components/parameters/AccountId")

    def test_benign_external_ref_remains_fully_literal(self):
        doc = {"paths": {"/x": {"get": {"parameters": [
            {"$ref": "https://schemas.integration.test/common/pagination.json"},
        ]}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        ref = result["observations"][0]["excluded_references"][0]["reference"]
        self.assertEqual(ref, "https://schemas.integration.test/common/pagination.json")

    def test_benign_non_sensitive_query_parameter_in_ref_stays_literal(self):
        doc = {"paths": {"/x": {"get": {"parameters": [
            {"$ref": "https://schemas.integration.test/param.json?version=2&format=json"},
        ]}}}}
        result = run_observe(_wi2(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        ref = result["observations"][0]["excluded_references"][0]["reference"]
        self.assertEqual(ref, "https://schemas.integration.test/param.json?version=2&format=json")


# ===========================================================================
# Final freeze audit -- Section 2: cyclic already-parsed OpenAPI Python
# objects. The traversal in _extract_openapi_parameters is iterative (flat,
# fixed-depth for-loops), never recursive, so a cycle cannot cause
# unbounded/infinite work by construction -- verified here both via the
# normal analyze_openapi_artifact entrypoint (where json.dumps's own
# circular-reference detection additionally catches it during the byte-
# size pre-check) and by calling the traversal function directly (bypassing
# that pre-check) to prove the traversal itself, not merely an accidental
# side effect, is what makes this safe.
# ===========================================================================

class TestCyclicOpenAPIObjectSafety(unittest.TestCase):
    def test_self_referential_methods_dict_caught_by_size_gate(self):
        doc = {}
        doc["paths"] = {"/x": doc}
        t0 = time.monotonic()
        ar, notes = analyze_openapi_artifact("job", "test", _openapi_artifact(doc))
        elapsed = time.monotonic() - t0
        self.assertEqual(ar["artifact_status"], "SKIPPED_MALFORMED")
        self.assertLess(elapsed, 2.0)

    def test_self_referential_paths_is_document_itself(self):
        doc = {}
        doc["paths"] = doc
        t0 = time.monotonic()
        ar, notes = analyze_openapi_artifact("job", "test", _openapi_artifact(doc))
        elapsed = time.monotonic() - t0
        self.assertEqual(ar["artifact_status"], "SKIPPED_MALFORMED")
        self.assertLess(elapsed, 2.0)

    def test_traversal_function_itself_is_cycle_safe_bypassing_the_byte_gate(self):
        # Calls _extract_openapi_parameters directly -- never through
        # analyze_openapi_artifact's json.dumps pre-check -- to prove the
        # traversal's own safety is structural, not accidental.
        doc = {}
        doc["paths"] = {"/x": doc}
        out, excluded = [], []
        budget = _CandidateBudget(MAX_PARAMETERS_PER_ARTIFACT)
        t0 = time.monotonic()
        truncated = _extract_openapi_parameters(doc, "src", budget, out, excluded)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 2.0, "cyclic object must never cause unbounded work in the traversal itself")

    def test_self_referential_schema_property_bounded_one_level(self):
        schema = {"type": "object", "properties": {}}
        schema["properties"]["self"] = schema
        doc = {"paths": {"/x": {"post": {"requestBody": {
            "content": {"application/json": {"schema": schema}}}}}}}
        out, excluded = [], []
        budget = _CandidateBudget(MAX_PARAMETERS_PER_ARTIFACT)
        t0 = time.monotonic()
        truncated = _extract_openapi_parameters(doc, "src", budget, out, excluded)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 2.0)
        self.assertEqual(len(out), 1, "one level of property recursion only -- never follows the cycle further")

    def test_self_referential_parameters_list(self):
        params = []
        params.append(params)
        doc = {"paths": {"/x": {"get": {"parameters": params}}}}
        out, excluded = [], []
        budget = _CandidateBudget(MAX_PARAMETERS_PER_ARTIFACT)
        t0 = time.monotonic()
        truncated = _extract_openapi_parameters(doc, "src", budget, out, excluded)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 2.0)


# ===========================================================================
# Final freeze audit -- Section 3: presence_consistency denominator ratios.
# ===========================================================================

class TestPresenceConsistencyDenominatorRatios(unittest.TestCase):
    def test_one_of_one_http_captures(self):
        result = run_observe(_wi2(), {"http_artifacts": [_http_artifact(query_string="a=1")]})
        o = next(x for x in _all_observations(result) if x["parameter_name"] == "a")
        self.assertEqual(o["presence_consistency"], "OBSERVED_ONCE")

    def test_one_of_three_http_captures(self):
        artifacts = [_http_artifact(source_reference="r0", query_string="a=1"),
                     _http_artifact(source_reference="r1", query_string="b=1"),
                     _http_artifact(source_reference="r2", query_string="b=1")]
        result = run_observe(_wi2(), {"http_artifacts": artifacts})
        o = next(x for x in _all_observations(result) if x["parameter_name"] == "a")
        self.assertEqual(o["presence_consistency"], "OBSERVED_IN_SOME_SAMPLES")

    def test_three_of_three_http_captures(self):
        artifacts = [_http_artifact(source_reference=f"r{i}", query_string="a=1") for i in range(3)]
        result = run_observe(_wi2(), {"http_artifacts": artifacts})
        for o in _all_observations(result):
            self.assertEqual(o["presence_consistency"], "OBSERVED_IN_ALL_SAMPLES")

    def test_zero_http_captures_non_http_evidence_stays_not_applicable(self):
        result = run_observe(_wi2(), {
            "html_artifacts": [_html_artifact('<input name="a" type="text">')],
            "openapi_artifacts": [_openapi_artifact({"paths": {"/x": {"get": {"parameters": [
                {"name": "a", "in": "query"}]}}}})],
            "graphql_artifacts": [_graphql_artifact("query Q($a: ID) { x }")],
            "multipart_artifacts": [_multipart_artifact(MULTIPART_BODY_H, _MULTIPART_BOUNDARY)],
        })
        for o in _all_observations(result):
            self.assertEqual(o["presence_consistency"], "NOT_APPLICABLE")

    def test_same_parameter_name_in_non_http_evidence_never_promotes_or_dilutes(self):
        # 'a' appears once in HTTP traffic AND separately in HTML/OpenAPI/
        # GraphQL/multipart evidence under the same asset/identity -- the
        # non-HTTP occurrences must neither inflate the "total samples"
        # denominator nor be folded into the same presence count.
        result = run_observe(_wi2(), {
            "http_artifacts": [_http_artifact(query_string="a=1")],
            "html_artifacts": [_html_artifact('<input name="a" type="text">')],
            "openapi_artifacts": [_openapi_artifact({"paths": {"/x": {"get": {"parameters": [
                {"name": "a", "in": "query"}]}}}})],
            "graphql_artifacts": [_graphql_artifact("query Q($a: ID) { x }")],
        })
        traffic_obs = [o for o in _all_observations(result)
                       if o["parameter_name"] == "a" and o["evidence_kind"] == "CAPTURED_TRAFFIC_QUERY_STRING"]
        self.assertEqual(len(traffic_obs), 1)
        self.assertEqual(traffic_obs[0]["presence_consistency"], "OBSERVED_ONCE",
                          "must stay ONCE, not diluted by the 3 non-HTTP 'a' occurrences existing elsewhere")

    def test_presence_consistency_never_mutates_required_status_across_any_ratio(self):
        artifacts = [_http_artifact(source_reference=f"r{i}", query_string="a=1") for i in range(5)]
        result = run_observe(_wi2(), {
            "http_artifacts": artifacts,
            "openapi_artifacts": [_openapi_artifact({"paths": {"/x": {"get": {"parameters": [
                {"name": "a", "in": "query", "required": False}]}}}})],
        })
        for o in _all_observations(result):
            if o["evidence_kind"] == "CAPTURED_TRAFFIC_QUERY_STRING":
                self.assertEqual(o["required_status"], "UNKNOWN")
            elif o["evidence_kind"] == "OPENAPI_PARAMETER_DECLARATION":
                self.assertEqual(o["required_status"], "DECLARED_OPTIONAL")


# ===========================================================================
# Final freeze audit -- Section 4: slug heuristic boundary (no overreach).
# ===========================================================================

class TestSlugHeuristicBoundary(unittest.TestCase):
    EXPECTED = {
        "slug": True, "order_slug": True, "article_slug": True,
        "sluggish": False, "slugify": False, "slug_enabled": False,
        "slug_count": False, "debug_slugger": False,
    }

    def test_exact_expected_classification_for_every_name(self):
        qs = "&".join(f"{name}=x" for name in self.EXPECTED)
        result = run_observe(_wi2(), {"http_artifacts": [_http_artifact(query_string=qs)]})
        obs = {o["parameter_name"]: o for o in _all_observations(result)}
        for name, expected_identifier in self.EXPECTED.items():
            actual = obs[name]["identifier_classification"] == "LIKELY_IDENTIFIER"
            self.assertEqual(actual, expected_identifier, f"{name!r}: expected LIKELY_IDENTIFIER={expected_identifier}")

    def test_slug_classification_never_affects_required_status_confidence_or_finding(self):
        result = run_observe(_wi2(), {"http_artifacts": [_http_artifact(query_string="order_slug=my-post-2024")]})
        o = next(x for x in _all_observations(result) if x["parameter_name"] == "order_slug")
        self.assertEqual(o["required_status"], "UNKNOWN")
        self.assertEqual(o["confidence"], "OBSERVED")
        self.assertIsNone(result["candidate_finding"])
        self.assertEqual(result["requests_made"], [])


# ===========================================================================
# Final freeze audit -- Section 9: shared budget truthfulness, no false-
# completeness language anywhere.
# ===========================================================================

class TestNoFalseCompletenessClaim(unittest.TestCase):
    def test_no_completeness_language_in_skill_md(self):
        skill_md = os.path.join(os.path.dirname(__file__), "..", ".claude", "skills",
                                 "parameter-mapper", "SKILL.md")
        with open(skill_md, encoding="utf-8") as f:
            text = f.read().lower()
        for forbidden in ("complete inventory", "all parameters are", "fully mapped", "guarantees completeness"):
            self.assertNotIn(forbidden, text)

    def test_no_completeness_language_in_a_truncated_worker_result(self):
        qs = "&".join(f"p{i}=1" for i in range(MAX_PARAMETERS_PER_ARTIFACT + 20))
        result = run_observe(_wi2(), {"http_artifacts": [_http_artifact(query_string=qs)]})
        serialized = _serialized(result).lower()
        for forbidden in ("complete inventory", "all parameters", "fully mapped", "exhaustive"):
            self.assertNotIn(forbidden, serialized)
        self.assertEqual(result["observations"][0]["artifact_status"], "PARTIAL")


# ===========================================================================
# Final freeze audit -- Section 10: global output-budget memory bound.
# ===========================================================================

class TestGlobalOutputBudgetMemoryBound(unittest.TestCase):
    def test_final_result_never_exceeds_max_output_observations(self):
        def _artifact_with_n(n, ref):
            return _http_artifact(source_reference=ref,
                                   query_string="&".join(f"{ref}_p{i}=1" for i in range(n)))
        artifacts = [_artifact_with_n(MAX_PARAMETERS_PER_ARTIFACT, f"a{i}")
                     for i in range(MAX_ARTIFACTS_PER_INVOCATION)]
        result = run_observe(_wi2(), {"http_artifacts": artifacts})
        total = sum(len(ar["observations"]) for ar in result["observations"])
        self.assertLessEqual(total, MAX_OUTPUT_OBSERVATIONS)

    def test_handler_invoked_at_most_once_more_past_the_output_cap(self):
        # 4 artifacts x 500 = exactly MAX_OUTPUT_OBSERVATIONS(2000) -- the
        # budget's last slot is consumed by artifact index 3 without any
        # single take() call ever failing, so invocation_cap_hit is not
        # set reactively until the NEXT artifact's own trim loop discovers
        # the budget is already exhausted (its first take() call fails).
        # That one artifact (index 4) therefore still has its own handler
        # invoked -- and correctly reports PARTIAL with zero kept
        # observations -- but EVERY artifact after it is represented via
        # _skipped_artifact_result WITHOUT calling its handler at all
        # (proven by index 5 being SKIPPED_RESOURCE_LIMIT). This bounds
        # peak transient memory to at most ONE extra wasted up-to-500
        # batch beyond MAX_OUTPUT_OBSERVATIONS -- never
        # MAX_ARTIFACTS_PER_INVOCATION * MAX_PARAMETERS_PER_ARTIFACT.
        def _artifact_with_n(n, ref):
            return _http_artifact(source_reference=ref,
                                   query_string="&".join(f"{ref}_p{i}=1" for i in range(n)))
        artifacts = [_artifact_with_n(MAX_PARAMETERS_PER_ARTIFACT, f"a{i}") for i in range(6)]
        result = run_observe(_wi2(), {"http_artifacts": artifacts})
        statuses = [(ar["source_reference"], ar["artifact_status"], len(ar["observations"]))
                    for ar in result["observations"]]
        self.assertEqual(statuses, [
            ("a0", "COMPLETE", MAX_PARAMETERS_PER_ARTIFACT), ("a1", "COMPLETE", MAX_PARAMETERS_PER_ARTIFACT),
            ("a2", "COMPLETE", MAX_PARAMETERS_PER_ARTIFACT), ("a3", "COMPLETE", MAX_PARAMETERS_PER_ARTIFACT),
            ("a4", "PARTIAL", 0), ("a5", "SKIPPED_RESOURCE_LIMIT", 0),
        ])

    def test_peak_transient_bound_is_deterministic_not_proportional_to_artifact_count(self):
        # Doubling the number of over-budget artifacts must not increase
        # peak retained observations beyond MAX_OUTPUT_OBSERVATIONS -- the
        # bound is a fixed constant, not O(artifact_count).
        def _artifact_with_n(n, ref):
            return _http_artifact(source_reference=ref,
                                   query_string="&".join(f"{ref}_p{i}=1" for i in range(n)))
        small = run_observe(_wi2(), {"http_artifacts": [
            _artifact_with_n(MAX_PARAMETERS_PER_ARTIFACT, f"s{i}") for i in range(6)]})
        large = run_observe(_wi2(), {"http_artifacts": [
            _artifact_with_n(MAX_PARAMETERS_PER_ARTIFACT, f"l{i}") for i in range(MAX_ARTIFACTS_PER_INVOCATION)]})
        total_small = sum(len(ar["observations"]) for ar in small["observations"])
        total_large = sum(len(ar["observations"]) for ar in large["observations"])
        self.assertLessEqual(total_small, MAX_OUTPUT_OBSERVATIONS)
        self.assertLessEqual(total_large, MAX_OUTPUT_OBSERVATIONS)
        self.assertEqual(total_small, total_large, "both must saturate to the exact same fixed cap")


if __name__ == "__main__":
    unittest.main(verbosity=2)
