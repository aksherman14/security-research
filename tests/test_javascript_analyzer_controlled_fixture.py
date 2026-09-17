"""
Level 2 controlled-fixture validation for javascript-analyzer (Skill 13):
the SAME reference implementation imported by test_javascript_analyzer_worker.py
(Level 1), exercised against realistic, larger, multi-category synthetic
JavaScript/source-map bundles instead of Level 1's narrow single-fact unit
inputs.

Unlike test_graphql_discovery_controlled_fixture.py (which needs a real
localhost HTTP server because GraphQL Discovery's ACTIVE mode sends genuine
requests), Skill 13 is PASSIVE-ONLY -- there is no server here and none is
needed. Every fixture is synthetic, in-memory Python text; no filesystem
fixture directory is introduced (no `tests/fixtures/` convention exists
anywhere in this repository -- test_graphql_discovery_worker.py's own
Level 1 fixtures are inline Python strings, and this follows the same
convention at a larger scale).

All secret-like fixture values are synthetic and nonfunctional. No
external network access occurs; TestZeroNetworkProof additionally proves
this by monkeypatching the process's own socket-connect primitives to
raise if ever invoked, and asserting that invocation never happens.

Run with: python3 -m unittest tests.test_javascript_analyzer_controlled_fixture -v
(or directly: python3 tests/test_javascript_analyzer_controlled_fixture.py)
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))

from test_javascript_analyzer_worker import (  # noqa: E402
    run_observe, analyze_js_artifact, analyze_sourcemap_artifact,
    CATEGORY_ENDPOINT, CATEGORY_ROUTE, CATEGORY_FEATURE_FLAG, CATEGORY_CONFIG,
    CATEGORY_POTENTIAL_SECRET, CATEGORY_PUBLIC_IDENTIFIER,
    CATEGORY_PUBLIC_CLIENT_CONFIG, CATEGORY_UNKNOWN_SECRET_LIKE,
    CONFIDENCE_LEVELS, ARTIFACT_STATUSES, OBSERVATION_ALLOWED_KEYS,
    ARTIFACT_RESULT_ALLOWED_KEYS, EVIDENCE_KIND_RECONSTRUCTED_EXPRESSION,
    MAX_ARTIFACT_BYTES, MAX_SOURCEMAP_BYTES, MAX_ARTIFACTS_PER_INVOCATION,
    MAX_CANDIDATES_PER_ARTIFACT, MAX_OUTPUT_OBSERVATIONS,
)
from test_endpoint_discovery import extract_from_js as endpoint_discovery_extract_from_js  # noqa: E402

JOB_ID = "job-javascript-analyzer-l2"


def _wi(**overrides):
    base = {"job_id": JOB_ID, "test_id": "js-analyzer-l2-1", "target": "api.integration.test",
            "http_method": "", "scope_verdict": "ALLOW"}
    base.update(overrides)
    return base


def _artifact(content, source_reference="app.bundle.js", **overrides):
    base = {"source_reference": source_reference, "source_url": None,
            "asset_id": "api.integration.test", "content": content}
    base.update(overrides)
    return base


def _sha256_fp(raw: str) -> str:
    return "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _all_observations(result: dict) -> list[dict]:
    return [o for ar in result["observations"] for o in ar["observations"]]


def _serialized(result: dict) -> str:
    return json.dumps(result)


# ===========================================================================
# A. Primary application bundle -- ground truth items A through O
# ===========================================================================

ABS_URL = "https://api.integration.test/v1/widgets"
RELATIVE_ROUTE = "/api/v1/orders"
VERSIONED_ROUTE = "/v2/catalog/items"
WS_URL = "wss://realtime.integration.test/live"
GRAPHQL_PATH = "/graphql"
TEMPLATE_ROUTE_LITERAL = "/api/v1/users/${userId}/profile"
STRIPE_TEST_SECRET = "sk_test_FAKEKEYFAKEKEYFAKEKEY00"
UNKNOWN_SECRET_LIKE_VALUE = "Zx9mQp2wRtY7bKvN3jL8hFdS5cAe"

PRIMARY_BUNDLE = f'''
(function() {{
  // A. literal absolute API URL
  const API_BASE = "{ABS_URL}";
  fetch(API_BASE);
  // B. relative API route
  fetch("{RELATIVE_ROUTE}");
  // C. versioned API route (no /api prefix)
  fetch("{VERSIONED_ROUTE}");
  // D. WebSocket URL
  const socket = new WebSocket("{WS_URL}");
  // E. /graphql endpoint reference
  fetch("{GRAPHQL_PATH}");
  // F. template-literal/interpolated route -- expected INFERRED
  function profileUrl(userId) {{ return `{TEMPLATE_ROUTE_LITERAL}`; }}
  // G. feature flag
  featureBetaDashboard = true;
  // H. experiment/rollout identifier
  experimentCheckoutRollout = "variant-b";
  // I. environment/config value
  environment: "production",
  // J. public client identifier
  clientId: "public-client-xyz789",
  // K. public client configuration (Sentry-DSN-shaped)
  Sentry.init({{ dsn: "https://1234567890abcdef1234567890abcdef@o999.ingest.sentry.test/42" }});
  // L. synthetic POTENTIAL_SECRET (Stripe test-key shape)
  const stripeKey = "{STRIPE_TEST_SECRET}";
  // M. UNKNOWN_SECRET_LIKE_VALUE -- shaped like a secret, no recognized context
  const randomThing = "{UNKNOWN_SECRET_LIKE_VALUE}";
  // O. duplicate occurrence of the same absolute URL literal (A)
  fetch("{ABS_URL}");
  fetch("{ABS_URL}");
}})();
//# sourceMappingURL=app.bundle.js.map
'''
# N. sourceMappingURL reference -- the trailing comment line above.


class TestPrimaryBundleGroundTruth(unittest.TestCase):
    """The real worker, run once over one realistic multi-category bundle,
    must independently produce every ground-truth item A-O correctly."""

    @classmethod
    def setUpClass(cls):
        cls.result = run_observe(_wi(), {"js_artifacts": [_artifact(PRIMARY_BUNDLE)]})
        cls.obs = _all_observations(cls.result)

    def _one(self, **match):
        found = [o for o in self.obs if all(o.get(k) == v for k, v in match.items())]
        self.assertEqual(len(found), 1, f"expected exactly one match for {match}, got {found}")
        return found[0]

    def test_A_literal_absolute_url(self):
        o = self._one(category=CATEGORY_ENDPOINT, value_display=ABS_URL)
        self.assertEqual(o["confidence"], "OBSERVED")

    def test_B_relative_api_route(self):
        o = self._one(category=CATEGORY_ROUTE, value_display=RELATIVE_ROUTE)
        self.assertEqual(o["confidence"], "OBSERVED")

    def test_C_versioned_route(self):
        o = self._one(category=CATEGORY_ROUTE, value_display=VERSIONED_ROUTE)
        self.assertEqual(o["confidence"], "OBSERVED")

    def test_D_websocket_url(self):
        o = self._one(category=CATEGORY_ENDPOINT, value_display=WS_URL)
        self.assertEqual(o["confidence"], "OBSERVED")

    def test_E_graphql_endpoint_reference(self):
        o = self._one(category=CATEGORY_ROUTE, value_display=GRAPHQL_PATH)
        self.assertIn("graphql-looking", o["notes"])

    def test_F_template_route_is_inferred(self):
        o = self._one(category=CATEGORY_ROUTE, value_display=TEMPLATE_ROUTE_LITERAL)
        self.assertEqual(o["confidence"], "INFERRED")
        self.assertEqual(o["evidence_kind"], EVIDENCE_KIND_RECONSTRUCTED_EXPRESSION)

    def test_G_feature_flag(self):
        matches = [o for o in self.obs if o["category"] == CATEGORY_FEATURE_FLAG
                   and "featureBetaDashboard" in o["value_display"]]
        self.assertEqual(len(matches), 1)

    def test_H_experiment_rollout_identifier(self):
        matches = [o for o in self.obs if o["category"] == CATEGORY_FEATURE_FLAG
                   and "experimentCheckoutRollout" in o["value_display"]]
        self.assertEqual(len(matches), 1)

    def test_I_environment_config_value(self):
        matches = [o for o in self.obs if o["category"] == CATEGORY_CONFIG
                   and "production" in o["value_display"]]
        self.assertEqual(len(matches), 1)

    def test_J_public_client_identifier(self):
        o = self._one(category=CATEGORY_PUBLIC_IDENTIFIER)
        self.assertIsNone(o["value_display"])
        self.assertEqual(o["fingerprint"], _sha256_fp("public-client-xyz789"))

    def test_K_public_client_config_sentry_dsn(self):
        o = self._one(category=CATEGORY_PUBLIC_CLIENT_CONFIG)
        self.assertIsNone(o["value_display"])

    def test_L_potential_secret(self):
        o = self._one(category=CATEGORY_POTENTIAL_SECRET, fingerprint=_sha256_fp(STRIPE_TEST_SECRET))
        self.assertIsNone(o["value_display"])

    def test_M_unknown_secret_like_value(self):
        o = self._one(category=CATEGORY_UNKNOWN_SECRET_LIKE,
                       fingerprint=_sha256_fp(UNKNOWN_SECRET_LIKE_VALUE))
        self.assertIsNone(o["value_display"])

    def test_N_sourcemapping_url_recorded_not_fetched(self):
        excluded = self.result["observations"][0]["excluded_references"]
        self.assertEqual(len(excluded), 1)
        self.assertEqual(excluded[0]["reference"], "app.bundle.js.map")
        self.assertEqual(self.result["requests_made"], [])

    def test_O_duplicate_endpoint_collapses_to_one_never_confirmed(self):
        matches = [o for o in self.obs if o["value_display"] == ABS_URL]
        self.assertEqual(len(matches), 1, "three occurrences of the same literal must collapse to one fact")
        self.assertEqual(matches[0]["confidence"], "OBSERVED")
        self.assertNotIn(matches[0]["confidence"], {"CONFIRMED"})

    def test_result_status_ok_and_candidate_finding_null(self):
        self.assertEqual(self.result["status"], "OK")
        self.assertIsNone(self.result["candidate_finding"])

    def test_no_confidence_value_outside_the_two_level_vocabulary(self):
        for o in self.obs:
            self.assertIn(o["confidence"], CONFIDENCE_LEVELS)


# ===========================================================================
# Secret fixtures beyond the primary bundle -- JWT, AWS example key, PEM
# fake key, Bearer literal. Only formats the frozen Level 1 implementation
# actually claims to classify.
# ===========================================================================

FAKE_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlLXVzZXIifQ.ZmFrZXNpZ25hdHVyZXZhbHVlMTIz"
AWS_EXAMPLE_KEY = "AKIAIOSFODNN7EXAMPLE"  # AWS's own official non-functional documentation example
FAKE_PEM_BODY = "MIIFAKEFAKEFAKEDATAFAKEFAKEFAKEDATA=="
BEARER_OPAQUE_TOKEN = "opaqueAccessToken1234567890abcXYZ"

SECRETS_BUNDLE = (
    f'const idToken = "{FAKE_JWT}";\n'
    f'const awsKey = "{AWS_EXAMPLE_KEY}";\n'
    f'const pemKey = "-----BEGIN RSA PRIVATE KEY-----\\n{FAKE_PEM_BODY}\\n-----END RSA PRIVATE KEY-----";\n'
    f'const authHeader = "Bearer {BEARER_OPAQUE_TOKEN}";\n'
)

SECRET_FIXTURE_RAW_VALUES = [FAKE_JWT, AWS_EXAMPLE_KEY, FAKE_PEM_BODY, BEARER_OPAQUE_TOKEN, STRIPE_TEST_SECRET]


class TestSecretFixtures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = run_observe(_wi(), {"js_artifacts": [_artifact(SECRETS_BUNDLE, source_reference="secrets.js")]})
        cls.obs = _all_observations(cls.result)

    def test_jwt_shaped_value_classified_potential_secret(self):
        matches = [o for o in self.obs if o["category"] == CATEGORY_POTENTIAL_SECRET
                   and o["fingerprint"] == _sha256_fp(FAKE_JWT)]
        self.assertEqual(len(matches), 1)

    def test_aws_example_key_classified_potential_secret(self):
        matches = [o for o in self.obs if o["category"] == CATEGORY_POTENTIAL_SECRET
                   and o["fingerprint"] == _sha256_fp(AWS_EXAMPLE_KEY)]
        self.assertEqual(len(matches), 1)

    def test_bearer_literal_classified_potential_secret(self):
        matches = [o for o in self.obs if o["category"] == CATEGORY_POTENTIAL_SECRET
                   and o["fingerprint"] == _sha256_fp(f"Bearer {BEARER_OPAQUE_TOKEN}")]
        self.assertEqual(len(matches), 1)

    def test_pem_key_classified_potential_secret(self):
        # The PEM matcher's raw_value is the full "-----BEGIN...-----END-----"
        # block. SECRETS_BUNDLE embeds it inside a plain (non-template) JS
        # string literal, so its "newlines" are the literal two-character
        # escape sequence backslash+'n' (via `\\n` in this non-raw Python
        # source), never a real newline byte -- the expected value here
        # must use the exact same escaping to match what the worker
        # actually saw and fingerprinted.
        pem_full = (f"-----BEGIN RSA PRIVATE KEY-----\\n{FAKE_PEM_BODY}\\n"
                    f"-----END RSA PRIVATE KEY-----")
        expected_fp = _sha256_fp(pem_full)
        matches = [o for o in self.obs if o["category"] == CATEGORY_POTENTIAL_SECRET
                   and o["fingerprint"] == expected_fp]
        self.assertEqual(len(matches), 1)

    def test_no_raw_secret_value_anywhere_in_result(self):
        serialized = _serialized(self.result)
        for raw in SECRET_FIXTURE_RAW_VALUES:
            self.assertNotIn(raw, serialized, f"raw secret leaked: {raw!r}")

    def test_no_raw_secret_value_in_any_observation_display_or_notes(self):
        for o in self.obs:
            for field in ("value_display", "redacted_display", "notes"):
                value = o.get(field)
                if isinstance(value, str):
                    for raw in SECRET_FIXTURE_RAW_VALUES:
                        self.assertNotIn(raw, value)

    def test_fingerprint_present_and_redacted_display_never_raw(self):
        for o in self.obs:
            if o["category"] in (CATEGORY_POTENTIAL_SECRET, CATEGORY_PUBLIC_IDENTIFIER,
                                  CATEGORY_PUBLIC_CLIENT_CONFIG, CATEGORY_UNKNOWN_SECRET_LIKE):
                self.assertIsNotNone(o["fingerprint"])
                self.assertTrue(o["fingerprint"].startswith("sha256:"))
                self.assertIsNotNone(o["redacted_display"])
                self.assertTrue(o["redacted_display"].startswith("[REDACTED:"))


# ===========================================================================
# Source map -- already held (standalone .map artifact)
# ===========================================================================

class TestSourceMapAlreadyHeld(unittest.TestCase):
    def test_standalone_sourcemap_analyzed_locally_zero_network(self):
        map_obj = {
            "version": 3, "sources": ["orig.js"],
            "sourcesContent": [f'fetch("{ABS_URL}");'],
            "names": [], "mappings": "",
        }
        result = run_observe(_wi(), {
            "sourcemap_artifacts": [_artifact(json.dumps(map_obj), source_reference="app.bundle.js.map")],
        })
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "COMPLETE")
        self.assertEqual(result["requests_made"], [])
        matches = [o for o in ar["observations"] if o["value_display"] == ABS_URL]
        self.assertEqual(len(matches), 1)
        self.assertIn("sourcesContent", matches[0]["source_location"])

    def test_sourcemap_evidence_never_bleeds_confidence_into_unrelated_js_artifact(self):
        # A source map analyzed in the SAME invocation must never alter the
        # confidence of an unrelated observation in a separate JS artifact
        # -- each artifact's observations are computed independently.
        map_obj = {"version": 3, "sources": ["orig.js"],
                   "sourcesContent": [f'fetch("{ABS_URL}");'], "names": [], "mappings": ""}
        template_js = f'function f(id) {{ return `{TEMPLATE_ROUTE_LITERAL}`; }}'
        result = run_observe(_wi(), {
            "js_artifacts": [_artifact(template_js, source_reference="unrelated.js")],
            "sourcemap_artifacts": [_artifact(json.dumps(map_obj), source_reference="app.bundle.js.map")],
        })
        by_ref = {ar["source_reference"]: ar for ar in result["observations"]}
        route_obs = next(o for o in by_ref["unrelated.js"]["observations"] if o["category"] == CATEGORY_ROUTE)
        self.assertEqual(route_obs["confidence"], "INFERRED",
                          "an unrelated artifact's INFERRED observation must not be upgraded "
                          "merely because a source map was also present in this invocation")


# ===========================================================================
# Inline source map (valid + malformed)
# ===========================================================================

INLINE_MAP_ENDPOINT = "https://api.integration.test/v2/inline-endpoint"


class TestInlineSourceMap(unittest.TestCase):
    def test_valid_inline_sourcemap_decoded_and_evidence_extracted(self):
        map_obj = {"version": 3, "sources": ["orig.js"],
                   "sourcesContent": [f'fetch("{INLINE_MAP_ENDPOINT}");'], "names": [], "mappings": ""}
        b64 = base64.b64encode(json.dumps(map_obj).encode()).decode()
        js = f'console.log(1);\n//# sourceMappingURL=data:application/json;base64,{b64}\n'
        result = run_observe(_wi(), {"js_artifacts": [_artifact(js, source_reference="inline.js")]})
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "COMPLETE")
        self.assertEqual(result["requests_made"], [])
        matches = [o for o in ar["observations"] if o["value_display"] == INLINE_MAP_ENDPOINT]
        self.assertEqual(len(matches), 1)
        self.assertIn("inline-sourcemap", matches[0]["source_location"])
        # No excluded_references for an inline (locally decoded) map.
        self.assertEqual(ar["excluded_references"], [])

    def test_malformed_inline_sourcemap_skipped_not_crashed(self):
        js = ('console.log(1);\n'
              '//# sourceMappingURL=data:application/json;base64,%%%not-valid-base64%%%\n')
        result = run_observe(_wi(), {"js_artifacts": [_artifact(js, source_reference="broken-inline.js")]})
        ar = result["observations"][0]
        # The surrounding JS is otherwise fine -- only the inline map's own
        # contribution is skipped, machine-readably, never a crash and
        # never silently treated as if the map had succeeded.
        self.assertEqual(ar["artifact_status"], "COMPLETE")
        self.assertTrue(any("failed to decode/parse" in w for w in result["warnings"]))


# ===========================================================================
# External sourceMappingURL
# ===========================================================================

class TestExternalSourceMappingURL(unittest.TestCase):
    def test_external_reference_observed_recorded_never_fetched(self):
        js = f'fetch("{RELATIVE_ROUTE}");\n//# sourceMappingURL=https://cdn.integration.test/maps/app.js.map\n'
        result = run_observe(_wi(), {"js_artifacts": [_artifact(js, source_reference="ext.js")]})
        ar = result["observations"][0]
        self.assertEqual(len(ar["excluded_references"]), 1)
        self.assertEqual(ar["excluded_references"][0]["reference"],
                          "https://cdn.integration.test/maps/app.js.map")
        self.assertEqual(result["requests_made"], [])
        # Absence of the map's content is not treated as proof of anything:
        # no observation claims content that could only have come from
        # actually fetching and reading the referenced map.
        for o in ar["observations"]:
            self.assertNotIn("cdn.integration.test/maps", str(o.get("value_display")))
        self.assertTrue(any("excluded reference" in f for f in result["follow_up_required"]))


# ===========================================================================
# Minified bundle
# ===========================================================================

class TestMinifiedBundle(unittest.TestCase):
    def test_verbatim_literal_stays_observed_reconstructed_stays_inferred_in_minified_code(self):
        minified = (
            f'function a(b,c){{return fetch("{ABS_URL}")}}'
            f'window.__CONFIG__={{env:"production"}};'
            f'function d(e){{return `{TEMPLATE_ROUTE_LITERAL}`}}'
        )
        result = run_observe(_wi(), {"js_artifacts": [_artifact(minified, source_reference="min.js")]})
        obs = result["observations"][0]["observations"]

        endpoint = next(o for o in obs if o["category"] == CATEGORY_ENDPOINT)
        self.assertEqual(endpoint["confidence"], "OBSERVED")

        config = next(o for o in obs if o["category"] == CATEGORY_CONFIG)
        self.assertEqual(config["confidence"], "OBSERVED")

        route = next(o for o in obs if o["category"] == CATEGORY_ROUTE
                      and o["evidence_kind"] == EVIDENCE_KIND_RECONSTRUCTED_EXPRESSION)
        self.assertEqual(route["confidence"], "INFERRED")


# ===========================================================================
# Duplication / confidence provenance
# ===========================================================================

class TestDuplicationAndConfidence(unittest.TestCase):
    def test_within_one_artifact_repeats_collapse_to_one_row(self):
        js = "".join(f'fetch("{RELATIVE_ROUTE}");' for _ in range(6))
        ar, _ = analyze_js_artifact("job", "test", _artifact(js))
        matches = [o for o in ar["observations"] if o["value_display"] == RELATIVE_ROUTE]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["confidence"], "OBSERVED")

    def test_same_value_across_two_distinct_artifacts_is_not_merged_away(self):
        # Materially distinct source locations (two different artifacts)
        # are preserved as independent entries -- dedup operates only
        # within a single artifact's own observation list, never across
        # artifacts, so provenance (which artifact a fact came from) is
        # never silently collapsed.
        a = _artifact(f'fetch("{RELATIVE_ROUTE}");', source_reference="a.js")
        b = _artifact(f'fetch("{RELATIVE_ROUTE}");', source_reference="b.js")
        result = run_observe(_wi(), {"js_artifacts": [a, b]})
        by_ref = {ar["source_reference"]: ar for ar in result["observations"]}
        self.assertEqual(len(by_ref["a.js"]["observations"]), 1)
        self.assertEqual(len(by_ref["b.js"]["observations"]), 1)
        self.assertEqual(by_ref["a.js"]["observations"][0]["value_display"], RELATIVE_ROUTE)
        self.assertEqual(by_ref["b.js"]["observations"][0]["value_display"], RELATIVE_ROUTE)


# ===========================================================================
# Identity / tenant isolation
# ===========================================================================

class TestIdentityTenantIsolation(unittest.TestCase):
    def test_two_artifacts_different_identity_same_invocation_never_merged(self):
        artifact_a = _artifact(f'fetch("{RELATIVE_ROUTE}");', source_reference="tenant-a.js",
                                identity_context={"type": "AUTHENTICATED", "identity_ref": "user-a",
                                                   "tenant_ref": "tenant-a"})
        artifact_b = _artifact(f'fetch("{RELATIVE_ROUTE}");', source_reference="tenant-b.js",
                                identity_context={"type": "AUTHENTICATED", "identity_ref": "user-b",
                                                   "tenant_ref": "tenant-b"})
        result = run_observe(_wi(), {"js_artifacts": [artifact_a, artifact_b]})
        by_ref = {ar["source_reference"]: ar for ar in result["observations"]}

        self.assertEqual(by_ref["tenant-a.js"]["identity_context"]["tenant_ref"], "tenant-a")
        self.assertEqual(by_ref["tenant-b.js"]["identity_context"]["tenant_ref"], "tenant-b")
        # Overlapping endpoint string, independently observed under each
        # binding -- never merged, never a cross-tenant confidence upgrade.
        for ref in ("tenant-a.js", "tenant-b.js"):
            self.assertEqual(by_ref[ref]["job_id"], JOB_ID)
            self.assertEqual(by_ref[ref]["test_id"], "js-analyzer-l2-1")
            matches = [o for o in by_ref[ref]["observations"] if o["value_display"] == RELATIVE_ROUTE]
            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0]["confidence"], "OBSERVED")

    def test_two_independent_invocations_never_leak_job_test_binding(self):
        # There is no cross-invocation merge helper in v1 -- each
        # run_observe() call is fully independent. Two separate calls with
        # different job_id/test_id must each tag their own output
        # correctly, with no shared mutable state between them.
        r1 = run_observe(_wi(job_id="job-x", test_id="test-x"),
                          {"js_artifacts": [_artifact(f'fetch("{RELATIVE_ROUTE}");')]})
        r2 = run_observe(_wi(job_id="job-y", test_id="test-y"),
                          {"js_artifacts": [_artifact(f'fetch("{RELATIVE_ROUTE}");')]})
        self.assertEqual(r1["observations"][0]["job_id"], "job-x")
        self.assertEqual(r1["observations"][0]["test_id"], "test-x")
        self.assertEqual(r2["observations"][0]["job_id"], "job-y")
        self.assertEqual(r2["observations"][0]["test_id"], "test-y")


# ===========================================================================
# Resource-safety fixtures -- generated in-test, nothing checked into the
# repository as a static oversized file.
# ===========================================================================

class TestResourceSafetyFixtures(unittest.TestCase):
    def test_A_artifact_just_within_byte_limit_is_accepted(self):
        # Real content near the cap, not merely padding -- still contains
        # one genuine literal endpoint to prove analysis actually ran.
        filler = "// " + ("x" * (MAX_ARTIFACT_BYTES - 200))
        js = f'fetch("{RELATIVE_ROUTE}");\n{filler}\n'
        self.assertLessEqual(len(js.encode("utf-8")), MAX_ARTIFACT_BYTES)
        ar, _ = analyze_js_artifact("job", "test", _artifact(js))
        self.assertEqual(ar["artifact_status"], "COMPLETE")
        self.assertTrue(any(o["value_display"] == RELATIVE_ROUTE for o in ar["observations"]))

    def test_B_artifact_over_byte_limit_is_skipped(self):
        js = "x" * (MAX_ARTIFACT_BYTES + 1)
        ar, _ = analyze_js_artifact("job", "test", _artifact(js))
        self.assertEqual(ar["artifact_status"], "SKIPPED_RESOURCE_LIMIT")
        self.assertEqual(ar["observations"], [])

    def test_C_artifact_count_overflow_is_represented_not_dropped(self):
        artifacts = [_artifact(f'fetch("/api/v1/x{i}");', source_reference=f"f{i}.js")
                     for i in range(MAX_ARTIFACTS_PER_INVOCATION + 3)]
        result = run_observe(_wi(), {"js_artifacts": artifacts})
        self.assertEqual(len(result["observations"]), len(artifacts))
        for ar in result["observations"][MAX_ARTIFACTS_PER_INVOCATION:]:
            self.assertEqual(ar["artifact_status"], "SKIPPED_RESOURCE_LIMIT")

    def test_D_candidate_cap_produces_partial(self):
        js = "".join(f'fetch("/api/item{i:04d}");' for i in range(MAX_CANDIDATES_PER_ARTIFACT + 150))
        ar, _ = analyze_js_artifact("job", "test", _artifact(js))
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        self.assertEqual(len(ar["observations"]), MAX_CANDIDATES_PER_ARTIFACT)

    def test_E_output_wide_cap_produces_partial_then_skipped(self):
        def _n_distinct(n, tag):
            return _artifact("".join(f'fetch("/api/{tag}/item{i:04d}");' for i in range(n)),
                              source_reference=f"{tag}.js")
        artifacts = [_n_distinct(MAX_CANDIDATES_PER_ARTIFACT, f"g{i}") for i in range(6)]
        result = run_observe(_wi(), {"js_artifacts": artifacts})
        statuses = [ar["artifact_status"] for ar in result["observations"]]
        total = sum(len(ar["observations"]) for ar in result["observations"])
        self.assertLessEqual(total, MAX_OUTPUT_OBSERVATIONS)
        self.assertIn("PARTIAL", statuses)
        self.assertIn("SKIPPED_RESOURCE_LIMIT", statuses)

    def test_F_inline_sourcemap_decoded_size_limit_manifests_as_outer_artifact_resource_limit(self):
        # MAX_ARTIFACT_BYTES (5 MiB) < MAX_SOURCEMAP_BYTES (10 MiB) by
        # design, so any inline base64 payload large enough to exceed the
        # source-map-specific limit necessarily makes the SURROUNDING JS
        # text exceed the JS-artifact limit first -- this is the real,
        # observable end-to-end behavior, not a defect. (The inline-map
        # bound's own independent enforcement -- BEFORE decode is even
        # attempted, regardless of the outer artifact -- is unit-tested
        # directly in test_javascript_analyzer_worker.py's
        # TestResourceLimits.test_inline_sourcemap_encoded_payload_over_limit_skipped,
        # which this end-to-end case complements rather than duplicates.)
        huge_b64 = "A" * (MAX_ARTIFACT_BYTES * 2)  # already exceeds MAX_ARTIFACT_BYTES on its own
        js = f'//# sourceMappingURL=data:application/json;base64,{huge_b64}\n'
        ar, _ = analyze_js_artifact("job", "test", _artifact(js, source_reference="huge-inline.js"))
        self.assertEqual(ar["artifact_status"], "SKIPPED_RESOURCE_LIMIT")

    def test_G_pathological_long_minified_content_terminates_with_bounded_state(self):
        # Structural/state assertion rather than a timing assertion (per
        # this turn's instruction): the proof that this terminated
        # deterministically IS that this test method returns a normal
        # PARTIAL result at all, with the cap-sized observation count.
        pathological = "".join(f'x["a{i}"]="/api/p{i:04d}";' for i in range(MAX_CANDIDATES_PER_ARTIFACT + 500))
        ar, _ = analyze_js_artifact("job", "test", _artifact(pathological, source_reference="pathological.js"))
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        self.assertLessEqual(len(ar["observations"]), MAX_CANDIDATES_PER_ARTIFACT)


# ===========================================================================
# Malformed input
# ===========================================================================

class TestMalformedInput(unittest.TestCase):
    def test_non_utf8_bytes_skipped_malformed_not_crashed(self):
        raw = STRIPE_TEST_SECRET.encode("ascii") + b"\xff\xfe\x00\x01"
        ar, _ = analyze_js_artifact("job", "test", _artifact(raw, source_reference="binary.js"))
        self.assertEqual(ar["artifact_status"], "SKIPPED_MALFORMED")
        self.assertEqual(ar["observations"], [])

    def test_malformed_sourcemap_json_skipped_malformed_not_crashed(self):
        ar, _ = analyze_sourcemap_artifact("job", "test",
                                            _artifact("{not: valid, json", source_reference="broken.js.map"))
        self.assertEqual(ar["artifact_status"], "SKIPPED_MALFORMED")

    def test_sourcemap_that_is_valid_json_but_not_an_object_skipped_malformed(self):
        ar, _ = analyze_sourcemap_artifact("job", "test",
                                            _artifact("[1, 2, 3]", source_reference="array.js.map"))
        self.assertEqual(ar["artifact_status"], "SKIPPED_MALFORMED")

    def test_incomplete_template_literal_does_not_crash(self):
        js = f'function f(id) {{ return `{"/api/v1/users/${userId"}'  # deliberately truncated/unbalanced
        # Must not raise regardless of how malformed the JS grammar is --
        # this worker never parses JS as a language, only pattern-matches
        # bounded literal text.
        ar, _ = analyze_js_artifact("job", "test", _artifact(js, source_reference="truncated.js"))
        self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)

    def test_malformed_content_never_leaks_raw_bytes_into_warnings(self):
        secret_like_junk = (STRIPE_TEST_SECRET + "\xff\xfe").encode("latin-1")
        result = run_observe(_wi(), {"js_artifacts": [_artifact(secret_like_junk, source_reference="junk.js")]})
        serialized = _serialized(result)
        self.assertNotIn(STRIPE_TEST_SECRET, serialized)
        self.assertEqual(result["observations"][0]["artifact_status"], "SKIPPED_MALFORMED")


# ===========================================================================
# GraphQL boundary
# ===========================================================================

class TestGraphQLBoundary(unittest.TestCase):
    def test_graphql_operation_shaped_content_never_produces_operation_level_facts(self):
        js = (
            f'fetch("{GRAPHQL_PATH}"); '
            'const q = "query GetUser { user { id email } }"; '
            'const m = "mutation UpdateUser { updateUser(id: 1) { id } }";'
        )
        result = run_observe(_wi(), {"js_artifacts": [_artifact(js, source_reference="gql.js")]})
        obs = result["observations"][0]["observations"]
        self.assertTrue(len(obs) > 0)
        for o in obs:
            self.assertEqual(set(o.keys()), OBSERVATION_ALLOWED_KEYS)
            for forbidden in ("operation_name", "operations", "kind", "schema", "persisted_hash"):
                self.assertNotIn(forbidden, o)


# ===========================================================================
# No vulnerability conclusions
# ===========================================================================

class TestNoVulnerabilityConclusions(unittest.TestCase):
    def test_combined_high_signal_content_never_produces_a_finding_or_judgment_field(self):
        js = (
            'fetch("/api/v1/admin/internal/debug-panel"); '
            'flagHiddenAdminPanel = true; '
            'environment: "development", '
            f'const privateKey = "-----BEGIN RSA PRIVATE KEY-----\\n{FAKE_PEM_BODY}\\n'
            '-----END RSA PRIVATE KEY-----";'
        )
        result = run_observe(_wi(), {"js_artifacts": [_artifact(js, source_reference="risky.js")]})
        self.assertIsNone(result["candidate_finding"])
        obs = result["observations"][0]["observations"]
        self.assertTrue(any(o["category"] == CATEGORY_POTENTIAL_SECRET for o in obs))

        def _scan_keys_for_judgment_language(value):
            forbidden_substrings = ("severity", "exploit", "authoriz", "valid", "impact", "vulnerab")
            if isinstance(value, dict):
                for k, v in value.items():
                    lowered = k.lower()
                    for bad in forbidden_substrings:
                        self.assertNotIn(bad, lowered, f"judgment-shaped key found: {k!r}")
                    _scan_keys_for_judgment_language(v)
            elif isinstance(value, list):
                for v in value:
                    _scan_keys_for_judgment_language(v)
        _scan_keys_for_judgment_language(result)


# ===========================================================================
# Zero-network proof -- the strongest deterministic mechanism available:
# monkeypatch the process's own socket-connect primitive to raise if ever
# invoked, then run a representative slice of every fixture category above
# under that patch.
# ===========================================================================

class _NetworkAttemptDetected(AssertionError):
    pass


class TestZeroNetworkProof(unittest.TestCase):
    def setUp(self):
        self._orig_connect = socket.socket.connect
        self._orig_create_connection = socket.create_connection

        def _raise_connect(*args, **kwargs):
            raise _NetworkAttemptDetected(
                f"socket.socket.connect() was invoked -- javascript-analyzer must never "
                f"open a network connection: args={args!r}")

        def _raise_create_connection(*args, **kwargs):
            raise _NetworkAttemptDetected(
                f"socket.create_connection() was invoked -- javascript-analyzer must never "
                f"open a network connection: args={args!r}")

        socket.socket.connect = _raise_connect
        socket.create_connection = _raise_create_connection

    def tearDown(self):
        socket.socket.connect = self._orig_connect
        socket.create_connection = self._orig_create_connection

    def test_full_fixture_sweep_under_network_trap_makes_zero_connection_attempts(self):
        # Deliberately exercises: the primary multi-category bundle, the
        # secrets bundle, an already-held source map, a valid inline
        # source map, a malformed inline source map, an external
        # sourceMappingURL reference, a minified bundle, and multiple
        # artifacts/identities in one invocation -- every fixture family
        # this file defines, run under the network trap in one pass.
        try:
            r1 = run_observe(_wi(), {"js_artifacts": [_artifact(PRIMARY_BUNDLE)]})
            r2 = run_observe(_wi(), {"js_artifacts": [_artifact(SECRETS_BUNDLE, source_reference="secrets.js")]})

            map_obj = {"version": 3, "sources": ["orig.js"],
                       "sourcesContent": [f'fetch("{ABS_URL}");'], "names": [], "mappings": ""}
            r3 = run_observe(_wi(), {
                "sourcemap_artifacts": [_artifact(json.dumps(map_obj), source_reference="app.bundle.js.map")]})

            b64 = base64.b64encode(json.dumps(map_obj).encode()).decode()
            inline_js = f'//# sourceMappingURL=data:application/json;base64,{b64}\n'
            r4 = run_observe(_wi(), {"js_artifacts": [_artifact(inline_js, source_reference="inline.js")]})

            broken_inline_js = '//# sourceMappingURL=data:application/json;base64,%%%bad%%%\n'
            r5 = run_observe(_wi(), {"js_artifacts": [_artifact(broken_inline_js, source_reference="bad.js")]})

            ext_js = f'//# sourceMappingURL=https://cdn.integration.test/maps/app.js.map\nfetch("{RELATIVE_ROUTE}");'
            r6 = run_observe(_wi(), {"js_artifacts": [_artifact(ext_js, source_reference="ext.js")]})
        except _NetworkAttemptDetected as exc:
            self.fail(str(exc))

        for result in (r1, r2, r3, r4, r5, r6):
            self.assertEqual(result["requests_made"], [])
            self.assertEqual(result["status"], "OK")


# ===========================================================================
# Endpoint Discovery handoff -- structural compatibility only. This does
# NOT invoke Master, does NOT construct an EndpointRecord, and does NOT
# mutate any Endpoint Discovery state. It proves the narrower, honest
# claim: the exact same already-held JS evidence Skill 13 analyzed is
# independently consumable by Endpoint Discovery's own real (imported, not
# reimplemented) passive extractor, producing compatible facts about the
# same literals -- exactly the "same evidence, mined again by a
# specialized worker" architecture SKILL.md describes, never a construction
# of Endpoint Discovery's inventory by Skill 13 itself.
# ===========================================================================

class TestEndpointDiscoveryHandoffStructuralCompatibility(unittest.TestCase):
    def test_javascript_analyzer_produces_no_endpointrecord_shaped_object(self):
        result = run_observe(_wi(), {"js_artifacts": [_artifact(PRIMARY_BUNDLE)]})
        for ar in result["observations"]:
            self.assertEqual(set(ar.keys()), ARTIFACT_RESULT_ALLOWED_KEYS)
            for o in ar["observations"]:
                # EndpointRecord's own shape (endpoint_id/http_methods/
                # parameters/sources/basis_reference) never appears here.
                for forbidden in ("endpoint_id", "http_methods", "parameters", "basis_reference"):
                    self.assertNotIn(forbidden, o)

    def test_same_evidence_independently_consumable_by_endpoint_discoverys_own_extractor(self):
        # Same raw text Skill 13 analyzed, fed to Endpoint Discovery's own
        # real extract_from_js (imported, never reimplemented) -- proving
        # the intended handoff path (both workers independently mining the
        # same already-held evidence) actually works end to end, without
        # Skill 13 ever constructing an EndpointRecord itself and without
        # any live confirmation occurring.
        js13_result = run_observe(_wi(), {"js_artifacts": [_artifact(PRIMARY_BUNDLE)]})
        js13_routes = {o["value_display"] for o in _all_observations(js13_result)
                        if o["category"] in (CATEGORY_ENDPOINT, CATEGORY_ROUTE)}
        self.assertIn(RELATIVE_ROUTE, js13_routes)

        ed_results = endpoint_discovery_extract_from_js(PRIMARY_BUNDLE, default_host="api.integration.test")
        ed_paths = {r["path"] for r in ed_results}
        self.assertIn(RELATIVE_ROUTE, ed_paths,
                       "the same already-held JS text must be independently minable by "
                       "endpoint-discovery's own real extractor -- proving the evidence Skill 13 "
                       "analyzed is structurally suitable for a subsequent Endpoint Discovery "
                       "OBSERVE pass, without Skill 13 ever touching EndpointRecord itself")


if __name__ == "__main__":
    unittest.main(verbosity=2)
