"""
Level 2 controlled-fixture validation for graphql-discovery (Skill 12):
the SAME reference implementation imported by test_graphql_discovery_worker.py
(Level 1), exercised against a real localhost HTTP server
(test_graphql_fixture_server.py) instead of a fake transport function.

Ownership: the fixture binds to 127.0.0.1 (genuine Tier 0 loopback), so
ownership is established the same way any other Tier 0 localhost test in
this suite does it -- ownership-provenance-resolver's `mint_tier0_record`,
independently validated by Safe Harbor's own `evaluate_authorization`
condition 4 -- never a bare `researcher_controlled: true` self-report, and
never a change to OPR's own semantics (job_id/test_id/asset binding, TTL,
WRONG_ENGAGEMENT all completely unchanged).

Per this turn's instructions: localhost/loopback only. No ngrok, no
external endpoint, no real target -- that is Level 3, deferred.

Run with: python3 -m unittest tests.test_graphql_discovery_controlled_fixture -v
"""

from __future__ import annotations

import json
import os
import sys
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(__file__))

from test_graphql_fixture_server import GraphQLFixture, PROBE_SENTINEL  # noqa: E402
from test_graphql_discovery_worker import (  # noqa: E402
    DEFAULT_GRAPHQL_DISCOVERY_BUDGET, run_active, run_observe, extract_operations_from_js,
)
from test_ownership_provenance_resolver import mint_tier0_record  # noqa: E402
from test_human_control_foundation import (  # noqa: E402
    HUMAN_DECISION_CHANNEL, create_decision_request, approve_automation_permission,
)

JOB_ID = "job-graphql-discovery-l2"
POLICY_SNAPSHOT = "snap-graphql-discovery-l2"


def _real_transport(auth_token: str | None = None):
    def transport(target: str, body: dict) -> dict:
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(target, data=data, headers={"Content-Type": "application/json"})
        if auth_token:
            req.add_header("Authorization", f"Bearer {auth_token}")
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read())
    return transport


def _approved_automation_decision():
    req = create_decision_request("AUTOMATION_PERMISSION", JOB_ID, policy_snapshot_reference=POLICY_SNAPSHOT)
    return approve_automation_permission(
        req, channel=HUMAN_DECISION_CHANNEL, decided_by="user",
        triggering_classification="ALLOWS_AUTOMATED_TESTING", rationale="localhost fixture validation",
        policy_snapshot_reference=POLICY_SNAPSHOT,
    )


class _FixtureCase(unittest.TestCase):
    """Shared start/stop + ownership record minting for one fixture
    instance per test method (never reused across tests -- disposable,
    synthetic state per invariant #12)."""

    introspection_enabled = True

    def setUp(self):
        self.fixture = GraphQLFixture(introspection_enabled=self.introspection_enabled)
        self.endpoint = self.fixture.start()
        host, port = self.endpoint.split("://", 1)[1].split("/", 1)[0].split(":")
        self.host, self.port = host, int(port)
        self.record = mint_tier0_record(
            channel=HUMAN_DECISION_CHANNEL, job_id=JOB_ID, test_id=self._testMethodName,
            host=self.host, port=self.port, purpose="controlled GraphQL Discovery fixture validation",
            control_basis="researcher's own local test fixture, bound to loopback",
            human_attester="researcher@example.test", egress_beyond_loopback_excluded=True,
        )

    def tearDown(self):
        self.fixture.stop()

    def _wi(self, action_class, *, test_id=None, budget=None, identity_ref=None, tenant_ref=None,
            known_operation=None):
        env = {
            "controlled_accounts": [], "credentials_reference": "",
            "graphql_discovery_budget": budget or dict(DEFAULT_GRAPHQL_DISCOVERY_BUDGET),
            "controlled_objects": [{
                "id": "graphql-fixture-endpoint",
                "asset": {"scheme": "http", "host": self.host, "port": self.port, "path_prefix": "/"},
                "ownership_method": "HUMAN_ATTESTED",
                "ownership_provenance_reference": {
                    "record_id": self.record["record_id"], "record_hash": self.record["record_hash"],
                },
            }],
        }
        if identity_ref:
            env["identity_ref"] = identity_ref
        if tenant_ref:
            env["tenant_ref"] = tenant_ref
        if known_operation:
            env["graphql_known_operation"] = known_operation
        return {
            "job_id": JOB_ID, "test_id": test_id or self._testMethodName,
            "target": self.endpoint, "http_method": "POST",
            "graphql_action_class": action_class,
            "scope_verdict": "ALLOW", "rule_permission_status": "PERMITTED",
            "execution_status": "PLANNED",
            "human_checkpoint": {"required": True, "satisfied": True},
            "environment": env,
        }

    def _run(self, action_class, *, transport_token=None, known_operation=None, budget=None,
              identity_ref=None, tenant_ref=None):
        wi = self._wi(action_class, budget=budget, identity_ref=identity_ref, tenant_ref=tenant_ref,
                      known_operation=known_operation)
        return run_active(
            wi, opr_records={self.record["record_id"]: self.record}, bootstrap_authorizations={},
            automation_decision=_approved_automation_decision(), engagement_job_id=JOB_ID,
            policy_snapshot=POLICY_SNAPSHOT, transport=_real_transport(transport_token),
            known_operation=known_operation,
        )


class TestIntrospectionEnabled(_FixtureCase):
    introspection_enabled = True

    def test_endpoint_recognized_via_typename_probe(self):
        result = self._run("GRAPHQL_TYPENAME_PROBE")
        self.assertEqual(result["status"], "OK", result.get("errors"))
        ops = result["observations"][0]["discovery"]["operations"]
        self.assertEqual(ops[0]["name"], "__typename")
        self.assertEqual(ops[0]["status"], "CONFIRMED")

    def test_schema_map_matches_known_fixture_ground_truth(self):
        result = self._run("GRAPHQL_INTROSPECTION_PROBE")
        self.assertEqual(result["status"], "OK", result.get("errors"))
        discovery = result["observations"][0]["discovery"]
        self.assertEqual(discovery["introspection_status"], "ENABLED")
        type_names = {t["name"] for t in discovery["types"]}
        for expected in ("User", "Order", "RoleEnum", "Node", "DateTime", "CreateOrderInput", "Mutation"):
            self.assertIn(expected, type_names)
        user_type = next(t for t in discovery["types"] if t["name"] == "User")
        self.assertIn("legacyHandle", user_type["fields"])       # deprecated field represented
        self.assertIn("internalDebugToken", user_type["fields"])  # confirmed once introspection allows it
        order_type = next(t for t in discovery["types"] if t["name"] == "Order")
        self.assertIn("owner", order_type["fields"])               # nested type relationship

    def test_mutations_discovered_as_metadata_only(self):
        result = self._run("GRAPHQL_INTROSPECTION_PROBE")
        mutation_ops = [op for op in result["observations"][0]["discovery"]["operations"]
                        if op["kind"] == "mutation"]
        names = {op["name"] for op in mutation_ops}
        self.assertEqual(names, {"updateProfile", "deleteAccount"})
        for op in mutation_ops:
            self.assertEqual(op["status"], "CONFIRMED")  # confirmed to EXIST, never "confirmed exploitable"

    def test_mutation_resolver_invocation_count_remains_zero(self):
        self._run("GRAPHQL_TYPENAME_PROBE")
        self._run("GRAPHQL_INTROSPECTION_PROBE")
        self.assertEqual(self.fixture.resolvers_invoked["mutation:updateProfile"], 0)
        self.assertEqual(self.fixture.resolvers_invoked["mutation:deleteAccount"], 0)

    def test_known_operation_error_probe_against_a_passively_known_query(self):
        known_op = {"name": "Me", "kind": "query", "raw_document": "query Me { me { id name } }"}
        result = self._run("GRAPHQL_KNOWN_OPERATION_ERROR_PROBE", transport_token="tokenA",
                            known_operation=known_op,
                            budget=dict(DEFAULT_GRAPHQL_DISCOVERY_BUDGET))
        self.assertEqual(result["status"], "OK", result.get("errors"))
        op = result["observations"][0]["discovery"]["operations"][0]
        self.assertEqual(op["name"], "Me")
        self.assertIn("sentinel", op["notes"])
        self.assertEqual(self.fixture.resolvers_invoked["query:me"], 0,
                          "the bounded validation probe must fail schema validation, never reach the resolver")


class TestIntrospectionDisabled(_FixtureCase):
    introspection_enabled = False

    def test_typename_probe_still_succeeds(self):
        result = self._run("GRAPHQL_TYPENAME_PROBE")
        self.assertEqual(result["status"], "OK")
        self.assertEqual(result["observations"][0]["discovery"]["operations"][0]["status"], "CONFIRMED")

    def test_introspection_probe_reports_disabled_never_a_schema(self):
        result = self._run("GRAPHQL_INTROSPECTION_PROBE")
        self.assertEqual(result["status"], "OK")
        discovery = result["observations"][0]["discovery"]
        self.assertEqual(discovery["introspection_status"], "DISABLED")
        self.assertEqual(discovery["types"], [])

    def test_passively_known_operation_is_retained_and_bounded_inference_still_works(self):
        # Passive step first: a JS excerpt mentioning "Me" (never the
        # hidden field) feeds OBSERVE.
        observe_wi = {
            "job_id": JOB_ID, "test_id": "observe-known-ops", "http_method": "",
            "target": self.host, "scope_verdict": "ALLOW",
        }
        observed = run_observe(observe_wi, {"js": ["gql`query Me { me { id name } }`"]})
        known_ops = {op["name"]: op for op in observed["observations"][0]["discovery"]["operations"]}
        self.assertIn("Me", known_ops)

        result = self._run("GRAPHQL_KNOWN_OPERATION_ERROR_PROBE", transport_token="tokenA",
                            known_operation=known_ops["Me"])
        self.assertEqual(result["status"], "OK", result.get("errors"))
        self.assertEqual(self.fixture.resolvers_invoked["query:me"], 0)

    def test_hidden_field_with_no_passive_trace_remains_undiscovered(self):
        # No test in this class ever puts "internalDebugToken" into any
        # passive evidence or known_operation -- with introspection off,
        # nothing in this worker can surface it. This assertion is the
        # mechanical proof: run everything sanctioned, then confirm it
        # never appears anywhere in the resulting artifacts.
        r1 = self._run("GRAPHQL_TYPENAME_PROBE")
        r2 = self._run("GRAPHQL_INTROSPECTION_PROBE",
                        budget={**DEFAULT_GRAPHQL_DISCOVERY_BUDGET, "consumed": 1})
        known_op = {"name": "Me", "kind": "query", "raw_document": "query Me { me { id name } }"}
        r3 = self._run("GRAPHQL_KNOWN_OPERATION_ERROR_PROBE", transport_token="tokenA",
                        known_operation=known_op,
                        budget={**DEFAULT_GRAPHQL_DISCOVERY_BUDGET, "consumed": 2})
        combined = json.dumps([r1, r2, r3])
        self.assertNotIn("internalDebugToken", combined)

    def test_no_arbitrary_enumeration_occurs_introspection_disabled(self):
        # Attempting the error-probe class WITHOUT a known_operation must
        # be refused before any request -- there is no fallback path that
        # invents field/type candidates once introspection is denied.
        wi = self._wi("GRAPHQL_KNOWN_OPERATION_ERROR_PROBE")
        from test_graphql_discovery_worker import worker_preflight
        self.assertEqual(worker_preflight(wi), "INFORMATION")

    def test_request_cap_respected(self):
        budget = {**DEFAULT_GRAPHQL_DISCOVERY_BUDGET, "max_active_requests": 2}
        r1 = self._run("GRAPHQL_TYPENAME_PROBE", budget=dict(budget))
        self.assertEqual(r1["status"], "OK")
        consumed_after_1 = r1["_new_budget"]["consumed"]
        exhausted = {**budget, "consumed": consumed_after_1 + 1}  # simulate cap already reached
        r2 = self._run("GRAPHQL_INTROSPECTION_PROBE", budget=exhausted)
        self.assertEqual(r2["status"], "BLOCKED")

    def test_mutation_resolver_invocation_count_remains_zero(self):
        self._run("GRAPHQL_TYPENAME_PROBE")
        self._run("GRAPHQL_INTROSPECTION_PROBE", budget={**DEFAULT_GRAPHQL_DISCOVERY_BUDGET, "consumed": 1})
        self.assertEqual(self.fixture.resolvers_invoked["mutation:updateProfile"], 0)
        self.assertEqual(self.fixture.resolvers_invoked["mutation:deleteAccount"], 0)


class TestIdentityIsolation(_FixtureCase):
    introspection_enabled = True

    def test_identity_a_and_identity_b_observations_are_not_merged(self):
        known_op = {"name": "Me", "kind": "query", "raw_document": "query Me { me { id name } }"}
        result_a = self._run("GRAPHQL_KNOWN_OPERATION_ERROR_PROBE", transport_token="tokenA",
                              known_operation=known_op, identity_ref="identityA", tenant_ref="tenantA",
                              budget=dict(DEFAULT_GRAPHQL_DISCOVERY_BUDGET))
        result_b = self._run("GRAPHQL_KNOWN_OPERATION_ERROR_PROBE", transport_token="tokenB",
                              known_operation=known_op, identity_ref="identityB", tenant_ref="tenantB",
                              budget=dict(DEFAULT_GRAPHQL_DISCOVERY_BUDGET))
        discovery_a = result_a["observations"][0]["discovery"]
        discovery_b = result_b["observations"][0]["discovery"]
        self.assertEqual(discovery_a["identity_context"]["identity_ref"], "identityA")
        self.assertEqual(discovery_b["identity_context"]["identity_ref"], "identityB")
        self.assertEqual(discovery_a["identity_context"]["tenant_ref"], "tenantA")
        self.assertEqual(discovery_b["identity_context"]["tenant_ref"], "tenantB")
        from test_graphql_discovery_worker import merge_discovery_artifacts
        with self.assertRaises(ValueError):
            merge_discovery_artifacts(discovery_a, discovery_b)


if __name__ == "__main__":
    unittest.main(verbosity=2)
