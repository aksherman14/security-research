"""
Mocked unit/adversarial tests for the graphql-discovery worker (Skill 12),
built against .claude/skills/graphql-discovery/SKILL.md and
references/contracts.md (additive-only: the `graphql_action_class`,
`environment.graphql_known_operation`, and `environment.graphql_discovery_budget`
fields documented there).

Like every other worker test file in this suite, this is a pure, executable
encoding of the worker's documented decision logic -- not an LLM invocation.
Level 1 (this file): zero network, deterministic. Level 2
(test_graphql_discovery_controlled_fixture.py): the same functions imported
here, exercised against a real localhost fixture server.

GraphQL Discovery is a discovery/inventory worker, not a Phase 8
vulnerability-testing worker -- same category as endpoint-discovery
(contracts.md's "This table exists to disambiguate among *multiple
candidate Phase 8 vulnerability-testing workers*... a discovery/inventory
worker like `endpoint-discovery`... is invoked by Master Orchestrator
directly by name... and never needs a row [in the vulnerability_class
table]"). It never produces a `candidate_finding`, exactly like
endpoint-discovery never does.

Two operating modes, mirroring endpoint-discovery's OBSERVE/REQUEST split:

- OBSERVE (`http_method == ""`): zero network, mines already-held evidence
  (JS/HTML/traffic, Technology Profiler output, Endpoint Discovery output,
  persisted-query manifests) for GraphQL-specific capability signal.
- ACTIVE (`http_method == "POST"`, `graphql_action_class` set): exactly one
  of three sanctioned, bounded classes --
  GRAPHQL_TYPENAME_PROBE / GRAPHQL_INTROSPECTION_PROBE /
  GRAPHQL_KNOWN_OPERATION_ERROR_PROBE -- each independently checkpoint-gated
  per safety-invariants.md invariant #7's clarification (no worker-specific
  carve-out exists for any of the three).

Run with: python3 -m unittest tests.test_graphql_discovery_worker -v
(or directly: python3 tests/test_graphql_discovery_worker.py)
"""

from __future__ import annotations

import copy
import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))

from test_worker_eligibility import preflight_block_reason  # noqa: E402
from test_human_control_foundation import (  # noqa: E402
    HUMAN_DECISION_CHANNEL, create_decision_request, approve_automation_permission,
    live_dispatch_allowed,
)
from test_safe_harbor_authorization_verifier import (  # noqa: E402
    evaluate_authorization,
)

CANONICAL_WORKER_RESULT_KEYS = {
    "test_id", "status", "block_reason", "requests_made", "observations",
    "evidence", "candidate_finding", "errors", "warnings", "follow_up_required",
}

# ---------------------------------------------------------------------------
# Evidence confidence model (contracts.md-equivalent, worker-local, matching
# endpoint-discovery's existing INFERRED|OBSERVED|CONFIRMED vocabulary with
# one addition -- UNKNOWN -- for "could not be established at all", which
# endpoint-discovery has no analogous need for since it never has to
# represent "this capability might not exist").
# ---------------------------------------------------------------------------

CONFIDENCE_LEVELS = {"CONFIRMED", "OBSERVED", "INFERRED", "UNKNOWN"}

# Ranks used ONLY to detect/forbid a silent downgrade-free "upgrade" of
# confidence without new, qualifying evidence -- never to imply severity or
# exploitability (that mapping does not exist and must never be added here).
_CONFIDENCE_RANK = {"UNKNOWN": 0, "INFERRED": 1, "OBSERVED": 2, "CONFIRMED": 3}

# The ONLY evidence kinds strong enough to justify resolving CONFIRMED.
# Passive presence, however corroborated, is never one of these -- matching
# endpoint-discovery's own rule ("never treat documentation alone as
# CONFIRMED... CONFIRMED for that specific method... since it's now backed
# by a genuine authorized live observation").
_CONFIRMING_EVIDENCE_KINDS = {"INTROSPECTION_RESPONSE", "SUCCESSFUL_LIVE_RESPONSE"}

OPERATION_KINDS = {"query", "mutation", "subscription"}

ACTIVE_ACTION_CLASSES = {
    "GRAPHQL_TYPENAME_PROBE",
    "GRAPHQL_INTROSPECTION_PROBE",
    "GRAPHQL_KNOWN_OPERATION_ERROR_PROBE",
}

TYPENAME_PROBE_QUERY = "{ __typename }"

# Standard, static, single-request introspection query -- one well-known
# constant, never assembled from a variable field/type list (there is
# nothing here for a caller to widen).
INTROSPECTION_PROBE_QUERY = (
    "query IntrospectionProbe { __schema { queryType { name } mutationType { name } "
    "types { name kind fields { name } } } }"
)


def merge_confidence(existing: str | None, new: str, *, evidence_kind: str | None = None) -> str:
    """The ONE place confidence is ever combined for the same fact. An
    upgrade to CONFIRMED requires `evidence_kind` to be one of
    `_CONFIRMING_EVIDENCE_KINDS`; anything else caps at OBSERVED. A fact
    already CONFIRMED is never downgraded by a later, weaker observation
    (corroboration only strengthens, weaker evidence never erases stronger
    prior evidence) -- but also never re-derived as CONFIRMED again from
    that weaker evidence, so this function is idempotent under replay."""
    if existing not in CONFIDENCE_LEVELS and existing is not None:
        raise ValueError(f"unrecognized existing confidence: {existing!r}")
    if new not in CONFIDENCE_LEVELS:
        raise ValueError(f"unrecognized confidence: {new!r}")

    effective_new = new
    if new == "CONFIRMED" and evidence_kind not in _CONFIRMING_EVIDENCE_KINDS:
        # Structural guard: a caller cannot claim CONFIRMED merely by
        # passing the string -- it must be backed by a qualifying
        # evidence_kind, checked here, not trusted from the caller.
        effective_new = "OBSERVED"

    if existing is None:
        return effective_new
    return existing if _CONFIDENCE_RANK[existing] >= _CONFIDENCE_RANK[effective_new] else effective_new


# ---------------------------------------------------------------------------
# Passive extraction -- zero network, consumes already-held evidence only.
# Deliberately narrow (lightweight, deterministic), same posture as
# endpoint-discovery's own JS/HTML extraction.
# ---------------------------------------------------------------------------

_OPERATION_RE = re.compile(
    r"\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*\{",
)


def extract_operations_from_js(js_text: str, *, source: str = "JS_EMBEDDED") -> list[dict]:
    """Lightweight static extraction of named GraphQL operations embedded in
    already-held JavaScript/static content -- never executes, never
    fetches. `kind` comes structurally from the matched keyword itself
    (`query`/`mutation`/`subscription`), never inferred from the operation's
    own chosen name -- an operation literally named `renameToLookSafeQuery`
    but declared with the `mutation` keyword is recorded with
    `kind: "mutation"`, and vice versa (see TestMutationKindIsStructural)."""
    if not isinstance(js_text, str):
        return []
    found = []
    for match in _OPERATION_RE.finditer(js_text):
        kind, name = match.group(1), match.group(2)
        found.append({
            "name": name, "kind": kind, "source": source,
            "confidence": merge_confidence(None, "OBSERVED"),
            "raw_document": match.group(0).rstrip("{").strip(),
        })
    return found


def extract_persisted_queries(manifest: dict, *, source: str = "PERSISTED_QUERY_MANIFEST") -> list[dict]:
    """A persisted-query/APQ manifest already on file: {operationName: hash}
    or {hash: operationName} shaped. Recorded as OBSERVED indicators only --
    never dereferenced, never used to fetch the underlying document."""
    if not isinstance(manifest, dict):
        return []
    return [
        {"operation_name": k, "persisted_hash": v, "source": source,
         "confidence": merge_confidence(None, "OBSERVED")}
        for k, v in manifest.items()
    ]


def extract_candidate_endpoints_from_technology_profiler(tp_output: dict) -> list[str]:
    """Consumes Technology Profiler's already-produced output (Phase 5) --
    never re-derives it. Only endpoints TP itself already flagged as
    GraphQL-style API surface are candidates; this worker enriches, it does
    not perform its own broad endpoint scanning (that stays Endpoint
    Discovery's job)."""
    if not isinstance(tp_output, dict):
        return []
    return list(tp_output.get("graphql_endpoints", []))


def extract_candidate_endpoints_from_endpoint_discovery(ed_output: dict) -> list[str]:
    """Consumes endpoint-discovery's already-produced output -- its own
    SKILL.md explicitly notes it may passively flag a `/graphql`-looking
    path without confirming it; that hand-off is what this function reads,
    never re-scanning evidence endpoint-discovery already processed."""
    if not isinstance(ed_output, dict):
        return []
    return list(ed_output.get("graphql_looking_endpoints", []))


# ---------------------------------------------------------------------------
# Preflight -- OBSERVE (scope-only, mirrors endpoint-discovery/Technology
# Profiler) vs ACTIVE (identical Phase-8-style formula, plus the
# `graphql_action_class` + budget + known-operation-kind checks this worker
# additionally requires).
# ---------------------------------------------------------------------------

def _valid_budget(budget) -> bool:
    if not isinstance(budget, dict):
        return False
    for key in ("max_active_requests", "max_known_operation_probes", "consumed",
                "consumed_known_operation_probes"):
        if key not in budget or not isinstance(budget[key], int) or isinstance(budget[key], bool):
            return False
        if budget[key] < 0:
            return False
    if budget["max_known_operation_probes"] > budget["max_active_requests"]:
        return False
    return True


def worker_preflight(worker_input: dict):
    """Returns None if eligible, else a block_reason string. `http_method`
    selects the mode exactly like endpoint-discovery's own convention:
    `""` -> OBSERVE, `"POST"` -> ACTIVE (the only transport method this
    worker's own sanctioned classes ever use in this slice)."""
    http_method = worker_input.get("http_method")
    if not isinstance(http_method, str) or http_method not in ("", "POST"):
        return "INPUT"

    if http_method == "":
        for key in ("scope_verdict",):
            if key not in worker_input:
                return "INPUT"
        if worker_input["scope_verdict"] not in ("ALLOW", "DENY", "UNCERTAIN"):
            return "INPUT"
        if worker_input["scope_verdict"] != "ALLOW":
            return "SCOPE"
        return None

    # ACTIVE: identical Phase-8-style formula first (never relaxed) --
    # invariant #7's clarification means EVERY active class here requires
    # the checkpoint; there is no lighter path.
    generic = preflight_block_reason(worker_input)
    if generic is not None:
        return generic

    action_class = worker_input.get("graphql_action_class")
    if action_class not in ACTIVE_ACTION_CLASSES:
        return "INPUT"

    if not worker_input.get("target"):
        return "INFORMATION"

    budget = (worker_input.get("environment") or {}).get("graphql_discovery_budget")
    if not _valid_budget(budget):
        return "SETUP"  # missing/malformed budget fails closed -- never treated as unlimited
    if budget["consumed"] >= budget["max_active_requests"]:
        return "SETUP"
    if action_class == "GRAPHQL_KNOWN_OPERATION_ERROR_PROBE":
        if budget["consumed_known_operation_probes"] >= budget["max_known_operation_probes"]:
            return "SETUP"
        known_operation = (worker_input.get("environment") or {}).get("graphql_known_operation")
        if not isinstance(known_operation, dict):
            return "INFORMATION"
        if known_operation.get("kind") not in OPERATION_KINDS:
            return "INPUT"
        if known_operation.get("kind") != "query":
            # Structural rejection -- checked against the `kind` field
            # itself, never the operation's own chosen `name`. A mutation
            # or subscription recorded under this class, regardless of how
            # innocuous its name looks, is refused here.
            return "RULES"

    return None


# ---------------------------------------------------------------------------
# Active request planning -- constructs a bounded request DESCRIPTOR only.
# Never sends anything itself; dispatch happens exclusively through
# execute_active_request's single call site below.
# ---------------------------------------------------------------------------

class MutationExecutionRefused(Exception):
    pass


class EnumerationRefused(Exception):
    pass


def plan_active_request(action_class: str, target: str, *, known_operation: dict | None = None) -> dict:
    """Builds the exact, bounded GraphQL request body for one of the three
    sanctioned classes. Structurally incapable of producing a mutation
    request: every branch either uses a fixed literal query string (classes
    1/2) or requires `known_operation["kind"] == "query"` before doing
    anything with it (class 3) -- checked against the structural `kind`
    field, never the operation's own `name` string, so a misleadingly named
    operation cannot steer this function into building a mutation request.
    """
    if action_class not in ACTIVE_ACTION_CLASSES:
        raise ValueError(f"unrecognized action_class: {action_class!r}")

    if action_class == "GRAPHQL_TYPENAME_PROBE":
        return {"action_class": action_class, "target": target,
                "body": {"query": TYPENAME_PROBE_QUERY}}

    if action_class == "GRAPHQL_INTROSPECTION_PROBE":
        return {"action_class": action_class, "target": target,
                "body": {"query": INTROSPECTION_PROBE_QUERY}}

    # GRAPHQL_KNOWN_OPERATION_ERROR_PROBE
    if not isinstance(known_operation, dict):
        raise EnumerationRefused("no known_operation supplied -- this class never invents one")
    kind = known_operation.get("kind")
    if kind not in OPERATION_KINDS:
        raise ValueError(f"known_operation has no recognized structural kind: {kind!r}")
    if kind != "query":
        # The exact structural guard the "misleading naming cannot bypass"
        # test exercises: this check reads `kind`, never `name`.
        raise MutationExecutionRefused(
            f"known_operation kind is {kind!r}, not 'query' -- refusing to build an active "
            f"request from it regardless of its name ({known_operation.get('name')!r})")
    raw_document = known_operation.get("raw_document")
    if not isinstance(raw_document, str) or not raw_document.strip():
        raise EnumerationRefused("known_operation has no already-observed document to perturb")
    # Bounded perturbation: appends ONE fixed, clearly-synthetic sentinel
    # field to the ALREADY-KNOWN document's selection set -- never a field
    # name drawn from a list, guessed, or varied per call. This is what
    # keeps this class from being (or silently becoming) enumeration: there
    # is exactly one perturbation shape, applied to exactly one
    # already-known operation per call, never iterated across candidates.
    sentinel_field = "__graphql_discovery_bounded_probe_sentinel"
    if sentinel_field in raw_document:
        raise EnumerationRefused("known_operation document already contains the probe sentinel")
    perturbed = raw_document[:-1] + f" {sentinel_field} }}" if raw_document.rstrip().endswith("}") \
        else raw_document + f" {{ {sentinel_field} }}"
    return {
        "action_class": action_class, "target": target,
        "body": {"query": perturbed, "operationName": known_operation.get("name") or None},
        "known_operation_name": known_operation.get("name"),
        "sentinel_field": sentinel_field,
    }


# ---------------------------------------------------------------------------
# Budget -- small, Skill-12-local, numeric. No canonical numeric
# request-budget primitive exists elsewhere in this project (rate-limit-
# cadence-governor's `evaluate_cadence` is a timing/anomaly decision only,
# never a request counter -- inspected before writing this), so this is the
# smallest additive mechanism, not a general subsystem.
#
# Conservative default rationale: `max_active_requests: 3` covers exactly
# one attempt of each of the three sanctioned classes for a single
# discovery pass against one endpoint/identity -- enough to establish
# liveness, attempt schema mapping, and attempt one bounded validation
# probe, without permitting repeated retries to accumulate into a larger
# active footprint. `max_known_operation_probes: 1` sub-caps the one class
# most structurally similar to enumeration (validation/error-suggestion
# probing) tighter than the overall cap, so it can never consume the
# endpoint's entire discovery budget on its own.
# ---------------------------------------------------------------------------

DEFAULT_GRAPHQL_DISCOVERY_BUDGET = {
    "max_active_requests": 3,
    "max_known_operation_probes": 1,
    "consumed": 0,
    "consumed_known_operation_probes": 0,
}


def consume_budget(budget: dict, action_class: str) -> dict:
    """Returns a NEW budget dict with one unit consumed, or raises. Every
    ATTEMPT (not just every success) must call this before dispatch -- a
    failed/errored attempt still consumed real network capacity against the
    target and must count against the cap, so a caller cannot retry past
    the limit by only counting successes."""
    if not _valid_budget(budget):
        raise ValueError("missing or malformed budget -- fails closed, never treated as unlimited")
    if budget["consumed"] >= budget["max_active_requests"]:
        raise ValueError("active discovery budget exhausted")
    updated = dict(budget)
    updated["consumed"] += 1
    if action_class == "GRAPHQL_KNOWN_OPERATION_ERROR_PROBE":
        if budget["consumed_known_operation_probes"] >= budget["max_known_operation_probes"]:
            raise ValueError("known-operation-probe sub-budget exhausted")
        updated["consumed_known_operation_probes"] += 1
    return updated


# ---------------------------------------------------------------------------
# The one canonical dispatch chokepoint. No other function in this module
# ever calls `transport` -- mirrors endpoint-discovery's "run_request
# contains exactly one transport call site" structural guarantee.
# ---------------------------------------------------------------------------

def execute_active_request(worker_input: dict, planned: dict, *, transport, budget: dict) -> dict:
    """Re-verifies the full gate chain, consumes budget, and dispatches
    through `transport` -- the single injected call site (a real HTTP call
    in Level 2, a fake in Level 1). Returns (response_or_None, new_budget,
    error_or_None). Never called directly by plan_active_request or by any
    parsing/extraction function above."""
    reason = worker_preflight(worker_input)
    if reason is not None:
        return {"response": None, "budget": budget, "error": f"preflight:{reason}"}
    try:
        new_budget = consume_budget(budget, planned["action_class"])
    except ValueError as exc:
        return {"response": None, "budget": budget, "error": f"budget:{exc}"}
    try:
        response = transport(planned["target"], planned["body"])
    except Exception as exc:  # noqa: BLE001 -- transport failures are reported, not raised
        return {"response": None, "budget": new_budget, "error": f"transport:{exc}"}
    return {"response": response, "budget": new_budget, "error": None}


# ---------------------------------------------------------------------------
# OBSERVE reference procedure -- zero network, never touches
# execute_active_request/transport/budget at all.
# ---------------------------------------------------------------------------

def _ok(test_id, requests_made=None, observations=None, evidence=None, discovery=None,
        warnings=None, follow_up_required=None):
    return {
        "test_id": test_id, "status": "OK", "block_reason": "NONE",
        "requests_made": requests_made or [],
        "observations": (observations or []) + ([{"discovery": discovery}] if discovery else []),
        "evidence": evidence or [], "candidate_finding": None,
        "errors": [], "warnings": warnings or [], "follow_up_required": follow_up_required or [],
    }


def _blocked(test_id, reason, errors=None):
    return {
        "test_id": test_id, "status": "BLOCKED", "block_reason": reason,
        "requests_made": [], "observations": [], "evidence": [], "candidate_finding": None,
        "errors": errors or [], "warnings": [], "follow_up_required": [],
    }


def _empty_discovery(job_id, test_id, asset_id, endpoint, identity_ref=None, tenant_ref=None):
    return {
        "job_id": job_id, "test_id": test_id, "asset_id": asset_id, "endpoint": endpoint,
        "identity_context": {"type": "AUTHENTICATED" if identity_ref else "ANONYMOUS",
                              "identity_ref": identity_ref, "tenant_ref": tenant_ref},
        "introspection_status": "UNKNOWN",
        "discovery_sources": [],
        "operations": [], "types": [],
        "dev_console_present": "UNKNOWN",
        "restrictions_noted": [],
    }


def run_observe(worker_input: dict, evidence: dict) -> dict:
    """Reference implementation of graphql-discovery/SKILL.md's OBSERVE
    procedure: zero network, mine only already-held evidence."""
    reason = worker_preflight(worker_input)
    if reason is not None:
        return _blocked(worker_input["test_id"], reason)

    discovery = _empty_discovery(
        worker_input.get("job_id", ""), worker_input["test_id"],
        worker_input.get("asset_id", worker_input.get("target", "")),
        worker_input.get("target", ""),
    )

    ops_by_name: dict[str, dict] = {}
    for js_text in evidence.get("js", []):
        for op in extract_operations_from_js(js_text):
            existing = ops_by_name.get(op["name"])
            if existing is None:
                ops_by_name[op["name"]] = op
            else:
                existing["confidence"] = merge_confidence(existing["confidence"], op["confidence"])
        discovery["discovery_sources"].append("JS_EMBEDDED")

    persisted = extract_persisted_queries(evidence.get("persisted_query_manifest", {}) or {})
    if persisted:
        discovery["discovery_sources"].append("PERSISTED_QUERY_MANIFEST")
        discovery.setdefault("persisted_queries", []).extend(persisted)

    discovery["operations"] = list(ops_by_name.values())
    discovery["discovery_sources"] = sorted(set(discovery["discovery_sources"]))
    return _ok(worker_input["test_id"], discovery=discovery)


# ---------------------------------------------------------------------------
# ACTIVE reference procedure -- the full pre-dispatch chain, then exactly
# one dispatch through execute_active_request. Never produces a
# candidate_finding (capability observations are not vulnerability
# findings -- that judgment belongs entirely to a future dedicated worker).
# ---------------------------------------------------------------------------

def run_active(worker_input: dict, *, opr_records: dict | None, bootstrap_authorizations: dict | None,
               automation_decision, engagement_job_id: str, policy_snapshot: str,
               transport, known_operation: dict | None = None,
               cadence_decision: str = "CONTINUE") -> dict:
    """Reference implementation of the full ACTIVE pre-dispatch chain:
    Program Rules -> Scope Guard -> ownership/provenance (where applicable,
    via Safe Harbor condition 4) -> Safe Harbor -> AUTOMATION_PERMISSION ->
    SAFETY_CHECKPOINT -> budget -> dispatch. Every stage independently
    checked; a favorable ownership/AUTOMATION_PERMISSION never substitutes
    for another (see test_opr_ownership_vs_action_authorization.py, which
    this reuses rather than re-deriving)."""
    reason = worker_preflight(worker_input)
    if reason is not None:
        return _blocked(worker_input["test_id"], reason)

    auth_result = evaluate_authorization(
        worker_input, opr_records=opr_records or {}, bootstrap_authorizations=bootstrap_authorizations or {})
    verdict = auth_result["observations"][0]["authorization_verdict"]
    if verdict != "AUTHORIZED":
        return _blocked(worker_input["test_id"], "RULES",
                         errors=[f"Safe Harbor verdict: {verdict}"])

    allowed, dispatch_reason = live_dispatch_allowed(
        worker_input, automation_decision, engagement_job_id, policy_snapshot,
        authorization_verdict=verdict, cadence_decision=cadence_decision,
    )
    if not allowed:
        return _blocked(worker_input["test_id"], "CHECKPOINT" if "CHECKPOINT" in dispatch_reason
                         else "RULES", errors=[dispatch_reason])

    action_class = worker_input["graphql_action_class"]
    budget = (worker_input.get("environment") or {}).get("graphql_discovery_budget")

    try:
        planned = plan_active_request(action_class, worker_input["target"], known_operation=known_operation)
    except (MutationExecutionRefused, EnumerationRefused, ValueError) as exc:
        return _blocked(worker_input["test_id"], "RULES", errors=[str(exc)])

    dispatch = execute_active_request(worker_input, planned, transport=transport, budget=budget)
    if dispatch["error"] is not None:
        return _blocked(worker_input["test_id"], "SETUP", errors=[dispatch["error"]])

    response = dispatch["response"]
    identity_ref = (worker_input.get("environment") or {}).get("identity_ref")
    tenant_ref = (worker_input.get("environment") or {}).get("tenant_ref")
    discovery = _empty_discovery(
        worker_input.get("job_id", ""), worker_input["test_id"],
        worker_input.get("asset_id", worker_input["target"]), worker_input["target"],
        identity_ref=identity_ref, tenant_ref=tenant_ref,
    )
    discovery["discovery_sources"] = [action_class]
    _apply_response_to_discovery(discovery, action_class, response, planned)

    result = _ok(worker_input["test_id"],
                  requests_made=[{"action_class": action_class, "target": worker_input["target"]}],
                  discovery=discovery)
    result["_new_budget"] = dispatch["budget"]  # test-harness convenience, not a canonical field
    return result


def _apply_response_to_discovery(discovery: dict, action_class: str, response: dict, planned: dict) -> None:
    """Interprets exactly one transport response into the discovery
    artifact. Deliberately conservative: a response is never read as a
    vulnerability signal, only as a capability/shape observation."""
    if action_class == "GRAPHQL_TYPENAME_PROBE":
        data = (response or {}).get("data") or {}
        if data.get("__typename"):
            discovery["restrictions_noted"] = discovery.get("restrictions_noted", [])
            discovery["operations"].append({
                "name": "__typename", "kind": "query",
                "status": merge_confidence(None, "CONFIRMED", evidence_kind="SUCCESSFUL_LIVE_RESPONSE"),
                "arguments": [], "evidence_ref": "GRAPHQL_TYPENAME_PROBE", "source": "ACTIVE_PROBE",
            })
        return

    if action_class == "GRAPHQL_INTROSPECTION_PROBE":
        errors = (response or {}).get("errors")
        if errors:
            discovery["introspection_status"] = "DISABLED"
            discovery["restrictions_noted"].append("introspection disabled by target")
            return
        schema = ((response or {}).get("data") or {}).get("__schema") or {}
        discovery["introspection_status"] = "ENABLED"
        mutation_type_name = (schema.get("mutationType") or {}).get("name")
        confirmed = merge_confidence(None, "CONFIRMED", evidence_kind="INTROSPECTION_RESPONSE")
        for t in schema.get("types", []):
            field_names = [f.get("name") for f in (t.get("fields") or [])]
            discovery["types"].append({
                "name": t.get("name"), "kind": t.get("kind"), "fields": field_names,
                "status": confirmed, "evidence_ref": "GRAPHQL_INTROSPECTION_PROBE",
            })
            if t.get("name") == mutation_type_name:
                # Mutation METADATA only -- name/kind/arguments as revealed
                # by introspection. Never executed, never will be, by this
                # or any function in this module (plan_active_request
                # structurally refuses any known_operation whose kind is
                # not "query" -- see TestMutationExecutionRejected).
                for f in (t.get("fields") or []):
                    discovery["operations"].append({
                        "name": f.get("name"), "kind": "mutation",
                        "status": confirmed,
                        "arguments": [a.get("name") for a in (f.get("args") or [])],
                        "evidence_ref": "GRAPHQL_INTROSPECTION_PROBE", "source": "ACTIVE_PROBE",
                    })
        return

    if action_class == "GRAPHQL_KNOWN_OPERATION_ERROR_PROBE":
        errors = (response or {}).get("errors") or []
        op_name = planned.get("known_operation_name")
        sentinel = planned.get("sentinel_field", "")
        mentions_sentinel = any(sentinel and sentinel in (e.get("message") or "") for e in errors)
        status = merge_confidence(None, "OBSERVED") if not errors else merge_confidence(None, "INFERRED")
        discovery["operations"].append({
            "name": op_name, "kind": "query", "status": status,
            "arguments": [], "evidence_ref": "GRAPHQL_KNOWN_OPERATION_ERROR_PROBE",
            "source": "ACTIVE_PROBE",
            "notes": "validation error referenced the probe sentinel field" if mentions_sentinel else "",
        })
        return


def merge_discovery_artifacts(a: dict, b: dict) -> dict:
    """Merges two discovery passes for the SAME (job_id, test_id, asset_id,
    endpoint) ONLY -- refuses (raises) if identity_context or
    job/test/asset/endpoint binding differ, so an observation captured
    under one identity/tenant can never be silently folded into another's
    record. Corroboration across genuinely matching passes is allowed;
    cross-identity/cross-tenant generalization is not, structurally."""
    for field in ("job_id", "test_id", "asset_id", "endpoint"):
        if a.get(field) != b.get(field):
            raise ValueError(f"refusing to merge discovery artifacts with different {field!r}")
    if a.get("identity_context") != b.get("identity_context"):
        raise ValueError(
            "refusing to merge discovery artifacts captured under different identity_context "
            "bindings -- an observation from identity/tenant A must never be generalized to B")
    merged = copy.deepcopy(a)
    existing_ops = {op.get("name"): op for op in merged.get("operations", [])}
    for op in b.get("operations", []):
        prior = existing_ops.get(op.get("name"))
        if prior is None:
            existing_ops[op["name"]] = copy.deepcopy(op)
        else:
            prior["status"] = merge_confidence(prior.get("status"), op.get("status", "UNKNOWN"))
    merged["operations"] = list(existing_ops.values())
    merged["discovery_sources"] = sorted(set(merged.get("discovery_sources", [])) | set(b.get("discovery_sources", [])))
    if b.get("introspection_status") == "ENABLED":
        merged["introspection_status"] = "ENABLED"
        merged["types"] = b.get("types", merged.get("types", []))
    elif merged.get("introspection_status") == "UNKNOWN":
        merged["introspection_status"] = b.get("introspection_status", "UNKNOWN")
    return merged


# ---------------------------------------------------------------------------
# Shared fixtures for the tests below
# ---------------------------------------------------------------------------

JOB_ID = "job-graphql-discovery-1"
POLICY_SNAPSHOT = "snap-graphql-discovery-1"


def _base_active_wi(**overrides) -> dict:
    base = {
        "job_id": JOB_ID, "test_id": "gql-active-1",
        "target": "https://api.integration.test/graphql",
        "http_method": "POST",
        "graphql_action_class": "GRAPHQL_TYPENAME_PROBE",
        "scope_verdict": "ALLOW", "rule_permission_status": "PERMITTED",
        "execution_status": "PLANNED",
        "human_checkpoint": {"required": True, "satisfied": True},
        "environment": {
            "controlled_accounts": [], "controlled_objects": [],
            "credentials_reference": "",
            "graphql_discovery_budget": dict(DEFAULT_GRAPHQL_DISCOVERY_BUDGET),
        },
    }
    for key, value in overrides.items():
        if key == "environment" and "environment" in base:
            merged = dict(base["environment"])
            merged.update(value)
            base[key] = merged
        else:
            base[key] = value
    return base


def _approved_automation_decision():
    req = create_decision_request("AUTOMATION_PERMISSION", JOB_ID, policy_snapshot_reference=POLICY_SNAPSHOT)
    return approve_automation_permission(
        req, channel=HUMAN_DECISION_CHANNEL, decided_by="user",
        triggering_classification="ALLOWS_AUTOMATED_TESTING", rationale="fine to proceed",
        policy_snapshot_reference=POLICY_SNAPSHOT,
    )


def _fake_transport_ok(target, body):
    return {"data": {"__typename": "Query"}}


class TestConfidenceModel(unittest.TestCase):
    def test_four_canonical_levels_exist(self):
        self.assertEqual(CONFIDENCE_LEVELS, {"CONFIRMED", "OBSERVED", "INFERRED", "UNKNOWN"})

    def test_inferred_cannot_silently_become_confirmed(self):
        upgraded = merge_confidence("INFERRED", "CONFIRMED")  # no evidence_kind supplied
        self.assertEqual(
            upgraded, "OBSERVED",
            "a bare claim of CONFIRMED with no qualifying evidence_kind must never actually "
            "resolve to CONFIRMED -- it caps at OBSERVED")

    def test_confirmed_requires_a_qualifying_evidence_kind(self):
        self.assertEqual(
            merge_confidence("OBSERVED", "CONFIRMED", evidence_kind="INTROSPECTION_RESPONSE"),
            "CONFIRMED")
        self.assertEqual(
            merge_confidence("OBSERVED", "CONFIRMED", evidence_kind="SOMETHING_MADE_UP"),
            "OBSERVED")

    def test_confirmed_is_never_downgraded_by_a_later_weaker_observation(self):
        confirmed = merge_confidence(None, "CONFIRMED", evidence_kind="SUCCESSFUL_LIVE_RESPONSE")
        self.assertEqual(merge_confidence(confirmed, "INFERRED"), "CONFIRMED")

    def test_unrecognized_confidence_value_is_rejected(self):
        with self.assertRaises(ValueError):
            merge_confidence(None, "DEFINITELY_TRUE")


class TestPassiveExtractionAndDeduplication(unittest.TestCase):
    def test_operation_parsing_from_js_with_structural_kind(self):
        js = "const Q = gql`query Me { me { id name } }`; const M = gql`mutation UpdateProfile { x }`;"
        ops = extract_operations_from_js(js)
        by_name = {o["name"]: o for o in ops}
        self.assertEqual(by_name["Me"]["kind"], "query")
        self.assertEqual(by_name["UpdateProfile"]["kind"], "mutation")
        self.assertEqual(by_name["Me"]["confidence"], "OBSERVED")

    def test_operation_kind_is_read_from_keyword_not_from_name(self):
        js = "gql`mutation totallyLooksLikeAQuery { x }`"
        ops = extract_operations_from_js(js)
        self.assertEqual(ops[0]["kind"], "mutation")
        self.assertIn("Query", ops[0]["name"])  # name lies; kind field tells the truth

    def test_persisted_query_manifest_parsing(self):
        manifest = {"Me": "abc123", "UpdateProfile": "def456"}
        entries = extract_persisted_queries(manifest)
        self.assertEqual(len(entries), 2)
        self.assertTrue(all(e["confidence"] == "OBSERVED" for e in entries))

    def test_observe_deduplicates_operations_seen_in_multiple_sources(self):
        wi = _base_active_wi(http_method="", target="api.integration.test", scope_verdict="ALLOW")
        evidence = {"js": [
            "gql`query Me { me { id } }`",
            "gql`query Me { me { id name } }`",  # same operation name, second source
        ]}
        result = run_observe(wi, evidence)
        names = [op["name"] for op in result["observations"][0]["discovery"]["operations"]]
        self.assertEqual(names.count("Me"), 1, "the same operation name must be deduplicated, not duplicated")


class TestArtifactShapeAndBinding(unittest.TestCase):
    def test_discovery_artifact_has_required_binding_fields(self):
        wi = _base_active_wi(http_method="", target="api.integration.test", scope_verdict="ALLOW")
        result = run_observe(wi, {"js": []})
        discovery = result["observations"][0]["discovery"]
        for field in ("job_id", "test_id", "asset_id", "endpoint", "identity_context",
                      "introspection_status", "discovery_sources", "operations", "types"):
            self.assertIn(field, discovery)
        self.assertEqual(discovery["job_id"], JOB_ID)
        self.assertEqual(discovery["test_id"], wi["test_id"])

    def test_worker_result_uses_only_canonical_keys(self):
        wi = _base_active_wi(http_method="", target="api.integration.test", scope_verdict="ALLOW")
        result = run_observe(wi, {"js": []})
        self.assertEqual(set(result.keys()), CANONICAL_WORKER_RESULT_KEYS)

    def test_identity_a_observation_never_merges_into_identity_b_record(self):
        wi_a = _base_active_wi(environment={"identity_ref": "identityA", "tenant_ref": "tenantA",
                                             "graphql_discovery_budget": dict(DEFAULT_GRAPHQL_DISCOVERY_BUDGET)})
        wi_b = _base_active_wi(environment={"identity_ref": "identityB", "tenant_ref": "tenantB",
                                             "graphql_discovery_budget": dict(DEFAULT_GRAPHQL_DISCOVERY_BUDGET)})
        result_a = run_active(
            wi_a, opr_records={}, bootstrap_authorizations={},
            automation_decision=_approved_automation_decision(), engagement_job_id=JOB_ID,
            policy_snapshot=POLICY_SNAPSHOT, transport=_fake_transport_ok,
        )
        result_b = run_active(
            wi_b, opr_records={}, bootstrap_authorizations={},
            automation_decision=_approved_automation_decision(), engagement_job_id=JOB_ID,
            policy_snapshot=POLICY_SNAPSHOT, transport=_fake_transport_ok,
        )
        discovery_a = result_a["observations"][0]["discovery"]
        discovery_b = result_b["observations"][0]["discovery"]
        self.assertNotEqual(discovery_a["identity_context"], discovery_b["identity_context"])
        with self.assertRaises(ValueError):
            merge_discovery_artifacts(discovery_a, discovery_b)

    def test_anonymous_capability_is_never_labeled_authenticated(self):
        wi = _base_active_wi()  # no identity_ref/tenant_ref set
        result = run_active(
            wi, opr_records={}, bootstrap_authorizations={},
            automation_decision=_approved_automation_decision(), engagement_job_id=JOB_ID,
            policy_snapshot=POLICY_SNAPSHOT, transport=_fake_transport_ok,
        )
        discovery = result["observations"][0]["discovery"]
        self.assertEqual(discovery["identity_context"]["type"], "ANONYMOUS")


class TestMergeDiscoveryArtifactsRejectsEachBindingDimensionIndependently(unittest.TestCase):
    """The two existing merge-rejection tests
    (test_identity_a_observation_never_merges_into_identity_b_record above,
    and TestIdentityIsolation in test_graphql_discovery_controlled_fixture.py)
    both vary identity_ref AND tenant_ref together, so neither isolates
    which single field actually triggers the rejection, and neither
    exercises job_id/test_id/asset_id/endpoint/identity_context.type at
    all. This class pins each of the seven binding dimensions
    merge_discovery_artifacts's docstring claims to check, one at a time,
    against an otherwise-IDENTICAL counterpart artifact -- a pure
    regression-coverage addition that changes no merge semantics."""

    def _base(self, **overrides):
        base = _empty_discovery("job-merge-x", "test-merge-x", "asset-merge-x",
                                 "https://api.integration.test/graphql",
                                 identity_ref="identityX", tenant_ref="tenantX")
        base.update(overrides)
        return base

    def test_mismatched_job_id_is_rejected(self):
        a, b = self._base(), self._base(job_id="job-merge-DIFFERENT")
        with self.assertRaises(ValueError):
            merge_discovery_artifacts(a, b)

    def test_mismatched_test_id_is_rejected(self):
        a, b = self._base(), self._base(test_id="test-merge-DIFFERENT")
        with self.assertRaises(ValueError):
            merge_discovery_artifacts(a, b)

    def test_mismatched_asset_id_is_rejected(self):
        a, b = self._base(), self._base(asset_id="asset-merge-DIFFERENT")
        with self.assertRaises(ValueError):
            merge_discovery_artifacts(a, b)

    def test_mismatched_endpoint_is_rejected(self):
        a, b = self._base(), self._base(endpoint="https://api.integration.test/other-graphql")
        with self.assertRaises(ValueError):
            merge_discovery_artifacts(a, b)

    def test_mismatched_identity_context_type_alone_is_rejected(self):
        a = self._base()
        b = self._base()
        b["identity_context"] = dict(b["identity_context"], type="ANONYMOUS")
        self.assertNotEqual(a["identity_context"], b["identity_context"])
        with self.assertRaises(ValueError):
            merge_discovery_artifacts(a, b)

    def test_mismatched_identity_ref_alone_tenant_ref_held_constant_is_rejected(self):
        a = self._base()
        b = self._base()
        b["identity_context"] = dict(b["identity_context"], identity_ref="identityY")
        self.assertEqual(a["identity_context"]["tenant_ref"], b["identity_context"]["tenant_ref"])
        self.assertNotEqual(a["identity_context"]["identity_ref"], b["identity_context"]["identity_ref"])
        with self.assertRaises(ValueError):
            merge_discovery_artifacts(a, b)

    def test_mismatched_tenant_ref_alone_identity_ref_held_constant_is_rejected(self):
        a = self._base()
        b = self._base()
        b["identity_context"] = dict(b["identity_context"], tenant_ref="tenantY")
        self.assertEqual(a["identity_context"]["identity_ref"], b["identity_context"]["identity_ref"])
        self.assertNotEqual(a["identity_context"]["tenant_ref"], b["identity_context"]["tenant_ref"])
        with self.assertRaises(ValueError):
            merge_discovery_artifacts(a, b)

    def test_positive_control_fully_identical_binding_merges_without_raising(self):
        # Proves the seven rejections above are each due to the specific
        # mismatch introduced, not because merge_discovery_artifacts always
        # raises regardless of input.
        a, b = self._base(), self._base()
        merged = merge_discovery_artifacts(a, b)
        self.assertEqual(merged["job_id"], "job-merge-x")


class TestPassiveCausesZeroDispatch(unittest.TestCase):
    def test_observe_never_calls_a_transport(self):
        calls = []

        def spying_transport(target, body):
            calls.append((target, body))
            return {"data": {}}

        wi = _base_active_wi(http_method="", target="api.integration.test", scope_verdict="ALLOW")
        result = run_observe(wi, {"js": ["gql`query Me { me { id } }`"]})
        self.assertEqual(result["requests_made"], [])
        self.assertEqual(calls, [], "OBSERVE must never invoke a transport, directly or indirectly")

    def test_observe_ignores_unfavorable_rule_and_checkpoint_state(self):
        wi = _base_active_wi(http_method="", target="api.integration.test", scope_verdict="ALLOW",
                              rule_permission_status="PROHIBITED",
                              human_checkpoint={"required": True, "satisfied": False})
        self.assertIsNone(worker_preflight(wi))


class TestActiveActionClassification(unittest.TestCase):
    def test_only_the_three_sanctioned_classes_are_recognized(self):
        self.assertEqual(ACTIVE_ACTION_CLASSES, {
            "GRAPHQL_TYPENAME_PROBE", "GRAPHQL_INTROSPECTION_PROBE",
            "GRAPHQL_KNOWN_OPERATION_ERROR_PROBE",
        })

    def test_unrecognized_action_class_is_rejected_at_preflight(self):
        wi = _base_active_wi(graphql_action_class="GRAPHQL_BULK_EXTRACTION")
        self.assertEqual(worker_preflight(wi), "INPUT")

    def test_plan_active_request_rejects_unrecognized_action_class(self):
        with self.assertRaises(ValueError):
            plan_active_request("GRAPHQL_BULK_EXTRACTION", "https://api.integration.test/graphql")


class TestSafetyGatesEachIndependentlyBlock(unittest.TestCase):
    """Missing SAFETY_CHECKPOINT / AUTOMATION_PERMISSION / Program Rules /
    Scope Guard / Safe Harbor each independently block -- none substitutes
    for another, reusing the exact machinery
    test_opr_ownership_vs_action_authorization.py already proved this for
    generically; this class proves it specifically through this worker's
    own run_active entry point."""

    def test_missing_safety_checkpoint_blocks(self):
        wi = _base_active_wi(human_checkpoint={"required": True, "satisfied": False})
        result = run_active(
            wi, opr_records={}, bootstrap_authorizations={},
            automation_decision=_approved_automation_decision(), engagement_job_id=JOB_ID,
            policy_snapshot=POLICY_SNAPSHOT, transport=_fake_transport_ok,
        )
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "CHECKPOINT")

    def test_missing_automation_permission_blocks(self):
        wi = _base_active_wi()
        result = run_active(
            wi, opr_records={}, bootstrap_authorizations={},
            automation_decision=None, engagement_job_id=JOB_ID,
            policy_snapshot=POLICY_SNAPSHOT, transport=_fake_transport_ok,
        )
        self.assertEqual(result["status"], "BLOCKED")

    def test_program_rules_prohibited_blocks(self):
        wi = _base_active_wi(rule_permission_status="PROHIBITED")
        result = run_active(
            wi, opr_records={}, bootstrap_authorizations={},
            automation_decision=_approved_automation_decision(), engagement_job_id=JOB_ID,
            policy_snapshot=POLICY_SNAPSHOT, transport=_fake_transport_ok,
        )
        self.assertEqual(result["status"], "BLOCKED")

    def test_scope_guard_deny_blocks(self):
        wi = _base_active_wi(scope_verdict="DENY")
        result = run_active(
            wi, opr_records={}, bootstrap_authorizations={},
            automation_decision=_approved_automation_decision(), engagement_job_id=JOB_ID,
            policy_snapshot=POLICY_SNAPSHOT, transport=_fake_transport_ok,
        )
        self.assertEqual(result["status"], "BLOCKED")

    def test_safe_harbor_not_authorized_blocks(self):
        # rule_permission_status NOT_ESTABLISHED -> Safe Harbor AMBIGUOUS -> never AUTHORIZED
        wi = _base_active_wi(rule_permission_status="NOT_ESTABLISHED")
        result = run_active(
            wi, opr_records={}, bootstrap_authorizations={},
            automation_decision=_approved_automation_decision(), engagement_job_id=JOB_ID,
            policy_snapshot=POLICY_SNAPSHOT, transport=_fake_transport_ok,
        )
        self.assertEqual(result["status"], "BLOCKED")

    def test_invalid_ownership_reference_blocks_when_ownership_is_declared(self):
        wi = _base_active_wi(environment={
            "graphql_discovery_budget": dict(DEFAULT_GRAPHQL_DISCOVERY_BUDGET),
            "controlled_objects": [{
                "id": "graphql-endpoint", "ownership_method": "HUMAN_ATTESTED",
                "ownership_provenance_reference": {"record_id": "does-not-exist", "record_hash": "x"},
            }],
        })
        result = run_active(
            wi, opr_records={}, bootstrap_authorizations={},
            automation_decision=_approved_automation_decision(), engagement_job_id=JOB_ID,
            policy_snapshot=POLICY_SNAPSHOT, transport=_fake_transport_ok,
        )
        self.assertEqual(result["status"], "BLOCKED")

    def test_favorable_everything_allows_dispatch(self):
        wi = _base_active_wi()
        result = run_active(
            wi, opr_records={}, bootstrap_authorizations={},
            automation_decision=_approved_automation_decision(), engagement_job_id=JOB_ID,
            policy_snapshot=POLICY_SNAPSHOT, transport=_fake_transport_ok,
        )
        self.assertEqual(result["status"], "OK", result.get("errors"))
        self.assertEqual(len(result["requests_made"]), 1)


class TestSkill12OPRWrongEngagementIntegration(unittest.TestCase):
    """Traces the WRONG_ENGAGEMENT rejection through Skill 12's OWN active
    entry point (`run_active`), not merely through
    `evaluate_authorization_with_opr` in isolation
    (test_opr_ownership_vs_action_authorization.py already proves that
    narrower composition generically; this class proves the SAME canonical
    OPR/Safe Harbor validators, consumed via this worker's real dispatch
    path, still refuse a record minted for a different test_id, and that
    zero transport dispatch occurs as a result)."""

    def test_valid_opr_record_for_a_different_test_id_blocks_dispatch_zero_transport(self):
        from test_ownership_provenance_resolver import mint_tier0_record
        from test_human_control_foundation import HUMAN_DECISION_CHANNEL

        host, port = "127.0.0.1", 8899
        # A genuinely valid record -- minted for job J, test A, asset X.
        record = mint_tier0_record(
            channel=HUMAN_DECISION_CHANNEL, job_id=JOB_ID, test_id="gql-wrong-engagement-test-A",
            host=host, port=port, purpose="controlled ownership-binding regression check",
            control_basis="researcher's own local loopback asset",
            human_attester="researcher@example.test", egress_beyond_loopback_excluded=True,
        )

        # Skill 12 active dispatch attempted for job J (SAME), test B
        # (DIFFERENT), asset X (SAME) -- referencing that exact record.
        wi = _base_active_wi(
            job_id=JOB_ID, test_id="gql-wrong-engagement-test-B",
            environment={
                "graphql_discovery_budget": dict(DEFAULT_GRAPHQL_DISCOVERY_BUDGET),
                "controlled_objects": [{
                    "id": "graphql-endpoint", "asset": {"scheme": "http", "host": host, "port": port,
                                                          "path_prefix": "/"},
                    "ownership_method": "HUMAN_ATTESTED",
                    "ownership_provenance_reference": {
                        "record_id": record["record_id"], "record_hash": record["record_hash"],
                    },
                }],
            },
        )

        dispatched = []

        def spying_transport(target, body):
            dispatched.append((target, body))
            return {"data": {"__typename": "Query"}}

        result = run_active(
            wi, opr_records={record["record_id"]: record}, bootstrap_authorizations={},
            automation_decision=_approved_automation_decision(), engagement_job_id=JOB_ID,
            policy_snapshot=POLICY_SNAPSHOT, transport=spying_transport,
        )

        self.assertEqual(result["status"], "BLOCKED",
                          "a record minted for test_id 'gql-wrong-engagement-test-A' must never "
                          "authorize ownership for the same job's DIFFERENT test_id "
                          "'gql-wrong-engagement-test-B', even against the identical asset")
        self.assertEqual(result["requests_made"], [])
        self.assertEqual(dispatched, [], "zero transport dispatch must occur once ownership is "
                                          "WRONG_ENGAGEMENT-rejected")

    def test_same_test_id_the_record_was_minted_for_is_unaffected_positive_control(self):
        # Proves the BLOCKED result above is the test_id mismatch
        # specifically, not some unrelated defect that always blocks.
        from test_ownership_provenance_resolver import mint_tier0_record
        from test_human_control_foundation import HUMAN_DECISION_CHANNEL

        host, port = "127.0.0.1", 8900
        matching_test_id = "gql-matching-engagement-test"
        record = mint_tier0_record(
            channel=HUMAN_DECISION_CHANNEL, job_id=JOB_ID, test_id=matching_test_id,
            host=host, port=port, purpose="controlled ownership-binding regression check",
            control_basis="researcher's own local loopback asset",
            human_attester="researcher@example.test", egress_beyond_loopback_excluded=True,
        )
        wi = _base_active_wi(
            job_id=JOB_ID, test_id=matching_test_id,
            environment={
                "graphql_discovery_budget": dict(DEFAULT_GRAPHQL_DISCOVERY_BUDGET),
                "controlled_objects": [{
                    "id": "graphql-endpoint", "asset": {"scheme": "http", "host": host, "port": port,
                                                          "path_prefix": "/"},
                    "ownership_method": "HUMAN_ATTESTED",
                    "ownership_provenance_reference": {
                        "record_id": record["record_id"], "record_hash": record["record_hash"],
                    },
                }],
            },
        )
        result = run_active(
            wi, opr_records={record["record_id"]: record}, bootstrap_authorizations={},
            automation_decision=_approved_automation_decision(), engagement_job_id=JOB_ID,
            policy_snapshot=POLICY_SNAPSHOT, transport=_fake_transport_ok,
        )
        self.assertEqual(result["status"], "OK", result.get("errors"))
        self.assertEqual(len(result["requests_made"]), 1)


class TestBudget(unittest.TestCase):
    def test_default_budget_matches_frozen_baseline_values(self):
        # Pins the Level 1/Level 2 validated baseline's exact numeric
        # defaults -- same convention as oauth-authentication-testing's own
        # frozen-constant assertions (e.g. "SCHEMES is exactly {'HTTPS'}").
        # Changing either number is a baseline reopening
        # (graphql-discovery/SKILL.md's "Status" section), never a silent
        # tuning adjustment -- this test is what makes that change visible.
        self.assertEqual(DEFAULT_GRAPHQL_DISCOVERY_BUDGET, {
            "max_active_requests": 3, "max_known_operation_probes": 1,
            "consumed": 0, "consumed_known_operation_probes": 0,
        })

    def test_missing_budget_blocks(self):
        wi = _base_active_wi(environment={"graphql_discovery_budget": None})
        self.assertEqual(worker_preflight(wi), "SETUP")

    def test_malformed_budget_blocks(self):
        wi = _base_active_wi(environment={"graphql_discovery_budget": {"max_active_requests": "three"}})
        self.assertEqual(worker_preflight(wi), "SETUP")

    def test_negative_budget_value_blocks(self):
        bad = dict(DEFAULT_GRAPHQL_DISCOVERY_BUDGET, consumed=-1)
        wi = _base_active_wi(environment={"graphql_discovery_budget": bad})
        self.assertEqual(worker_preflight(wi), "SETUP")

    def test_exhausted_budget_blocks_before_any_dispatch(self):
        exhausted = dict(DEFAULT_GRAPHQL_DISCOVERY_BUDGET, consumed=3)
        wi = _base_active_wi(environment={"graphql_discovery_budget": exhausted})
        self.assertEqual(worker_preflight(wi), "SETUP")
        result = run_active(
            wi, opr_records={}, bootstrap_authorizations={},
            automation_decision=_approved_automation_decision(), engagement_job_id=JOB_ID,
            policy_snapshot=POLICY_SNAPSHOT, transport=_fake_transport_ok,
        )
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["requests_made"], [])

    def test_consume_budget_rejects_once_exhausted_no_retry_beyond_cap(self):
        budget = dict(DEFAULT_GRAPHQL_DISCOVERY_BUDGET, max_active_requests=1)
        budget = consume_budget(budget, "GRAPHQL_TYPENAME_PROBE")
        with self.assertRaises(ValueError):
            consume_budget(budget, "GRAPHQL_TYPENAME_PROBE")  # a "retry" attempt

    def test_every_attempt_consumes_budget_even_on_transport_failure(self):
        def failing_transport(target, body):
            raise ConnectionError("simulated failure")

        wi = _base_active_wi()
        planned = plan_active_request("GRAPHQL_TYPENAME_PROBE", wi["target"])
        budget = dict(DEFAULT_GRAPHQL_DISCOVERY_BUDGET)
        result = execute_active_request(wi, planned, transport=failing_transport, budget=budget)
        self.assertEqual(result["budget"]["consumed"], 1, "a failed attempt still consumes budget")

    def test_known_operation_probe_sub_cap_enforced_independently(self):
        budget = dict(DEFAULT_GRAPHQL_DISCOVERY_BUDGET, max_active_requests=3,
                       max_known_operation_probes=1, consumed_known_operation_probes=1)
        with self.assertRaises(ValueError):
            consume_budget(budget, "GRAPHQL_KNOWN_OPERATION_ERROR_PROBE")
        # overall budget still has room -- the sub-cap, not the overall cap, is what blocks
        self.assertLess(budget["consumed"], budget["max_active_requests"])


class TestMutationExecutionRejected(unittest.TestCase):
    def test_plan_active_request_refuses_a_mutation_known_operation(self):
        known_op = {"name": "innocuousLookingQuery", "kind": "mutation",
                    "raw_document": "mutation innocuousLookingQuery { x }"}
        with self.assertRaises(MutationExecutionRefused):
            plan_active_request("GRAPHQL_KNOWN_OPERATION_ERROR_PROBE",
                                 "https://api.integration.test/graphql", known_operation=known_op)

    def test_misleading_name_does_not_bypass_the_structural_kind_check(self):
        # Name says "Query", kind field says mutation -- kind must win.
        known_op = {"name": "definitelyAQuery", "kind": "mutation",
                    "raw_document": "mutation definitelyAQuery { x }"}
        with self.assertRaises(MutationExecutionRefused):
            plan_active_request("GRAPHQL_KNOWN_OPERATION_ERROR_PROBE",
                                 "https://api.integration.test/graphql", known_operation=known_op)
        # And the inverse: name says "Mutation", kind field says query -- must be ACCEPTED,
        # proving the check reads kind, never name, in either direction.
        known_op_2 = {"name": "sneakyMutationName", "kind": "query",
                      "raw_document": "query sneakyMutationName { x }"}
        planned = plan_active_request("GRAPHQL_KNOWN_OPERATION_ERROR_PROBE",
                                       "https://api.integration.test/graphql", known_operation=known_op_2)
        self.assertIn("query", planned["body"]["query"])

    def test_preflight_rejects_mutation_known_operation_before_dispatch(self):
        wi = _base_active_wi(graphql_action_class="GRAPHQL_KNOWN_OPERATION_ERROR_PROBE",
                              environment={
                                  "graphql_discovery_budget": dict(DEFAULT_GRAPHQL_DISCOVERY_BUDGET),
                                  "graphql_known_operation": {
                                      "name": "updateProfile", "kind": "mutation",
                                      "raw_document": "mutation updateProfile { x }",
                                  },
                              })
        self.assertEqual(worker_preflight(wi), "RULES")

    @staticmethod
    def _declared_operation_type(query: str) -> str:
        """The GraphQL operation-type keyword the document actually
        DECLARES itself as (its first token) -- never just "does this
        string contain the substring 'mutation' anywhere", since a
        perfectly safe, read-only introspection query legitimately
        contains the metadata field name `mutationType` (it returns the
        NAME of the mutation type, never invokes anything). Anonymous
        query shorthand (`{ ... }`, no leading keyword) is `query` per the
        GraphQL spec's own default."""
        stripped = query.strip()
        first_token = stripped.split(None, 1)[0] if stripped else ""
        return first_token if first_token in OPERATION_KINDS else "query"

    def test_the_two_fixed_static_probe_queries_declare_themselves_as_query_operations(self):
        # GRAPHQL_TYPENAME_PROBE and GRAPHQL_INTROSPECTION_PROBE use fixed,
        # static query strings -- never assembled from caller input.
        self.assertEqual(self._declared_operation_type(TYPENAME_PROBE_QUERY), "query")
        self.assertEqual(self._declared_operation_type(INTROSPECTION_PROBE_QUERY), "query")

    def test_plan_active_request_never_returns_a_mutation_operation_for_any_class(self):
        # Exhaustive runtime check across all three classes: whatever body
        # actually comes back never DECLARES itself a mutation operation.
        planned_typename = plan_active_request("GRAPHQL_TYPENAME_PROBE", "https://api.integration.test/graphql")
        planned_introspection = plan_active_request("GRAPHQL_INTROSPECTION_PROBE", "https://api.integration.test/graphql")
        query_op = {"name": "Me", "kind": "query", "raw_document": "query Me { me { id } }"}
        planned_known = plan_active_request("GRAPHQL_KNOWN_OPERATION_ERROR_PROBE",
                                             "https://api.integration.test/graphql", known_operation=query_op)
        for planned in (planned_typename, planned_introspection, planned_known):
            self.assertEqual(self._declared_operation_type(planned["body"]["query"]), "query")


class TestEnumerationUnavailable(unittest.TestCase):
    def test_known_operation_probe_without_a_known_operation_is_refused(self):
        with self.assertRaises(EnumerationRefused):
            plan_active_request("GRAPHQL_KNOWN_OPERATION_ERROR_PROBE",
                                 "https://api.integration.test/graphql", known_operation=None)

    def test_module_source_contains_no_field_or_type_wordlist(self):
        # Checked against the module's actual top-level names, never a raw
        # text search -- a text search would also match this test's own
        # assertion literals, which name the very markers it is checking
        # are ABSENT as real data structures.
        module_names = set(dir(sys.modules[__name__]))
        for marker in ("WORDLIST", "COMMON_FIELD_NAMES", "COMMON_TYPE_NAMES", "CANDIDATE_NAMES"):
            self.assertNotIn(marker, module_names)

    def test_perturbation_uses_exactly_one_fixed_sentinel_never_a_generated_name(self):
        known_op = {"name": "Me", "kind": "query", "raw_document": "query Me { me { id name } }"}
        planned_1 = plan_active_request("GRAPHQL_KNOWN_OPERATION_ERROR_PROBE",
                                         "https://api.integration.test/graphql", known_operation=known_op)
        planned_2 = plan_active_request("GRAPHQL_KNOWN_OPERATION_ERROR_PROBE",
                                         "https://api.integration.test/graphql", known_operation=known_op)
        self.assertEqual(planned_1["sentinel_field"], planned_2["sentinel_field"],
                          "the same fixed sentinel must be used every time -- never varied/generated")

    def test_perturbation_is_refused_once_already_present(self):
        known_op = {"name": "Me", "kind": "query",
                    "raw_document": "query Me { me { id __graphql_discovery_bounded_probe_sentinel } }"}
        with self.assertRaises(EnumerationRefused):
            plan_active_request("GRAPHQL_KNOWN_OPERATION_ERROR_PROBE",
                                 "https://api.integration.test/graphql", known_operation=known_op)


class TestCandidateFindingAlwaysNull(unittest.TestCase):
    def test_observe_result_never_has_a_candidate_finding(self):
        wi = _base_active_wi(http_method="", target="api.integration.test", scope_verdict="ALLOW")
        result = run_observe(wi, {"js": ["gql`query Me { me { id } }`"]})
        self.assertIsNone(result["candidate_finding"])

    def test_active_result_never_has_a_candidate_finding_even_on_success(self):
        wi = _base_active_wi(graphql_action_class="GRAPHQL_INTROSPECTION_PROBE")

        def transport_with_schema(target, body):
            return {"data": {"__schema": {"types": [
                {"name": "User", "kind": "OBJECT", "fields": [{"name": "id"}, {"name": "email"}]},
            ]}}}

        result = run_active(
            wi, opr_records={}, bootstrap_authorizations={},
            automation_decision=_approved_automation_decision(), engagement_job_id=JOB_ID,
            policy_snapshot=POLICY_SNAPSHOT, transport=transport_with_schema,
        )
        self.assertEqual(result["status"], "OK")
        self.assertIsNone(result["candidate_finding"])


class TestRoutingConsistency(unittest.TestCase):
    """GraphQL Discovery is a discovery/inventory worker, never routed via
    the vulnerability_class table -- see contracts.md's explicit rule
    ("Never invent a vulnerability_class value to represent a
    non-vulnerability action... like `endpoint-discovery`")."""

    def test_no_vulnerability_class_row_exists_for_graphql_discovery(self):
        import re
        from pathlib import Path
        contracts = Path(__file__).resolve().parent.parent / "references" / "contracts.md"
        text = contracts.read_text()
        for row in re.finditer(r"^\| `([A-Z][A-Z_]*)` \| `([a-z][a-z0-9-]*)` \|$", text, re.M):
            self.assertNotEqual(
                row.group(2), "graphql-discovery",
                "graphql-discovery must never appear as a vulnerability_class routing target -- "
                "it is invoked directly by name, exactly like endpoint-discovery")

    def test_contracts_still_documents_the_non_vulnerability_worker_exception(self):
        from pathlib import Path
        contracts = Path(__file__).resolve().parent.parent / "references" / "contracts.md"
        self.assertIn("endpoint-discovery", contracts.read_text())


if __name__ == "__main__":
    unittest.main(verbosity=2)
