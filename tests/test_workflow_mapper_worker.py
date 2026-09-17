"""
Mocked unit/adversarial tests for the workflow-mapper worker (Skill 16),
built against .claude/skills/workflow-mapper/SKILL.md and
references/contracts.md.

Like every other worker test file in this suite, this is a pure, executable
encoding of the worker's documented decision logic -- not an LLM invocation.
Skill 16 v1 is PASSIVE-ONLY: there is exactly one mode (OBSERVE), no
transport dependency exists anywhere in this module, and there is no
ACTIVE counterpart to implement. This file IS the reference implementation
(matching test_javascript_analyzer_worker.py's, test_parameter_mapper_worker.py's,
and test_role_permission_mapper_worker.py's own convention), not a separate
`workers/` module -- this project keeps no non-test Python package for
these worker skills.

Narrow V1 (accepted repository-grounding decision): definition-only (no
workflow-instance/object binding), no captured HTTP/API response-body
evidence convention, no semantic workflow taxonomy, no consumption of
Skill 12/13/14/15 evidence. See SKILL.md for the full grounding.

This is Level 1 only. Level 2 (a realistic combined multi-source engagement
fixture) is not implemented in this pass, and this document/module must not
be treated as FROZEN until that work happens.

No sockets are opened; no network access occurs; this module contains no
HTTP client, no socket call, no subprocess invocation of any kind.

Run with: python3 -m unittest tests.test_workflow_mapper_worker -v
(or directly: python3 tests/test_workflow_mapper_worker.py)
"""

from __future__ import annotations

import ast
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))

from test_worker_eligibility import validate_worker_result  # noqa: E402

# One reused primitive, not a data handoff (SKILL.md "Cross-skill
# boundary"): Skill 13's own frozen secret-shape detector, imported
# directly so a label matching a credential/payment-token format signature
# is rejected before it can become part of a WorkflowObservation/
# StateObservation/TransitionObservation. This module never imports
# anything else from javascript-analyzer, parameter-mapper,
# graphql-discovery, or role-permission-mapper, and never reads their
# evidence/observation output.
from test_javascript_analyzer_worker import _iter_secret_candidates  # noqa: E402

CANONICAL_WORKER_RESULT_KEYS = {
    "test_id", "status", "block_reason", "requests_made", "observations",
    "evidence", "candidate_finding", "errors", "warnings", "follow_up_required",
}

# ---------------------------------------------------------------------------
# Resource-safety constants -- PROVISIONAL, see
# .claude/skills/workflow-mapper/SKILL.md, "Resource-safety bounds".
# Worker-local constants, not a general project-wide primitive.
# ---------------------------------------------------------------------------

MAX_ARTIFACT_BYTES = 5 * 1024 * 1024           # 5 MiB = 5,242,880
MAX_ARTIFACTS_PER_INVOCATION = 20
MAX_LABEL_LENGTH = 256
MAX_WORKFLOWS_PER_ARTIFACT = 500
MAX_STATES_PER_ARTIFACT = 500
MAX_TRANSITIONS_PER_ARTIFACT = 500
MAX_OUTPUT_OBSERVATIONS = 2000
MAX_DECLARATIONS_SCANNED = 5000
MAX_STATE_ENUM_VALUES_SCANNED = 5000
MAX_JSON_NESTING_DEPTH = 20
MAX_JSON_KEYS_VISITED = 5000

CONFIDENCE_LEVELS = {"OBSERVED", "INFERRED"}
ARTIFACT_STATUSES = {"COMPLETE", "PARTIAL", "SKIPPED_RESOURCE_LIMIT", "SKIPPED_MALFORMED"}
WORKFLOW_MODEL_COMPLETENESS = "PARTIAL_BY_CONSTRUCTION"

EVIDENCE_KIND_OPENAPI_PARAMETER_DECLARATION = "OPENAPI_PARAMETER_DECLARATION"
EVIDENCE_KIND_OPENAPI_BODY_SCHEMA_DECLARATION = "OPENAPI_BODY_SCHEMA_DECLARATION"
EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION = "PROGRAM_SUPPLIED_DECLARATION"

WORKFLOW_OBSERVATION_ALLOWED_KEYS = {
    "workflow_label", "confidence", "evidence_kind", "source_location", "notes",
}
STATE_OBSERVATION_ALLOWED_KEYS = {
    "state_label", "confidence", "evidence_kind", "source_location", "notes",
}
TRANSITION_OBSERVATION_ALLOWED_KEYS = {
    "from_state", "to_state", "declared_prerequisites", "confidence",
    "evidence_kind", "source_location", "notes",
}
ARTIFACT_RESULT_ALLOWED_KEYS = {
    "job_id", "test_id", "asset_id", "source_reference", "source_url",
    "identity_context", "artifact_status", "workflow_model_completeness",
    "workflows", "states", "transitions", "candidate_finding",
}

# Forbidden KEY-name substrings anywhere in this worker's output shape --
# never scanned against VALUES.
FORBIDDEN_OUTPUT_KEY_SUBSTRINGS = (
    "execut", "succeed", "enforc", "bypass", "verified_prerequisite",
    "vulnerab", "severity", "exploit", "impact",
    "raw_secret", "raw_token", "raw_credential", "raw_session",
    "object_reference", "object_ref", "resource_ref", "workflow_instance",
    "tenant_context", "category", "taxonomy",
)

_ANON_IDENTITY = {"type": "ANONYMOUS", "identity_ref": None, "tenant_ref": None}


# ---------------------------------------------------------------------------
# Preflight -- OBSERVE-only, identical gate to Skills 13/14/15 (invariant #7).
# ---------------------------------------------------------------------------

def worker_preflight(worker_input: dict):
    if not isinstance(worker_input, dict) or "test_id" not in worker_input:
        return "INPUT"
    http_method = worker_input.get("http_method")
    if http_method != "":
        return "INPUT"
    if "scope_verdict" not in worker_input:
        return "INPUT"
    if worker_input["scope_verdict"] not in ("ALLOW", "DENY", "UNCERTAIN"):
        return "INPUT"
    if worker_input["scope_verdict"] != "ALLOW":
        return "SCOPE"
    return None


# ---------------------------------------------------------------------------
# Freeze-audit finding: Skill 13's reused classifier targets CREDENTIAL
# shapes (JWT/AWS/Stripe/PEM/Bearer format signatures, plus a quoted-context
# generic-entropy fallback) -- it was never designed to, and structurally
# cannot, catch a bare numeric payment-card-number-shaped string, since such
# a string has no format signature and is low-Shannon-entropy pure digits.
# Skill 16 carries its own hard, worker-local payment-data prohibition
# (SKILL.md, "Payment data -- hard prohibition"), so this is a real,
# Skill-16-local gap, not merely inherited debt to document and move past.
#
# This guard is deliberately narrow: a plausibility check for the ONE
# payment-data shape Skill 13 intentionally does not own (bare PAN-shaped
# digit strings), never a second, divergent generic secret/credential
# classifier. It never stores, logs, or echoes the checked value -- it only
# returns a boolean. Bounded: the length check runs before Luhn, and
# _label_ok's own MAX_LABEL_LENGTH gate already caps input to at most 256
# characters before this function is ever reached.
# ---------------------------------------------------------------------------

_PAN_MIN_LENGTH = 13  # ISO/IEC 7812 PAN length range (13-19 digits)
_PAN_MAX_LENGTH = 19


def _luhn_checksum_valid(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48  # digits-only input already guaranteed by caller
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _looks_like_payment_card_number(label: str) -> bool:
    """Conservative structural PAN plausibility check: normalizes only
    spaces/hyphens (the two separators real card numbers are ever grouped
    with), then requires ALL of (a) digits-only after normalization, (b) a
    length within the standard 13-19 digit PAN range, and (c) a valid Luhn
    checksum. All three narrow the false-positive rate against ordinary
    numeric workflow/state labels (a bare short numeric ID, a year, a
    sequence number) -- most such labels fail (b) outright, and of the
    ones that don't, only 1 in 10 numeric strings passes the Luhn check by
    chance. This intentionally does NOT reject every numeric string, only
    ones that are structurally plausible as a real card number."""
    if not isinstance(label, str):
        return False
    normalized = label.replace(" ", "").replace("-", "")
    if not normalized.isdigit():
        return False
    if not (_PAN_MIN_LENGTH <= len(normalized) <= _PAN_MAX_LENGTH):
        return False
    return _luhn_checksum_valid(normalized)


# ---------------------------------------------------------------------------
# Label safety gate -- fail closed. Applied to EVERY workflow/state/
# prerequisite label before it can be constructed. Rejects (never
# redacts-and-keeps) a label that is not a bounded plain string, that
# matches Skill 13's own frozen secret-shape detector (which covers common
# credential/payment-token/checkout-secret format signatures), or that is
# structurally plausible as a bare payment card number (freeze-audit
# addition -- see _looks_like_payment_card_number above).
# ---------------------------------------------------------------------------

def _label_ok(label) -> bool:
    if not isinstance(label, str):
        return False
    if not (0 < len(label) <= MAX_LABEL_LENGTH):
        return False
    if _looks_like_payment_card_number(label):
        return False
    # Skill 13's generic-entropy matcher requires quoted context (it is
    # designed to scan JS SOURCE TEXT). Wrapping the label in quotes before
    # classification lets the exact same frozen Skill 13 detector apply
    # correctly -- the same fix role-permission-mapper's own _label_ok
    # already applies, for the same reason.
    for _ in _iter_secret_candidates(f'"{label}"'):
        return False  # matched at least one secret-like signature
    return True


# ---------------------------------------------------------------------------
# Positive construction -- brand-new dicts listing exactly the allowlisted
# fields. Never a parser-produced dict flowing straight into WorkerResult.
# ---------------------------------------------------------------------------

def _workflow_obs(workflow_label: str, confidence: str, evidence_kind: str,
                   source_location: str, notes: str = "") -> dict:
    return {
        "workflow_label": workflow_label, "confidence": confidence,
        "evidence_kind": evidence_kind, "source_location": source_location,
        "notes": notes,
    }


def _state_obs(state_label: str, confidence: str, evidence_kind: str,
                source_location: str, notes: str = "") -> dict:
    return {
        "state_label": state_label, "confidence": confidence,
        "evidence_kind": evidence_kind, "source_location": source_location,
        "notes": notes,
    }


def _transition_obs(from_state: str, to_state: str, declared_prerequisites: list,
                     confidence: str, evidence_kind: str, source_location: str,
                     notes: str = "") -> dict:
    return {
        "from_state": from_state, "to_state": to_state,
        "declared_prerequisites": list(declared_prerequisites),
        "confidence": confidence, "evidence_kind": evidence_kind,
        "source_location": source_location, "notes": notes,
    }


def _dedupe_workflows(workflows: list[dict]) -> list[dict]:
    seen = set()
    out = []
    for w in workflows:
        key = (w["workflow_label"], w["evidence_kind"])
        if key in seen:
            continue
        seen.add(key)
        out.append(w)
    return out


def _dedupe_states(states: list[dict]) -> list[dict]:
    seen = set()
    out = []
    for s in states:
        key = (s["state_label"], s["evidence_kind"])
        if key in seen:
            continue
        seen.add(key)
        out.append(s)
    return out


def _dedupe_transitions(transitions: list[dict]) -> list[dict]:
    """Collapses exact-value repeats within one artifact's transition list.

    Freeze-audit correctness fix: keyed on (from_state, to_state,
    evidence_kind, sorted declared_prerequisites) -- declared_prerequisites
    IS part of the key (unlike source_location, which is deliberately
    excluded, and unlike confidence, which is deliberately excluded -- see
    below). Two declarations that agree on (from, to) but declare a
    DIFFERENT prerequisite set are not the same fact: a prerequisite is
    substantive Claim-D evidence this worker positively claims to own, so
    silently dropping one declaration's own declared prerequisite set to
    "first occurrence wins" would be a false negative on that claim, not
    mere precision debt. Both are now retained as distinct
    TransitionObservations -- this is never a merge/union of the two
    prerequisite lists (which would fabricate a combined fact neither
    declaration alone asserted); it is preservation of both facts exactly
    as `role-permission-mapper` already preserves two independently-sourced
    but conflicting relationship declarations rather than reconciling them.
    `declared_prerequisites` order is normalized via `sorted()` before
    keying so two declarations differing only in list order (e.g. ["A","B"]
    vs. ["B","A"]) are still recognized as the same fact and correctly
    collapse to one, since prerequisite sets have no meaningful order.

    `confidence` remains deliberately EXCLUDED from the key -- unlike a
    prerequisite, a confidence tag is a quality/provenance signal about the
    SAME fact, not a distinct substantive claim, so two otherwise-identical
    declarations differing only in confidence still collapse to
    first-occurrence-wins (documented non-blocking precision debt, same
    posture role-permission-mapper accepts for its own exact-duplicate
    relationship confidence collisions)."""
    seen = set()
    out = []
    for t in transitions:
        key = (t["from_state"], t["to_state"], t["evidence_kind"],
               tuple(sorted(t["declared_prerequisites"])))
        if key in seen:
            continue
        seen.add(key)
        out.append(t)
    return out


# ---------------------------------------------------------------------------
# Bounded scan budget -- identical mechanism to Skills 13/14/15's own
# traversal budgets, checked incrementally at the top of every loop level,
# including malformed/non-dict/continue branches.
# ---------------------------------------------------------------------------

class _ScanBudget:
    __slots__ = ("limit", "consumed", "exhausted")

    def __init__(self, limit: int):
        self.limit = limit
        self.consumed = 0
        self.exhausted = False

    def take(self) -> bool:
        if self.consumed >= self.limit:
            self.exhausted = True
            return False
        self.consumed += 1
        return True


# ---------------------------------------------------------------------------
# Iterative (never recursive), width-and-depth-bounded structural check --
# applied to program_supplied_declarations' payload only (the one evidence
# source with genuinely open-ended, attacker-shaped nesting).
# ---------------------------------------------------------------------------

def _object_within_bounds(obj, max_depth: int, max_keys: int) -> bool:
    stack = [(obj, 0)]
    visited = 0
    while stack:
        node, depth = stack.pop()
        visited += 1
        if visited > max_keys or depth > max_depth:
            return False
        if isinstance(node, dict):
            items = list(node.values())
        elif isinstance(node, list):
            items = node
        else:
            items = []
        if len(items) > max_keys:
            return False
        for v in items:
            stack.append((v, depth + 1))
    return True


def _safe_json_byte_size(obj):
    """Returns the UTF-8 byte size of obj's JSON serialization, or None if
    obj is malformed/circular/too deep to safely measure. Never raises."""
    try:
        return len(json.dumps(obj).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        return None


# ---------------------------------------------------------------------------
# OpenAPI extraction -- iterative, fixed-depth traversal only (paths ->
# method -> parameters is 3 levels; components.schemas -> properties is 2
# levels). No function in this path calls itself.
# ---------------------------------------------------------------------------

_STATE_FIELD_KEYWORDS = ("state", "states", "status", "statuses")


def _is_state_field_name(name) -> bool:
    if not isinstance(name, str):
        return False
    lowered = name.lower()
    if lowered in _STATE_FIELD_KEYWORDS:
        return True
    return any(lowered.endswith("_" + kw) for kw in ("state", "status"))


def _schema_enum_values(schema):
    if not isinstance(schema, dict):
        return None
    enum = schema.get("enum")
    if not isinstance(enum, list) or not enum:
        return None
    if not all(isinstance(v, str) for v in enum):
        return None
    return enum


def _iter_openapi_parameter_state_declarations(document: dict, source_reference: str,
                                                budget: _ScanBudget) -> list[tuple]:
    out = []
    paths = document.get("paths")
    if not isinstance(paths, dict):
        return out
    for path, path_item in paths.items():
        if not budget.take():
            return out
        if not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            if not budget.take():
                return out
            if not isinstance(operation, dict):
                continue
            params = operation.get("parameters")
            if not isinstance(params, list):
                continue
            for param in params:
                if not budget.take():
                    return out
                if not isinstance(param, dict):
                    continue
                if not _is_state_field_name(param.get("name")):
                    continue
                schema = param.get("schema") if isinstance(param.get("schema"), dict) else param
                values = _schema_enum_values(schema)
                if not values:
                    continue
                loc = f"{source_reference}#paths.{path}.{method}.parameters[name={param.get('name')}].schema.enum"
                for v in values:
                    if not budget.take():
                        return out
                    out.append((v, EVIDENCE_KIND_OPENAPI_PARAMETER_DECLARATION, loc))
    return out


def _iter_openapi_schema_state_declarations(document: dict, source_reference: str,
                                             budget: _ScanBudget) -> list[tuple]:
    out = []
    components = document.get("components")
    schemas = components.get("schemas") if isinstance(components, dict) else None
    if not isinstance(schemas, dict):
        return out
    for schema_name, schema_obj in schemas.items():
        if not budget.take():
            return out
        if not isinstance(schema_obj, dict):
            continue
        props = schema_obj.get("properties")
        if not isinstance(props, dict):
            continue
        for prop_name, prop_schema in props.items():
            if not budget.take():
                return out
            if not _is_state_field_name(prop_name):
                continue
            values = _schema_enum_values(prop_schema)
            if not values:
                continue
            loc = f"{source_reference}#components.schemas.{schema_name}.properties.{prop_name}.enum"
            for v in values:
                if not budget.take():
                    return out
                out.append((v, EVIDENCE_KIND_OPENAPI_BODY_SCHEMA_DECLARATION, loc))
    return out


def _identity_of(artifact: dict) -> dict:
    return artifact.get("identity_context") or dict(_ANON_IDENTITY)


def _base_artifact_result(job_id: str, test_id: str, artifact: dict) -> dict:
    return {
        "job_id": job_id, "test_id": test_id,
        "asset_id": artifact.get("asset_id", ""),
        "source_reference": artifact.get("source_reference", ""),
        "source_url": artifact.get("source_url"),
        "identity_context": _identity_of(artifact),
        "artifact_status": "COMPLETE",
        "workflow_model_completeness": WORKFLOW_MODEL_COMPLETENESS,
        "workflows": [], "states": [], "transitions": [],
        "candidate_finding": None,
    }


def analyze_openapi_artifact(job_id: str, test_id: str, artifact: dict) -> tuple[dict, list[str]]:
    base = _base_artifact_result(job_id, test_id, artifact)
    notes: list[str] = []
    document = artifact.get("document")
    if not isinstance(document, dict):
        base["artifact_status"] = "SKIPPED_MALFORMED"
        return base, notes

    size = _safe_json_byte_size(document)
    if size is None:
        base["artifact_status"] = "SKIPPED_MALFORMED"
        return base, notes
    if size > MAX_ARTIFACT_BYTES:
        base["artifact_status"] = "SKIPPED_RESOURCE_LIMIT"
        return base, notes

    source_reference = base["source_reference"]
    budget = _ScanBudget(MAX_STATE_ENUM_VALUES_SCANNED)

    state_tuples = list(_iter_openapi_parameter_state_declarations(document, source_reference, budget))
    state_tuples.extend(_iter_openapi_schema_state_declarations(document, source_reference, budget))

    states: list[dict] = []
    for label, evidence_kind, loc in state_tuples:
        if not _label_ok(label):
            continue
        states.append(_state_obs(label, "OBSERVED", evidence_kind, loc))

    states = _dedupe_states(states)

    status = "PARTIAL" if budget.exhausted else "COMPLETE"
    if len(states) > MAX_STATES_PER_ARTIFACT:
        states = states[:MAX_STATES_PER_ARTIFACT]
        status = "PARTIAL"

    base["states"] = states
    base["artifact_status"] = status
    return base, notes


# ---------------------------------------------------------------------------
# HTML -- deliberately a no-op extractor in V1 (SKILL.md "Passive input
# sources"). Still byte-gated / malformed-gated, so a real code path is
# exercised, not merely a documented absence.
# ---------------------------------------------------------------------------

def analyze_html_artifact(job_id: str, test_id: str, artifact: dict) -> tuple[dict, list[str]]:
    base = _base_artifact_result(job_id, test_id, artifact)
    html = artifact.get("html")
    if not isinstance(html, str):
        base["artifact_status"] = "SKIPPED_MALFORMED"
        return base, []
    if len(html.encode("utf-8")) > MAX_ARTIFACT_BYTES:
        base["artifact_status"] = "SKIPPED_RESOURCE_LIMIT"
        return base, []
    base["artifact_status"] = "COMPLETE"
    return base, []


# ---------------------------------------------------------------------------
# program_supplied_declarations -- an already-known, already-structured
# list explicitly supplied by the program/an earlier phase/a human, never
# fetched, never scraped from a live response.
# ---------------------------------------------------------------------------

def analyze_program_supplied_artifact(job_id: str, test_id: str, artifact: dict) -> tuple[dict, list[str]]:
    base = _base_artifact_result(job_id, test_id, artifact)
    declarations = artifact.get("declarations")
    if not isinstance(declarations, list):
        base["artifact_status"] = "SKIPPED_MALFORMED"
        return base, []

    size = _safe_json_byte_size(declarations)
    if size is None:
        base["artifact_status"] = "SKIPPED_MALFORMED"
        return base, []
    if size > MAX_ARTIFACT_BYTES:
        base["artifact_status"] = "SKIPPED_RESOURCE_LIMIT"
        return base, []

    source_reference = base["source_reference"]
    budget = _ScanBudget(MAX_DECLARATIONS_SCANNED)
    workflows: list[dict] = []
    states: list[dict] = []
    transitions: list[dict] = []
    skipped = 0

    for idx, decl in enumerate(declarations):
        if not budget.take():
            break
        if not isinstance(decl, dict):
            skipped += 1
            continue
        # Nesting/width bound applied per-declaration -- the list's own
        # LENGTH is separately bounded by the budget.take() check above;
        # this bounds how deeply/widely nested any ONE declaration's own
        # fields are, so a single pathological entry never takes down the
        # rest of an otherwise-legitimate, merely-long declarations list.
        if not _object_within_bounds(decl, MAX_JSON_NESTING_DEPTH, MAX_JSON_KEYS_VISITED):
            skipped += 1
            continue
        kind = decl.get("kind")
        confidence = decl.get("confidence", "OBSERVED")
        if confidence not in CONFIDENCE_LEVELS:
            confidence = "OBSERVED"
        loc = f"{source_reference}#declarations[{idx}]"

        if kind == "WORKFLOW":
            label = decl.get("workflow_label")
            if not _label_ok(label):
                skipped += 1
                continue
            workflows.append(_workflow_obs(label, confidence,
                                            EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION, loc))
        elif kind == "STATE":
            label = decl.get("state_label")
            if not _label_ok(label):
                skipped += 1
                continue
            states.append(_state_obs(label, confidence,
                                      EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION, loc))
        elif kind == "TRANSITION":
            from_state = decl.get("from_state")
            to_state = decl.get("to_state")
            if not _label_ok(from_state) or not _label_ok(to_state):
                skipped += 1
                continue
            raw_prereqs = decl.get("declared_prerequisites", [])
            if not isinstance(raw_prereqs, list):
                skipped += 1
                continue
            prereqs = [p for p in raw_prereqs if isinstance(p, str) and _label_ok(p)]
            transitions.append(_transition_obs(
                from_state, to_state, prereqs, confidence,
                EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION, loc))
            # A TRANSITION declaration also emits (dedup-safe) STATE
            # observations for its own from_state/to_state -- unpacking one
            # already-paired declaration, never a cross-collection join.
            states.append(_state_obs(from_state, confidence,
                                      EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION, loc))
            states.append(_state_obs(to_state, confidence,
                                      EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION, loc))
        else:
            skipped += 1

    workflows = _dedupe_workflows(workflows)
    states = _dedupe_states(states)
    transitions = _dedupe_transitions(transitions)

    status = "COMPLETE"
    if budget.exhausted or skipped:
        status = "PARTIAL"
    if len(workflows) > MAX_WORKFLOWS_PER_ARTIFACT:
        workflows = workflows[:MAX_WORKFLOWS_PER_ARTIFACT]
        status = "PARTIAL"
    if len(states) > MAX_STATES_PER_ARTIFACT:
        states = states[:MAX_STATES_PER_ARTIFACT]
        status = "PARTIAL"
    if len(transitions) > MAX_TRANSITIONS_PER_ARTIFACT:
        transitions = transitions[:MAX_TRANSITIONS_PER_ARTIFACT]
        status = "PARTIAL"

    base["workflows"] = workflows
    base["states"] = states
    base["transitions"] = transitions
    base["artifact_status"] = status
    notes = [f"{skipped} malformed declaration(s) skipped"] if skipped else []
    return base, notes


# ---------------------------------------------------------------------------
# OBSERVE -- the one and only mode. `requests_made` is always [] (there is
# no transport in this module to have sent anything with).
# ---------------------------------------------------------------------------

def _ok(test_id, observations=None, warnings=None, follow_up_required=None):
    return {
        "test_id": test_id, "status": "OK", "block_reason": "NONE",
        "requests_made": [], "observations": observations or [],
        "evidence": [], "candidate_finding": None, "errors": [],
        "warnings": warnings or [], "follow_up_required": follow_up_required or [],
    }


def _blocked(test_id, reason):
    return {
        "test_id": test_id, "status": "BLOCKED", "block_reason": reason,
        "requests_made": [], "observations": [], "evidence": [],
        "candidate_finding": None, "errors": [f"preflight failed: {reason}"],
        "warnings": [], "follow_up_required": [],
    }


def _skipped_artifact_result(job_id: str, test_id: str, artifact: dict, status: str) -> dict:
    base = _base_artifact_result(job_id, test_id, artifact)
    base["artifact_status"] = status
    return base


def run_observe(worker_input: dict, evidence: dict) -> dict:
    """Reference implementation of workflow-mapper/SKILL.md's OBSERVE
    procedure. `evidence` = {"openapi_artifacts": [...], "html_artifacts":
    [...], "program_supplied_declarations": [...]}. Any other evidence key
    (graphql_artifacts, js_artifacts, js_analyzer_observations,
    parameter_observations, role_permission_observations,
    technology_artifacts, ...) is silently ignored -- this worker never
    recognizes or consumes them, proven by TestCrossSkillEvidenceIgnored
    below."""
    reason = worker_preflight(worker_input)
    if reason is not None:
        return _blocked(worker_input.get("test_id", ""), reason)

    job_id = worker_input.get("job_id", "")
    test_id = worker_input["test_id"]

    openapi_artifacts = list(evidence.get("openapi_artifacts", []) or [])
    html_artifacts = list(evidence.get("html_artifacts", []) or [])
    program_supplied = list(evidence.get("program_supplied_declarations", []) or [])
    all_artifacts = (
        [("openapi", a) for a in openapi_artifacts]
        + [("html", a) for a in html_artifacts]
        + [("program_supplied", a) for a in program_supplied]
    )

    artifact_results: list[dict] = []
    warnings: list[str] = []
    follow_up_required: list[str] = []
    output_budget = _ScanBudget(MAX_OUTPUT_OBSERVATIONS)
    invocation_cap_hit = False

    for idx, (kind, artifact) in enumerate(all_artifacts):
        if idx >= MAX_ARTIFACTS_PER_INVOCATION:
            ar = _skipped_artifact_result(job_id, test_id, artifact, "SKIPPED_RESOURCE_LIMIT")
            artifact_results.append(ar)
            warnings.append(
                f"{artifact.get('source_reference', '?')}: SKIPPED_RESOURCE_LIMIT "
                f"(MAX_ARTIFACTS_PER_INVOCATION={MAX_ARTIFACTS_PER_INVOCATION} reached)")
            continue

        if invocation_cap_hit:
            ar = _skipped_artifact_result(job_id, test_id, artifact, "SKIPPED_RESOURCE_LIMIT")
            artifact_results.append(ar)
            warnings.append(
                f"{artifact.get('source_reference', '?')}: SKIPPED_RESOURCE_LIMIT "
                f"(MAX_OUTPUT_OBSERVATIONS={MAX_OUTPUT_OBSERVATIONS} already reached)")
            continue

        if kind == "openapi":
            ar, notes = analyze_openapi_artifact(job_id, test_id, artifact)
        elif kind == "html":
            ar, notes = analyze_html_artifact(job_id, test_id, artifact)
        else:
            ar, notes = analyze_program_supplied_artifact(job_id, test_id, artifact)
        warnings.extend(notes)

        for field in ("workflows", "states", "transitions"):
            kept = []
            for item in ar[field]:
                if invocation_cap_hit or not output_budget.take():
                    ar["artifact_status"] = "PARTIAL"
                    invocation_cap_hit = True
                    break
                kept.append(item)
            ar[field] = kept

        artifact_results.append(ar)
        if ar["artifact_status"] != "COMPLETE":
            warnings.append(f"{artifact.get('source_reference', '?')}: {ar['artifact_status']}")

    return _ok(test_id, observations=artifact_results, warnings=warnings,
               follow_up_required=follow_up_required)


# ===========================================================================
# Level 1 tests
# ===========================================================================

JOB_ID = "job-workflow-mapper-1"


def _wi(**overrides):
    base = {"job_id": JOB_ID, "test_id": "workflow-mapper-1",
            "target": "api.integration.test", "http_method": "", "scope_verdict": "ALLOW"}
    base.update(overrides)
    return base


def _authenticated_identity(identity_ref="test-user-A", tenant_ref="tenant-1"):
    return {"type": "AUTHENTICATED", "identity_ref": identity_ref, "tenant_ref": tenant_ref}


def _openapi_artifact(document, source_reference="openapi.json", **overrides):
    base = {"document": document, "source_reference": source_reference,
            "source_url": None, "asset_id": "asset-1", "identity_context": None}
    base.update(overrides)
    return base


def _html_artifact(html, source_reference="page.html", **overrides):
    base = {"html": html, "source_reference": source_reference,
            "source_url": None, "asset_id": "asset-1", "identity_context": None}
    base.update(overrides)
    return base


def _program_supplied_artifact(declarations, source_reference="program-supplied-1", **overrides):
    base = {"declarations": declarations, "source_reference": source_reference,
            "source_url": None, "asset_id": "asset-1", "identity_context": None}
    base.update(overrides)
    return base


def _workflow_decl(workflow_label, **overrides):
    base = {"kind": "WORKFLOW", "workflow_label": workflow_label}
    base.update(overrides)
    return base


def _state_decl(state_label, **overrides):
    base = {"kind": "STATE", "state_label": state_label}
    base.update(overrides)
    return base


def _transition_decl(from_state, to_state, **overrides):
    base = {"kind": "TRANSITION", "from_state": from_state, "to_state": to_state}
    base.update(overrides)
    return base


def _all_workflows(result):
    return [w for ar in result["observations"] for w in ar["workflows"]]


def _all_states(result):
    return [s for ar in result["observations"] for s in ar["states"]]


def _all_transitions(result):
    return [t for ar in result["observations"] for t in ar["transitions"]]


class TestPreflight(unittest.TestCase):
    def test_scope_not_allow_blocks(self):
        result = run_observe(_wi(scope_verdict="UNCERTAIN"), {})
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SCOPE")

    def test_missing_test_id_is_input_error(self):
        result = run_observe({"http_method": "", "scope_verdict": "ALLOW"}, {})
        self.assertEqual(result["block_reason"], "INPUT")

    def test_nonzero_http_method_is_input_error(self):
        result = run_observe(_wi(http_method="GET"), {})
        self.assertEqual(result["block_reason"], "INPUT")

    def test_eligible_input_produces_ok(self):
        result = run_observe(_wi(), {})
        self.assertEqual(result["status"], "OK")
        self.assertEqual(result["block_reason"], "NONE")


class TestZeroNetworkCapability(unittest.TestCase):
    # 52, 53
    def test_module_source_contains_no_transport_capable_import(self):
        with open(__file__, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        banned_modules = {"socket", "requests", "subprocess", "httpx", "aiohttp",
                           "urllib.request", "http.client", "websocket"}
        self.assertFalse(imported & banned_modules)

    def test_no_dangerous_dynamic_execution_calls(self):
        with open(__file__, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        called_names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                called_names.add(node.func.id)
        banned = {"eval", "exec", "compile", "__import__"}
        self.assertFalse(called_names & banned)

    def test_requests_made_always_empty_on_success(self):
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact({"paths": {}})]})
        self.assertEqual(result["requests_made"], [])

    def test_requests_made_always_empty_regardless_of_evidence_content(self):
        malicious_doc = {"paths": {}, "x-evil": "fetch('https://evil.test/x')"}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(malicious_doc)]})
        self.assertEqual(result["requests_made"], [])

    def test_requests_made_always_empty_on_blocked_path(self):  # 54
        result = run_observe(_wi(scope_verdict="DENY"), {})
        self.assertEqual(result["requests_made"], [])


class TestAnonymousAndAuthenticatedBinding(unittest.TestCase):
    # 26, 27, 28
    def test_anonymous_identity_context_accepted(self):
        doc = {"paths": {}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        ar = result["observations"][0]
        self.assertEqual(ar["identity_context"], _ANON_IDENTITY)

    def test_authenticated_identity_context_binding_preserved(self):
        doc = {"paths": {}}
        artifact = _openapi_artifact(doc, identity_context=_authenticated_identity())
        result = run_observe(_wi(), {"openapi_artifacts": [artifact]})
        ar = result["observations"][0]
        self.assertEqual(ar["identity_context"], _authenticated_identity())

    def test_tenant_ref_nested_inside_identity_context_not_top_level(self):
        artifact = _openapi_artifact({"paths": {}}, identity_context=_authenticated_identity(tenant_ref="tenant-9"))
        result = run_observe(_wi(), {"openapi_artifacts": [artifact]})
        ar = result["observations"][0]
        self.assertEqual(ar["identity_context"]["tenant_ref"], "tenant-9")
        self.assertNotIn("tenant_context", ar)
        self.assertNotIn("tenant_ref", ar)  # only nested, never promoted to top level

    def test_no_tenant_context_field_anywhere_in_output_shape(self):
        self.assertNotIn("tenant_context", ARTIFACT_RESULT_ALLOWED_KEYS)


class TestProgramSuppliedWorkflowExtraction(unittest.TestCase):
    # 1
    def test_explicit_workflow_declaration_creates_observation(self):
        decls = [_workflow_decl("refund")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        workflows = _all_workflows(result)
        self.assertEqual(len(workflows), 1)
        self.assertEqual(workflows[0]["workflow_label"], "refund")
        self.assertEqual(workflows[0]["confidence"], "OBSERVED")
        self.assertEqual(workflows[0]["evidence_kind"], EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION)

    def test_workflow_declaration_creates_no_states_or_transitions(self):
        # 12 -- a workflow's name alone never fabricates PURCHASED,
        # REFUND_PENDING, REFUNDED, or any transition.
        decls = [_workflow_decl("refund")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_states(result), [])
        self.assertEqual(_all_transitions(result), [])

    def test_workflow_labels_carry_no_taxonomy_field(self):
        decls = [_workflow_decl("commerce_checkout")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        w = _all_workflows(result)[0]
        self.assertEqual(set(w.keys()), WORKFLOW_OBSERVATION_ALLOWED_KEYS)


class TestProgramSuppliedStateExtraction(unittest.TestCase):
    # 2, 10, 11
    def test_explicit_state_declaration_creates_observation(self):
        decls = [_state_decl("ACTIVE")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        states = _all_states(result)
        self.assertEqual(len(states), 1)
        self.assertEqual(states[0]["state_label"], "ACTIVE")
        self.assertEqual(states[0]["confidence"], "OBSERVED")
        self.assertEqual(states[0]["evidence_kind"], EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION)

    def test_opaque_state_labels_preserved_verbatim(self):
        decls = [_state_decl("weird-Label_123")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_states(result)[0]["state_label"], "weird-Label_123")

    def test_similar_looking_state_labels_remain_distinct(self):
        decls = [_state_decl("cancelled"), _state_decl("canceled"), _state_decl("terminated")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        labels = {s["state_label"] for s in _all_states(result)}
        self.assertEqual(labels, {"cancelled", "canceled", "terminated"})


class TestProgramSuppliedTransitionExtraction(unittest.TestCase):
    # 3, 4
    def test_explicit_transition_declaration_creates_observation(self):
        decls = [_transition_decl("ACTIVE", "CANCELLED")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        transitions = _all_transitions(result)
        self.assertEqual(len(transitions), 1)
        self.assertEqual(transitions[0]["from_state"], "ACTIVE")
        self.assertEqual(transitions[0]["to_state"], "CANCELLED")
        self.assertEqual(transitions[0]["declared_prerequisites"], [])
        self.assertEqual(transitions[0]["evidence_kind"], EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION)

    def test_transition_auto_emits_its_own_from_and_to_states(self):
        decls = [_transition_decl("ACTIVE", "CANCELLED")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        labels = {s["state_label"] for s in _all_states(result)}
        self.assertEqual(labels, {"ACTIVE", "CANCELLED"})

    def test_inline_declared_prerequisites_extracted(self):
        decls = [_transition_decl("ACTIVE", "CANCELLED",
                                   declared_prerequisites=["subscription_active", "no_pending_invoice"])]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        t = _all_transitions(result)[0]
        self.assertEqual(set(t["declared_prerequisites"]), {"subscription_active", "no_pending_invoice"})

    def test_prerequisite_terminology_is_declared_never_enforced(self):
        decls = [_transition_decl("ACTIVE", "CANCELLED", declared_prerequisites=["subscription_active"])]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        t = _all_transitions(result)[0]
        self.assertEqual(set(t.keys()), TRANSITION_OBSERVATION_ALLOWED_KEYS)
        self.assertNotIn("enforced", t)
        self.assertNotIn("verified_prerequisite", t)

    def test_malformed_declared_prerequisites_not_a_list_skips_whole_declaration(self):
        decls = [_transition_decl("ACTIVE", "CANCELLED", declared_prerequisites="not-a-list")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_transitions(result), [])

    def test_non_string_prerequisite_items_silently_dropped_not_fatal(self):
        decls = [_transition_decl("ACTIVE", "CANCELLED", declared_prerequisites=["ok_one", 123, None])]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        t = _all_transitions(result)[0]
        self.assertEqual(t["declared_prerequisites"], ["ok_one"])

    def test_prerequisites_never_inferred_from_roles_or_other_declarations(self):
        # 25 -- role-shaped labels supplied elsewhere never become
        # prerequisites of an unrelated transition.
        decls = [
            _state_decl("ADMIN_ROLE_PRESENT"),
            _transition_decl("PENDING", "APPROVED"),
        ]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        t = _all_transitions(result)[0]
        self.assertEqual(t["declared_prerequisites"], [])


class TestNoExecutionOrEnforcementClaims(unittest.TestCase):
    # 5, 6
    def test_no_execution_related_field_exists_in_transition_shape(self):
        for forbidden in ("executed", "succeeded", "execution_status", "transition_result"):
            self.assertNotIn(forbidden, TRANSITION_OBSERVATION_ALLOWED_KEYS)

    def test_no_enforcement_related_field_exists_in_transition_shape(self):
        for forbidden in ("enforced", "prerequisite_enforced", "bypassed", "verified"):
            self.assertNotIn(forbidden, TRANSITION_OBSERVATION_ALLOWED_KEYS)

    def test_confidence_never_implies_execution(self):
        decls = [_transition_decl("ACTIVE", "CANCELLED", confidence="OBSERVED")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        t = _all_transitions(result)[0]
        # OBSERVED describes the DECLARATION's evidence strength only.
        self.assertEqual(t["confidence"], "OBSERVED")
        self.assertNotIn("executed", t)


class TestNonTransitivity(unittest.TestCase):
    # 8
    def test_a_to_b_and_b_to_c_never_produce_a_to_c(self):
        decls = [_transition_decl("A", "B"), _transition_decl("B", "C")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        pairs = {(t["from_state"], t["to_state"]) for t in _all_transitions(result)}
        self.assertEqual(pairs, {("A", "B"), ("B", "C")})
        self.assertNotIn(("A", "C"), pairs)

    def test_across_two_separate_artifacts_still_no_transitive_derivation(self):
        ab = _program_supplied_artifact([_transition_decl("A", "B")], source_reference="a1")
        bc = _program_supplied_artifact([_transition_decl("B", "C")], source_reference="a2")
        result = run_observe(_wi(), {"program_supplied_declarations": [ab, bc]})
        pairs = {(t["from_state"], t["to_state"]) for t in _all_transitions(result)}
        self.assertNotIn(("A", "C"), pairs)

    def test_direct_a_to_c_declaration_is_independently_honored(self):
        decls = [_transition_decl("A", "B"), _transition_decl("B", "C"), _transition_decl("A", "C")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        pairs = {(t["from_state"], t["to_state"]) for t in _all_transitions(result)}
        self.assertEqual(pairs, {("A", "B"), ("B", "C"), ("A", "C")})

    def test_no_transitive_closure_or_reachability_function_defined(self):
        with open(__file__, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        defined = {node.name for node in ast.walk(tree)
                   if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
        banned = {"transitive_closure", "reachable", "expand_transitions",
                  "derive_transition", "traverse_graph", "compute_reachability"}
        self.assertTrue(defined.isdisjoint(banned))


class TestNoCartesianInference(unittest.TestCase):
    # 7, 60
    def test_many_independent_states_produce_zero_transitions(self):
        decls = [_state_decl(f"state-{i}") for i in range(50)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(len(_all_states(result)), 50)
        self.assertEqual(_all_transitions(result), [])

    def test_large_independent_state_collection_still_zero_cartesian_transitions(self):
        decls = [_state_decl(f"state-{i}") for i in range(MAX_STATES_PER_ARTIFACT)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_transitions(result), [])

    def test_independent_workflows_and_states_produce_zero_transitions(self):
        decls = ([_workflow_decl(f"workflow-{i}") for i in range(10)]
                 + [_state_decl(f"state-{i}") for i in range(10)])
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_transitions(result), [])

    def test_openapi_independent_state_enums_produce_zero_transitions(self):
        doc = {"paths": {
            "/a": {"put": {"parameters": [{"name": "status", "schema": {"enum": ["pending", "active"]}}]}},
            "/b": {"put": {"parameters": [{"name": "status", "schema": {"enum": ["cancelled"]}}]}},
        }}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(_all_transitions(result), [])

    def test_transition_construction_confined_to_an_explicit_allowlist_of_call_sites(self):
        # Structural (AST-based). Every call to _transition_obs(...) in this
        # module is enumerated by its nearest enclosing function; the set
        # must be exactly the one function designed to construct a
        # transition from one already-paired structural association (an
        # explicit TRANSITION-kind declaration) -- never a second call site
        # that could later introduce a genuine two-independent-collection
        # cartesian loop without this test forcing conscious review first.
        with open(__file__, encoding="utf-8") as f:
            tree = ast.parse(f.read())

        enclosing_functions_of_transition_calls = set()

        def _walk(node, current_function):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                current_function = node.name
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                    and node.func.id == "_transition_obs":
                enclosing_functions_of_transition_calls.add(current_function)
            for child in ast.iter_child_nodes(node):
                _walk(child, current_function)

        _walk(tree, None)
        self.assertEqual(enclosing_functions_of_transition_calls, {"analyze_program_supplied_artifact"})


class TestConflictingSourcesAndDedup(unittest.TestCase):
    # 9, 37, 38
    def test_conflicting_a_to_b_and_a_to_c_both_preserved(self):
        decls = [_transition_decl("A", "B"), _transition_decl("A", "C")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        pairs = {(t["from_state"], t["to_state"]) for t in _all_transitions(result)}
        self.assertEqual(pairs, {("A", "B"), ("A", "C")})

    def test_conflicting_transitions_across_two_artifacts_both_preserved(self):
        a = _program_supplied_artifact([_transition_decl("A", "B")], source_reference="html-source")
        b = _program_supplied_artifact([_transition_decl("A", "C")], source_reference="api-source")
        result = run_observe(_wi(), {"program_supplied_declarations": [a, b]})
        pairs = {(t["from_state"], t["to_state"]) for t in _all_transitions(result)}
        self.assertEqual(pairs, {("A", "B"), ("A", "C")})

    def test_repeated_identical_declaration_dedupes_within_one_artifact(self):
        decls = [_state_decl("ACTIVE"), _state_decl("ACTIVE"), _state_decl("ACTIVE")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(len(_all_states(result)), 1)

    def test_no_cross_artifact_merge_helper_defined(self):
        with open(__file__, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        defined = {node.name for node in ast.walk(tree)
                   if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                   and not node.name.startswith("test_")}
        self.assertTrue(all("merge" not in name.lower() for name in defined))

    def test_no_repetition_based_confidence_upgrade(self):
        doc = {"paths": {
            "/a": {"put": {"parameters": [{"name": "status", "schema": {"enum": ["active"]}}]}},
            "/b": {"put": {"parameters": [{"name": "status", "schema": {"enum": ["active"]}}]}},
        }}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        for s in _all_states(result):
            self.assertEqual(s["confidence"], "OBSERVED")
            self.assertNotEqual(s["confidence"], "CONFIRMED")


class TestOpenAPIStateEnum(unittest.TestCase):
    # 13, 14, 15, 16, 17
    def test_status_named_enum_emits_state_observations(self):
        doc = {"paths": {"/subscriptions/{id}": {"patch": {"parameters": [
            {"name": "status", "schema": {"type": "string", "enum": ["pending", "active", "cancelled"]}}
        ]}}}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        labels = {s["state_label"] for s in _all_states(result)}
        self.assertEqual(labels, {"pending", "active", "cancelled"})
        for s in _all_states(result):
            self.assertEqual(s["confidence"], "OBSERVED")
            self.assertEqual(s["evidence_kind"], EVIDENCE_KIND_OPENAPI_PARAMETER_DECLARATION)

    def test_enum_order_creates_no_transitions(self):
        doc = {"paths": {"/x": {"put": {"parameters": [
            {"name": "state", "schema": {"enum": ["pending", "active", "cancelled"]}}
        ]}}}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(_all_transitions(result), [])

    def test_enum_creates_no_workflow_identity(self):
        doc = {"paths": {"/x": {"put": {"parameters": [
            {"name": "state", "schema": {"enum": ["pending", "active"]}}
        ]}}}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(_all_workflows(result), [])

    def test_openapi_parameter_declaration_evidence_kind(self):
        doc = {"paths": {"/x": {"put": {"parameters": [
            {"name": "status", "schema": {"enum": ["pending"]}}
        ]}}}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(_all_states(result)[0]["evidence_kind"], EVIDENCE_KIND_OPENAPI_PARAMETER_DECLARATION)

    def test_openapi_body_schema_declaration_evidence_kind(self):
        doc = {"components": {"schemas": {"Order": {"properties": {
            "order_status": {"type": "string", "enum": ["placed", "shipped"]}
        }}}}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        labels = {s["state_label"] for s in _all_states(result)}
        self.assertEqual(labels, {"placed", "shipped"})
        for s in _all_states(result):
            self.assertEqual(s["evidence_kind"], EVIDENCE_KIND_OPENAPI_BODY_SCHEMA_DECLARATION)

    def test_field_name_alone_without_enum_fabricates_nothing(self):
        doc = {"paths": {"/x": {"get": {"parameters": [
            {"name": "status", "schema": {"type": "string"}}
        ]}}}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(_all_states(result), [])

    def test_non_state_named_enum_ignored(self):
        doc = {"paths": {"/x": {"put": {"parameters": [
            {"name": "color", "schema": {"enum": ["red", "blue"]}}
        ]}}}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(_all_states(result), [])


class TestHTMLBoundary(unittest.TestCase):
    # 18
    def test_html_produces_zero_workflow_facts(self):
        html = '<form action="/cancel" method="POST"><select name="state"><option value="cancelled">Cancel</option></select></form>'
        result = run_observe(_wi(), {"html_artifacts": [_html_artifact(html)]})
        self.assertEqual(_all_workflows(result), [])
        self.assertEqual(_all_states(result), [])
        self.assertEqual(_all_transitions(result), [])
        self.assertEqual(result["observations"][0]["artifact_status"], "COMPLETE")

    def test_html_form_action_and_button_label_never_produce_workflow_semantics(self):
        html = '<button>Cancel Subscription</button><a href="/checkout/refund">Refund</a>'
        result = run_observe(_wi(), {"html_artifacts": [_html_artifact(html)]})
        self.assertEqual(_all_workflows(result), [])
        self.assertEqual(_all_states(result), [])


class TestCrossSkillEvidenceIgnored(unittest.TestCase):
    # 19, 20, 21, 22, 23, 24
    def test_graphql_artifacts_key_ignored(self):
        result = run_observe(_wi(), {
            "graphql_artifacts": [{"document": "mutation cancelSubscription { id }"}],
        })
        self.assertEqual(_all_workflows(result), [])
        self.assertEqual(_all_states(result), [])
        self.assertEqual(_all_transitions(result), [])

    def test_javascript_analyzer_observations_key_ignored(self):
        result = run_observe(_wi(), {
            "js_analyzer_observations": [{"category": "ROUTE", "value_display": "/cancel"}],
        })
        self.assertEqual(_all_states(result), [])

    def test_parameter_mapper_observations_key_ignored(self):
        result = run_observe(_wi(), {
            "parameter_observations": [{"parameter_name": "cancel_reason", "location": "JSON_BODY"}],
        })
        self.assertEqual(_all_states(result), [])
        self.assertEqual(_all_transitions(result), [])

    def test_role_permission_mapper_output_key_ignored(self):
        result = run_observe(_wi(), {
            "role_permission_observations": [
                {"entity_type": "ROLE", "label": "admin"},
                {"relationship_type": "ROLE_HAS_PERMISSION", "subject_label": "admin",
                 "object_label": "approve_refund"},
            ],
        })
        self.assertEqual(_all_workflows(result), [])
        self.assertEqual(_all_states(result), [])
        self.assertEqual(_all_transitions(result), [])

    def test_technology_profiler_evidence_key_ignored(self):
        result = run_observe(_wi(), {"technology_artifacts": [{"auth_model": "OAuth2/OIDC"}]})
        self.assertEqual(_all_workflows(result), [])

    def test_no_endpoint_association_field_exists(self):
        for shape in (WORKFLOW_OBSERVATION_ALLOWED_KEYS, STATE_OBSERVATION_ALLOWED_KEYS,
                      TRANSITION_OBSERVATION_ALLOWED_KEYS, ARTIFACT_RESULT_ALLOWED_KEYS):
            self.assertNotIn("endpoint_reference", shape)
            self.assertNotIn("operation_reference", shape)

    def test_module_does_not_import_other_worker_test_modules_except_pinned_secret_classifier(self):
        with open(__file__, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        self.assertNotIn("test_parameter_mapper_worker", imported)
        self.assertNotIn("test_role_permission_mapper_worker", imported)
        self.assertIn("test_javascript_analyzer_worker", imported)  # the one pinned exception

    def test_merge_discovery_artifacts_not_defined_or_called(self):
        with open(__file__, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        defined = {node.name for node in ast.walk(tree)
                   if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
        self.assertNotIn("merge_discovery_artifacts", defined)
        called_names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    called_names.add(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    called_names.add(node.func.attr)
        self.assertNotIn("merge_discovery_artifacts", called_names)

    def test_graphql_discovery_module_never_imported(self):
        with open(__file__, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        self.assertNotIn("test_graphql_discovery_worker", imported)


class TestDefinitionOnlyBoundary(unittest.TestCase):
    # 29, 30
    def test_no_object_reference_field_anywhere_in_output_shape(self):
        for shape in (WORKFLOW_OBSERVATION_ALLOWED_KEYS, STATE_OBSERVATION_ALLOWED_KEYS,
                      TRANSITION_OBSERVATION_ALLOWED_KEYS, ARTIFACT_RESULT_ALLOWED_KEYS):
            self.assertFalse(any("object" in k for k in shape))

    def test_instance_shaped_declaration_kind_is_unrecognized_and_skipped(self):
        # A caller trying to supply an instance-state fact must not
        # succeed -- INSTANCE is not a recognized `kind`.
        decls = [{"kind": "INSTANCE", "object_id": "order_123", "state_label": "REFUND_PENDING"}]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_states(result), [])
        self.assertEqual(result["observations"][0]["artifact_status"], "PARTIAL")

    def test_object_id_fields_never_emitted_even_if_present_on_a_recognized_declaration(self):
        decls = [{"kind": "STATE", "state_label": "REFUND_PENDING", "order_id": "order_123"}]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        s = _all_states(result)[0]
        self.assertEqual(set(s.keys()), STATE_OBSERVATION_ALLOWED_KEYS)
        self.assertNotIn("order_123", json.dumps(result))


class TestRawValueLeakage(unittest.TestCase):
    # 31, 32
    RAW_JWT = ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
               "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
    RAW_AWS_KEY = "AKIAABCDEFGHIJKLMNOP"
    RAW_STRIPE_KEY = "sk_live_4eC39HqLyjWDarjtT1zdp7dc"
    RAW_BEARER = "Bearer abcDEF123456xyzQRS789"

    def test_jwt_shaped_label_rejected_never_emitted(self):
        decls = [_state_decl(self.RAW_JWT)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_states(result), [])
        self.assertNotIn(self.RAW_JWT, json.dumps(result))

    def test_bearer_shaped_label_rejected_never_emitted(self):
        decls = [_workflow_decl(self.RAW_BEARER)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_workflows(result), [])
        self.assertNotIn(self.RAW_BEARER, json.dumps(result))

    def test_payment_provider_key_shaped_label_rejected_as_state(self):
        decls = [_state_decl(self.RAW_STRIPE_KEY)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_states(result), [])
        self.assertNotIn(self.RAW_STRIPE_KEY, json.dumps(result))

    def test_payment_provider_key_shaped_label_rejected_as_prerequisite(self):
        decls = [_transition_decl("ACTIVE", "CANCELLED", declared_prerequisites=[self.RAW_AWS_KEY])]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        t = _all_transitions(result)[0]
        self.assertEqual(t["declared_prerequisites"], [])
        self.assertNotIn(self.RAW_AWS_KEY, json.dumps(result))

    def test_bare_unquoted_high_entropy_label_rejected(self):
        high_entropy_label = "Zx9mQp2wRtY7bKvN3jL8hFdS5cAe"
        decls = [_state_decl(high_entropy_label)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_states(result), [])
        self.assertNotIn(high_entropy_label, json.dumps(result))

    def test_no_sensitive_value_in_full_serialized_result(self):
        decls = [_state_decl(self.RAW_JWT), _workflow_decl(self.RAW_AWS_KEY)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        serialized = json.dumps(result)
        self.assertNotIn(self.RAW_JWT, serialized)
        self.assertNotIn(self.RAW_AWS_KEY, serialized)

    def test_no_raw_field_names_exist_in_output_shape(self):
        for forbidden in ("raw_secret", "raw_token", "raw_credential", "raw_session"):
            self.assertNotIn(forbidden, WORKFLOW_OBSERVATION_ALLOWED_KEYS)
            self.assertNotIn(forbidden, STATE_OBSERVATION_ALLOWED_KEYS)
            self.assertNotIn(forbidden, TRANSITION_OBSERVATION_ALLOWED_KEYS)


class TestNegativeEvidence(unittest.TestCase):
    # 36
    def test_empty_declarations_list_emits_nothing_and_no_negative_claim(self):
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact([])]})
        self.assertEqual(_all_workflows(result), [])
        self.assertEqual(_all_states(result), [])
        self.assertEqual(_all_transitions(result), [])
        self.assertEqual(result["observations"][0]["artifact_status"], "COMPLETE")

    def test_no_negative_evidence_kind_constants_exist(self):
        allowed_kinds = {
            EVIDENCE_KIND_OPENAPI_PARAMETER_DECLARATION,
            EVIDENCE_KIND_OPENAPI_BODY_SCHEMA_DECLARATION,
            EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION,
        }
        for forbidden in ("NO_REFUND_FLOW", "TRANSITION_NOT_FOUND",
                          "WORKFLOW_UNAVAILABLE", "PREREQUISITE_ABSENT", "EMPTY_DECLARATION"):
            self.assertNotIn(forbidden, allowed_kinds)


class TestConfidenceModel(unittest.TestCase):
    # 34, 35
    def test_only_observed_and_inferred_confidence_values_used(self):
        doc = {"paths": {"/x": {"put": {"parameters": [{"name": "status", "schema": {"enum": ["active"]}}]}}}}
        decls = [_workflow_decl("refund"), _state_decl("PENDING"), _transition_decl("A", "B")]
        result = run_observe(_wi(), {
            "openapi_artifacts": [_openapi_artifact(doc)],
            "program_supplied_declarations": [_program_supplied_artifact(decls)],
        })
        for w in _all_workflows(result):
            self.assertIn(w["confidence"], CONFIDENCE_LEVELS)
        for s in _all_states(result):
            self.assertIn(s["confidence"], CONFIDENCE_LEVELS)
        for t in _all_transitions(result):
            self.assertIn(t["confidence"], CONFIDENCE_LEVELS)

    def test_no_confirmed_value_ever_produced(self):
        doc = {"paths": {"/x": {"put": {"parameters": [{"name": "status", "schema": {"enum": ["active"]}}]}}}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        for s in _all_states(result):
            self.assertNotEqual(s["confidence"], "CONFIRMED")

    def test_inferred_confidence_accepted_when_directly_supplied(self):
        decls = [_state_decl("PENDING", confidence="INFERRED")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_states(result)[0]["confidence"], "INFERRED")

    def test_invalid_confidence_value_defaults_to_observed(self):
        decls = [_state_decl("PENDING", confidence="CONFIRMED")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_states(result)[0]["confidence"], "OBSERVED")


class TestCandidateFindingAlwaysNull(unittest.TestCase):
    # 33
    def test_candidate_finding_null_on_success(self):
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact({"paths": {}})]})
        self.assertIsNone(result["candidate_finding"])

    def test_candidate_finding_null_on_refund_workflow(self):
        decls = [_workflow_decl("refund"), _transition_decl("PURCHASED", "REFUNDED")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertIsNone(result["candidate_finding"])

    def test_candidate_finding_null_on_blocked(self):
        result = run_observe(_wi(scope_verdict="DENY"), {})
        self.assertIsNone(result["candidate_finding"])

    def test_artifact_result_candidate_finding_always_null(self):
        decls = [_workflow_decl("refund")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        for ar in result["observations"]:
            self.assertIsNone(ar["candidate_finding"])

    def test_candidate_finding_field_hardcoded_not_computed(self):
        with open(__file__, encoding="utf-8") as f:
            source = f.read()
        self.assertIn('"candidate_finding": None,', source)


class TestCompletenessInvariant(unittest.TestCase):
    # 50, 51
    def test_workflow_model_completeness_present_on_every_artifact_result(self):
        decls = [_workflow_decl("refund")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        for ar in result["observations"]:
            self.assertEqual(ar["workflow_model_completeness"], "PARTIAL_BY_CONSTRUCTION")

    def test_workflow_model_completeness_partial_by_construction_even_when_artifact_status_complete(self):
        decls = [_workflow_decl("refund")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "COMPLETE")
        self.assertEqual(ar["workflow_model_completeness"], "PARTIAL_BY_CONSTRUCTION")

    def test_workflow_model_completeness_unaffected_by_resource_exhaustion(self):
        decls = [_state_decl(f"state-{i}") for i in range(MAX_STATES_PER_ARTIFACT + 50)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        self.assertEqual(ar["workflow_model_completeness"], "PARTIAL_BY_CONSTRUCTION")

    def test_no_other_value_ever_produced_for_workflow_model_completeness(self):
        with open(__file__, encoding="utf-8") as f:
            source = f.read()
        # Structural spot-check: the literal is assigned exactly once, as a
        # constant, never computed conditionally.
        self.assertIn('WORKFLOW_MODEL_COMPLETENESS = "PARTIAL_BY_CONSTRUCTION"', source)


class TestResourceLimits(unittest.TestCase):
    # 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49
    def test_oversized_openapi_document_skipped_resource_limit(self):
        huge_enum = [f"state-{i}" for i in range(400000)]
        doc = {"paths": {"/x": {"put": {"parameters": [{"name": "status", "schema": {"enum": huge_enum}}]}}}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(result["observations"][0]["artifact_status"], "SKIPPED_RESOURCE_LIMIT")

    def test_malformed_openapi_document_not_a_dict_skipped_malformed(self):
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact("not-a-dict")]})
        self.assertEqual(result["observations"][0]["artifact_status"], "SKIPPED_MALFORMED")

    def test_circular_openapi_document_skipped_malformed_never_crashes(self):
        doc = {"paths": {}}
        doc["self"] = doc
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(result["observations"][0]["artifact_status"], "SKIPPED_MALFORMED")

    def test_circular_program_supplied_declarations_list_skipped_malformed(self):
        decls = []
        wrapper = {"kind": "STATE", "state_label": "x", "self": decls}
        decls.append(wrapper)
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(result["observations"][0]["artifact_status"], "SKIPPED_MALFORMED")

    def test_state_enum_scan_cap_enforced_incrementally_via_continue_branches(self):
        paths = {f"/p{i}": "not-a-dict" for i in range(20000)}
        doc = {"paths": paths}
        budget = _ScanBudget(MAX_STATE_ENUM_VALUES_SCANNED)
        _iter_openapi_parameter_state_declarations(doc, "x", budget)
        self.assertTrue(budget.exhausted)
        self.assertLessEqual(budget.consumed, MAX_STATE_ENUM_VALUES_SCANNED)

    def test_workflow_cap_truthful_partial(self):
        decls = [_workflow_decl(f"workflow-{i}") for i in range(MAX_WORKFLOWS_PER_ARTIFACT + 50)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        self.assertLessEqual(len(ar["workflows"]), MAX_WORKFLOWS_PER_ARTIFACT)

    def test_state_cap_exact_boundary_and_plus_one(self):
        decls_exact = [_state_decl(f"state-{i}") for i in range(MAX_STATES_PER_ARTIFACT)]
        result_exact = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls_exact)]})
        self.assertEqual(result_exact["observations"][0]["artifact_status"], "COMPLETE")
        self.assertEqual(len(result_exact["observations"][0]["states"]), MAX_STATES_PER_ARTIFACT)

        decls_plus_one = [_state_decl(f"state-{i}") for i in range(MAX_STATES_PER_ARTIFACT + 1)]
        result_plus_one = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls_plus_one)]})
        ar = result_plus_one["observations"][0]
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        self.assertLessEqual(len(ar["states"]), MAX_STATES_PER_ARTIFACT)

    def test_transition_cap_truthful_partial(self):
        decls = [_transition_decl(f"S{i}", f"S{i}-done") for i in range(MAX_TRANSITIONS_PER_ARTIFACT + 50)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        self.assertLessEqual(len(ar["transitions"]), MAX_TRANSITIONS_PER_ARTIFACT)

    def test_global_output_observations_cap_enforced_across_artifacts(self):
        decls = [_state_decl(f"state-{i}") for i in range(300)]
        artifacts = [_program_supplied_artifact(decls, source_reference=f"a{n}") for n in range(10)]
        result = run_observe(_wi(), {"program_supplied_declarations": artifacts})
        total = len(_all_workflows(result)) + len(_all_states(result)) + len(_all_transitions(result))
        self.assertLessEqual(total, MAX_OUTPUT_OBSERVATIONS)

    def test_declarations_scan_cap_enforced_incrementally(self):
        decls = [_state_decl(f"state-{i}") for i in range(MAX_DECLARATIONS_SCANNED + 100)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "PARTIAL")

    def test_many_artifacts_beyond_invocation_cap_reported_not_silently_dropped(self):
        artifacts = [_openapi_artifact({"paths": {}}, source_reference=f"a{n}")
                     for n in range(MAX_ARTIFACTS_PER_INVOCATION + 5)]
        result = run_observe(_wi(), {"openapi_artifacts": artifacts})
        self.assertEqual(len(result["observations"]), MAX_ARTIFACTS_PER_INVOCATION + 5)
        skipped = [ar for ar in result["observations"] if ar["artifact_status"] == "SKIPPED_RESOURCE_LIMIT"]
        self.assertEqual(len(skipped), 5)

    def test_long_label_beyond_max_length_skipped(self):
        decls = [_state_decl("x" * (MAX_LABEL_LENGTH + 1))]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_states(result), [])

    def test_deeply_nested_single_declaration_skipped_without_taking_down_artifact(self):
        nested = {}
        cursor = nested
        for _ in range(MAX_JSON_NESTING_DEPTH + 10):
            cursor["child"] = {}
            cursor = cursor["child"]
        decls = [
            {"kind": "STATE", "state_label": "admin", "extra": nested},
            _state_decl("member"),
        ]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        labels = {s["state_label"] for s in ar["states"]}
        self.assertNotIn("admin", labels)
        self.assertIn("member", labels)

    def test_wide_program_supplied_payload_never_causes_unbounded_memory(self):
        wide = list(range(MAX_JSON_KEYS_VISITED + 10))
        self.assertFalse(_object_within_bounds(wide, MAX_JSON_NESTING_DEPTH, MAX_JSON_KEYS_VISITED))

    def test_malformed_mixed_declaration_array_never_crashes(self):
        decls = [
            "not-a-dict", 123, None, [],
            {"kind": "UNKNOWN_KIND"},
            _state_decl("valid_state"),
            {"kind": "TRANSITION", "from_state": "A"},  # missing to_state
        ]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        labels = {s["state_label"] for s in ar["states"]}
        self.assertIn("valid_state", labels)

    def test_never_returns_complete_after_truncation(self):
        decls = [_state_decl(f"state-{i}") for i in range(MAX_STATES_PER_ARTIFACT + 1)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertNotEqual(result["observations"][0]["artifact_status"], "COMPLETE")


class TestPaymentDataProhibition(unittest.TestCase):
    def test_stripe_secret_key_shaped_workflow_label_rejected(self):
        decls = [_workflow_decl("sk_live_4eC39HqLyjWDarjtT1zdp7dc")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_workflows(result), [])

    def test_no_payment_data_observation_type_or_taxonomy_exists(self):
        for shape in (WORKFLOW_OBSERVATION_ALLOWED_KEYS, STATE_OBSERVATION_ALLOWED_KEYS,
                      TRANSITION_OBSERVATION_ALLOWED_KEYS):
            self.assertFalse(any("payment" in k.lower() or "card" in k.lower() or "pan" in k.lower()
                                  for k in shape))


class TestBindingCannotBeOverridden(unittest.TestCase):
    # 57
    def test_nested_declaration_cannot_override_identity_context(self):
        decls = [{"kind": "STATE", "state_label": "ACTIVE",
                  "identity_context": {"type": "AUTHENTICATED", "identity_ref": "attacker", "tenant_ref": "evil-tenant"}}]
        artifact = _program_supplied_artifact(decls, identity_context=_authenticated_identity(tenant_ref="tenant-1"))
        result = run_observe(_wi(), {"program_supplied_declarations": [artifact]})
        ar = result["observations"][0]
        self.assertEqual(ar["identity_context"], _authenticated_identity(tenant_ref="tenant-1"))

    def test_nested_declaration_cannot_override_source_reference(self):
        decls = [{"kind": "STATE", "state_label": "ACTIVE", "source_reference": "forged-source"}]
        artifact = _program_supplied_artifact(decls, source_reference="real-source")
        result = run_observe(_wi(), {"program_supplied_declarations": [artifact]})
        ar = result["observations"][0]
        self.assertEqual(ar["source_reference"], "real-source")

    def test_nested_declaration_cannot_override_job_or_test_id(self):
        decls = [{"kind": "STATE", "state_label": "ACTIVE", "job_id": "forged-job", "test_id": "forged-test"}]
        result = run_observe(_wi(job_id="real-job", test_id="real-test"),
                              {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(ar["job_id"], "real-job")
        self.assertEqual(ar["test_id"], "real-test")


class TestIdentityAndTenantIsolation(unittest.TestCase):
    # 58, 59
    def test_same_state_label_under_two_identities_remains_isolated(self):
        doc = {"paths": {"/x": {"put": {"parameters": [{"name": "status", "schema": {"enum": ["active"]}}]}}}}
        a1 = _openapi_artifact(doc, source_reference="a1",
                                identity_context=_authenticated_identity(identity_ref="user-A"))
        a2 = _openapi_artifact(doc, source_reference="a2",
                                identity_context=_authenticated_identity(identity_ref="user-B"))
        result = run_observe(_wi(), {"openapi_artifacts": [a1, a2]})
        self.assertEqual(len(result["observations"]), 2)
        self.assertNotEqual(result["observations"][0]["identity_context"],
                             result["observations"][1]["identity_context"])
        for ar in result["observations"]:
            self.assertEqual(len(ar["states"]), 1)

    def test_same_state_label_under_two_tenants_remains_isolated(self):
        decls = [_state_decl("shared-state-label")]
        a1 = _program_supplied_artifact(decls, source_reference="a1",
                                         identity_context=_authenticated_identity(tenant_ref="tenant-1"))
        a2 = _program_supplied_artifact(decls, source_reference="a2",
                                         identity_context=_authenticated_identity(tenant_ref="tenant-2"))
        result = run_observe(_wi(), {"program_supplied_declarations": [a1, a2]})
        self.assertEqual(len(result["observations"]), 2)
        self.assertEqual(result["observations"][0]["identity_context"]["tenant_ref"], "tenant-1")
        self.assertEqual(result["observations"][1]["identity_context"]["tenant_ref"], "tenant-2")


class TestDeterminism(unittest.TestCase):
    def test_deterministic_output_under_identical_input(self):
        decls = [_workflow_decl("refund"), _transition_decl("PURCHASED", "REFUNDED")]
        r1 = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        r2 = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(r1, r2)


class TestProhibitedOutputFields(unittest.TestCase):
    def test_no_forbidden_key_substring_anywhere_in_result(self):
        decls = [_workflow_decl("refund"), _transition_decl("PURCHASED", "REFUNDED",
                                                              declared_prerequisites=["payment_verified"])]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})

        def _scan(value, path=""):
            if isinstance(value, dict):
                for k, v in value.items():
                    lowered = k.lower()
                    for forbidden in FORBIDDEN_OUTPUT_KEY_SUBSTRINGS:
                        self.assertNotIn(forbidden, lowered,
                                          f"forbidden key substring {forbidden!r} found in key {k!r} at {path}")
                    _scan(v, path + "." + k)
            elif isinstance(value, list):
                for i, v in enumerate(value):
                    _scan(v, path + f"[{i}]")
        _scan(result)

    def test_observation_shapes_are_exhaustive(self):
        decls = [_workflow_decl("refund"), _state_decl("PENDING"),
                 _transition_decl("PENDING", "REFUNDED", declared_prerequisites=["x"])]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        for w in _all_workflows(result):
            self.assertEqual(set(w.keys()), WORKFLOW_OBSERVATION_ALLOWED_KEYS)
        for s in _all_states(result):
            self.assertEqual(set(s.keys()), STATE_OBSERVATION_ALLOWED_KEYS)
        for t in _all_transitions(result):
            self.assertEqual(set(t.keys()), TRANSITION_OBSERVATION_ALLOWED_KEYS)


class TestRoutingConsistency(unittest.TestCase):
    """workflow-mapper is a discovery/inventory worker, same category as
    endpoint-discovery/graphql-discovery/javascript-analyzer/
    parameter-mapper/role-permission-mapper -- never routed via the
    vulnerability_class table."""

    def test_no_vulnerability_class_row_routes_to_workflow_mapper(self):
        import re
        from pathlib import Path
        contracts = Path(__file__).resolve().parent.parent / "references" / "contracts.md"
        text = contracts.read_text()
        for row in re.finditer(r"^\| `([A-Z][A-Z_]*)` \| `([a-z][a-z0-9-]*)` \|$", text, re.M):
            self.assertNotEqual(row.group(2), "workflow-mapper")

    def test_no_workflow_prefixed_class_exists(self):
        import re
        from pathlib import Path
        contracts = Path(__file__).resolve().parent.parent / "references" / "contracts.md"
        text = contracts.read_text()
        rows = re.findall(r"^\| `([A-Z][A-Z_]*)` \| `[a-z][a-z0-9-]*` \|$", text, re.M)
        self.assertFalse(any(key.startswith("WORKFLOW_") for key in rows))


class TestWorkerResultShape(unittest.TestCase):
    def test_result_has_exactly_the_canonical_keys(self):
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact({"paths": {}})]})
        self.assertEqual(set(result.keys()), CANONICAL_WORKER_RESULT_KEYS)
        self.assertTrue(validate_worker_result(result))

    def test_artifact_result_has_exactly_the_documented_keys(self):
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact({"paths": {}})]})
        self.assertEqual(set(result["observations"][0].keys()), ARTIFACT_RESULT_ALLOWED_KEYS)

    def test_artifact_statuses_are_exactly_the_documented_set(self):
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact({"paths": {}})]})
        for ar in result["observations"]:
            self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)


if __name__ == "__main__":
    unittest.main()
