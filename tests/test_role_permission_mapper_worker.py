"""
Mocked unit/adversarial tests for the role-permission-mapper worker
(Skill 15), built against .claude/skills/role-permission-mapper/SKILL.md
and references/contracts.md.

Like every other worker test file in this suite, this is a pure, executable
encoding of the worker's documented decision logic -- not an LLM invocation.
Skill 15 v1 is PASSIVE-ONLY: there is exactly one mode (OBSERVE), no
transport dependency exists anywhere in this module, and there is no
ACTIVE/REQUEST counterpart to implement. This file IS the reference
implementation (matching test_javascript_analyzer_worker.py's and
test_parameter_mapper_worker.py's own convention), not a separate
`workers/` module -- this project keeps no non-test Python package for
these worker skills; the SKILL.md prose is what an LLM subagent follows,
and this file is what mechanically proves that prose's decision rules are
internally consistent and safe.

Narrow V1 (accepted repository-grounding decision): no captured HTTP/API
response-body evidence convention, no UI text/capability extraction, no
consumption of Skill 12/13/14 evidence. See SKILL.md "Why V1 is narrow".

No sockets are opened; no network access occurs; this module contains no
HTTP client, no socket call, no subprocess invocation of any kind.

Run with: python3 -m unittest tests.test_role_permission_mapper_worker -v
(or directly: python3 tests/test_role_permission_mapper_worker.py)
"""

from __future__ import annotations

import ast
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))

from test_worker_eligibility import validate_worker_result  # noqa: E402

# One reused primitive, not a data handoff (SKILL.md "Skill 13/14
# boundary"): Skill 13's own frozen secret-shape detector, imported
# directly so a label matching a credential format signature is rejected
# before it can become part of an Entity/Relationship. This module never
# imports anything else from javascript-analyzer or parameter-mapper, and
# never reads their evidence/observation output.
from test_javascript_analyzer_worker import _iter_secret_candidates  # noqa: E402

CANONICAL_WORKER_RESULT_KEYS = {
    "test_id", "status", "block_reason", "requests_made", "observations",
    "evidence", "candidate_finding", "errors", "warnings", "follow_up_required",
}

# ---------------------------------------------------------------------------
# Resource-safety constants -- PROVISIONAL, see
# .claude/skills/role-permission-mapper/SKILL.md, "Resource-safety bounds".
# Worker-local constants, not a general project-wide primitive.
# ---------------------------------------------------------------------------

MAX_ARTIFACT_BYTES = 5 * 1024 * 1024           # 5 MiB = 5,242,880
MAX_ARTIFACTS_PER_INVOCATION = 20
MAX_ENTITY_LABEL_LENGTH = 256
MAX_ENTITIES_PER_ARTIFACT = 500
MAX_RELATIONSHIPS_PER_ARTIFACT = 500
MAX_OUTPUT_OBSERVATIONS = 2000
MAX_ROLE_PERMISSION_PAIRS_SCANNED = 5000
MAX_MEMBERSHIP_RELATIONSHIPS_SCANNED = 5000
MAX_JSON_NESTING_DEPTH = 20
MAX_JSON_KEYS_VISITED = 5000

CONFIDENCE_LEVELS = {"OBSERVED", "INFERRED"}
ARTIFACT_STATUSES = {"COMPLETE", "PARTIAL", "SKIPPED_RESOURCE_LIMIT", "SKIPPED_MALFORMED"}

ENTITY_TYPES = {
    "IDENTITY", "ROLE", "PERMISSION", "ORGANIZATION", "TEAM", "WORKSPACE",
    "ACCOUNT", "GROUP",
}

RELATIONSHIP_TYPE_SHAPE = {
    "IDENTITY_HAS_ROLE": ("IDENTITY", "ROLE"),
    "IDENTITY_MEMBER_OF_TEAM": ("IDENTITY", "TEAM"),
    "IDENTITY_MEMBER_OF_ORGANIZATION": ("IDENTITY", "ORGANIZATION"),
    "TEAM_BELONGS_TO_ORGANIZATION": ("TEAM", "ORGANIZATION"),
    "WORKSPACE_BELONGS_TO_ORGANIZATION": ("WORKSPACE", "ORGANIZATION"),
    "ROLE_HAS_PERMISSION": ("ROLE", "PERMISSION"),
    "IDENTITY_HAS_PERMISSION": ("IDENTITY", "PERMISSION"),
}
RELATIONSHIP_TYPES = set(RELATIONSHIP_TYPE_SHAPE)

EVIDENCE_KIND_OPENAPI_PARAMETER_DECLARATION = "OPENAPI_PARAMETER_DECLARATION"
EVIDENCE_KIND_OPENAPI_BODY_SCHEMA_DECLARATION = "OPENAPI_BODY_SCHEMA_DECLARATION"
EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION = "PROGRAM_SUPPLIED_DECLARATION"

ENTITY_ALLOWED_KEYS = {
    "entity_type", "label", "confidence", "evidence_kind", "source_location", "notes",
}
RELATIONSHIP_ALLOWED_KEYS = {
    "relationship_type", "subject_type", "subject_label", "object_type",
    "object_label", "confidence", "evidence_kind", "source_location", "notes",
}
ARTIFACT_RESULT_ALLOWED_KEYS = {
    "job_id", "test_id", "asset_id", "source_reference", "source_url",
    "identity_context", "artifact_status", "entities", "relationships",
}

# Forbidden KEY-name substrings anywhere in this worker's output shape --
# never scanned against VALUES (a value like identity_context.type ==
# "AUTHENTICATED" must never trip this, since "authoriz" only matches
# keys, and "AUTHENTICATED" doesn't contain it anyway; this stays a
# key-only scan on principle).
FORBIDDEN_OUTPUT_KEY_SUBSTRINGS = (
    "privilege", "elevat", "can_exercise", "validated_permission",
    "authorization_result", "vulnerab", "severity", "exploit", "impact",
    "raw_secret", "raw_token", "raw_credential", "raw_session",
    "higher_than", "lower_than",
)

_ANON_IDENTITY = {"type": "ANONYMOUS", "identity_ref": None, "tenant_ref": None}


# ---------------------------------------------------------------------------
# Preflight -- OBSERVE-only, identical gate to Skills 13/14 (invariant #7).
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
# Label safety gate -- fail closed. Applied to EVERY entity/relationship
# label before it can be constructed. Rejects (never redacts-and-keeps) a
# label that is not a bounded plain string, or that matches Skill 13's own
# frozen secret-shape detector.
# ---------------------------------------------------------------------------

def _label_ok(label) -> bool:
    if not isinstance(label, str):
        return False
    if not (0 < len(label) <= MAX_ENTITY_LABEL_LENGTH):
        return False
    # Skill 13's generic-entropy matcher (_GENERIC_SECRET_SHAPE_RE, reached
    # via _iter_secret_candidates) requires quoted context -- it is
    # designed to scan JS SOURCE TEXT, where a matched value appears
    # quoted (`apiKey: "...".`). A bare label string has no such quoting,
    # so calling _iter_secret_candidates(label) directly silently skips
    # that matcher for any credential-shaped-but-unquoted label (Level 2
    # adversarial finding). Wrapping the label in quotes before
    # classification lets the exact same frozen Skill 13 detector apply
    # correctly -- this changes nothing about Skill 13's own detector or
    # its output, only how Skill 15 constructs the text it classifies.
    # The format-signature matchers (JWT/AWS/Stripe/PEM/Bearer) already use
    # \b word boundaries and are unaffected by the added quote characters.
    for _ in _iter_secret_candidates(f'"{label}"'):
        return False  # matched at least one secret-like signature
    return True


# ---------------------------------------------------------------------------
# Positive construction -- brand-new dicts listing exactly the allowlisted
# fields. Never a parser-produced dict flowing straight into WorkerResult.
# ---------------------------------------------------------------------------

def _entity(entity_type: str, label: str, confidence: str, evidence_kind: str,
            source_location: str, notes: str = "") -> dict:
    return {
        "entity_type": entity_type, "label": label, "confidence": confidence,
        "evidence_kind": evidence_kind, "source_location": source_location,
        "notes": notes,
    }


def _relationship(relationship_type: str, subject_type: str, subject_label: str,
                   object_type: str, object_label: str, confidence: str,
                   evidence_kind: str, source_location: str, notes: str = "") -> dict:
    return {
        "relationship_type": relationship_type,
        "subject_type": subject_type, "subject_label": subject_label,
        "object_type": object_type, "object_label": object_label,
        "confidence": confidence, "evidence_kind": evidence_kind,
        "source_location": source_location, "notes": notes,
    }


def _dedupe_entities(entities: list[dict]) -> list[dict]:
    """Collapses exact-value repeats within one artifact's entity list to a
    single entry -- repeated occurrence of the same fact (even from
    different declaration indices/enum sites) is still one fact, never ten
    corroborating ones and never an upgrade. Deliberately excludes
    source_location from the key (matching javascript-analyzer's own
    `(category, value_display, fingerprint)` dedup key, which likewise
    excludes source_location) -- two occurrences of the identical
    (entity_type, label, evidence_kind) fact are the same fact regardless
    of exactly where in the artifact each occurrence was found."""
    seen = set()
    out = []
    for e in entities:
        key = (e["entity_type"], e["label"], e["evidence_kind"])
        if key in seen:
            continue
        seen.add(key)
        out.append(e)
    return out


def _dedupe_relationships(relationships: list[dict]) -> list[dict]:
    seen = set()
    out = []
    for r in relationships:
        key = (r["relationship_type"], r["subject_type"], r["subject_label"],
                r["object_type"], r["object_label"], r["evidence_kind"])
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


# ---------------------------------------------------------------------------
# Bounded scan budget -- identical mechanism to Skill 13's _CandidateBudget
# / Skill 14's shared traversal budget, checked incrementally at the top of
# every loop level, including malformed/non-dict/continue branches (the
# exact lesson parameter-mapper's Level 2 audit learned for
# MAX_OPENAPI_OPERATIONS_SCANNED).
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
# source with genuinely open-ended, attacker-shaped nesting). A single
# pathologically wide node is rejected immediately (before its children are
# ever pushed), bounding worst-case stack memory to O(max_keys) rather than
# O(total width) -- not merely a post-hoc counter checked only on pop.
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
# levels). No function in this path calls itself, matching parameter-
# mapper's own "non-recursive traversal is structurally safe regardless of
# cyclic already-parsed input" argument.
# ---------------------------------------------------------------------------

_ROLE_KEYWORDS = ("role", "roles")
_PERMISSION_KEYWORDS = ("permission", "permissions", "scope", "scopes")
# EXACT match against a canonical key-name set (freeze-audit fix; was
# substring containment). A substring check let an unrelated property --
# e.g. `role_permission_audit_log` -- match merely by containing the
# substring "role_permission", and if its `example`/`default` value
# happened to also be a dict[str, list[str]] (an audit log keyed by
# category, unrelated to roles/permissions at all), it fabricated a
# ROLE_HAS_PERMISSION relationship from pure coincidence -- demonstrated
# concretely during the Level-2 freeze audit. Exact match after
# case/hyphen normalization eliminates this false-positive class while
# still matching every canonical name this worker has ever documented or
# tested; per SKILL.md/section 18's explicit instruction to prefer false
# negatives over fabricated relationships, this is a narrowing-only fix,
# never a broadening of keyword coverage.
_ROLE_PERMISSION_MAP_KEYS = frozenset({
    "role_permission", "role_permissions",
    "rolepermission", "rolepermissions",
    "permission_by_role", "permissions_by_role",
    "role_permission_map", "role_permissions_map",
})


def _entity_type_for_name(name) -> str | None:
    if not isinstance(name, str):
        return None
    lowered = name.lower()
    if any(lowered == kw or lowered.endswith("_" + kw) or lowered == kw + "s"
           for kw in ("role",)):
        return "ROLE"
    if lowered in _ROLE_KEYWORDS:
        return "ROLE"
    if lowered in _PERMISSION_KEYWORDS:
        return "PERMISSION"
    return None


def _looks_like_role_permission_map_key(name) -> bool:
    if not isinstance(name, str):
        return False
    lowered = name.lower().replace("-", "_")
    return lowered in _ROLE_PERMISSION_MAP_KEYS


def _schema_enum_values(schema):
    if not isinstance(schema, dict):
        return None
    enum = schema.get("enum")
    if not isinstance(enum, list) or not enum:
        return None
    if not all(isinstance(v, str) for v in enum):
        return None
    return enum


def _iter_openapi_parameter_declarations(document: dict, source_reference: str,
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
                entity_type = _entity_type_for_name(param.get("name"))
                if entity_type is None:
                    continue
                schema = param.get("schema") if isinstance(param.get("schema"), dict) else param
                values = _schema_enum_values(schema)
                if not values:
                    continue
                loc = f"{source_reference}#paths.{path}.{method}.parameters[name={param.get('name')}].schema.enum"
                for v in values:
                    if not budget.take():
                        return out
                    out.append((entity_type, v, EVIDENCE_KIND_OPENAPI_PARAMETER_DECLARATION, loc))
    return out


def _iter_openapi_schema_declarations(document: dict, source_reference: str,
                                       budget: _ScanBudget):
    """Returns (entities, role_permission_pairs)."""
    entities: list[tuple] = []
    pairs: list[tuple] = []
    components = document.get("components")
    schemas = components.get("schemas") if isinstance(components, dict) else None
    if not isinstance(schemas, dict):
        return entities, pairs
    for schema_name, schema_obj in schemas.items():
        if not budget.take():
            return entities, pairs
        if not isinstance(schema_obj, dict):
            continue
        props = schema_obj.get("properties")
        if not isinstance(props, dict):
            continue
        for prop_name, prop_schema in props.items():
            if not budget.take():
                return entities, pairs
            entity_type = _entity_type_for_name(prop_name)
            if entity_type is not None:
                values = _schema_enum_values(prop_schema)
                if values:
                    loc = f"{source_reference}#components.schemas.{schema_name}.properties.{prop_name}.enum"
                    for v in values:
                        if not budget.take():
                            return entities, pairs
                        entities.append((entity_type, v, EVIDENCE_KIND_OPENAPI_BODY_SCHEMA_DECLARATION, loc))
            if _looks_like_role_permission_map_key(prop_name):
                mapping = None
                if isinstance(prop_schema, dict):
                    for k in ("example", "default"):
                        candidate = prop_schema.get(k)
                        if isinstance(candidate, dict):
                            mapping = candidate
                            break
                if isinstance(mapping, dict):
                    loc = f"{source_reference}#components.schemas.{schema_name}.properties.{prop_name}"
                    for role_label, perms in mapping.items():
                        if not budget.take():
                            return entities, pairs
                        if not isinstance(role_label, str) or not isinstance(perms, list):
                            continue
                        for perm_label in perms:
                            if not budget.take():
                                return entities, pairs
                            if not isinstance(perm_label, str):
                                continue
                            pairs.append((role_label, perm_label, loc))
    return entities, pairs


def _iter_top_level_role_permission_map(document: dict, source_reference: str,
                                         budget: _ScanBudget) -> list[tuple]:
    pairs = []
    for key, value in document.items():
        if not budget.take():
            return pairs
        if not _looks_like_role_permission_map_key(key):
            continue
        if not isinstance(value, dict):
            continue
        loc = f"{source_reference}#{key}"
        for role_label, perms in value.items():
            if not budget.take():
                return pairs
            if not isinstance(role_label, str) or not isinstance(perms, list):
                continue
            for perm_label in perms:
                if not budget.take():
                    return pairs
                if not isinstance(perm_label, str):
                    continue
                pairs.append((role_label, perm_label, loc))
    return pairs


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
        "entities": [], "relationships": [],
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
    budget = _ScanBudget(MAX_ROLE_PERMISSION_PAIRS_SCANNED)

    entity_tuples = list(_iter_openapi_parameter_declarations(document, source_reference, budget))
    schema_entity_tuples, schema_pairs = _iter_openapi_schema_declarations(document, source_reference, budget)
    entity_tuples.extend(schema_entity_tuples)
    top_pairs = _iter_top_level_role_permission_map(document, source_reference, budget)

    entities: list[dict] = []
    for entity_type, label, evidence_kind, loc in entity_tuples:
        if not _label_ok(label):
            continue
        entities.append(_entity(entity_type, label, "OBSERVED", evidence_kind, loc))

    relationships: list[dict] = []
    for role_label, perm_label, loc in (schema_pairs + top_pairs):
        if not _label_ok(role_label) or not _label_ok(perm_label):
            continue
        entities.append(_entity("ROLE", role_label, "OBSERVED",
                                 EVIDENCE_KIND_OPENAPI_BODY_SCHEMA_DECLARATION, loc))
        entities.append(_entity("PERMISSION", perm_label, "OBSERVED",
                                 EVIDENCE_KIND_OPENAPI_BODY_SCHEMA_DECLARATION, loc))
        relationships.append(_relationship(
            "ROLE_HAS_PERMISSION", "ROLE", role_label, "PERMISSION", perm_label,
            "OBSERVED", EVIDENCE_KIND_OPENAPI_BODY_SCHEMA_DECLARATION, loc))

    entities = _dedupe_entities(entities)
    relationships = _dedupe_relationships(relationships)

    status = "PARTIAL" if budget.exhausted else "COMPLETE"
    if len(entities) > MAX_ENTITIES_PER_ARTIFACT:
        entities = entities[:MAX_ENTITIES_PER_ARTIFACT]
        status = "PARTIAL"
    if len(relationships) > MAX_RELATIONSHIPS_PER_ARTIFACT:
        relationships = relationships[:MAX_RELATIONSHIPS_PER_ARTIFACT]
        status = "PARTIAL"

    base["entities"] = entities
    base["relationships"] = relationships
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
# fetched, never scraped from a live response (SKILL.md, reusing
# endpoint-discovery's PROGRAM_SUPPLIED pattern).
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
    budget = _ScanBudget(MAX_MEMBERSHIP_RELATIONSHIPS_SCANNED)
    entities: list[dict] = []
    relationships: list[dict] = []
    skipped = 0

    for idx, decl in enumerate(declarations):
        if not budget.take():
            break
        if not isinstance(decl, dict):
            skipped += 1
            continue
        # Nesting/width bound applied per-declaration (not to the whole
        # list): the list's own LENGTH is separately bounded by the
        # budget.take() check above (MAX_MEMBERSHIP_RELATIONSHIPS_SCANNED);
        # this bounds how deeply/widely nested any ONE declaration's own
        # fields are, so a single pathological entry never takes down the
        # rest of an otherwise-legitimate, merely-long declarations list --
        # the same "one malformed entry never crashes the artifact"
        # philosophy parameter-mapper's own GraphQL-variable handling uses.
        if not _object_within_bounds(decl, MAX_JSON_NESTING_DEPTH, MAX_JSON_KEYS_VISITED):
            skipped += 1
            continue
        kind = decl.get("kind")
        confidence = decl.get("confidence", "OBSERVED")
        if confidence not in CONFIDENCE_LEVELS:
            confidence = "OBSERVED"
        loc = f"{source_reference}#declarations[{idx}]"

        if kind == "ENTITY":
            entity_type = decl.get("entity_type")
            label = decl.get("label")
            if entity_type not in ENTITY_TYPES or not _label_ok(label):
                skipped += 1
                continue
            entities.append(_entity(entity_type, label, confidence,
                                     EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION, loc))
        elif kind == "RELATIONSHIP":
            rtype = decl.get("relationship_type")
            subject_type = decl.get("subject_type")
            subject_label = decl.get("subject_label")
            object_type = decl.get("object_type")
            object_label = decl.get("object_label")
            expected_shape = RELATIONSHIP_TYPE_SHAPE.get(rtype)
            if (expected_shape is None
                    or (subject_type, object_type) != expected_shape
                    or not _label_ok(subject_label) or not _label_ok(object_label)):
                skipped += 1
                continue
            relationships.append(_relationship(
                rtype, subject_type, subject_label, object_type, object_label,
                confidence, EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION, loc))
            entities.append(_entity(subject_type, subject_label, confidence,
                                     EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION, loc))
            entities.append(_entity(object_type, object_label, confidence,
                                     EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION, loc))
        else:
            skipped += 1

    entities = _dedupe_entities(entities)
    relationships = _dedupe_relationships(relationships)

    status = "COMPLETE"
    if budget.exhausted or skipped:
        status = "PARTIAL"
    if len(entities) > MAX_ENTITIES_PER_ARTIFACT:
        entities = entities[:MAX_ENTITIES_PER_ARTIFACT]
        status = "PARTIAL"
    if len(relationships) > MAX_RELATIONSHIPS_PER_ARTIFACT:
        relationships = relationships[:MAX_RELATIONSHIPS_PER_ARTIFACT]
        status = "PARTIAL"

    base["entities"] = entities
    base["relationships"] = relationships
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
    """Reference implementation of role-permission-mapper/SKILL.md's OBSERVE
    procedure. `evidence` = {"openapi_artifacts": [...], "html_artifacts":
    [...], "program_supplied_declarations": [...]}. Any other evidence key
    (graphql_artifacts, js_artifacts, js_analyzer_observations,
    parameter_observations, technology_artifacts, ...) is silently ignored
    -- this worker never recognizes or consumes them, proven by
    TestSkill1213And14NeverConsumed below."""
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

        kept_entities = []
        for e in ar["entities"]:
            if not output_budget.take():
                ar["artifact_status"] = "PARTIAL"
                invocation_cap_hit = True
                break
            kept_entities.append(e)
        ar["entities"] = kept_entities

        kept_rel = []
        for r in ar["relationships"]:
            if invocation_cap_hit or not output_budget.take():
                ar["artifact_status"] = "PARTIAL"
                invocation_cap_hit = True
                break
            kept_rel.append(r)
        ar["relationships"] = kept_rel

        artifact_results.append(ar)
        if ar["artifact_status"] != "COMPLETE":
            warnings.append(f"{artifact.get('source_reference', '?')}: {ar['artifact_status']}")

    return _ok(test_id, observations=artifact_results, warnings=warnings,
               follow_up_required=follow_up_required)


# ===========================================================================
# Level 1 tests
# ===========================================================================

JOB_ID = "job-role-permission-mapper-1"


def _wi(**overrides):
    base = {"job_id": JOB_ID, "test_id": "role-permission-mapper-1",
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


def _entity_decl(entity_type, label, **overrides):
    base = {"kind": "ENTITY", "entity_type": entity_type, "label": label}
    base.update(overrides)
    return base


def _relationship_decl(relationship_type, subject_type, subject_label,
                        object_type, object_label, **overrides):
    base = {"kind": "RELATIONSHIP", "relationship_type": relationship_type,
            "subject_type": subject_type, "subject_label": subject_label,
            "object_type": object_type, "object_label": object_label}
    base.update(overrides)
    return base


def _all_entities(result):
    return [e for ar in result["observations"] for e in ar["entities"]]


def _all_relationships(result):
    return [r for ar in result["observations"] for r in ar["relationships"]]


class TestPreflight(unittest.TestCase):
    def test_scope_not_allow_blocks(self):
        result = run_observe(_wi(scope_verdict="UNCERTAIN"), {})
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SCOPE")

    def test_missing_test_id_is_input_error(self):
        result = run_observe({"http_method": "", "scope_verdict": "ALLOW"}, {})
        self.assertEqual(result["block_reason"], "INPUT")

    def test_nonzero_http_method_is_input_error(self):
        # 33. matches the established passive-worker preflight convention.
        result = run_observe(_wi(http_method="GET"), {})
        self.assertEqual(result["block_reason"], "INPUT")

    def test_eligible_input_produces_ok(self):
        result = run_observe(_wi(), {})
        self.assertEqual(result["status"], "OK")
        self.assertEqual(result["block_reason"], "NONE")


class TestZeroNetworkCapability(unittest.TestCase):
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
        result = run_observe(_wi(), {"openapi_artifacts": [
            _openapi_artifact({"paths": {}})]})
        self.assertEqual(result["requests_made"], [])

    def test_requests_made_always_empty_regardless_of_evidence_content(self):
        malicious_doc = {"paths": {}, "x-evil": "fetch('https://evil.test/x')"}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(malicious_doc)]})
        self.assertEqual(result["requests_made"], [])

    def test_requests_made_always_empty_on_blocked_path(self):
        result = run_observe(_wi(scope_verdict="DENY"), {})
        self.assertEqual(result["requests_made"], [])


class TestAnonymousAndAuthenticatedBinding(unittest.TestCase):
    def test_anonymous_identity_context_accepted_without_synthesizing_guest_entity(self):
        doc = {"paths": {}, "components": {"schemas": {}}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        ar = result["observations"][0]
        self.assertEqual(ar["identity_context"], _ANON_IDENTITY)
        for e in ar["entities"]:
            self.assertNotEqual(e["label"], "GUEST")
            self.assertNotEqual(e.get("entity_type"), "GUEST")

    def test_authenticated_identity_context_binding_preserved(self):
        doc = {"paths": {}}
        artifact = _openapi_artifact(doc, identity_context=_authenticated_identity())
        result = run_observe(_wi(), {"openapi_artifacts": [artifact]})
        ar = result["observations"][0]
        self.assertEqual(ar["identity_context"], _authenticated_identity())


class TestOpenAPIEnumEntities(unittest.TestCase):
    def test_literal_role_enum_emits_literal_role_entities(self):
        doc = {"paths": {"/users/{id}": {"put": {"parameters": [
            {"name": "role", "schema": {"type": "string", "enum": ["user", "admin"]}}
        ]}}}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        entities = _all_entities(result)
        labels = {(e["entity_type"], e["label"]) for e in entities}
        self.assertIn(("ROLE", "user"), labels)
        self.assertIn(("ROLE", "admin"), labels)
        for e in entities:
            self.assertEqual(e["confidence"], "OBSERVED")
            self.assertEqual(e["evidence_kind"], EVIDENCE_KIND_OPENAPI_PARAMETER_DECLARATION)

    def test_admin_role_carries_no_privilege_ranking_metadata(self):
        doc = {"paths": {"/users/{id}": {"put": {"parameters": [
            {"name": "role", "schema": {"enum": ["admin"]}}
        ]}}}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        entities = [e for e in _all_entities(result) if e["label"] == "admin"]
        self.assertEqual(len(entities), 1)
        self.assertEqual(set(entities[0].keys()), ENTITY_ALLOWED_KEYS)

    def test_permission_enum_emits_permission_entities_only(self):
        doc = {"components": {"schemas": {"User": {"properties": {
            "permissions": {"type": "array", "enum": ["read", "write", "delete"]}
        }}}}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        entities = _all_entities(result)
        labels = {(e["entity_type"], e["label"]) for e in entities}
        self.assertIn(("PERMISSION", "read"), labels)
        self.assertIn(("PERMISSION", "write"), labels)
        self.assertIn(("PERMISSION", "delete"), labels)
        self.assertFalse(_all_relationships(result))

    def test_field_name_alone_without_enum_fabricates_nothing(self):
        doc = {"paths": {"/x": {"get": {"parameters": [
            {"name": "role", "schema": {"type": "string"}}
        ]}}}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(_all_entities(result), [])


class TestOpenAPIRolePermissionMap(unittest.TestCase):
    def test_explicit_role_permission_mapping_emits_relationship(self):
        doc = {"role_permissions": {"admin": ["read", "write", "delete"], "member": ["read"]}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        rels = _all_relationships(result)
        pairs = {(r["subject_label"], r["object_label"]) for r in rels}
        self.assertIn(("admin", "read"), pairs)
        self.assertIn(("admin", "write"), pairs)
        self.assertIn(("admin", "delete"), pairs)
        self.assertIn(("member", "read"), pairs)
        for r in rels:
            self.assertEqual(r["relationship_type"], "ROLE_HAS_PERMISSION")
            self.assertEqual(r["subject_type"], "ROLE")
            self.assertEqual(r["object_type"], "PERMISSION")

    def test_mapping_does_not_prove_any_identity_holds_the_role(self):
        doc = {"role_permissions": {"admin": ["delete_user"]}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        rels = _all_relationships(result)
        self.assertFalse(any(r["relationship_type"] == "IDENTITY_HAS_ROLE" for r in rels))
        self.assertFalse(any(r["relationship_type"] == "IDENTITY_HAS_PERMISSION" for r in rels))

    def test_near_miss_keyword_with_coincidental_shape_never_fabricates_relationship(self):
        # Freeze-audit regression: an unrelated property merely CONTAINING
        # "role_permission" as a substring (e.g. an audit-log field), whose
        # example happens to also be dict[str, list[str]]-shaped, must
        # never be interpreted as a role->permission mapping. This is the
        # exact false-positive the substring-containment version of
        # _looks_like_role_permission_map_key was demonstrated to produce.
        near_miss_names = [
            "role_permission_audit_log", "disable_role_permission_sync",
            "role_permissions_history", "legacy_permissions_by_role_v1",
            "role_permission_map_backup",
        ]
        for name in near_miss_names:
            doc = {"components": {"schemas": {"AuditLog": {"properties": {
                name: {"type": "object", "example": {"fruit": ["apple", "banana"], "veg": ["carrot"]}}
            }}}}}
            result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
            self.assertEqual(_all_relationships(result), [], f"{name!r} must not fabricate a relationship")

    def test_canonical_names_still_match_exactly(self):
        for name in ("role_permission", "role_permissions", "rolepermission", "rolepermissions",
                     "permission_by_role", "permissions_by_role", "role_permission_map",
                     "role_permissions_map", "Role-Permissions", "ROLE_PERMISSION_MAP"):
            self.assertTrue(_looks_like_role_permission_map_key(name), f"{name!r} should still match")

    def test_component_schema_role_permission_mapping_in_example(self):
        doc = {"components": {"schemas": {"RolePermissions": {"properties": {
            "role_permission_map": {"type": "object", "example": {"owner": ["billing", "delete"]}}
        }}}}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        rels = _all_relationships(result)
        pairs = {(r["subject_label"], r["object_label"]) for r in rels}
        self.assertIn(("owner", "billing"), pairs)
        self.assertIn(("owner", "delete"), pairs)


class TestProgramSuppliedDeclarations(unittest.TestCase):
    def test_explicit_identity_has_role_only_when_directly_declared(self):
        decls = [_relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "test-user-A", "ROLE", "admin")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        rels = _all_relationships(result)
        self.assertEqual(len(rels), 1)
        self.assertEqual(rels[0]["relationship_type"], "IDENTITY_HAS_ROLE")
        self.assertEqual(rels[0]["subject_label"], "test-user-A")
        self.assertEqual(rels[0]["object_label"], "admin")

    def test_identity_has_role_never_emitted_without_explicit_declaration(self):
        decls = [_entity_decl("IDENTITY", "test-user-A"), _entity_decl("ROLE", "admin")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_relationships(result), [])

    def test_direct_identity_has_permission_only_when_independently_declared(self):
        decls = [_relationship_decl("IDENTITY_HAS_PERMISSION", "IDENTITY", "test-user-A",
                                     "PERMISSION", "delete_user")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        rels = _all_relationships(result)
        self.assertEqual(len(rels), 1)
        self.assertEqual(rels[0]["relationship_type"], "IDENTITY_HAS_PERMISSION")

    def test_relationship_declaration_also_emits_its_own_entities(self):
        decls = [_relationship_decl("IDENTITY_MEMBER_OF_TEAM", "IDENTITY", "test-user-A", "TEAM", "eng")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        entities = {(e["entity_type"], e["label"]) for e in _all_entities(result)}
        self.assertIn(("IDENTITY", "test-user-A"), entities)
        self.assertIn(("TEAM", "eng"), entities)

    def test_mismatched_subject_object_type_pair_is_skipped(self):
        # IDENTITY_HAS_ROLE requires (IDENTITY, ROLE) -- this swaps them.
        decls = [_relationship_decl("IDENTITY_HAS_ROLE", "ROLE", "admin", "IDENTITY", "test-user-A")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_relationships(result), [])
        self.assertEqual(result["observations"][0]["artifact_status"], "PARTIAL")

    def test_all_seven_relationship_types_supported(self):
        decls = [
            _relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "u1", "ROLE", "admin"),
            _relationship_decl("IDENTITY_MEMBER_OF_TEAM", "IDENTITY", "u1", "TEAM", "eng"),
            _relationship_decl("IDENTITY_MEMBER_OF_ORGANIZATION", "IDENTITY", "u1", "ORGANIZATION", "acme"),
            _relationship_decl("TEAM_BELONGS_TO_ORGANIZATION", "TEAM", "eng", "ORGANIZATION", "acme"),
            _relationship_decl("WORKSPACE_BELONGS_TO_ORGANIZATION", "WORKSPACE", "ws1", "ORGANIZATION", "acme"),
            _relationship_decl("ROLE_HAS_PERMISSION", "ROLE", "admin", "PERMISSION", "delete"),
            _relationship_decl("IDENTITY_HAS_PERMISSION", "IDENTITY", "u1", "PERMISSION", "delete"),
        ]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        rel_types = {r["relationship_type"] for r in _all_relationships(result)}
        self.assertEqual(rel_types, set(RELATIONSHIP_TYPE_SHAPE))

    def test_empty_declarations_list_emits_nothing_and_no_negative_claim(self):
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact([])]})
        self.assertEqual(_all_entities(result), [])
        self.assertEqual(_all_relationships(result), [])
        self.assertEqual(result["observations"][0]["artifact_status"], "COMPLETE")


class TestNonTransitivity(unittest.TestCase):
    """9. IDENTITY_HAS_ROLE + ROLE_HAS_PERMISSION must never automatically
    produce IDENTITY_HAS_PERMISSION."""

    def test_role_and_permission_facts_never_combine_into_identity_permission(self):
        decls = [
            _relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "test-user-A", "ROLE", "admin"),
            _relationship_decl("ROLE_HAS_PERMISSION", "ROLE", "admin", "PERMISSION", "delete_user"),
        ]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        rels = _all_relationships(result)
        self.assertEqual(len(rels), 2)
        derived = [r for r in rels if r["relationship_type"] == "IDENTITY_HAS_PERMISSION"]
        self.assertEqual(derived, [])

    def test_across_two_separate_artifacts_still_no_transitive_derivation(self):
        role_decl = _program_supplied_artifact(
            [_relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "test-user-A", "ROLE", "admin")],
            source_reference="a1")
        perm_decl = _program_supplied_artifact(
            [_relationship_decl("ROLE_HAS_PERMISSION", "ROLE", "admin", "PERMISSION", "delete_user")],
            source_reference="a2")
        result = run_observe(_wi(), {"program_supplied_declarations": [role_decl, perm_decl]})
        derived = [r for r in _all_relationships(result) if r["relationship_type"] == "IDENTITY_HAS_PERMISSION"]
        self.assertEqual(derived, [])

    def test_no_role_expansion_or_inheritance_function_defined(self):
        with open(__file__, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        defined = {node.name for node in ast.walk(tree)
                   if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
        banned = {"expand_role", "expand_roles", "derive_permissions",
                  "inherit_permissions", "resolve_permissions", "traverse_graph"}
        self.assertTrue(defined.isdisjoint(banned))


class TestNoCartesianInference(unittest.TestCase):
    """10. Independent entity collections never generate relationships."""

    def test_many_independent_entities_produce_zero_relationships(self):
        decls = []
        for i in range(20):
            decls.append(_entity_decl("IDENTITY", f"user-{i}"))
        for i in range(20):
            decls.append(_entity_decl("ROLE", f"role-{i}"))
        for i in range(20):
            decls.append(_entity_decl("PERMISSION", f"perm-{i}"))
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(len(_all_entities(result)), 60)
        self.assertEqual(_all_relationships(result), [])

    def test_openapi_independent_role_and_permission_enums_produce_zero_relationships(self):
        doc = {
            "paths": {"/x": {"put": {"parameters": [
                {"name": "role", "schema": {"enum": ["admin", "member", "viewer"]}},
            ]}}},
            "components": {"schemas": {"S": {"properties": {
                "permissions": {"enum": ["read", "write", "delete"]},
            }}}},
        }
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(_all_relationships(result), [])

    def test_relationship_construction_confined_to_an_explicit_allowlist_of_call_sites(self):
        # Structural (AST-based, never a raw substring search over this
        # file's own source -- that would trip over this very test's
        # explanatory text, exactly the self-referential trap
        # javascript-analyzer's own docstrings warn about). Every call to
        # _relationship(...) in this module is enumerated by its nearest
        # enclosing function; the set must be exactly the two functions
        # designed to construct a relationship from one already-paired
        # structural association (one dict's own .items(), or one explicit
        # RELATIONSHIP-kind declaration) -- never a third call site that
        # could later introduce a genuine two-independent-collection
        # cartesian loop without this test forcing conscious review first.
        with open(__file__, encoding="utf-8") as f:
            tree = ast.parse(f.read())

        enclosing_functions_of_relationship_calls = set()

        def _walk(node, current_function):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                current_function = node.name
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                    and node.func.id == "_relationship":
                enclosing_functions_of_relationship_calls.add(current_function)
            for child in ast.iter_child_nodes(node):
                _walk(child, current_function)

        _walk(tree, None)
        self.assertEqual(
            enclosing_functions_of_relationship_calls,
            {"analyze_openapi_artifact", "analyze_program_supplied_artifact"})


class TestIdentityAndTenantIsolation(unittest.TestCase):
    def test_same_role_label_under_two_tenants_remains_isolated(self):
        doc = {"paths": {"/x": {"put": {"parameters": [{"name": "role", "schema": {"enum": ["admin"]}}]}}}}
        a1 = _openapi_artifact(doc, source_reference="a1", identity_context=_authenticated_identity(tenant_ref="tenant-1"))
        a2 = _openapi_artifact(doc, source_reference="a2", identity_context=_authenticated_identity(tenant_ref="tenant-2"))
        result = run_observe(_wi(), {"openapi_artifacts": [a1, a2]})
        self.assertEqual(len(result["observations"]), 2)
        self.assertNotEqual(result["observations"][0]["identity_context"],
                             result["observations"][1]["identity_context"])
        for ar in result["observations"]:
            self.assertEqual(len(ar["entities"]), 1)

    def test_same_identity_ref_under_two_tenants_remains_isolated(self):
        decls = [_entity_decl("IDENTITY", "shared-user-id")]
        a1 = _program_supplied_artifact(decls, source_reference="a1",
                                         identity_context=_authenticated_identity(tenant_ref="tenant-1"))
        a2 = _program_supplied_artifact(decls, source_reference="a2",
                                         identity_context=_authenticated_identity(tenant_ref="tenant-2"))
        result = run_observe(_wi(), {"program_supplied_declarations": [a1, a2]})
        self.assertEqual(len(result["observations"]), 2)
        self.assertEqual(result["observations"][0]["identity_context"]["tenant_ref"], "tenant-1")
        self.assertEqual(result["observations"][1]["identity_context"]["tenant_ref"], "tenant-2")


class TestConflictingSourcesAndDedup(unittest.TestCase):
    def test_conflicting_source_tagged_observations_remain_independent(self):
        decls_a = [_relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "u1", "ROLE", "user")]
        decls_b = [_relationship_decl("IDENTITY_HAS_ROLE", "IDENTITY", "u1", "ROLE", "admin")]
        a = _program_supplied_artifact(decls_a, source_reference="html-source")
        b = _program_supplied_artifact(decls_b, source_reference="api-source")
        result = run_observe(_wi(), {"program_supplied_declarations": [a, b]})
        rels = _all_relationships(result)
        self.assertEqual(len(rels), 2)
        object_labels = {r["object_label"] for r in rels}
        self.assertEqual(object_labels, {"user", "admin"})

    def test_no_cross_artifact_merge_helper_defined(self):
        # Excludes test_-prefixed methods (this file's own test names, e.g.
        # this method and TestSkill12MergeFunctionNeverUsed's, legitimately
        # contain "merge" as a topic word) -- only non-test helper/worker
        # functions are checked, matching what the invariant actually means:
        # no production merge/combine helper exists in this module.
        with open(__file__, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        defined = {node.name for node in ast.walk(tree)
                   if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                   and not node.name.startswith("test_")}
        self.assertTrue(all("merge" not in name.lower() for name in defined))

    def test_repeated_identical_declaration_dedupes_within_one_artifact(self):
        decls = [_entity_decl("ROLE", "admin"), _entity_decl("ROLE", "admin"), _entity_decl("ROLE", "admin")]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        matches = [e for e in _all_entities(result) if e["label"] == "admin"]
        self.assertEqual(len(matches), 1)

    def test_no_repetition_based_confidence_upgrade(self):
        doc = {"paths": {
            "/a": {"put": {"parameters": [{"name": "role", "schema": {"enum": ["admin"]}}]}},
            "/b": {"put": {"parameters": [{"name": "role", "schema": {"enum": ["admin"]}}]}},
        }}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        for e in _all_entities(result):
            self.assertEqual(e["confidence"], "OBSERVED")
            self.assertNotEqual(e["confidence"], "CONFIRMED")


class TestNegativeEvidence(unittest.TestCase):
    def test_empty_permission_list_declaration_produces_no_negative_claim(self):
        decls = [_entity_decl("ROLE", "member")]  # no permissions supplied at all
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        entities = _all_entities(result)
        self.assertEqual(len(entities), 1)
        self.assertEqual(entities[0]["entity_type"], "ROLE")


class TestHTMLBoundary(unittest.TestCase):
    def test_html_role_field_name_does_not_fabricate_role_values(self):
        html = '<form><select name="role"><option value="admin">Admin</option></select></form>'
        result = run_observe(_wi(), {"html_artifacts": [_html_artifact(html)]})
        self.assertEqual(_all_entities(result), [])
        self.assertEqual(_all_relationships(result), [])
        self.assertEqual(result["observations"][0]["artifact_status"], "COMPLETE")

    def test_admin_route_string_alone_creates_no_role_or_permission_evidence(self):
        html = '<a href="/admin">Admin Panel</a>'
        result = run_observe(_wi(), {"html_artifacts": [_html_artifact(html)]})
        self.assertEqual(_all_entities(result), [])


class TestUIVisibilityExcluded(unittest.TestCase):
    def test_ui_text_like_strings_ignored_even_if_present_in_html(self):
        html = '<button>Delete User</button><div>Admin Panel</div><span>Manage Billing</span>'
        result = run_observe(_wi(), {"html_artifacts": [_html_artifact(html)]})
        self.assertEqual(_all_entities(result), [])

    def test_no_ui_visibility_evidence_kind_constant_exists(self):
        self.assertNotEqual(EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION, "UI_VISIBILITY")
        allowed_kinds = {
            EVIDENCE_KIND_OPENAPI_PARAMETER_DECLARATION,
            EVIDENCE_KIND_OPENAPI_BODY_SCHEMA_DECLARATION,
            EVIDENCE_KIND_PROGRAM_SUPPLIED_DECLARATION,
        }
        self.assertNotIn("UI_VISIBILITY", allowed_kinds)


class TestSkill1213And14NeverConsumed(unittest.TestCase):
    def test_javascript_analyzer_observations_key_ignored(self):
        result = run_observe(_wi(), {
            "js_analyzer_observations": [{"category": "ROUTE", "value_display": "/admin"}],
        })
        self.assertEqual(_all_entities(result), [])

    def test_parameter_mapper_observations_key_ignored(self):
        result = run_observe(_wi(), {
            "parameter_observations": [{"parameter_name": "role_id", "location": "QUERY"}],
        })
        self.assertEqual(_all_entities(result), [])

    def test_graphql_artifacts_key_ignored(self):
        result = run_observe(_wi(), {
            "graphql_artifacts": [{"document": "mutation { setRole(role: ADMIN) { id } }"}],
        })
        self.assertEqual(_all_entities(result), [])

    def test_technology_profiler_evidence_key_ignored(self):
        result = run_observe(_wi(), {
            "technology_artifacts": [{"auth_model": "OAuth2/OIDC"}],
        })
        self.assertEqual(_all_entities(result), [])
        self.assertEqual(_all_relationships(result), [])

    def test_module_does_not_import_parameter_mapper_test_module(self):
        with open(__file__, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        self.assertNotIn("test_parameter_mapper_worker", imported)
        self.assertNotIn("test_parameter_mapper_controlled_fixture", imported)


class TestSkill12MergeFunctionNeverUsed(unittest.TestCase):
    def test_merge_discovery_artifacts_not_defined_or_called_in_this_module(self):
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


class TestRawValueLeakage(unittest.TestCase):
    RAW_JWT = ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
               "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
    RAW_AWS_KEY = "AKIAABCDEFGHIJKLMNOP"
    RAW_BEARER = "Bearer abcDEF123456xyzQRS789"

    def test_jwt_shaped_label_rejected_never_emitted(self):
        decls = [_entity_decl("ROLE", self.RAW_JWT)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_entities(result), [])
        self.assertNotIn(self.RAW_JWT, json.dumps(result))

    def test_bearer_shaped_label_rejected_never_emitted(self):
        decls = [_entity_decl("ROLE", self.RAW_BEARER)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_entities(result), [])
        self.assertNotIn(self.RAW_BEARER, json.dumps(result))

    def test_bare_unquoted_high_entropy_label_rejected(self):
        # Regression for the Level-2 finding: _iter_secret_candidates'
        # generic entropy matcher requires quoted context, so a bare label
        # must be quote-wrapped by _label_ok before classification, or a
        # high-entropy-looking-but-unquoted label would slip through.
        high_entropy_label = "Zx9mQp2wRtY7bKvN3jL8hFdS5cAe"
        decls = [_entity_decl("ROLE", high_entropy_label)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_entities(result), [])
        self.assertNotIn(high_entropy_label, json.dumps(result))

    def test_aws_key_shaped_label_rejected_as_relationship_object(self):
        decls = [_relationship_decl("IDENTITY_HAS_PERMISSION", "IDENTITY", "u1",
                                     "PERMISSION", self.RAW_AWS_KEY)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_relationships(result), [])
        self.assertNotIn(self.RAW_AWS_KEY, json.dumps(result))

    def test_raw_sentinel_absent_from_warnings_and_notes(self):
        decls = [_entity_decl("ROLE", self.RAW_JWT)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        for w in result["warnings"]:
            self.assertNotIn(self.RAW_JWT, w)
        for f in result["follow_up_required"]:
            self.assertNotIn(self.RAW_JWT, f)

    def test_no_sensitive_value_in_full_serialized_result(self):
        decls = [_entity_decl("ROLE", self.RAW_JWT), _entity_decl("PERMISSION", self.RAW_AWS_KEY)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        serialized = json.dumps(result)
        self.assertNotIn(self.RAW_JWT, serialized)
        self.assertNotIn(self.RAW_AWS_KEY, serialized)

    def test_no_raw_field_names_exist_in_output_shape(self):
        for forbidden in ("raw_secret", "raw_token", "raw_credential", "raw_session"):
            self.assertNotIn(forbidden, ENTITY_ALLOWED_KEYS)
            self.assertNotIn(forbidden, RELATIONSHIP_ALLOWED_KEYS)


class TestCandidateFindingAlwaysNull(unittest.TestCase):
    def test_candidate_finding_null_on_success(self):
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact({"paths": {}})]})
        self.assertIsNone(result["candidate_finding"])

    def test_candidate_finding_null_on_admin_labeled_role(self):
        doc = {"paths": {"/x": {"put": {"parameters": [{"name": "role", "schema": {"enum": ["admin"]}}]}}}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertIsNone(result["candidate_finding"])

    def test_candidate_finding_null_on_blocked(self):
        result = run_observe(_wi(scope_verdict="DENY"), {})
        self.assertIsNone(result["candidate_finding"])

    def test_candidate_finding_field_hardcoded_not_computed(self):
        with open(__file__, encoding="utf-8") as f:
            source = f.read()
        # _ok()'s candidate_finding literal must be exactly None -- a
        # structural spot-check that this isn't computed from input.
        self.assertIn('"candidate_finding": None,', source)


class TestResourceLimits(unittest.TestCase):
    def test_oversized_openapi_document_skipped_resource_limit(self):
        huge_enum = [f"role-{i}" for i in range(400000)]
        doc = {"paths": {"/x": {"put": {"parameters": [{"name": "role", "schema": {"enum": huge_enum}}]}}}}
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

    def test_excessive_role_permission_pairs_scanned_yields_truthful_partial(self):
        mapping = {f"role-{i}": [f"perm-{i}"] for i in range(20000)}
        doc = {"role_permissions": mapping}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        ar = result["observations"][0]
        self.assertIn(ar["artifact_status"], ("PARTIAL",))
        self.assertLessEqual(len(ar["relationships"]), MAX_RELATIONSHIPS_PER_ARTIFACT)

    def test_entity_cap_truthful_partial(self):
        decls = [_entity_decl("ROLE", f"role-{i}") for i in range(MAX_ENTITIES_PER_ARTIFACT + 50)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        self.assertLessEqual(len(ar["entities"]), MAX_ENTITIES_PER_ARTIFACT)

    def test_relationship_cap_truthful_partial(self):
        decls = [_relationship_decl("ROLE_HAS_PERMISSION", "ROLE", "admin", "PERMISSION", f"perm-{i}")
                 for i in range(MAX_RELATIONSHIPS_PER_ARTIFACT + 50)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        self.assertLessEqual(len(ar["relationships"]), MAX_RELATIONSHIPS_PER_ARTIFACT)

    def test_global_output_observations_cap_enforced_across_artifacts(self):
        decls = [_entity_decl("ROLE", f"role-{i}") for i in range(300)]
        artifacts = [_program_supplied_artifact(decls, source_reference=f"a{n}") for n in range(10)]
        result = run_observe(_wi(), {"program_supplied_declarations": artifacts})
        total = len(_all_entities(result)) + len(_all_relationships(result))
        self.assertLessEqual(total, MAX_OUTPUT_OBSERVATIONS)

    def test_membership_scan_cap_enforced_incrementally(self):
        decls = [_entity_decl("IDENTITY", f"user-{i}") for i in range(MAX_MEMBERSHIP_RELATIONSHIPS_SCANNED + 100)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertIn(ar["artifact_status"], ("PARTIAL",))

    def test_role_permission_pair_scan_cap_enforced_incrementally_via_continue_branches(self):
        # Adversarial: many non-dict path-item entries designed to hit
        # `continue` branches -- the exact Parameter-Mapper Level 2 lesson
        # this worker's budget.take() calls are placed to avoid repeating.
        paths = {f"/p{i}": "not-a-dict" for i in range(20000)}
        doc = {"paths": paths}
        budget = _ScanBudget(MAX_ROLE_PERMISSION_PAIRS_SCANNED)
        _iter_openapi_parameter_declarations(doc, "x", budget)
        self.assertTrue(budget.exhausted)
        self.assertLessEqual(budget.consumed, MAX_ROLE_PERMISSION_PAIRS_SCANNED)

    def test_many_artifacts_beyond_invocation_cap_reported_not_silently_dropped(self):
        artifacts = [_openapi_artifact({"paths": {}}, source_reference=f"a{n}")
                     for n in range(MAX_ARTIFACTS_PER_INVOCATION + 5)]
        result = run_observe(_wi(), {"openapi_artifacts": artifacts})
        self.assertEqual(len(result["observations"]), MAX_ARTIFACTS_PER_INVOCATION + 5)
        skipped = [ar for ar in result["observations"] if ar["artifact_status"] == "SKIPPED_RESOURCE_LIMIT"]
        self.assertEqual(len(skipped), 5)

    def test_long_label_beyond_max_length_skipped(self):
        decls = [_entity_decl("ROLE", "x" * (MAX_ENTITY_LABEL_LENGTH + 1))]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertEqual(_all_entities(result), [])

    def test_deeply_nested_single_declaration_skipped_without_taking_down_artifact(self):
        nested = {}
        cursor = nested
        for _ in range(MAX_JSON_NESTING_DEPTH + 10):
            cursor["child"] = {}
            cursor = cursor["child"]
        decls = [
            {"kind": "ENTITY", "entity_type": "ROLE", "label": "admin", "extra": nested},
            _entity_decl("ROLE", "member"),
        ]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        ar = result["observations"][0]
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        labels = {e["label"] for e in ar["entities"]}
        self.assertNotIn("admin", labels)
        self.assertIn("member", labels)

    def test_wide_program_supplied_payload_never_causes_unbounded_memory(self):
        # A single pathologically wide list must be rejected before all its
        # children are pushed onto the traversal stack.
        wide = list(range(MAX_JSON_KEYS_VISITED + 10))
        self.assertFalse(_object_within_bounds(wide, MAX_JSON_NESTING_DEPTH, MAX_JSON_KEYS_VISITED))

    def test_never_returns_complete_after_truncation(self):
        decls = [_entity_decl("ROLE", f"role-{i}") for i in range(MAX_ENTITIES_PER_ARTIFACT + 1)]
        result = run_observe(_wi(), {"program_supplied_declarations": [_program_supplied_artifact(decls)]})
        self.assertNotEqual(result["observations"][0]["artifact_status"], "COMPLETE")


class TestDeterminism(unittest.TestCase):
    def test_deterministic_output_under_identical_input(self):
        doc = {"role_permissions": {"admin": ["read", "write"]}}
        r1 = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        r2 = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        self.assertEqual(r1, r2)


class TestProhibitedOutputFields(unittest.TestCase):
    def test_no_forbidden_key_substring_anywhere_in_result(self):
        doc = {"role_permissions": {"admin": ["delete_user"]}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})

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

    def test_entity_and_relationship_shapes_are_exhaustive(self):
        doc = {"role_permissions": {"admin": ["delete_user"]}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        for e in _all_entities(result):
            self.assertEqual(set(e.keys()), ENTITY_ALLOWED_KEYS)
        for r in _all_relationships(result):
            self.assertEqual(set(r.keys()), RELATIONSHIP_ALLOWED_KEYS)


class TestRoutingConsistency(unittest.TestCase):
    """role-permission-mapper is a discovery/inventory worker, same category
    as endpoint-discovery/graphql-discovery/javascript-analyzer/
    parameter-mapper -- never routed via the vulnerability_class table."""

    def test_no_vulnerability_class_row_routes_to_role_permission_mapper(self):
        import re
        from pathlib import Path
        contracts = Path(__file__).resolve().parent.parent / "references" / "contracts.md"
        text = contracts.read_text()
        for row in re.finditer(r"^\| `([A-Z][A-Z_]*)` \| `([a-z][a-z0-9-]*)` \|$", text, re.M):
            self.assertNotEqual(row.group(2), "role-permission-mapper")

    def test_no_permission_or_membership_prefixed_class_exists(self):
        # Deliberately excludes a bare "ROLE_" prefix check: `ROLE_BOUNDARY_
        # AUTHORIZATION` is an existing, legitimate api-authorization-testing
        # class unrelated to this worker -- the routing-target check above
        # already proves role-permission-mapper is never its (or any other
        # class's) worker. No canonical class currently starts with
        # PERMISSION_ or MEMBERSHIP_, and none should ever be invented
        # merely to route this discovery/inventory worker.
        import re
        from pathlib import Path
        contracts = Path(__file__).resolve().parent.parent / "references" / "contracts.md"
        text = contracts.read_text()
        rows = re.findall(r"^\| `([A-Z][A-Z_]*)` \| `[a-z][a-z0-9-]*` \|$", text, re.M)
        self.assertFalse(any(key.startswith(("PERMISSION_", "MEMBERSHIP_")) for key in rows))

    def test_role_boundary_authorization_still_routes_only_to_api_authorization_testing(self):
        import re
        from pathlib import Path
        contracts = Path(__file__).resolve().parent.parent / "references" / "contracts.md"
        text = contracts.read_text()
        table = dict(re.findall(r"^\| `([A-Z][A-Z_]*)` \| `([a-z][a-z0-9-]*)` \|$", text, re.M))
        self.assertEqual(table.get("ROLE_BOUNDARY_AUTHORIZATION"), "api-authorization-testing")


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
    unittest.main(verbosity=2)
