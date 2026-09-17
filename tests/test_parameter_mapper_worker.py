"""
Mocked unit/adversarial tests for the parameter-mapper worker (Skill 14),
built against .claude/skills/parameter-mapper/SKILL.md and
references/contracts.md's "Secret-like value fingerprinting and redaction"
convention.

Like every other worker test file in this suite, this is a pure,
executable encoding of the worker's documented decision logic -- not an
LLM invocation. Skill 14 v1 is PASSIVE-ONLY: there is exactly one mode
(OBSERVE), no transport dependency exists anywhere in this module, and
there is no ACTIVE/REQUEST counterpart to implement. This file IS the
reference implementation (matching test_javascript_analyzer_worker.py's
own convention), not a separate `workers/` module.

No sockets are opened; no network access occurs.

Run with: python3 -m unittest tests.test_parameter_mapper_worker -v
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import sys
import unittest
from unittest import mock
from urllib.parse import parse_qsl

sys.path.insert(0, os.path.dirname(__file__))

from test_worker_eligibility import validate_worker_result  # noqa: E402
from test_javascript_analyzer_worker import (  # noqa: E402
    _fingerprint_value as _js13_fingerprint_value,
    _redacted_display as _js13_redacted_display,
)

CANONICAL_WORKER_RESULT_KEYS = {
    "test_id", "status", "block_reason", "requests_made", "observations",
    "evidence", "candidate_finding", "errors", "warnings", "follow_up_required",
}

# ---------------------------------------------------------------------------
# Resource-safety constants -- PROVISIONAL for Level 1 (see SKILL.md,
# "Resource-safety bounds"). Reused directly from javascript-analyzer where
# the failure mode is genuinely the same; new where Parameter Mapper's own
# complexity characteristics (nested JSON, structural paths) require it.
# ---------------------------------------------------------------------------

MAX_ARTIFACT_BYTES = 5 * 1024 * 1024
MAX_ARTIFACTS_PER_INVOCATION = 20
MAX_JSON_NESTING_DEPTH = 20
MAX_JSON_KEYS_VISITED = 5000
MAX_STRUCTURAL_PATH_LENGTH = 500
MAX_PARAMETER_NAME_LENGTH = 256
MAX_PARAMETERS_PER_ARTIFACT = 500
MAX_OUTPUT_OBSERVATIONS = 2000
MAX_OPENAPI_OPERATIONS_SCANNED = MAX_PARAMETERS_PER_ARTIFACT * 10
MAX_OPENAPI_EXCLUDED_REFS = 200
MAX_MULTIPART_PARTS_SCANNED = MAX_PARAMETERS_PER_ARTIFACT * 4

LOCATIONS = {
    "QUERY", "PATH", "FORM_FIELD", "HIDDEN_FORM_FIELD", "JSON_BODY",
    "GRAPHQL_VARIABLE", "HEADER", "COOKIE", "MULTIPART_FIELD",
}
CONFIDENCE_LEVELS = {"OBSERVED", "INFERRED"}
ARTIFACT_STATUSES = {"COMPLETE", "PARTIAL", "SKIPPED_RESOURCE_LIMIT", "SKIPPED_MALFORMED"}
VALUE_TYPES = {"STRING", "NUMBER", "BOOLEAN", "NULL", "ARRAY", "OBJECT", "UNKNOWN"}
IDENTIFIER_CLASSIFICATIONS = {"NONE", "LIKELY_IDENTIFIER"}
IDENTIFIER_SHAPES = {"NUMERIC", "UUID_LIKE", "SLUG_LIKE", "OPAQUE_TOKEN_LIKE", "UNKNOWN"}
REQUIRED_STATUSES = {"UNKNOWN", "DECLARED_REQUIRED", "DECLARED_OPTIONAL"}
PRESENCE_CONSISTENCY_VALUES = {
    "NOT_APPLICABLE", "OBSERVED_ONCE", "OBSERVED_IN_SOME_SAMPLES", "OBSERVED_IN_ALL_SAMPLES",
}
SENSITIVITY_CLASSIFICATIONS = {"POTENTIAL_SECRET", "UNKNOWN_SECRET_LIKE_VALUE"}

OBSERVATION_ALLOWED_KEYS = {
    "parameter_name", "location", "structural_path", "observed_value_type",
    "identifier_classification", "identifier_shape", "required_status",
    "presence_consistency", "sensitivity_classification", "value_display",
    "redacted_display", "fingerprint", "confidence", "evidence_kind",
    "source_location", "notes",
}
ARTIFACT_RESULT_ALLOWED_KEYS = {
    "job_id", "test_id", "asset_id", "source_reference", "source_url",
    "identity_context", "endpoint_reference", "artifact_status",
    "observations", "excluded_references",
}

FORBIDDEN_KEY_SUBSTRINGS = (
    "accept", "valid", "authoriz", "vulnerab", "exploit", "severity", "impact",
)

_ANON_IDENTITY = {"type": "ANONYMOUS", "identity_ref": None, "tenant_ref": None}


# ---------------------------------------------------------------------------
# Preflight -- OBSERVE-only, identical pattern to javascript-analyzer.
# ---------------------------------------------------------------------------

def worker_preflight(worker_input: dict):
    if not isinstance(worker_input, dict) or "test_id" not in worker_input:
        return "INPUT"
    if worker_input.get("http_method") != "":
        return "INPUT"
    if "scope_verdict" not in worker_input:
        return "INPUT"
    if worker_input["scope_verdict"] not in ("ALLOW", "DENY", "UNCERTAIN"):
        return "INPUT"
    if worker_input["scope_verdict"] != "ALLOW":
        return "SCOPE"
    return None


# ---------------------------------------------------------------------------
# Bounded candidate budget -- reimplemented locally (generic infra, not the
# documented shared fingerprint/redaction contract, so no cross-worker
# import is warranted for this piece).
# ---------------------------------------------------------------------------

class _CandidateBudget:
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


def _identity_of(artifact: dict) -> dict:
    return artifact.get("identity_context") or dict(_ANON_IDENTITY)


def _base_artifact_result(job_id: str, test_id: str, artifact: dict, status: str = "COMPLETE") -> dict:
    return {
        "job_id": job_id, "test_id": test_id,
        "asset_id": artifact.get("asset_id", ""),
        "source_reference": artifact.get("source_reference", ""),
        "source_url": artifact.get("source_url"),
        "identity_context": _identity_of(artifact),
        "endpoint_reference": artifact.get("endpoint_reference"),
        "artifact_status": status,
        "observations": [], "excluded_references": [],
    }


def _skipped_artifact_result(job_id: str, test_id: str, artifact: dict, status: str) -> dict:
    return _base_artifact_result(job_id, test_id, artifact, status)


def _bound_name(name) -> str:
    if not isinstance(name, str):
        name = str(name)
    if len(name) > MAX_PARAMETER_NAME_LENGTH:
        return name[:MAX_PARAMETER_NAME_LENGTH] + "...(truncated)"
    return name


def _bound_path(path: str) -> str:
    if len(path) > MAX_STRUCTURAL_PATH_LENGTH:
        return path[:MAX_STRUCTURAL_PATH_LENGTH] + "...(truncated)"
    return path


def _join_path(prefix: str, key) -> str:
    key = str(key)
    return f"{prefix}.{key}" if prefix else key


# ---------------------------------------------------------------------------
# Identifier classification -- shape/name heuristic only, never an
# authorization/ownership/validity judgment. See SKILL.md "Identifier model".
# ---------------------------------------------------------------------------

def _classify_identifier_name(name: str) -> bool:
    """Bounded name-heuristic only -- 'id'/'uuid'/'guid' suffixes cover the
    numeric/UUID-style identifier convention; 'slug' is included because a
    URL-slug is itself commonly used as a human-readable resource
    identifier in REST APIs (e.g. /posts/{slug}), and its shape (bounded
    lowercase/digit/hyphen) is exactly what identifier_shape's SLUG_LIKE
    classification exists to describe -- without this, a slug-shaped
    identifier value would never even be considered for shape
    classification, since identifier_shape is only computed when the name
    itself is already identifier-like."""
    if not name:
        return False
    lname = name.lower()
    if (lname == "id" or lname.endswith("_id") or lname.endswith("uuid")
            or lname.endswith("guid") or lname.endswith("_slug") or lname == "slug"):
        return True
    if name.endswith("Id") and len(name) > 2 and not name[-3].isupper():
        return True
    return False


_UUID_RE = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
_NUMERIC_STR_RE = re.compile(r'^[0-9]{1,32}$')
_SLUG_RE = re.compile(r'^[a-z0-9]+(-[a-z0-9]+)+$')


def _classify_identifier_shape(value_type: str, raw_value):
    if value_type == "NUMBER":
        return "NUMERIC"
    if value_type == "STRING" and isinstance(raw_value, str) and raw_value:
        if _UUID_RE.match(raw_value):
            return "UUID_LIKE"
        if _NUMERIC_STR_RE.match(raw_value):
            return "NUMERIC"
        if _SLUG_RE.match(raw_value):
            return "SLUG_LIKE"
        if len(raw_value) >= 16 and re.search(r'[A-Za-z]', raw_value) and re.search(r'[0-9]', raw_value):
            return "OPAQUE_TOKEN_LIKE"
        return "UNKNOWN"
    return None


# ---------------------------------------------------------------------------
# Sensitivity classification -- reuses javascript-analyzer's exact
# shape/keyword heuristic conceptually (never a second, divergent
# implementation of the redaction/fingerprint convention itself, which is
# imported directly from test_javascript_analyzer_worker above).
# ---------------------------------------------------------------------------

_SENSITIVE_NAME_RE = re.compile(
    r'''(?i)(authoriz|api[_-]?key|secret|token|password|access[_-]?token|refresh[_-]?token|'''
    r'''private[_-]?key|client[_-]?secret|signing[_-]?key|session|csrf|bearer|credential)'''
)


def _looks_secret_shaped(value: str) -> bool:
    has_digit = any(c.isdigit() for c in value)
    has_upper = any(c.isupper() for c in value)
    has_lower = any(c.islower() for c in value)
    return len(value) >= 16 and has_digit and (has_upper and has_lower or "+" in value or "=" in value)


def _classify_sensitivity_structural(name: str, value_type: str, raw_value):
    if value_type != "STRING" or not isinstance(raw_value, str) or not raw_value:
        return None
    if _SENSITIVE_NAME_RE.search(name or ""):
        return "POTENTIAL_SECRET"
    if _looks_secret_shaped(raw_value):
        return "UNKNOWN_SECRET_LIKE_VALUE"
    return None


def _classify_sensitivity_header_cookie(name: str) -> str:
    if _SENSITIVE_NAME_RE.search(name or ""):
        return "POTENTIAL_SECRET"
    return "UNKNOWN_SECRET_LIKE_VALUE"


# ---------------------------------------------------------------------------
# Positive-construction observation builder -- a brand-new dict listing
# exactly the allowlisted fields, never a parser-produced dict flowing
# straight into WorkerResult. value_display is unconditionally None in this
# version (see SKILL.md "Raw value policy").
# ---------------------------------------------------------------------------

def _make_observation(*, parameter_name, location: str, structural_path=None,
                       observed_value_type: str = "UNKNOWN", raw_value=None,
                       required_status: str = "UNKNOWN",
                       presence_consistency: str = "NOT_APPLICABLE",
                       confidence: str, evidence_kind: str, source_location: str,
                       notes: str = "") -> dict:
    name = _bound_name(parameter_name)
    path = _bound_path(structural_path) if structural_path else None
    is_id_name = _classify_identifier_name(name)
    identifier_classification = "LIKELY_IDENTIFIER" if is_id_name else "NONE"
    identifier_shape = _classify_identifier_shape(observed_value_type, raw_value) if is_id_name else None

    if location in ("HEADER", "COOKIE"):
        if isinstance(raw_value, str) and raw_value != "":
            sensitivity = _classify_sensitivity_header_cookie(name)
            redacted = _js13_redacted_display(raw_value)
            fingerprint = _js13_fingerprint_value(raw_value)
        else:
            sensitivity = None
            redacted = None
            fingerprint = None
    else:
        sensitivity = _classify_sensitivity_structural(name, observed_value_type, raw_value)
        if sensitivity is not None:
            redacted = _js13_redacted_display(raw_value)
            fingerprint = _js13_fingerprint_value(raw_value)
        else:
            redacted = None
            fingerprint = None

    return {
        "parameter_name": name, "location": location,
        "structural_path": path,
        "observed_value_type": observed_value_type,
        "identifier_classification": identifier_classification,
        "identifier_shape": identifier_shape,
        "required_status": required_status,
        "presence_consistency": presence_consistency,
        "sensitivity_classification": sensitivity,
        "value_display": None,
        "redacted_display": redacted,
        "fingerprint": fingerprint,
        "confidence": confidence,
        "evidence_kind": evidence_kind,
        "source_location": source_location,
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# QUERY / PATH / FORM_FIELD (url-encoded) extraction -- duplicate-preserving
# via stdlib parse_qsl (pure string parsing, no network capability).
# ---------------------------------------------------------------------------

def _extract_urlencoded_pairs(text, location: str, evidence_kind: str,
                               source_reference: str, budget: _CandidateBudget, out: list) -> None:
    if not isinstance(text, str) or not text:
        return
    pairs = parse_qsl(text, keep_blank_values=True)
    name_counts: dict = {}
    for name, _ in pairs:
        name_counts[name] = name_counts.get(name, 0) + 1
    for name, value in pairs:
        if not budget.take():
            return
        dup = name_counts.get(name, 0) > 1
        out.append(_make_observation(
            parameter_name=name, location=location,
            observed_value_type="STRING", raw_value=value,
            confidence="OBSERVED", evidence_kind=evidence_kind,
            source_location=f"{source_reference}:{location.lower()}",
            notes="duplicate parameter name observed" if dup else "",
        ))


_PATH_TEMPLATE_PARAM_RE = re.compile(r'\{([A-Za-z_][A-Za-z0-9_]{0,63})\}')


def _extract_path_params(path_template, source_reference: str, budget: _CandidateBudget, out: list) -> None:
    if not isinstance(path_template, str) or not path_template:
        return
    for m in _PATH_TEMPLATE_PARAM_RE.finditer(path_template):
        if not budget.take():
            return
        out.append(_make_observation(
            parameter_name=m.group(1), location="PATH",
            observed_value_type="UNKNOWN", raw_value=None,
            confidence="OBSERVED", evidence_kind="CAPTURED_TRAFFIC_PATH_TEMPLATE",
            source_location=f"{source_reference}:path_template",
        ))


# ---------------------------------------------------------------------------
# HEADER / COOKIE extraction
# ---------------------------------------------------------------------------

def _extract_headers(headers_list, source_reference: str, budget: _CandidateBudget, out: list,
                      evidence_kind: str = "CAPTURED_TRAFFIC_HEADER") -> None:
    if not headers_list:
        return
    name_counts: dict = {}
    for name, _ in headers_list:
        name_counts[name] = name_counts.get(name, 0) + 1
    for name, value in headers_list:
        if not budget.take():
            return
        dup = name_counts.get(name, 0) > 1
        out.append(_make_observation(
            parameter_name=name, location="HEADER",
            observed_value_type="STRING", raw_value=value,
            confidence="OBSERVED", evidence_kind=evidence_kind,
            source_location=f"{source_reference}:header:{name}",
            notes="duplicate header name observed" if dup else "",
        ))


def _parse_cookie_header_pairs(raw: str):
    pairs = []
    if not isinstance(raw, str) or not raw:
        return pairs
    for segment in raw.split(";"):
        segment = segment.strip()
        if not segment:
            continue
        if "=" in segment:
            name, _, value = segment.partition("=")
        else:
            name, value = segment, ""
        pairs.append((name.strip(), value.strip()))
    return pairs


def _extract_cookies(raw_cookie_header, source_reference: str, budget: _CandidateBudget, out: list) -> None:
    pairs = _parse_cookie_header_pairs(raw_cookie_header)
    name_counts: dict = {}
    for name, _ in pairs:
        name_counts[name] = name_counts.get(name, 0) + 1
    for name, value in pairs:
        if not budget.take():
            return
        dup = name_counts.get(name, 0) > 1
        out.append(_make_observation(
            parameter_name=name, location="COOKIE",
            observed_value_type="STRING", raw_value=value,
            confidence="OBSERVED", evidence_kind="CAPTURED_TRAFFIC_COOKIE",
            source_location=f"{source_reference}:cookie:{name}",
            notes="duplicate cookie name observed" if dup else "",
        ))


def _extract_set_cookie(response_headers, source_reference: str, budget: _CandidateBudget, out: list) -> None:
    if not response_headers:
        return
    for name, value in response_headers:
        if not isinstance(name, str) or name.lower() != "set-cookie":
            continue
        if not budget.take():
            return
        cookie_name, _, rest = value.partition("=")
        cookie_value, _, _attrs = rest.partition(";")
        out.append(_make_observation(
            parameter_name=cookie_name.strip(), location="COOKIE",
            observed_value_type="STRING", raw_value=cookie_value.strip(),
            confidence="OBSERVED", evidence_kind="CAPTURED_TRAFFIC_HEADER",
            source_location=f"{source_reference}:set-cookie",
            notes="observed via Set-Cookie response header",
        ))


# ---------------------------------------------------------------------------
# HTML form extraction -- bounded regex only, never a DOM/browser.
# ---------------------------------------------------------------------------

_HTML_INPUT_TAG_RE = re.compile(r'<input\b[^>]{0,1024}>', re.IGNORECASE)
_HTML_SELECT_TAG_RE = re.compile(r'<select\b[^>]{0,1024}>', re.IGNORECASE)
_HTML_TEXTAREA_TAG_RE = re.compile(r'<textarea\b[^>]{0,1024}>', re.IGNORECASE)
_HTML_ATTR_NAME_RE = re.compile(r'''\bname\s*=\s*["']([^"']{0,256})["']''', re.IGNORECASE)
_HTML_ATTR_TYPE_RE = re.compile(r'''\btype\s*=\s*["']([^"']{0,64})["']''', re.IGNORECASE)
_HTML_REQUIRED_RE = re.compile(r'\brequired\b', re.IGNORECASE)


def _extract_html_form_fields(html: str, source_reference: str, budget: _CandidateBudget, out: list) -> None:
    found = []
    for tag_re, default_type in ((_HTML_INPUT_TAG_RE, "text"), (_HTML_SELECT_TAG_RE, "select"),
                                  (_HTML_TEXTAREA_TAG_RE, "textarea")):
        for m in tag_re.finditer(html):
            tag = m.group(0)
            name_m = _HTML_ATTR_NAME_RE.search(tag)
            if not name_m:
                continue
            name = name_m.group(1)
            type_m = _HTML_ATTR_TYPE_RE.search(tag)
            field_type = (type_m.group(1).lower() if type_m else default_type) or default_type
            required = bool(_HTML_REQUIRED_RE.search(tag))
            found.append((name, field_type, required, m.start()))

    name_counts: dict = {}
    for name, _, _, _ in found:
        name_counts[name] = name_counts.get(name, 0) + 1

    for name, field_type, required, offset in found:
        if not budget.take():
            return
        is_hidden = field_type == "hidden"
        location = "HIDDEN_FORM_FIELD" if is_hidden else "FORM_FIELD"
        required_status = "DECLARED_REQUIRED" if required else "DECLARED_OPTIONAL"
        evidence_kind = "HTML_HIDDEN_FIELD_DECLARATION" if is_hidden else "HTML_FORM_DECLARATION"
        dup = name_counts.get(name, 0) > 1
        notes = f"declared HTML input type={field_type}"
        if dup:
            notes += "; duplicate form field name observed"
        out.append(_make_observation(
            parameter_name=name, location=location,
            observed_value_type="STRING", raw_value=None,
            required_status=required_status,
            confidence="OBSERVED", evidence_kind=evidence_kind,
            source_location=f"{source_reference}:offset{offset}",
            notes=notes,
        ))


# ---------------------------------------------------------------------------
# JSON body -- duplicate-key-preserving parse + string-aware nesting-depth
# pre-gate, enforced BEFORE json.loads is ever called (see SKILL.md
# "Duplicate JSON keys and the nesting-depth pre-gate").
# ---------------------------------------------------------------------------

class _OrderedMultiDict:
    """Wraps the raw ordered (key, value) pairs list json.loads' own
    object_pairs_hook hands back -- standard json.loads would silently keep
    only the LAST value for a duplicate key; this preserves every
    occurrence so duplicate-key evidence is never destroyed."""
    __slots__ = ("pairs",)

    def __init__(self, pairs):
        self.pairs = pairs

    def duplicate_keys(self):
        seen = set()
        dups = set()
        for k, _ in self.pairs:
            if k in seen:
                dups.add(k)
            seen.add(k)
        return dups


def _json_max_nesting_depth_exceeds(text: str, max_depth: int) -> bool:
    """Single-pass, string-aware structural pre-scan -- never text.count('{'),
    which would both over-count (brace characters inside string content)
    and fail to detect the real depth-vs-width shape. Tracks whether the
    scan is currently inside a JSON string literal and correctly consumes
    backslash-escaped characters (including an escaped backslash
    immediately preceding a closing quote) so string-internal
    braces/brackets never count toward nesting depth."""
    depth = 0
    in_string = False
    escape = False
    for ch in text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                return True
        elif ch in "}]":
            depth -= 1
    return False


def _parse_json_preserving_duplicates(text: str):
    """Returns (parsed_tree_or_None, error_or_None). Never raises."""
    if not isinstance(text, str):
        return None, "malformed JSON"
    if _json_max_nesting_depth_exceeds(text, MAX_JSON_NESTING_DEPTH):
        return None, "nesting depth exceeds MAX_JSON_NESTING_DEPTH"
    try:
        parsed = json.loads(text, object_pairs_hook=lambda pairs: _OrderedMultiDict(pairs))
    except Exception:  # noqa: BLE001 -- any parse failure collapses to one outcome
        return None, "malformed JSON"
    return parsed, None


def _value_type_of(value) -> str:
    if isinstance(value, bool):
        return "BOOLEAN"
    if isinstance(value, (int, float)):
        return "NUMBER"
    if isinstance(value, str):
        return "STRING"
    if value is None:
        return "NULL"
    if isinstance(value, list):
        return "ARRAY"
    if isinstance(value, _OrderedMultiDict):
        return "OBJECT"
    return "UNKNOWN"


def _traverse_json_body(node, path_prefix: str, source_reference: str,
                         param_budget: _CandidateBudget, key_budget: _CandidateBudget,
                         out: list, evidence_kind: str = "CAPTURED_TRAFFIC_JSON_BODY") -> bool:
    """Returns True if a resource budget was exhausted mid-traversal.
    Recursion depth is safe here: json.loads only ever succeeded for text
    already bounded to depth <= MAX_JSON_NESTING_DEPTH by the pre-gate."""
    if isinstance(node, _OrderedMultiDict):
        dup_keys = node.duplicate_keys()
        for key, value in node.pairs:
            if not key_budget.take():
                return True
            child_path = _join_path(path_prefix, key)
            value_type = _value_type_of(value)
            raw_scalar = value if value_type in ("STRING", "NUMBER", "BOOLEAN") else None
            if not param_budget.take():
                return True
            out.append(_make_observation(
                parameter_name=str(key), location="JSON_BODY",
                structural_path=child_path,
                observed_value_type=value_type, raw_value=raw_scalar,
                confidence="OBSERVED", evidence_kind=evidence_kind,
                source_location=f"{source_reference}:{child_path}",
                notes="duplicate JSON key observed at this path" if key in dup_keys else "",
            ))
            if isinstance(value, (_OrderedMultiDict, list)):
                if _traverse_json_body(value, child_path, source_reference, param_budget, key_budget, out, evidence_kind):
                    return True
    elif isinstance(node, list):
        for i, item in enumerate(node):
            if not key_budget.take():
                return True
            item_path = f"{path_prefix}[{i}]"
            if isinstance(item, (_OrderedMultiDict, list)):
                if _traverse_json_body(item, item_path, source_reference, param_budget, key_budget, out, evidence_kind):
                    return True
    return False


def _process_json_body(text: str, source_reference: str, param_budget: _CandidateBudget, out: list,
                        evidence_kind: str = "CAPTURED_TRAFFIC_JSON_BODY"):
    """Returns None on success, else an error string. Never raises."""
    parsed, err = _parse_json_preserving_duplicates(text)
    if err:
        return err
    key_budget = _CandidateBudget(MAX_JSON_KEYS_VISITED)
    exhausted = _traverse_json_body(parsed, "", source_reference, param_budget, key_budget, out, evidence_kind)
    if exhausted or key_budget.exhausted or param_budget.exhausted:
        return "resource_limit"
    return None


# ---------------------------------------------------------------------------
# Multipart -- field names + file-field presence only, never part content.
# ---------------------------------------------------------------------------

_MULTIPART_NAME_RE = re.compile(r'''name\s*=\s*"([^"]{0,256})"''', re.IGNORECASE)
_MULTIPART_FILENAME_RE = re.compile(r'''filename\s*=\s*"([^"]{0,256})"''', re.IGNORECASE)


def _extract_multipart_fields(body_text: str, boundary: str, source_reference: str,
                               budget: _CandidateBudget, out: list) -> None:
    if not body_text or not boundary:
        return
    delimiter = "--" + boundary
    parts = body_text.split(delimiter)
    for i, part in enumerate(parts):
        if i >= MAX_MULTIPART_PARTS_SCANNED:
            return
        header_section = part[:2048]
        if "\r\n\r\n" in header_section:
            header_section = header_section.split("\r\n\r\n", 1)[0]
        elif "\n\n" in header_section:
            header_section = header_section.split("\n\n", 1)[0]
        name_m = _MULTIPART_NAME_RE.search(header_section)
        if not name_m:
            continue
        if not budget.take():
            return
        filename_m = _MULTIPART_FILENAME_RE.search(header_section)
        is_file = filename_m is not None
        out.append(_make_observation(
            parameter_name=name_m.group(1), location="MULTIPART_FIELD",
            observed_value_type="UNKNOWN" if is_file else "STRING", raw_value=None,
            confidence="OBSERVED", evidence_kind="CAPTURED_TRAFFIC_MULTIPART",
            source_location=f"{source_reference}:multipart:{i}",
            notes="file field (structural metadata only, no content persisted)" if is_file else "",
        ))


# ---------------------------------------------------------------------------
# GraphQL variable declarations -- literal already-held document text only.
# ---------------------------------------------------------------------------

_GRAPHQL_OP_HEADER_RE = re.compile(
    r'\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]{0,2048})\)',
)
_GRAPHQL_VAR_DECL_RE = re.compile(
    r'\$([A-Za-z_][A-Za-z0-9_]{0,63})\s*:\s*\[?\s*[A-Za-z_][A-Za-z0-9_]{0,63}\s*\]?(!)?'
)


def _extract_graphql_variables(text: str, source_reference: str, budget: _CandidateBudget, out: list) -> None:
    for op_m in _GRAPHQL_OP_HEADER_RE.finditer(text):
        op_name = op_m.group(2)
        var_block = op_m.group(3)
        for var_m in _GRAPHQL_VAR_DECL_RE.finditer(var_block):
            if not budget.take():
                return
            var_name = var_m.group(1)
            non_null = var_m.group(2) == "!"
            out.append(_make_observation(
                parameter_name=var_name, location="GRAPHQL_VARIABLE",
                observed_value_type="UNKNOWN", raw_value=None,
                required_status="DECLARED_REQUIRED" if non_null else "DECLARED_OPTIONAL",
                confidence="OBSERVED", evidence_kind="GRAPHQL_VARIABLE_DECLARATION",
                source_location=f"{source_reference}:operation:{op_name}",
                notes=f"declared in operation {op_name}",
            ))


# ---------------------------------------------------------------------------
# JS-embedded literal query-string keys -- a genuinely different fact than
# anything javascript-analyzer extracts (it never decomposes query strings).
# ---------------------------------------------------------------------------

_JS_LITERAL_QUERYSTRING_RE = re.compile(r'''["'`]\?([A-Za-z0-9_][A-Za-z0-9_=&%.\-]{0,509})["'`]''')


def _extract_js_embedded_query_keys(text: str, source_reference: str, budget: _CandidateBudget, out: list) -> None:
    for m in _JS_LITERAL_QUERYSTRING_RE.finditer(text):
        qs = m.group(1)
        for name, _value in parse_qsl(qs, keep_blank_values=True):
            if not budget.take():
                return
            out.append(_make_observation(
                parameter_name=name, location="QUERY",
                observed_value_type="UNKNOWN", raw_value=None,
                confidence="OBSERVED", evidence_kind="JS_EMBEDDED_LITERAL",
                source_location=f"{source_reference}:offset{m.start()}",
            ))


# ---------------------------------------------------------------------------
# JavaScript Analyzer boundary -- the one narrow, structurally-justified
# handoff: a Skill-13 ROUTE observation whose evidence_kind is
# RECONSTRUCTED_EXPRESSION has its ${var} placeholder(s) read as PATH
# parameter candidates. CONFIG/FEATURE_FLAG/literal-ENDPOINT/secret
# categories are never reinterpreted as parameters.
# ---------------------------------------------------------------------------

_TEMPLATE_PLACEHOLDER_RE = re.compile(r'\$\{([A-Za-z_][A-Za-z0-9_.]{0,63})\}')


def _extract_from_js_analyzer_observations(js13_artifact_results, source_reference_prefix: str,
                                            budget: _CandidateBudget, out: list) -> None:
    for ar in js13_artifact_results or []:
        for obs in ar.get("observations", []) or []:
            if obs.get("category") != "ROUTE" or obs.get("evidence_kind") != "RECONSTRUCTED_EXPRESSION":
                continue
            route = obs.get("value_display") or ""
            for m in _TEMPLATE_PLACEHOLDER_RE.finditer(route):
                if not budget.take():
                    return
                out.append(_make_observation(
                    parameter_name=m.group(1), location="PATH",
                    observed_value_type="UNKNOWN", raw_value=None,
                    confidence="INFERRED", evidence_kind="RECONSTRUCTED_EXPRESSION",
                    source_location=obs.get("source_location", f"{source_reference_prefix}:js-analyzer-handoff"),
                    notes="path parameter candidate inferred from javascript-analyzer's "
                          "ROUTE/RECONSTRUCTED_EXPRESSION observation",
                ))


# ---------------------------------------------------------------------------
# OpenAPI/Swagger -- already-held, already-parsed document only. Never
# fetches, never resolves an external $ref (recorded as excluded_references
# instead). One level of nesting bounded for requestBody schema properties.
# ---------------------------------------------------------------------------

_LOCATION_FROM_OPENAPI_IN = {"query": "QUERY", "path": "PATH", "header": "HEADER", "cookie": "COOKIE"}
_OPENAPI_TYPE_TO_VALUE_TYPE = {
    "string": "STRING", "integer": "NUMBER", "number": "NUMBER", "boolean": "BOOLEAN",
    "array": "ARRAY", "object": "OBJECT", "null": "NULL",
}


def _openapi_type_to_value_type(t) -> str:
    return _OPENAPI_TYPE_TO_VALUE_TYPE.get(t, "UNKNOWN")


def _extract_openapi_body_schema(schema, source_location: str, budget: _CandidateBudget, out: list) -> bool:
    if not isinstance(schema, dict):
        return False
    props = schema.get("properties")
    if not isinstance(props, dict):
        return False
    required_list = set(schema.get("required") or [])
    for name, subschema in props.items():
        if not budget.take():
            return True
        if not isinstance(subschema, dict):
            subschema = {}
        value_type = _openapi_type_to_value_type(subschema.get("type"))
        required_status = "DECLARED_REQUIRED" if name in required_list else "DECLARED_OPTIONAL"
        child_path = _join_path("", name)
        out.append(_make_observation(
            parameter_name=name, location="JSON_BODY", structural_path=child_path,
            observed_value_type=value_type, raw_value=None,
            required_status=required_status,
            confidence="OBSERVED", evidence_kind="OPENAPI_BODY_SCHEMA_DECLARATION",
            source_location=f"{source_location}:{child_path}",
        ))
    return False


_URL_USERINFO_RE = re.compile(r'^(https?://)([^/@\s]+)@')


def _redact_ref_reference(reference) -> str:
    """A $ref string is persisted into excluded_references/
    follow_up_required so a human reviewer can decide whether it is worth
    an authorized fetch -- unlike a runtime parameter value, its scheme/
    host/path is legitimate, necessary evidence and is kept literal.
    However an external URL can embed real credential material the exact
    same way a header/cookie value can (userinfo, e.g.
    'https://user:secret@host/...', or a sensitive query parameter, e.g.
    '?api_key=...') -- invariant #13 (credentials/tokens never go into
    WorkerResult) applies here exactly as it does everywhere else in this
    worker. This is a targeted redaction, never a blanket one: local
    pointers ('#/components/...') and ordinary non-sensitive query
    parameters are left untouched, reusing the exact same keyword/shape
    heuristic (_SENSITIVE_NAME_RE / _looks_secret_shaped) already used for
    every other classification decision in this module -- never a second,
    divergent redaction rule."""
    if not isinstance(reference, str):
        return "[NON_STRING_REFERENCE]"
    ref = _URL_USERINFO_RE.sub(r"\1[REDACTED_USERINFO]@", reference)
    if "?" not in ref:
        return ref
    base, _, rest = ref.partition("?")
    query, has_fragment, fragment = rest.partition("#")
    redacted_pairs = []
    for name, value in parse_qsl(query, keep_blank_values=True):
        if _SENSITIVE_NAME_RE.search(name) or _looks_secret_shaped(value):
            redacted_pairs.append(f"{name}=[REDACTED]")
        else:
            redacted_pairs.append(f"{name}={value}")
    rebuilt = base + "?" + "&".join(redacted_pairs)
    if has_fragment:
        rebuilt += "#" + fragment
    return rebuilt


def _record_excluded_ref(excluded: list, reference, referenced_as: str, reason: str) -> None:
    """Bounded independently of `budget` -- an adversarial document
    flooding $ref entries must not grow excluded_references (and the
    follow_up_required list it feeds) without limit. `reference` is
    redacted (never persisted raw) -- see _redact_ref_reference."""
    if len(excluded) < MAX_OPENAPI_EXCLUDED_REFS:
        excluded.append({"reference": _redact_ref_reference(reference),
                          "referenced_as": referenced_as, "reason": reason})


def _extract_openapi_parameters(document: dict, source_reference: str, budget: _CandidateBudget,
                                 out: list, excluded: list) -> bool:
    """Every level of traversal (paths, methods-per-path, parameters-per-
    operation) increments the SAME shared `scan_budget`, checked
    unconditionally at the top of each loop body -- including on the
    `continue` branches for malformed/non-dict entries and `$ref` entries.
    This is deliberate: a `continue` that skipped the counter (as an
    earlier revision of this function did) would let an adversarial
    already-parsed document with many non-dict `paths`/`parameters`
    entries walk unboundedly before the cap could ever engage. Reusing one
    counter/constant (MAX_OPENAPI_OPERATIONS_SCANNED) rather than a
    separate cap per nesting level keeps this the smallest deterministic
    traversal budget that closes the gap. Returns True if either budget
    was exhausted (traversal or output) -- the caller uses this to mark
    the artifact PARTIAL rather than silently reporting COMPLETE when
    scanning itself, not just emission, was cut short."""
    if not isinstance(document, dict):
        return False
    paths = document.get("paths")
    if not isinstance(paths, dict):
        return False
    scan_budget = _CandidateBudget(MAX_OPENAPI_OPERATIONS_SCANNED)
    for path, methods in paths.items():
        if not scan_budget.take():
            return True
        if not isinstance(methods, dict):
            continue
        for method, op in methods.items():
            if not scan_budget.take():
                return True
            if not isinstance(op, dict):
                continue
            params = op.get("parameters")
            if isinstance(params, list):
                for p in params:
                    if not scan_budget.take():
                        return True
                    if not isinstance(p, dict):
                        continue
                    if "$ref" in p:
                        _record_excluded_ref(excluded, p["$ref"], "OPENAPI_PARAMETER_$REF",
                                              "external/unresolved $ref -- never fetched by this worker")
                        continue
                    if not budget.take():
                        return True
                    name = p.get("name", "")
                    location = _LOCATION_FROM_OPENAPI_IN.get(p.get("in"))
                    if location is None:
                        continue
                    schema = p.get("schema") or {}
                    value_type = _openapi_type_to_value_type(schema.get("type"))
                    required = p.get("required")
                    if required is True:
                        required_status = "DECLARED_REQUIRED"
                    elif required is False:
                        required_status = "DECLARED_OPTIONAL"
                    else:
                        required_status = "UNKNOWN"
                    out.append(_make_observation(
                        parameter_name=name, location=location,
                        observed_value_type=value_type, raw_value=None,
                        required_status=required_status,
                        confidence="OBSERVED", evidence_kind="OPENAPI_PARAMETER_DECLARATION",
                        source_location=f"{source_reference}:{str(method).upper()}:{path}:{name}",
                        notes=f"format={schema.get('format')}" if schema.get("format") else "",
                    ))
            request_body = op.get("requestBody")
            if isinstance(request_body, dict):
                content = request_body.get("content") or {}
                json_media = content.get("application/json") or {}
                schema = json_media.get("schema") or {}
                if "$ref" in schema:
                    _record_excluded_ref(excluded, schema["$ref"], "OPENAPI_REQUESTBODY_$REF",
                                          "external/unresolved $ref -- never fetched by this worker")
                else:
                    if _extract_openapi_body_schema(
                            schema, f"{source_reference}:{str(method).upper()}:{path}:body", budget, out):
                        return True
    return False


# ---------------------------------------------------------------------------
# Per-artifact analysis. Resource bounds are applied BEFORE any pattern
# matching. Never crashes on malformed input.
# ---------------------------------------------------------------------------

def analyze_http_artifact(job_id: str, test_id: str, artifact: dict):
    base = _base_artifact_result(job_id, test_id, artifact)
    notes: list = []
    source_reference = base["source_reference"]

    total_bytes = 0
    for field in ("path_template", "query_string", "request_cookie_header", "json_body", "form_body"):
        v = artifact.get(field)
        if isinstance(v, str):
            total_bytes += len(v.encode("utf-8"))
    for hfield in ("request_headers", "response_headers"):
        for name, value in artifact.get(hfield) or []:
            total_bytes += len(str(name).encode("utf-8")) + len(str(value).encode("utf-8"))

    if total_bytes > MAX_ARTIFACT_BYTES:
        base["artifact_status"] = "SKIPPED_RESOURCE_LIMIT"
        return base, notes

    budget = _CandidateBudget(MAX_PARAMETERS_PER_ARTIFACT)
    out: list = []

    _extract_path_params(artifact.get("path_template"), source_reference, budget, out)
    _extract_urlencoded_pairs(artifact.get("query_string"), "QUERY", "CAPTURED_TRAFFIC_QUERY_STRING",
                               source_reference, budget, out)
    _extract_headers(artifact.get("request_headers") or [], source_reference, budget, out)
    _extract_cookies(artifact.get("request_cookie_header"), source_reference, budget, out)
    _extract_set_cookie(artifact.get("response_headers") or [], source_reference, budget, out)

    if artifact.get("json_body"):
        err = _process_json_body(artifact["json_body"], source_reference, budget, out)
        if err:
            notes.append(f"{source_reference}: json_body {err} -- skipped")

    if artifact.get("form_body"):
        _extract_urlencoded_pairs(artifact["form_body"], "FORM_FIELD", "CAPTURED_TRAFFIC_FORM_BODY",
                                   source_reference, budget, out)

    base["observations"] = out
    if budget.exhausted:
        base["artifact_status"] = "PARTIAL"
    return base, notes


def analyze_html_artifact(job_id: str, test_id: str, artifact: dict):
    base = _base_artifact_result(job_id, test_id, artifact)
    notes: list = []
    source_reference = base["source_reference"]
    content = artifact.get("content")
    if not isinstance(content, str):
        base["artifact_status"] = "SKIPPED_MALFORMED"
        return base, notes
    if len(content.encode("utf-8")) > MAX_ARTIFACT_BYTES:
        base["artifact_status"] = "SKIPPED_RESOURCE_LIMIT"
        return base, notes
    budget = _CandidateBudget(MAX_PARAMETERS_PER_ARTIFACT)
    out: list = []
    _extract_html_form_fields(content, source_reference, budget, out)
    base["observations"] = out
    if budget.exhausted:
        base["artifact_status"] = "PARTIAL"
    return base, notes


def analyze_js_artifact_for_params(job_id: str, test_id: str, artifact: dict):
    base = _base_artifact_result(job_id, test_id, artifact)
    notes: list = []
    source_reference = base["source_reference"]
    content = artifact.get("content")
    if not isinstance(content, str):
        base["artifact_status"] = "SKIPPED_MALFORMED"
        return base, notes
    if len(content.encode("utf-8")) > MAX_ARTIFACT_BYTES:
        base["artifact_status"] = "SKIPPED_RESOURCE_LIMIT"
        return base, notes
    budget = _CandidateBudget(MAX_PARAMETERS_PER_ARTIFACT)
    out: list = []
    _extract_js_embedded_query_keys(content, source_reference, budget, out)
    base["observations"] = out
    if budget.exhausted:
        base["artifact_status"] = "PARTIAL"
    return base, notes


def analyze_graphql_artifact(job_id: str, test_id: str, artifact: dict):
    base = _base_artifact_result(job_id, test_id, artifact)
    notes: list = []
    source_reference = base["source_reference"]
    content = artifact.get("content")
    if not isinstance(content, str):
        base["artifact_status"] = "SKIPPED_MALFORMED"
        return base, notes
    if len(content.encode("utf-8")) > MAX_ARTIFACT_BYTES:
        base["artifact_status"] = "SKIPPED_RESOURCE_LIMIT"
        return base, notes
    budget = _CandidateBudget(MAX_PARAMETERS_PER_ARTIFACT)
    out: list = []
    _extract_graphql_variables(content, source_reference, budget, out)
    base["observations"] = out
    if budget.exhausted:
        base["artifact_status"] = "PARTIAL"
    return base, notes


def analyze_openapi_artifact(job_id: str, test_id: str, artifact: dict):
    base = _base_artifact_result(job_id, test_id, artifact)
    notes: list = []
    source_reference = base["source_reference"]
    document = artifact.get("document")
    if not isinstance(document, dict):
        base["artifact_status"] = "SKIPPED_MALFORMED"
        return base, notes
    try:
        approx_size = len(json.dumps(document))
    except Exception:  # noqa: BLE001
        base["artifact_status"] = "SKIPPED_MALFORMED"
        return base, notes
    if approx_size > MAX_ARTIFACT_BYTES:
        base["artifact_status"] = "SKIPPED_RESOURCE_LIMIT"
        return base, notes
    budget = _CandidateBudget(MAX_PARAMETERS_PER_ARTIFACT)
    out: list = []
    excluded: list = []
    truncated = _extract_openapi_parameters(document, source_reference, budget, out, excluded)
    base["observations"] = out
    base["excluded_references"] = excluded
    if budget.exhausted or truncated:
        base["artifact_status"] = "PARTIAL"
    return base, notes


def analyze_multipart_artifact(job_id: str, test_id: str, artifact: dict):
    base = _base_artifact_result(job_id, test_id, artifact)
    notes: list = []
    source_reference = base["source_reference"]
    content = artifact.get("content")
    boundary = artifact.get("boundary")
    if not isinstance(content, str) or not isinstance(boundary, str) or not boundary:
        base["artifact_status"] = "SKIPPED_MALFORMED"
        return base, notes
    if len(content.encode("utf-8")) > MAX_ARTIFACT_BYTES:
        base["artifact_status"] = "SKIPPED_RESOURCE_LIMIT"
        return base, notes
    budget = _CandidateBudget(MAX_PARAMETERS_PER_ARTIFACT)
    out: list = []
    _extract_multipart_fields(content, boundary, source_reference, budget, out)
    base["observations"] = out
    if budget.exhausted:
        base["artifact_status"] = "PARTIAL"
    return base, notes


def analyze_js_analyzer_handoff(job_id: str, test_id: str, js13_artifact_result: dict):
    fake_artifact = {
        "asset_id": js13_artifact_result.get("asset_id", ""),
        "source_reference": js13_artifact_result.get("source_reference", "") + "#js-analyzer-handoff",
        "source_url": js13_artifact_result.get("source_url"),
        "identity_context": js13_artifact_result.get("identity_context"),
        "endpoint_reference": None,
    }
    base = _base_artifact_result(job_id, test_id, fake_artifact)
    notes: list = []
    budget = _CandidateBudget(MAX_PARAMETERS_PER_ARTIFACT)
    out: list = []
    _extract_from_js_analyzer_observations([js13_artifact_result], base["source_reference"], budget, out)
    base["observations"] = out
    if budget.exhausted:
        base["artifact_status"] = "PARTIAL"
    return base, notes


_ARTIFACT_KIND_HANDLERS = [
    ("http_artifacts", analyze_http_artifact),
    ("html_artifacts", analyze_html_artifact),
    ("js_artifacts", analyze_js_artifact_for_params),
    ("graphql_artifacts", analyze_graphql_artifact),
    ("openapi_artifacts", analyze_openapi_artifact),
    ("multipart_artifacts", analyze_multipart_artifact),
]

_PRESENCE_CONSISTENCY_EVIDENCE_KINDS = {
    "CAPTURED_TRAFFIC_QUERY_STRING", "CAPTURED_TRAFFIC_PATH_TEMPLATE",
    "CAPTURED_TRAFFIC_JSON_BODY", "CAPTURED_TRAFFIC_FORM_BODY",
    "CAPTURED_TRAFFIC_HEADER", "CAPTURED_TRAFFIC_COOKIE",
}
# Deliberately excludes CAPTURED_TRAFFIC_MULTIPART: presence_consistency's
# "how many samples was this seen in" question is scoped to repeated
# captures of the SAME kind of evidence (http_artifacts, per SKILL.md's
# "Required-status model") -- a separately-captured multipart upload is a
# distinct evidence category, not another sample of the same HTTP request
# surface, and folding it into the same denominator would silently dilute
# an otherwise-consistent http_artifacts signal (e.g. a parameter seen in
# the engagement's only HTTP capture would misleadingly read
# OBSERVED_IN_SOME_SAMPLES merely because an unrelated multipart artifact
# shares the same asset/identity).


def _identity_key(identity_context):
    ic = identity_context or {}
    return (ic.get("type"), ic.get("identity_ref"), ic.get("tenant_ref"))


def _apply_presence_consistency(artifact_results: list) -> None:
    """Presence-across-samples, computed only over CAPTURED_TRAFFIC_*
    evidence, grouped by (asset_id, identity, location, name), counting
    distinct http-artifact source_references. Never promotes
    required_status -- this field is structurally independent."""
    relevant = [ar for ar in artifact_results
                if any(o.get("evidence_kind") in _PRESENCE_CONSISTENCY_EVIDENCE_KINDS for o in ar["observations"])]
    if not relevant:
        return

    total_sources_by_identity: dict = {}
    group_sources: dict = {}
    for ar in relevant:
        key_id = (ar["asset_id"], _identity_key(ar["identity_context"]))
        total_sources_by_identity.setdefault(key_id, set()).add(ar["source_reference"])
        for o in ar["observations"]:
            if o.get("evidence_kind") not in _PRESENCE_CONSISTENCY_EVIDENCE_KINDS:
                continue
            group = (ar["asset_id"], _identity_key(ar["identity_context"]), o["location"], o["parameter_name"])
            group_sources.setdefault(group, set()).add(ar["source_reference"])

    for ar in relevant:
        key_id = (ar["asset_id"], _identity_key(ar["identity_context"]))
        total = len(total_sources_by_identity.get(key_id, set()))
        for o in ar["observations"]:
            if o.get("evidence_kind") not in _PRESENCE_CONSISTENCY_EVIDENCE_KINDS:
                continue
            group = (ar["asset_id"], _identity_key(ar["identity_context"]), o["location"], o["parameter_name"])
            seen = len(group_sources.get(group, set()))
            if total <= 1:
                o["presence_consistency"] = "OBSERVED_ONCE"
            elif seen >= total:
                o["presence_consistency"] = "OBSERVED_IN_ALL_SAMPLES"
            else:
                o["presence_consistency"] = "OBSERVED_IN_SOME_SAMPLES"


# ---------------------------------------------------------------------------
# OBSERVE -- the one and only mode. requests_made is always [].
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


def run_observe(worker_input: dict, evidence: dict) -> dict:
    reason = worker_preflight(worker_input)
    if reason is not None:
        return _blocked(worker_input.get("test_id", ""), reason)

    job_id = worker_input.get("job_id", "")
    test_id = worker_input["test_id"]

    all_artifacts = []
    for kind, handler in _ARTIFACT_KIND_HANDLERS:
        for a in (evidence.get(kind) or []):
            all_artifacts.append((handler, a))
    for js13_ar in (evidence.get("js_analyzer_observations") or []):
        all_artifacts.append((analyze_js_analyzer_handoff, js13_ar))

    artifact_results: list = []
    warnings: list = []
    follow_up_required: list = []
    output_budget = _CandidateBudget(MAX_OUTPUT_OBSERVATIONS)
    invocation_cap_hit = False

    for idx, (handler, artifact) in enumerate(all_artifacts):
        if idx >= MAX_ARTIFACTS_PER_INVOCATION:
            ar = _skipped_artifact_result(job_id, test_id, artifact, "SKIPPED_RESOURCE_LIMIT")
            artifact_results.append(ar)
            warnings.append(f"{artifact.get('source_reference', '?')}: SKIPPED_RESOURCE_LIMIT "
                             f"(MAX_ARTIFACTS_PER_INVOCATION={MAX_ARTIFACTS_PER_INVOCATION} reached)")
            continue
        if invocation_cap_hit:
            ar = _skipped_artifact_result(job_id, test_id, artifact, "SKIPPED_RESOURCE_LIMIT")
            artifact_results.append(ar)
            warnings.append(f"{artifact.get('source_reference', '?')}: SKIPPED_RESOURCE_LIMIT "
                             f"(MAX_OUTPUT_OBSERVATIONS already reached)")
            continue

        ar, notes = handler(job_id, test_id, artifact)
        warnings.extend(notes)

        kept = []
        for obs in ar["observations"]:
            if not output_budget.take():
                ar["artifact_status"] = "PARTIAL"
                invocation_cap_hit = True
                break
            kept.append(obs)
        ar["observations"] = kept

        artifact_results.append(ar)
        if ar["artifact_status"] != "COMPLETE":
            warnings.append(f"{artifact.get('source_reference', '?')}: {ar['artifact_status']}")
        for ref in ar.get("excluded_references", []):
            follow_up_required.append(
                f"{artifact.get('source_reference', '?')}: excluded reference "
                f"{ref['reference']!r} ({ref['reason']})")

    _apply_presence_consistency(artifact_results)

    return _ok(test_id, observations=artifact_results, warnings=warnings,
               follow_up_required=follow_up_required)


# ===========================================================================
# Level 1 tests
# ===========================================================================

JOB_ID = "job-parameter-mapper-1"


def _wi(**overrides):
    base = {"job_id": JOB_ID, "test_id": "param-mapper-1", "target": "api.integration.test",
            "http_method": "", "scope_verdict": "ALLOW"}
    base.update(overrides)
    return base


def _http_artifact(source_reference="req-1", **overrides):
    base = {"source_reference": source_reference, "source_url": None,
            "asset_id": "api.integration.test", "endpoint_reference": None}
    base.update(overrides)
    return base


def _html_artifact(content, source_reference="page.html", **overrides):
    base = {"source_reference": source_reference, "source_url": None,
            "asset_id": "api.integration.test", "endpoint_reference": None, "content": content}
    base.update(overrides)
    return base


def _js_artifact(content, source_reference="app.js", **overrides):
    base = {"source_reference": source_reference, "source_url": None,
            "asset_id": "api.integration.test", "endpoint_reference": None, "content": content}
    base.update(overrides)
    return base


def _graphql_artifact(content, source_reference="op.graphql", **overrides):
    base = {"source_reference": source_reference, "source_url": None,
            "asset_id": "api.integration.test", "endpoint_reference": None, "content": content}
    base.update(overrides)
    return base


def _openapi_artifact(document, source_reference="openapi.json", **overrides):
    base = {"source_reference": source_reference, "source_url": None,
            "asset_id": "api.integration.test", "endpoint_reference": None, "document": document}
    base.update(overrides)
    return base


def _multipart_artifact(content, boundary, source_reference="upload.multipart", **overrides):
    base = {"source_reference": source_reference, "source_url": None,
            "asset_id": "api.integration.test", "endpoint_reference": None,
            "content": content, "boundary": boundary}
    base.update(overrides)
    return base


def _all_observations(result: dict) -> list:
    return [o for ar in result["observations"] for o in ar["observations"]]


class TestPreflightAndPassiveOnly(unittest.TestCase):
    def test_observe_only_mode_scope_allow_is_eligible(self):
        self.assertIsNone(worker_preflight(_wi()))

    def test_nonzero_http_method_is_input_not_a_new_mode(self):
        for method in ("GET", "HEAD", "OPTIONS", "POST", "PUT", "DELETE"):
            self.assertEqual(worker_preflight(_wi(http_method=method)), "INPUT")

    def test_scope_not_allow_blocks(self):
        self.assertEqual(worker_preflight(_wi(scope_verdict="DENY")), "SCOPE")
        self.assertEqual(worker_preflight(_wi(scope_verdict="UNCERTAIN")), "SCOPE")

    def test_missing_scope_verdict_is_input(self):
        wi = _wi()
        del wi["scope_verdict"]
        self.assertEqual(worker_preflight(wi), "INPUT")

    def test_blocked_result_has_zero_requests_made(self):
        result = run_observe(_wi(scope_verdict="DENY"), {})
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SCOPE")
        self.assertEqual(result["requests_made"], [])
        self.assertTrue(validate_worker_result(result))


def _module_ast() -> ast.Module:
    with open(__file__, encoding="utf-8") as f:
        return ast.parse(f.read())


_PRODUCTION_CODE_MARKER = "# Level 1 tests"


def _production_code_ast() -> ast.Module:
    """Parses only the production-code region of this file (everything
    before the 'Level 1 tests' marker) -- deliberately excludes the test
    harness's own sanctioned use of `socket` (TestZeroNetworkProof's
    connect-trap) so that harness plumbing is never mistaken for a
    production transport capability. Mirrors, via file-region separation,
    the same separation javascript-analyzer achieves via file separation
    (its own zero-network-proof socket trap lives in a different test file
    than its AST import-check)."""
    with open(__file__, encoding="utf-8") as f:
        source = f.read()
    idx = source.find(_PRODUCTION_CODE_MARKER)
    return ast.parse(source[:idx] if idx != -1 else source)


def _imported_module_names(tree: ast.Module) -> set:
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def _defined_function_names(tree: ast.Module) -> set:
    return {node.name for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}


class TestZeroNetworkCapability(unittest.TestCase):
    def test_module_source_contains_no_transport_capable_import(self):
        imported = _imported_module_names(_production_code_ast())
        banned_modules = {"socket", "requests", "subprocess", "httpx", "aiohttp",
                           "urllib.request", "http.client"}
        overlap = imported & banned_modules
        self.assertFalse(overlap, f"forbidden transport-capable import(s) found in production code: {overlap}")

    def test_module_source_contains_no_indirect_execution_escape(self):
        tree = _production_code_ast()
        bare_calls = set()
        attr_calls = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    bare_calls.add(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    attr_calls.add(node.func.attr)
        # Bare-name checks only -- `re.compile(...)`'s `.compile` attribute
        # access must never be confused with the dangerous bare `compile()`
        # builtin used for dynamic code compilation.
        banned_bare = {"eval", "exec", "compile", "__import__"}
        self.assertFalse(bare_calls & banned_bare, f"forbidden bare call(s) in production code: {bare_calls & banned_bare}")
        banned_attr = {"system", "popen", "spawnl", "spawnv", "spawnve"}
        self.assertFalse(attr_calls & banned_attr, f"forbidden call(s) in production code: {attr_calls & banned_attr}")
        imported = _imported_module_names(tree)
        self.assertFalse(imported & {"importlib", "runpy", "ctypes"})

    def test_requests_made_always_empty_on_success(self):
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(query_string="a=1")]})
        self.assertEqual(result["status"], "OK")
        self.assertEqual(result["requests_made"], [])

    def test_run_observe_never_dispatches_regardless_of_evidence_content(self):
        malicious = "fetch('https://evil.test/x')"
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(malicious)]})
        self.assertEqual(result["requests_made"], [])


# --- A/B: QUERY -------------------------------------------------------------

class TestQueryParameterExtraction(unittest.TestCase):
    def test_A_query_parameter_extracted(self):
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(query_string="sort=asc")]})
        obs = _all_observations(result)
        matches = [o for o in obs if o["location"] == "QUERY" and o["parameter_name"] == "sort"]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["confidence"], "OBSERVED")
        self.assertIsNone(matches[0]["value_display"])

    def test_B_repeated_query_parameter_preserved_not_collapsed(self):
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(query_string="a=1&a=2")]})
        obs = _all_observations(result)
        matches = [o for o in obs if o["parameter_name"] == "a"]
        self.assertEqual(len(matches), 2, "duplicate query parameter must not be collapsed to one fact")
        self.assertTrue(all("duplicate" in o["notes"] for o in matches))


# --- C: PATH -----------------------------------------------------------------

class TestPathParameterExtraction(unittest.TestCase):
    def test_C_path_identifier_extracted(self):
        result = run_observe(_wi(), {"http_artifacts": [
            _http_artifact(path_template="/api/users/{id}/orders/{orderId}")]})
        obs = _all_observations(result)
        names = {o["parameter_name"] for o in obs if o["location"] == "PATH"}
        self.assertEqual(names, {"id", "orderId"})
        for o in obs:
            if o["location"] == "PATH":
                self.assertEqual(o["identifier_classification"], "LIKELY_IDENTIFIER")


# --- D/E/F/G: HTML forms ------------------------------------------------------

class TestHtmlFormExtraction(unittest.TestCase):
    def test_D_normal_input_extracted(self):
        html = '<form><input name="q" type="text"></form>'
        result = run_observe(_wi(), {"html_artifacts": [_html_artifact(html)]})
        obs = _all_observations(result)
        matches = [o for o in obs if o["parameter_name"] == "q"]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["location"], "FORM_FIELD")
        self.assertEqual(matches[0]["evidence_kind"], "HTML_FORM_DECLARATION")

    def test_E_hidden_input_extracted_as_hidden_not_flagged_dangerous(self):
        html = '<form><input name="csrf_token" type="hidden" value="x"></form>'
        result = run_observe(_wi(), {"html_artifacts": [_html_artifact(html)]})
        obs = _all_observations(result)
        matches = [o for o in obs if o["parameter_name"] == "csrf_token"]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["location"], "HIDDEN_FORM_FIELD")
        self.assertEqual(matches[0]["evidence_kind"], "HTML_HIDDEN_FIELD_DECLARATION")
        for forbidden in ("vulnerab", "authoriz", "exploit"):
            self.assertNotIn(forbidden, str(matches[0]).lower())

    def test_F_required_attribute_declares_required_status(self):
        html = '<form><input name="email" type="text" required></form>'
        result = run_observe(_wi(), {"html_artifacts": [_html_artifact(html)]})
        obs = _all_observations(result)
        match = next(o for o in obs if o["parameter_name"] == "email")
        self.assertEqual(match["required_status"], "DECLARED_REQUIRED")

    def test_F_absent_required_attribute_declares_optional_not_unknown(self):
        html = '<form><input name="nickname" type="text"></form>'
        result = run_observe(_wi(), {"html_artifacts": [_html_artifact(html)]})
        obs = _all_observations(result)
        match = next(o for o in obs if o["parameter_name"] == "nickname")
        self.assertEqual(match["required_status"], "DECLARED_OPTIONAL")

    def test_G_duplicate_form_names_preserved(self):
        html = '<form><input name="tag" type="text"><input name="tag" type="text"></form>'
        result = run_observe(_wi(), {"html_artifacts": [_html_artifact(html)]})
        obs = _all_observations(result)
        matches = [o for o in obs if o["parameter_name"] == "tag"]
        self.assertEqual(len(matches), 2)
        self.assertTrue(all("duplicate" in o["notes"] for o in matches))


# --- H/I/J/K/L/M/N: JSON body -------------------------------------------------

class TestJsonBodyExtraction(unittest.TestCase):
    def test_H_nested_json_produces_dotted_structural_path(self):
        body = json.dumps({"user": {"address": {"zip": "94103"}}})
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(json_body=body)]})
        obs = _all_observations(result)
        match = next(o for o in obs if o["parameter_name"] == "zip")
        self.assertEqual(match["structural_path"], "user.address.zip")
        self.assertEqual(match["location"], "JSON_BODY")

    def test_I_json_array_produces_indexed_structural_path(self):
        body = json.dumps({"items": [{"id": 1}, {"id": 2}]})
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(json_body=body)]})
        obs = _all_observations(result)
        paths = {o["structural_path"] for o in obs if o["parameter_name"] == "id"}
        self.assertEqual(paths, {"items[0].id", "items[1].id"})

    def test_J_duplicate_json_key_preserved_not_collapsed_by_json_loads(self):
        raw = '{"a": 1, "a": 2}'
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(json_body=raw)]})
        obs = _all_observations(result)
        matches = [o for o in obs if o["parameter_name"] == "a"]
        self.assertEqual(len(matches), 2, "standard json.loads would silently keep only the last 'a'")
        self.assertTrue(all("duplicate JSON key" in o["notes"] for o in matches))

    def test_K_nesting_depth_exactly_at_limit_accepted(self):
        depth = MAX_JSON_NESTING_DEPTH
        text = ("[" * depth) + "1" + ("]" * depth)
        self.assertFalse(_json_max_nesting_depth_exceeds(text, MAX_JSON_NESTING_DEPTH))

    def test_K_nesting_depth_one_over_limit_rejected(self):
        depth = MAX_JSON_NESTING_DEPTH + 1
        text = ("[" * depth) + "1" + ("]" * depth)
        self.assertTrue(_json_max_nesting_depth_exceeds(text, MAX_JSON_NESTING_DEPTH))

    def test_K_deep_nesting_rejected_before_json_loads_is_ever_called(self):
        deep = ("[" * (MAX_JSON_NESTING_DEPTH + 5)) + "1" + ("]" * (MAX_JSON_NESTING_DEPTH + 5))

        def _trap(*a, **kw):
            raise AssertionError("json.loads must never be called when the pre-scan depth gate rejects input")

        with mock.patch.object(json, "loads", _trap):
            parsed, err = _parse_json_preserving_duplicates(deep)
        self.assertIsNone(parsed)
        self.assertIn("nesting depth", err)

    def test_L_json_key_visited_budget_bounds_wide_document(self):
        wide = json.dumps({f"k{i}": i for i in range(MAX_JSON_KEYS_VISITED + 200)})
        out: list = []
        param_budget = _CandidateBudget(MAX_PARAMETERS_PER_ARTIFACT * 100)  # isolate the key-visited limit
        err = _process_json_body(wide, "wide.json", param_budget, out)
        self.assertEqual(err, "resource_limit")
        self.assertLessEqual(len(out), MAX_JSON_KEYS_VISITED)

    def test_M_escaped_braces_inside_json_strings_never_miscounted(self):
        text = '{"a": "' + ("{" * 50) + '"}'
        self.assertFalse(_json_max_nesting_depth_exceeds(text, MAX_JSON_NESTING_DEPTH),
                          "brace characters inside a JSON string must never count toward nesting depth")
        parsed, err = _parse_json_preserving_duplicates(text)
        self.assertIsNone(err)

    def test_M_escaped_quote_inside_string_does_not_end_string_early(self):
        text = r'{"a": "abc \" def { ghi", "b": 1}'
        self.assertFalse(_json_max_nesting_depth_exceeds(text, MAX_JSON_NESTING_DEPTH))
        parsed, err = _parse_json_preserving_duplicates(text)
        self.assertIsNone(err)
        self.assertEqual(_value_type_of(parsed.pairs[1][1]), "NUMBER")

    def test_N_malformed_json_skipped_not_crashed(self):
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(json_body="{not valid json")]})
        self.assertEqual(result["status"], "OK")
        self.assertTrue(any("malformed" in w for w in result["warnings"]))

    def test_boolean_and_null_json_values_typed_correctly(self):
        body = json.dumps({"active": True, "middle_name": None})
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(json_body=body)]})
        obs = _all_observations(result)
        active = next(o for o in obs if o["parameter_name"] == "active")
        middle = next(o for o in obs if o["parameter_name"] == "middle_name")
        self.assertEqual(active["observed_value_type"], "BOOLEAN")
        self.assertEqual(middle["observed_value_type"], "NULL")

    def test_json_body_value_display_always_none(self):
        body = json.dumps({"sort": "asc", "page": 2})
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(json_body=body)]})
        obs = _all_observations(result)
        for o in obs:
            self.assertIsNone(o["value_display"])


# --- O/P/Q/R/S: headers/cookies -----------------------------------------------

class TestHeaderExtraction(unittest.TestCase):
    def test_O_header_name_retained(self):
        result = run_observe(_wi(), {"http_artifacts": [
            _http_artifact(request_headers=[["X-Request-Id", "abc123"]])]})
        obs = _all_observations(result)
        match = next(o for o in obs if o["location"] == "HEADER")
        self.assertEqual(match["parameter_name"], "X-Request-Id")

    def test_P_header_raw_value_never_echoed_and_always_redacted(self):
        result = run_observe(_wi(), {"http_artifacts": [
            _http_artifact(request_headers=[["Authorization", "Bearer supersecrettoken123"]])]})
        obs = _all_observations(result)
        match = next(o for o in obs if o["parameter_name"] == "Authorization")
        self.assertIsNone(match["value_display"])
        self.assertIsNotNone(match["redacted_display"])
        self.assertIsNotNone(match["fingerprint"])
        self.assertEqual(match["sensitivity_classification"], "POTENTIAL_SECRET")
        serialized = json.dumps(result)
        self.assertNotIn("supersecrettoken123", serialized)

    def test_P_benign_header_value_still_redacted_no_safe_allowlist(self):
        result = run_observe(_wi(), {"http_artifacts": [
            _http_artifact(request_headers=[["Content-Type", "application/json"]])]})
        obs = _all_observations(result)
        match = next(o for o in obs if o["parameter_name"] == "Content-Type")
        self.assertIsNone(match["value_display"])
        self.assertIsNotNone(match["redacted_display"])
        self.assertIsNotNone(match["fingerprint"])
        self.assertEqual(match["sensitivity_classification"], "UNKNOWN_SECRET_LIKE_VALUE")

    def test_Q_cookie_name_retained(self):
        result = run_observe(_wi(), {"http_artifacts": [
            _http_artifact(request_cookie_header="pref=dark")]})
        obs = _all_observations(result)
        match = next(o for o in obs if o["location"] == "COOKIE")
        self.assertEqual(match["parameter_name"], "pref")

    def test_R_cookie_raw_value_never_echoed(self):
        result = run_observe(_wi(), {"http_artifacts": [
            _http_artifact(request_cookie_header="session=sekrit-session-value-999")]})
        obs = _all_observations(result)
        match = next(o for o in obs if o["parameter_name"] == "session")
        self.assertIsNone(match["value_display"])
        self.assertIsNotNone(match["fingerprint"])
        serialized = json.dumps(result)
        self.assertNotIn("sekrit-session-value-999", serialized)

    def test_set_cookie_response_header_extracted_as_cookie_location(self):
        result = run_observe(_wi(), {"http_artifacts": [
            _http_artifact(response_headers=[["Set-Cookie", "sid=abc123; Path=/; HttpOnly"]])]})
        obs = _all_observations(result)
        match = next(o for o in obs if o["parameter_name"] == "sid")
        self.assertEqual(match["location"], "COOKIE")
        self.assertIsNone(match["value_display"])

    def test_S_duplicate_headers_preserved(self):
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(
            request_headers=[["X-Forwarded-For", "1.1.1.1"], ["X-Forwarded-For", "2.2.2.2"]])]})
        obs = _all_observations(result)
        matches = [o for o in obs if o["parameter_name"] == "X-Forwarded-For"]
        self.assertEqual(len(matches), 2)
        self.assertTrue(all("duplicate" in o["notes"] for o in matches))

    def test_S_duplicate_cookies_preserved(self):
        result = run_observe(_wi(), {"http_artifacts": [
            _http_artifact(request_cookie_header="session=a; session=b")]})
        obs = _all_observations(result)
        matches = [o for o in obs if o["parameter_name"] == "session"]
        self.assertEqual(len(matches), 2)
        self.assertTrue(all("duplicate" in o["notes"] for o in matches))


# --- T/U: multipart ------------------------------------------------------------

class TestMultipartExtraction(unittest.TestCase):
    def _build(self, boundary="BOUNDARY123", parts=None):
        parts = parts or []
        body = ""
        for headers, content in parts:
            body += f"--{boundary}\r\n{headers}\r\n\r\n{content}\r\n"
        body += f"--{boundary}--\r\n"
        return body, boundary

    def test_T_multipart_field_extracted(self):
        body, boundary = self._build(parts=[
            ('Content-Disposition: form-data; name="username"', "alice"),
        ])
        result = run_observe(_wi(), {"multipart_artifacts": [_multipart_artifact(body, boundary)]})
        obs = _all_observations(result)
        match = next(o for o in obs if o["parameter_name"] == "username")
        self.assertEqual(match["location"], "MULTIPART_FIELD")
        self.assertIsNone(match["value_display"])

    def test_U_multipart_file_field_structural_only(self):
        body, boundary = self._build(parts=[
            ('Content-Disposition: form-data; name="avatar"; filename="photo.png"\r\n'
             'Content-Type: image/png', "\x89PNG...binarygarbage..."),
        ])
        result = run_observe(_wi(), {"multipart_artifacts": [_multipart_artifact(body, boundary)]})
        obs = _all_observations(result)
        match = next(o for o in obs if o["parameter_name"] == "avatar")
        self.assertIn("file field", match["notes"])
        self.assertIsNone(match["value_display"])
        serialized = json.dumps(result)
        self.assertNotIn("binarygarbage", serialized)


# --- V/W/X: GraphQL variables ---------------------------------------------------

class TestGraphQLVariableExtraction(unittest.TestCase):
    def test_V_graphql_variable_extracted(self):
        gql = "query Example($id: ID!, $limit: Int) { user(id: $id) { name } }"
        result = run_observe(_wi(), {"graphql_artifacts": [_graphql_artifact(gql)]})
        obs = _all_observations(result)
        names = {o["parameter_name"] for o in obs}
        self.assertEqual(names, {"id", "limit"})
        for o in obs:
            self.assertEqual(o["location"], "GRAPHQL_VARIABLE")
            self.assertEqual(o["confidence"], "OBSERVED")
            self.assertEqual(o["evidence_kind"], "GRAPHQL_VARIABLE_DECLARATION")

    def test_W_non_null_declares_required_optional_declares_optional(self):
        gql = "query Example($id: ID!, $limit: Int) { user(id: $id) { name } }"
        result = run_observe(_wi(), {"graphql_artifacts": [_graphql_artifact(gql)]})
        obs = _all_observations(result)
        id_obs = next(o for o in obs if o["parameter_name"] == "id")
        limit_obs = next(o for o in obs if o["parameter_name"] == "limit")
        self.assertEqual(id_obs["required_status"], "DECLARED_REQUIRED")
        self.assertEqual(limit_obs["required_status"], "DECLARED_OPTIONAL")

    def test_X_malformed_graphql_variable_declaration_skipped_not_crashed(self):
        gql = "query Broken($id: , $ok: Int) { x }"
        result = run_observe(_wi(), {"graphql_artifacts": [_graphql_artifact(gql)]})
        self.assertEqual(result["status"], "OK")
        obs = _all_observations(result)
        names = {o["parameter_name"] for o in obs}
        self.assertIn("ok", names)
        self.assertNotIn("id", names)


# --- Y/Z/AA: OpenAPI ------------------------------------------------------------

class TestOpenAPIExtraction(unittest.TestCase):
    def test_Y_query_path_body_parameter_declarations(self):
        doc = {
            "paths": {
                "/api/orders/{orderId}": {
                    "get": {
                        "parameters": [
                            {"name": "orderId", "in": "path", "required": True, "schema": {"type": "string"}},
                            {"name": "expand", "in": "query", "required": False, "schema": {"type": "boolean"}},
                        ],
                    },
                    "post": {
                        "requestBody": {"content": {"application/json": {"schema": {
                            "type": "object",
                            "properties": {"note": {"type": "string"}, "amount": {"type": "integer"}},
                            "required": ["amount"],
                        }}}},
                    },
                },
            },
        }
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        obs = _all_observations(result)
        order_id = next(o for o in obs if o["parameter_name"] == "orderId")
        expand = next(o for o in obs if o["parameter_name"] == "expand")
        amount = next(o for o in obs if o["parameter_name"] == "amount")
        self.assertEqual(order_id["location"], "PATH")
        self.assertEqual(expand["location"], "QUERY")
        self.assertEqual(amount["location"], "JSON_BODY")
        self.assertEqual(amount["observed_value_type"], "NUMBER")

    def test_Z_required_optional_semantics_from_openapi(self):
        doc = {"paths": {"/api/x": {"get": {"parameters": [
            {"name": "a", "in": "query", "required": True, "schema": {"type": "string"}},
            {"name": "b", "in": "query", "required": False, "schema": {"type": "string"}},
        ]}}}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        obs = _all_observations(result)
        self.assertEqual(next(o for o in obs if o["parameter_name"] == "a")["required_status"], "DECLARED_REQUIRED")
        self.assertEqual(next(o for o in obs if o["parameter_name"] == "b")["required_status"], "DECLARED_OPTIONAL")

    def test_AA_external_ref_recorded_not_fetched(self):
        doc = {"paths": {"/api/x": {"get": {"parameters": [
            {"$ref": "https://external.example.test/schemas/param.json"},
        ]}}}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        ar = result["observations"][0]
        self.assertEqual(len(ar["excluded_references"]), 1)
        self.assertEqual(ar["excluded_references"][0]["reference"],
                          "https://external.example.test/schemas/param.json")
        self.assertEqual(result["requests_made"], [])


# --- AB/AC: JavaScript Analyzer boundary ----------------------------------------

class TestJavaScriptAnalyzerBoundary(unittest.TestCase):
    def _js13_route_observation(self, value_display, evidence_kind):
        return {
            "category": "ROUTE", "value_display": value_display, "redacted_display": None,
            "fingerprint": None, "confidence": "INFERRED" if evidence_kind == "RECONSTRUCTED_EXPRESSION" else "OBSERVED",
            "sensitivity": None, "evidence_kind": evidence_kind,
            "source_location": "app.bundle.js:offset10", "notes": "",
        }

    def test_AB_reconstructed_route_handoff_produces_path_candidate(self):
        js13_ar = {
            "job_id": "job-x", "test_id": "js-1", "asset_id": "api.integration.test",
            "source_reference": "app.bundle.js", "source_url": None,
            "identity_context": {"type": "ANONYMOUS", "identity_ref": None, "tenant_ref": None},
            "artifact_status": "COMPLETE",
            "observations": [self._js13_route_observation(
                "/api/v1/users/${userId}/orders", "RECONSTRUCTED_EXPRESSION")],
            "excluded_references": [],
        }
        result = run_observe(_wi(), {"js_analyzer_observations": [js13_ar]})
        obs = _all_observations(result)
        match = next(o for o in obs if o["parameter_name"] == "userId")
        self.assertEqual(match["location"], "PATH")
        self.assertEqual(match["confidence"], "INFERRED")
        self.assertEqual(match["evidence_kind"], "RECONSTRUCTED_EXPRESSION")

    def test_AC_config_feature_flag_secret_categories_never_become_parameters(self):
        js13_ar = {
            "job_id": "job-x", "test_id": "js-1", "asset_id": "api.integration.test",
            "source_reference": "app.bundle.js", "source_url": None,
            "identity_context": {"type": "ANONYMOUS", "identity_ref": None, "tenant_ref": None},
            "artifact_status": "COMPLETE",
            "observations": [
                {"category": "CONFIG", "value_display": "environment=production", "redacted_display": None,
                 "fingerprint": None, "confidence": "OBSERVED", "sensitivity": None,
                 "evidence_kind": "LITERAL_STRING", "source_location": "x", "notes": ""},
                {"category": "FEATURE_FLAG", "value_display": "featureX=true", "redacted_display": None,
                 "fingerprint": None, "confidence": "OBSERVED", "sensitivity": None,
                 "evidence_kind": "LITERAL_STRING", "source_location": "x", "notes": ""},
                {"category": "ENDPOINT", "value_display": "https://api.integration.test/v1/x",
                 "redacted_display": None, "fingerprint": None, "confidence": "OBSERVED", "sensitivity": None,
                 "evidence_kind": "LITERAL_STRING", "source_location": "x", "notes": ""},
                {"category": "POTENTIAL_SECRET", "value_display": None, "redacted_display": "[REDACTED:MEDIUM]",
                 "fingerprint": "sha256:abc", "confidence": "OBSERVED", "sensitivity": "POTENTIAL_SECRET",
                 "evidence_kind": "FORMAT_SIGNATURE_MATCH", "source_location": "x", "notes": ""},
            ],
            "excluded_references": [],
        }
        result = run_observe(_wi(), {"js_analyzer_observations": [js13_ar]})
        obs = _all_observations(result)
        self.assertEqual(obs, [], "CONFIG/FEATURE_FLAG/literal-ENDPOINT/secret categories must never "
                                   "be reinterpreted as parameters")


# --- AD/AE/AF: identifier classification ----------------------------------------

class TestIdentifierClassification(unittest.TestCase):
    def test_AD_id_shaped_name_classified_likely_identifier(self):
        body = json.dumps({"user_id": "123", "orderId": "456", "color": "blue"})
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(json_body=body)]})
        obs = _all_observations(result)
        self.assertEqual(next(o for o in obs if o["parameter_name"] == "user_id")["identifier_classification"],
                          "LIKELY_IDENTIFIER")
        self.assertEqual(next(o for o in obs if o["parameter_name"] == "orderId")["identifier_classification"],
                          "LIKELY_IDENTIFIER")
        self.assertEqual(next(o for o in obs if o["parameter_name"] == "color")["identifier_classification"],
                          "NONE")

    def test_AE_uuid_like_shape_classified(self):
        body = json.dumps({"account_id": "550e8400-e29b-41d4-a716-446655440000"})
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(json_body=body)]})
        obs = _all_observations(result)
        match = next(o for o in obs if o["parameter_name"] == "account_id")
        self.assertEqual(match["identifier_shape"], "UUID_LIKE")

    def test_AF_opaque_token_like_shape_classified(self):
        body = json.dumps({"session_id": "aZ9mQp2wRtY7bKvN3jL8hFdS5cAe"})
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(json_body=body)]})
        obs = _all_observations(result)
        match = next(o for o in obs if o["parameter_name"] == "session_id")
        self.assertEqual(match["identifier_shape"], "OPAQUE_TOKEN_LIKE")

    def test_identifier_classification_never_claims_authorization_or_ownership(self):
        body = json.dumps({"user_id": "123", "account_id": "456", "order_id": "789"})
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(json_body=body)]})
        serialized = json.dumps(result).lower()
        for forbidden in ("authoriz", "unauthoriz", "owned", "unowned", "accessible", "inaccessible", "\"valid\""):
            self.assertNotIn(forbidden, serialized)


# --- AG/AH: raw value policy ------------------------------------------------------

class TestRawValuePolicyNeverLeaksRuntimeValues(unittest.TestCase):
    RAW_SECRET = "sk_live_UNIQUE_RAW_MARKER_ABC999"

    def test_AG_raw_runtime_value_absent_from_worker_result(self):
        body = json.dumps({"apiKey": self.RAW_SECRET})
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(json_body=body)]})

        def _scan(value):
            if isinstance(value, str):
                self.assertNotIn(self.RAW_SECRET, value)
            elif isinstance(value, dict):
                for v in value.values():
                    _scan(v)
            elif isinstance(value, list):
                for v in value:
                    _scan(v)
        _scan(result)

    def test_AG_no_ordinary_query_value_leaks_either(self):
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(query_string="sort=descending")]})
        obs = _all_observations(result)
        match = next(o for o in obs if o["parameter_name"] == "sort")
        self.assertIsNone(match["value_display"])
        serialized = json.dumps(result)
        self.assertNotIn('"descending"', serialized)

    def test_AH_raw_sensitive_header_cookie_value_absent_from_json_serialization(self):
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(
            request_headers=[["Authorization", "Bearer " + self.RAW_SECRET]],
            request_cookie_header=f"session={self.RAW_SECRET}",
        )]})
        serialized = json.dumps(result)
        self.assertNotIn(self.RAW_SECRET, serialized)


class TestFingerprintCompatibility(unittest.TestCase):
    def test_AI_fingerprint_matches_javascript_analyzer_convention_exactly(self):
        raw = "some-correlatable-value-123"
        expected = "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()
        self.assertEqual(_js13_fingerprint_value(raw), expected)
        # Parameter Mapper uses this exact imported function -- no divergent
        # second implementation exists in this module.
        header_obs = _make_observation(
            parameter_name="Authorization", location="HEADER",
            observed_value_type="STRING", raw_value=raw,
            confidence="OBSERVED", evidence_kind="CAPTURED_TRAFFIC_HEADER",
            source_location="x",
        )
        self.assertEqual(header_obs["fingerprint"], expected)


# --- AJ/AK: confidence model -------------------------------------------------------

class TestConfidenceModel(unittest.TestCase):
    def test_AJ_confidence_only_observed_or_inferred(self):
        result = run_observe(_wi(), {
            "http_artifacts": [_http_artifact(query_string="a=1")],
            "graphql_artifacts": [_graphql_artifact("query Q($id: ID!) { x }")],
        })
        for o in _all_observations(result):
            self.assertIn(o["confidence"], CONFIDENCE_LEVELS)
            self.assertNotEqual(o["confidence"], "CONFIRMED")
            self.assertNotEqual(o["confidence"], "DECLARED")

    def test_AK_repeated_inference_never_upgrades_to_observed(self):
        js13_ar = {
            "job_id": "job-x", "test_id": "js-1", "asset_id": "api.integration.test",
            "source_reference": "app.js", "source_url": None,
            "identity_context": {"type": "ANONYMOUS", "identity_ref": None, "tenant_ref": None},
            "artifact_status": "COMPLETE",
            "observations": [
                {"category": "ROUTE", "value_display": "/api/v1/x/${id}/y", "redacted_display": None,
                 "fingerprint": None, "confidence": "INFERRED", "sensitivity": None,
                 "evidence_kind": "RECONSTRUCTED_EXPRESSION", "source_location": "a", "notes": ""},
            ] * 5,  # repeated identical evidence
            "excluded_references": [],
        }
        result = run_observe(_wi(), {"js_analyzer_observations": [js13_ar]})
        obs = _all_observations(result)
        for o in obs:
            self.assertEqual(o["confidence"], "INFERRED")


# --- AL/AM: required-status semantics ------------------------------------------

class TestRequiredStatusSemantics(unittest.TestCase):
    def test_AL_captured_presence_alone_never_sets_declared_status(self):
        artifacts = [_http_artifact(source_reference=f"r{i}", query_string="a=1") for i in range(5)]
        result = run_observe(_wi(), {"http_artifacts": artifacts})
        obs = _all_observations(result)
        for o in obs:
            if o["parameter_name"] == "a":
                self.assertEqual(o["required_status"], "UNKNOWN",
                                  "repeated captured presence must never promote required_status")

    def test_AM_presence_consistency_does_not_promote_required_status(self):
        artifacts = [_http_artifact(source_reference=f"r{i}", query_string="a=1") for i in range(3)]
        result = run_observe(_wi(), {"http_artifacts": artifacts})
        obs = _all_observations(result)
        for o in obs:
            if o["parameter_name"] == "a":
                self.assertEqual(o["presence_consistency"], "OBSERVED_IN_ALL_SAMPLES")
                self.assertEqual(o["required_status"], "UNKNOWN")

    def test_presence_consistency_some_samples(self):
        artifacts = [
            _http_artifact(source_reference="r0", query_string="a=1"),
            _http_artifact(source_reference="r1", query_string="b=1"),
            _http_artifact(source_reference="r2", query_string="a=1"),
        ]
        result = run_observe(_wi(), {"http_artifacts": artifacts})
        obs = _all_observations(result)
        a_obs = [o for o in obs if o["parameter_name"] == "a"]
        self.assertTrue(all(o["presence_consistency"] == "OBSERVED_IN_SOME_SAMPLES" for o in a_obs))

    def test_declaration_only_evidence_stays_not_applicable_for_presence(self):
        doc = {"paths": {"/api/x": {"get": {"parameters": [
            {"name": "a", "in": "query", "required": True, "schema": {"type": "string"}}]}}}}
        result = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(doc)]})
        obs = _all_observations(result)
        self.assertEqual(obs[0]["presence_consistency"], "NOT_APPLICABLE")


# --- AN/AO: identity / tenant isolation ------------------------------------------

class TestIdentityTenantIsolation(unittest.TestCase):
    def test_AN_two_identities_different_surfaces_never_merged(self):
        a = _http_artifact(source_reference="a-req", query_string="a=1",
                            identity_context={"type": "AUTHENTICATED", "identity_ref": "user-a", "tenant_ref": None})
        b = _http_artifact(source_reference="b-req", query_string="b=1",
                            identity_context={"type": "AUTHENTICATED", "identity_ref": "user-b", "tenant_ref": None})
        result = run_observe(_wi(), {"http_artifacts": [a, b]})
        by_ref = {ar["source_reference"]: ar for ar in result["observations"]}
        self.assertEqual(by_ref["a-req"]["identity_context"]["identity_ref"], "user-a")
        self.assertEqual(by_ref["b-req"]["identity_context"]["identity_ref"], "user-b")
        self.assertEqual([o["parameter_name"] for o in by_ref["a-req"]["observations"]], ["a"])
        self.assertEqual([o["parameter_name"] for o in by_ref["b-req"]["observations"]], ["b"])

    def test_AO_two_tenants_overlapping_parameter_never_merged_or_upgraded(self):
        a = _http_artifact(source_reference="tenant-a", query_string="id=1",
                            identity_context={"type": "AUTHENTICATED", "identity_ref": "u1", "tenant_ref": "tenant-a"})
        b = _http_artifact(source_reference="tenant-b", query_string="id=1",
                            identity_context={"type": "AUTHENTICATED", "identity_ref": "u2", "tenant_ref": "tenant-b"})
        result = run_observe(_wi(), {"http_artifacts": [a, b]})
        obs = _all_observations(result)
        matches = [o for o in obs if o["parameter_name"] == "id"]
        self.assertEqual(len(matches), 2, "same parameter observed under two tenants must remain independent")
        by_ref = {ar["source_reference"]: ar for ar in result["observations"]}
        for o in by_ref["tenant-a"]["observations"]:
            self.assertEqual(o["presence_consistency"], "OBSERVED_ONCE")


# --- AP/AQ: endpoint_reference / no EndpointRecord mutation ----------------------

class TestEndpointReference(unittest.TestCase):
    def test_AP_endpoint_reference_carried_when_provided(self):
        result = run_observe(_wi(), {"http_artifacts": [
            _http_artifact(query_string="a=1", endpoint_reference="ep-42")]})
        self.assertEqual(result["observations"][0]["endpoint_reference"], "ep-42")

    def test_AP_null_endpoint_reference_never_drops_evidence(self):
        result = run_observe(_wi(), {"http_artifacts": [
            _http_artifact(query_string="a=1", endpoint_reference=None)]})
        self.assertIsNone(result["observations"][0]["endpoint_reference"])
        self.assertEqual(len(result["observations"][0]["observations"]), 1)

    def test_AQ_no_endpointrecord_shaped_object_or_mutation_function_exists(self):
        for ar in run_observe(_wi(), {"http_artifacts": [_http_artifact(query_string="a=1")]})["observations"]:
            self.assertEqual(set(ar.keys()), ARTIFACT_RESULT_ALLOWED_KEYS)
            for o in ar["observations"]:
                for forbidden in ("endpoint_id", "http_methods", "basis_reference"):
                    self.assertNotIn(forbidden, o)
        defined = _defined_function_names(_module_ast())
        banned_names = {"construct_endpoint_record", "mutate_endpoint_record", "update_endpoint_record"}
        self.assertTrue(defined.isdisjoint(banned_names))


class TestSkill12MergeHelperNeverUsed(unittest.TestCase):
    def test_AR_merge_discovery_artifacts_not_defined_or_called(self):
        tree = _module_ast()
        self.assertNotIn("merge_discovery_artifacts", _defined_function_names(tree))
        called_names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    called_names.add(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    called_names.add(node.func.attr)
        self.assertNotIn("merge_discovery_artifacts", called_names)


# --- AS/AT: candidate_finding always null ----------------------------------------

class TestCandidateFindingAlwaysNull(unittest.TestCase):
    def test_AS_null_on_ordinary_observation(self):
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(query_string="a=1")]})
        self.assertIsNone(result["candidate_finding"])

    def test_AT_suggestive_parameter_names_never_create_a_finding(self):
        suggestive_names = ["admin", "role", "is_admin", "redirect", "url", "callback",
                             "cmd", "query", "debug", "file", "path", "user_id"]
        qs = "&".join(f"{n}=1" for n in suggestive_names)
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(query_string=qs)]})
        self.assertIsNone(result["candidate_finding"])
        obs = _all_observations(result)
        self.assertEqual(len(obs), len(suggestive_names))

    def test_null_on_blocked_result(self):
        result = run_observe(_wi(scope_verdict="DENY"), {})
        self.assertIsNone(result["candidate_finding"])


# --- Claim boundary structural proof ----------------------------------------------

class TestClaimBoundary(unittest.TestCase):
    def test_no_forbidden_claim_field_anywhere_in_allowed_keys(self):
        for key in OBSERVATION_ALLOWED_KEYS | ARTIFACT_RESULT_ALLOWED_KEYS | CANONICAL_WORKER_RESULT_KEYS:
            lowered = key.lower()
            for bad in FORBIDDEN_KEY_SUBSTRINGS:
                self.assertNotIn(bad, lowered, f"claim-boundary-violating key found: {key!r}")

    def test_no_bare_required_boolean_field_exists(self):
        self.assertNotIn("required", OBSERVATION_ALLOWED_KEYS)

    def test_high_signal_names_never_produce_judgment_language(self):
        qs = "admin=1&role=superuser&is_admin=true"
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(query_string=qs)]})

        def _scan_keys(value):
            if isinstance(value, dict):
                for k, v in value.items():
                    lowered = k.lower()
                    for bad in FORBIDDEN_KEY_SUBSTRINGS:
                        self.assertNotIn(bad, lowered, f"judgment-shaped key found: {k!r}")
                    _scan_keys(v)
            elif isinstance(value, list):
                for v in value:
                    _scan_keys(v)
        _scan_keys(result)


# --- AU-AZ: resource limits --------------------------------------------------------

class TestResourceLimits(unittest.TestCase):
    def test_AU_artifact_byte_limit_skipped_not_crashed(self):
        oversized = "a=" + ("x" * (MAX_ARTIFACT_BYTES + 1))
        ar, notes = analyze_http_artifact("job", "test", _http_artifact(query_string=oversized))
        self.assertEqual(ar["artifact_status"], "SKIPPED_RESOURCE_LIMIT")
        self.assertEqual(ar["observations"], [])

    def test_AV_artifact_count_limit_enforced(self):
        artifacts = [_http_artifact(source_reference=f"r{i}", query_string="a=1")
                     for i in range(MAX_ARTIFACTS_PER_INVOCATION + 3)]
        result = run_observe(_wi(), {"http_artifacts": artifacts})
        self.assertEqual(len(result["observations"]), len(artifacts))
        overflow = result["observations"][MAX_ARTIFACTS_PER_INVOCATION]
        self.assertEqual(overflow["artifact_status"], "SKIPPED_RESOURCE_LIMIT")

    def test_AW_parameters_per_artifact_limit_produces_partial(self):
        qs = "&".join(f"p{i}=1" for i in range(MAX_PARAMETERS_PER_ARTIFACT + 100))
        ar, notes = analyze_http_artifact("job", "test", _http_artifact(query_string=qs))
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        self.assertEqual(len(ar["observations"]), MAX_PARAMETERS_PER_ARTIFACT)

    def test_AX_output_observation_limit_enforced_across_artifacts(self):
        def _artifact_with_n(n, ref):
            qs = "&".join(f"{ref}_p{i}=1" for i in range(n))
            return _http_artifact(source_reference=ref, query_string=qs)

        artifacts = [_artifact_with_n(MAX_PARAMETERS_PER_ARTIFACT, f"a{i}") for i in range(6)]
        result = run_observe(_wi(), {"http_artifacts": artifacts})
        total = sum(len(ar["observations"]) for ar in result["observations"])
        self.assertLessEqual(total, MAX_OUTPUT_OBSERVATIONS)
        statuses = [ar["artifact_status"] for ar in result["observations"]]
        self.assertIn("PARTIAL", statuses)
        self.assertIn("SKIPPED_RESOURCE_LIMIT", statuses)

    def test_AY_parameter_name_length_bounded(self):
        long_name = "p" * (MAX_PARAMETER_NAME_LENGTH + 100)
        bounded = _bound_name(long_name)
        self.assertLessEqual(len(bounded), MAX_PARAMETER_NAME_LENGTH + len("...(truncated)"))
        self.assertIn("truncated", bounded)

    def test_AZ_structural_path_length_bounded(self):
        long_path = ".".join(f"segment{i}" for i in range(200))
        self.assertGreater(len(long_path), MAX_STRUCTURAL_PATH_LENGTH)
        bounded = _bound_path(long_path)
        self.assertLessEqual(len(bounded), MAX_STRUCTURAL_PATH_LENGTH + len("...(truncated)"))
        self.assertIn("truncated", bounded)

    def test_AZ_deeply_keyed_json_body_structural_path_bounded_in_output(self):
        nested = {"k": 1}
        for i in range(15):
            nested = {f"level_with_a_fairly_long_key_name_{i}": nested}
        body = json.dumps(nested)
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(json_body=body)]})
        obs = _all_observations(result)
        for o in obs:
            if o["structural_path"]:
                self.assertLessEqual(len(o["structural_path"]), MAX_STRUCTURAL_PATH_LENGTH + len("...(truncated)"))


# --- BA: pathological query/header/cookie input ------------------------------------

class TestPathologicalInput(unittest.TestCase):
    def test_BA_very_long_query_string_bounded_time_and_output(self):
        import time
        qs = "&".join(f"p{i}=v{i}" for i in range(20000))
        start = time.monotonic()
        ar, notes = analyze_http_artifact("job", "test", _http_artifact(query_string=qs))
        elapsed = time.monotonic() - start
        self.assertIn(ar["artifact_status"], ("PARTIAL", "SKIPPED_RESOURCE_LIMIT"))
        self.assertLess(elapsed, 5.0)

    def test_BA_large_cookie_header_bounded(self):
        raw = "; ".join(f"c{i}=v{i}" for i in range(5000))
        ar, notes = analyze_http_artifact("job", "test", _http_artifact(request_cookie_header=raw))
        self.assertIn(ar["artifact_status"], ("PARTIAL", "COMPLETE", "SKIPPED_RESOURCE_LIMIT"))
        self.assertLessEqual(len(ar["observations"]), MAX_PARAMETERS_PER_ARTIFACT)

    def test_BA_many_headers_bounded(self):
        headers = [[f"X-Custom-{i}", "v"] for i in range(5000)]
        ar, notes = analyze_http_artifact("job", "test", _http_artifact(request_headers=headers))
        self.assertLessEqual(len(ar["observations"]), MAX_PARAMETERS_PER_ARTIFACT)

    def test_BA_unterminated_quoted_value_in_html_does_not_hang(self):
        html = '<input name="x" value="' + ("a" * 50000)
        ar, notes = analyze_html_artifact("job", "test", _html_artifact(html))
        self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)


# --- BB/BC: malformed HTML / multipart -----------------------------------------------

class TestMalformedInput(unittest.TestCase):
    def test_BB_malformed_html_does_not_crash(self):
        html = '<form><input name="a" <<<broken>>> type="text"'
        ar, notes = analyze_html_artifact("job", "test", _html_artifact(html))
        self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)

    def test_BC_malformed_multipart_missing_boundary_skipped_not_crashed(self):
        ar, notes = analyze_multipart_artifact("job", "test",
                                                 _multipart_artifact("garbage body with no boundary", ""))
        self.assertEqual(ar["artifact_status"], "SKIPPED_MALFORMED")

    def test_BC_truncated_multipart_part_headers_does_not_crash(self):
        body = "--BOUND\r\nContent-Disposition: form-data; name=" + ("x" * 5000)
        ar, notes = analyze_multipart_artifact("job", "test", _multipart_artifact(body, "BOUND"))
        self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)

    def test_non_string_http_field_types_do_not_crash(self):
        ar, notes = analyze_http_artifact("job", "test", _http_artifact(query_string=12345))
        self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)

    def test_openapi_non_dict_document_skipped_malformed(self):
        ar, notes = analyze_openapi_artifact("job", "test", _openapi_artifact(["not", "a", "dict"]))
        self.assertEqual(ar["artifact_status"], "SKIPPED_MALFORMED")


# --- BD/BE: zero-network proof -------------------------------------------------------

class _NetworkAttemptDetected(AssertionError):
    pass


class TestZeroNetworkProof(unittest.TestCase):
    def setUp(self):
        import socket
        self._socket = socket
        self._orig_connect = socket.socket.connect
        self._orig_create_connection = socket.create_connection

        def _raise_connect(*args, **kwargs):
            raise _NetworkAttemptDetected(f"socket.socket.connect() was invoked: args={args!r}")

        def _raise_create_connection(*args, **kwargs):
            raise _NetworkAttemptDetected(f"socket.create_connection() was invoked: args={args!r}")

        socket.socket.connect = _raise_connect
        socket.create_connection = _raise_create_connection

    def tearDown(self):
        self._socket.socket.connect = self._orig_connect
        self._socket.create_connection = self._orig_create_connection

    def test_BD_full_fixture_sweep_under_network_trap_makes_zero_connection_attempts(self):
        try:
            r1 = run_observe(_wi(), {"http_artifacts": [_http_artifact(
                query_string="a=1", json_body='{"b": 2}',
                request_headers=[["Authorization", "Bearer x"]], request_cookie_header="s=1")]})
            r2 = run_observe(_wi(), {"html_artifacts": [_html_artifact('<input name="q">')]})
            r3 = run_observe(_wi(), {"graphql_artifacts": [_graphql_artifact("query Q($id: ID!) { x }")]})
            r4 = run_observe(_wi(), {"openapi_artifacts": [_openapi_artifact(
                {"paths": {"/x": {"get": {"parameters": [{"name": "a", "in": "query"}]}}}})]})
            body, boundary = "--B\r\ncontent-disposition: form-data; name=\"f\"\r\n\r\nv\r\n--B--\r\n", "B"
            r5 = run_observe(_wi(), {"multipart_artifacts": [_multipart_artifact(body, boundary)]})
        except _NetworkAttemptDetected as exc:
            self.fail(str(exc))

        for result in (r1, r2, r3, r4, r5):
            self.assertEqual(result["requests_made"], [])
            self.assertEqual(result["status"], "OK")

    def test_BE_requests_made_empty_on_every_status_path(self):
        blocked = run_observe(_wi(scope_verdict="DENY"), {})
        ok = run_observe(_wi(), {"http_artifacts": [_http_artifact(query_string="a=1")]})
        malformed = run_observe(_wi(), {"html_artifacts": [_html_artifact(None)]})
        for result in (blocked, ok, malformed):
            self.assertEqual(result["requests_made"], [])


# --- BF: deterministic artifact status ------------------------------------------------

class TestArtifactStatusDeterminism(unittest.TestCase):
    def test_BF_status_always_one_of_four_canonical_values(self):
        scenarios = [
            _http_artifact(query_string="a=1"),
            _http_artifact(query_string="a=" + ("x" * (MAX_ARTIFACT_BYTES + 1))),
        ]
        for artifact in scenarios:
            ar, _ = analyze_http_artifact("job", "test", artifact)
            self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)
            self.assertIsInstance(ar["artifact_status"], str)

    def test_BF_partial_never_silently_reported_as_complete(self):
        qs = "&".join(f"p{i}=1" for i in range(MAX_PARAMETERS_PER_ARTIFACT + 10))
        ar, _ = analyze_http_artifact("job", "test", _http_artifact(query_string=qs))
        self.assertNotEqual(ar["artifact_status"], "COMPLETE")

    def test_BF_resource_exhaustion_never_silently_complete(self):
        ar, _ = analyze_http_artifact("job", "test",
                                       _http_artifact(query_string="a=" + ("x" * (MAX_ARTIFACT_BYTES + 1))))
        self.assertNotEqual(ar["artifact_status"], "COMPLETE")


class TestWorkerResultShape(unittest.TestCase):
    def test_result_has_exactly_the_canonical_keys(self):
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(query_string="a=1")]})
        self.assertEqual(set(result.keys()), CANONICAL_WORKER_RESULT_KEYS)
        self.assertTrue(validate_worker_result(result))

    def test_artifact_result_has_exactly_the_documented_keys(self):
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(query_string="a=1")]})
        self.assertEqual(set(result["observations"][0].keys()), ARTIFACT_RESULT_ALLOWED_KEYS)

    def test_observation_has_exactly_the_documented_keys(self):
        result = run_observe(_wi(), {"http_artifacts": [_http_artifact(query_string="a=1")]})
        obs = _all_observations(result)
        self.assertEqual(set(obs[0].keys()), OBSERVATION_ALLOWED_KEYS)

    def test_location_values_are_exactly_the_documented_set(self):
        result = run_observe(_wi(), {
            "http_artifacts": [_http_artifact(query_string="a=1", path_template="/x/{id}",
                                               request_headers=[["H", "v"]], request_cookie_header="c=1")],
            "html_artifacts": [_html_artifact('<input name="f" type="hidden">')],
            "graphql_artifacts": [_graphql_artifact("query Q($id: ID!) { x }")],
        })
        for o in _all_observations(result):
            self.assertIn(o["location"], LOCATIONS)


if __name__ == "__main__":
    unittest.main(verbosity=2)
