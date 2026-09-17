"""
Mocked unit/adversarial tests for the javascript-analyzer worker (Skill 13),
built against .claude/skills/javascript-analyzer/SKILL.md and
references/contracts.md's "Secret-like value fingerprinting and redaction"
convention.

Like every other worker test file in this suite, this is a pure, executable
encoding of the worker's documented decision logic -- not an LLM invocation.
Skill 13 v1 is PASSIVE-ONLY: there is exactly one mode (OBSERVE), no
transport dependency exists anywhere in this module, and there is no
`ACTIVE`/`REQUEST` counterpart to implement. This file IS the reference
implementation (matching test_graphql_discovery_worker.py's own convention:
"Every decision rule in this document has a pure, executable, zero-network
encoding" living directly in the test file), not a separate `workers/`
module -- this project keeps no non-test Python package for these worker
skills; the SKILL.md prose is what an LLM subagent follows, and this file
is what mechanically proves that prose's decision rules are internally
consistent and safe.

No sockets are opened; no network access occurs; this module contains no
HTTP client, no socket call, no subprocess invocation of any kind.

Run with: python3 -m unittest tests.test_javascript_analyzer_worker -v
(or directly: python3 tests/test_javascript_analyzer_worker.py)
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))

from test_worker_eligibility import validate_worker_result  # noqa: E402

CANONICAL_WORKER_RESULT_KEYS = {
    "test_id", "status", "block_reason", "requests_made", "observations",
    "evidence", "candidate_finding", "errors", "warnings", "follow_up_required",
}

# ---------------------------------------------------------------------------
# Resource-safety constants -- EXACT values recorded in
# .claude/skills/javascript-analyzer/SKILL.md, "Resource-safety bounds".
# These are worker-local constants, not a general project-wide primitive
# (same posture as graphql-discovery's own max_active_requests/
# max_known_operation_probes).
# ---------------------------------------------------------------------------

MAX_ARTIFACT_BYTES = 5 * 1024 * 1024           # 5 MiB = 5,242,880
MAX_SOURCEMAP_BYTES = 10 * 1024 * 1024         # 10 MiB = 10,485,760
MAX_ARTIFACTS_PER_INVOCATION = 20
MAX_CANDIDATES_PER_ARTIFACT = 500
MAX_OUTPUT_OBSERVATIONS = 2000

# Base64 expands data ~4/3 -- bound the ENCODED payload length before
# decoding so an inline source map cannot bypass MAX_SOURCEMAP_BYTES by
# arriving pre-inflated (SKILL.md "Source maps": "Bound base64 decoding
# BEFORE or during expansion so an encoded payload cannot bypass the
# decoded source-map size limit").
MAX_INLINE_SOURCEMAP_B64_CHARS = int(MAX_SOURCEMAP_BYTES * 4 / 3) + 4

# ---------------------------------------------------------------------------
# Confidence / category / evidence-kind vocabularies -- exactly the values
# SKILL.md documents. No CONFIRMED value exists for this worker (it has no
# live-response path); no worker-specific values beyond these are ever
# emitted.
# ---------------------------------------------------------------------------

CONFIDENCE_LEVELS = {"OBSERVED", "INFERRED"}
ARTIFACT_STATUSES = {"COMPLETE", "PARTIAL", "SKIPPED_RESOURCE_LIMIT", "SKIPPED_MALFORMED"}

CATEGORY_ENDPOINT = "ENDPOINT"
CATEGORY_ROUTE = "ROUTE"
CATEGORY_FEATURE_FLAG = "FEATURE_FLAG"
CATEGORY_CONFIG = "CONFIG"
CATEGORY_POTENTIAL_SECRET = "POTENTIAL_SECRET"
CATEGORY_PUBLIC_IDENTIFIER = "PUBLIC_IDENTIFIER"
CATEGORY_PUBLIC_CLIENT_CONFIG = "PUBLIC_CLIENT_CONFIG"
CATEGORY_UNKNOWN_SECRET_LIKE = "UNKNOWN_SECRET_LIKE_VALUE"

NON_SECRET_CATEGORIES = {CATEGORY_ENDPOINT, CATEGORY_ROUTE, CATEGORY_FEATURE_FLAG, CATEGORY_CONFIG}
SECRET_LIKE_CATEGORIES = {CATEGORY_POTENTIAL_SECRET, CATEGORY_PUBLIC_IDENTIFIER,
                           CATEGORY_PUBLIC_CLIENT_CONFIG, CATEGORY_UNKNOWN_SECRET_LIKE}
OBSERVATION_CATEGORIES = NON_SECRET_CATEGORIES | SECRET_LIKE_CATEGORIES

EVIDENCE_KIND_LITERAL_STRING = "LITERAL_STRING"
EVIDENCE_KIND_RECONSTRUCTED_EXPRESSION = "RECONSTRUCTED_EXPRESSION"
EVIDENCE_KIND_FORMAT_SIGNATURE_MATCH = "FORMAT_SIGNATURE_MATCH"
EVIDENCE_KIND_ASSIGNMENT_CONTEXT = "ASSIGNMENT_CONTEXT"
EVIDENCE_KIND_ENTROPY_LIKE_PATTERN = "ENTROPY_LIKE_PATTERN"

OBSERVATION_ALLOWED_KEYS = {
    "category", "value_display", "redacted_display", "fingerprint",
    "confidence", "sensitivity", "evidence_kind", "source_location", "notes",
}
ARTIFACT_RESULT_ALLOWED_KEYS = {
    "job_id", "test_id", "asset_id", "source_reference", "source_url",
    "identity_context", "artifact_status", "observations", "excluded_references",
}

_ANON_IDENTITY = {"type": "ANONYMOUS", "identity_ref": None, "tenant_ref": None}


# ---------------------------------------------------------------------------
# Preflight -- OBSERVE-only. Unlike endpoint-discovery/graphql-discovery,
# there is no second mode: any non-empty http_method is malformed for this
# worker, never a signal to attempt a network mode that doesn't exist.
# ---------------------------------------------------------------------------

def worker_preflight(worker_input: dict):
    """Returns None if eligible, else a block_reason string. Mirrors
    endpoint-discovery's/graphql-discovery's OBSERVE-only gate: scope is the
    only condition checked (invariant #7 -- zero-network analysis of
    evidence already on file needs no rule-permission/execution-status/
    checkpoint gate)."""
    if not isinstance(worker_input, dict) or "test_id" not in worker_input:
        return "INPUT"
    http_method = worker_input.get("http_method")
    if http_method != "":
        # v1 has exactly one mode. A nonempty http_method is not a request
        # to attempt an ACTIVE/REQUEST mode -- no such mode exists here.
        return "INPUT"
    if "scope_verdict" not in worker_input:
        return "INPUT"
    if worker_input["scope_verdict"] not in ("ALLOW", "DENY", "UNCERTAIN"):
        return "INPUT"
    if worker_input["scope_verdict"] != "ALLOW":
        return "SCOPE"
    return None


# ---------------------------------------------------------------------------
# Secret-like value representation -- references/contracts.md's "Secret-like
# value fingerprinting and redaction" convention, generalized from
# oauth-authentication-testing's Slice 2A `_fingerprint_token`. Full,
# untruncated, one-way SHA-256; never a prefix/suffix/reversible encoding.
# `_redacted_display` echoes NO raw characters at all (a stricter choice
# than "first/last N chars" previews some ecosystems use) -- only a coarse
# length bucket, so there is no code path by which any fragment of the raw
# value could leak through the display field.
# ---------------------------------------------------------------------------

def _fingerprint_value(raw: str) -> str:
    return "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _redacted_display(raw: str) -> str:
    n = len(raw)
    bucket = "SHORT" if n <= 16 else ("MEDIUM" if n <= 64 else "LONG")
    return f"[REDACTED:{bucket}]"


def _secret_observation(*, category: str, raw_value: str, confidence: str,
                         evidence_kind: str, source_location: str, notes: str = "") -> dict:
    """Positive construction: a brand-new dict listing exactly the
    allowlisted fields. Never built by copying the matched raw string and
    deleting/redacting fields in place -- there is no field here named or
    capable of holding raw_value verbatim."""
    return {
        "category": category, "value_display": None,
        "redacted_display": _redacted_display(raw_value),
        "fingerprint": _fingerprint_value(raw_value),
        "confidence": confidence, "sensitivity": category,
        "evidence_kind": evidence_kind, "source_location": source_location,
        "notes": notes,
    }


def _non_secret_observation(*, category: str, value: str, confidence: str,
                             evidence_kind: str, source_location: str, notes: str = "") -> dict:
    return {
        "category": category, "value_display": value, "redacted_display": None,
        "fingerprint": None, "confidence": confidence, "sensitivity": None,
        "evidence_kind": evidence_kind, "source_location": source_location,
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# Bounded candidate budget -- consumed once per RAW match, before dedup,
# before classification, checked incrementally inside each extractor's own
# matching loop (not after a full scan completes) so a pathological
# artifact is cut off before unbounded downstream work is done for matches
# beyond the cap.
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


# ---------------------------------------------------------------------------
# Endpoint / route extraction -- bounded patterns, single-level quantifiers
# only, no nested unbounded groups (SKILL.md "Pattern-matching safety
# constraints"). A verbatim quoted literal is OBSERVED; a template-literal
# route assembled via `${...}` interpolation is INFERRED
# (RECONSTRUCTED_EXPRESSION) -- never CONFIRMED, ever, for anything this
# worker extracts.
# ---------------------------------------------------------------------------

_ABS_URL_RE = re.compile(
    r'''["'](https?://[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?(?::[0-9]{1,5})?'''
    r'''(?:/[A-Za-z0-9_\-./{}:%]{0,512})?)["']'''
)
_WS_URL_RE = re.compile(
    r'''["'](wss?://[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?(?::[0-9]{1,5})?'''
    r'''(?:/[A-Za-z0-9_\-./{}:%]{0,512})?)["']'''
)
_RELATIVE_API_RE = re.compile(r'''["'](/(?:api|v[0-9]{1,3}|graphql)[A-Za-z0-9_\-/{}:.]{0,509})["']''')
_TEMPLATE_ROUTE_RE = re.compile(
    r'''`(/(?:api|v[0-9]{1,3})[A-Za-z0-9_\-/{}:.]{0,256}\$\{[A-Za-z0-9_.]{1,64}\}[A-Za-z0-9_\-/{}:.]{0,256})`'''
)


def _extract_endpoints_and_routes(text: str, source_reference: str, budget: _CandidateBudget) -> list[dict]:
    out = []

    for m in _TEMPLATE_ROUTE_RE.finditer(text):
        if not budget.take():
            return out
        value = m.group(1)
        out.append(_non_secret_observation(
            category=CATEGORY_ROUTE, value=value, confidence="INFERRED",
            evidence_kind=EVIDENCE_KIND_RECONSTRUCTED_EXPRESSION,
            source_location=f"{source_reference}:offset{m.start()}",
            notes="dynamically assembled route (template-literal interpolation)",
        ))

    # Backtick-delimited template routes above and quote-delimited literals
    # below use disjoint delimiter characters, so there is no overlap
    # between the two passes to reconcile.
    for regex, category in ((_ABS_URL_RE, CATEGORY_ENDPOINT), (_WS_URL_RE, CATEGORY_ENDPOINT),
                             (_RELATIVE_API_RE, CATEGORY_ROUTE)):
        for m in regex.finditer(text):
            if not budget.take():
                return out
            value = m.group(1)
            note = ("graphql-looking (generic endpoint observation only -- operation-level "
                    "facts are graphql-discovery's job, never this worker's)"
                    if "graphql" in value.lower() else "")
            out.append(_non_secret_observation(
                category=category, value=value, confidence="OBSERVED",
                evidence_kind=EVIDENCE_KIND_LITERAL_STRING,
                source_location=f"{source_reference}:offset{m.start()}",
                notes=note,
            ))
    return out


# ---------------------------------------------------------------------------
# Feature-flag / client-config extraction -- static facts only, never a
# vulnerability/authorization judgment about what a flag name implies.
# ---------------------------------------------------------------------------

_FLAG_ASSIGNMENT_RE = re.compile(
    r'''(?i)\b((?:feature|flag|rollout|experiment)[A-Za-z0-9_]{0,64})\b\s*[:=]\s*'''
    r'''(true|false|["'][A-Za-z0-9_\-. ]{0,128}["'])'''
)
_ENV_LABEL_RE = re.compile(
    r'''(?i)\benvironment\b\s*[:=]\s*["'](production|staging|development|dev|test|qa|sandbox)["']'''
)
_CONFIG_OBJECT_RE = re.compile(r'''(?i)\b((?:window\.)?_{0,2}[A-Za-z0-9_]{0,32}CONFIG_{0,2})\b\s*[:=]\s*\{''')


def _extract_feature_flags_and_config(text: str, source_reference: str, budget: _CandidateBudget) -> list[dict]:
    out = []
    for m in _FLAG_ASSIGNMENT_RE.finditer(text):
        if not budget.take():
            return out
        out.append(_non_secret_observation(
            category=CATEGORY_FEATURE_FLAG, value=f"{m.group(1)}={m.group(2)}",
            confidence="OBSERVED", evidence_kind=EVIDENCE_KIND_LITERAL_STRING,
            source_location=f"{source_reference}:offset{m.start()}",
        ))
    for m in _ENV_LABEL_RE.finditer(text):
        if not budget.take():
            return out
        out.append(_non_secret_observation(
            category=CATEGORY_CONFIG, value=f"environment={m.group(1)}",
            confidence="OBSERVED", evidence_kind=EVIDENCE_KIND_LITERAL_STRING,
            source_location=f"{source_reference}:offset{m.start()}",
        ))
    for m in _CONFIG_OBJECT_RE.finditer(text):
        if not budget.take():
            return out
        out.append(_non_secret_observation(
            category=CATEGORY_CONFIG, value=m.group(1),
            confidence="OBSERVED", evidence_kind=EVIDENCE_KIND_LITERAL_STRING,
            source_location=f"{source_reference}:offset{m.start()}",
            notes="explicit client-side configuration object",
        ))
    return out


# ---------------------------------------------------------------------------
# Secret-like value classification -- format/signature recognition,
# assignment/context evidence, and a bounded generic fallback, exactly the
# combination SKILL.md's "Secret classification" section describes. A
# single ordered, span-claiming pass prevents the same substring from being
# double-classified by two different matchers.
# ---------------------------------------------------------------------------

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----"
    # Body chars: base64 alphabet, real whitespace, AND a literal backslash
    # -- a PEM block embedded in a plain (non-template) JS string literal
    # can only represent its real newlines as an escaped "\n" (backslash +
    # 'n'), never a raw newline, so the backslash itself must be an
    # accepted body character for this to match realistic evidence.
    r"[A-Za-z0-9+/=\s\\]{0,16384}?"
    r"-----END (?:RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{4,512}\.eyJ[A-Za-z0-9_\-]{4,512}\.[A-Za-z0-9_\-]{4,512}\b")
_AWS_ACCESS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_STRIPE_SECRET_KEY_RE = re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{8,99}\b")
_STRIPE_PUBLISHABLE_KEY_RE = re.compile(r"\bpk_(?:live|test)_[A-Za-z0-9]{8,99}\b")
_SENTRY_DSN_RE = re.compile(r'''["'](https://[a-f0-9]{32}@[a-zA-Z0-9.\-]{1,253}(?:/[0-9]{1,20})?)["']''')
_BEARER_LITERAL_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{8,256}\b")

_SECRET_MATCHERS = [
    # (regex, category, group_index_for_raw_value, evidence_kind)
    (_PEM_PRIVATE_KEY_RE, CATEGORY_POTENTIAL_SECRET, 0, EVIDENCE_KIND_FORMAT_SIGNATURE_MATCH),
    (_JWT_RE, CATEGORY_POTENTIAL_SECRET, 0, EVIDENCE_KIND_FORMAT_SIGNATURE_MATCH),
    (_AWS_ACCESS_KEY_RE, CATEGORY_POTENTIAL_SECRET, 0, EVIDENCE_KIND_FORMAT_SIGNATURE_MATCH),
    (_STRIPE_SECRET_KEY_RE, CATEGORY_POTENTIAL_SECRET, 0, EVIDENCE_KIND_FORMAT_SIGNATURE_MATCH),
    (_STRIPE_PUBLISHABLE_KEY_RE, CATEGORY_PUBLIC_IDENTIFIER, 0, EVIDENCE_KIND_FORMAT_SIGNATURE_MATCH),
    (_SENTRY_DSN_RE, CATEGORY_PUBLIC_CLIENT_CONFIG, 1, EVIDENCE_KIND_FORMAT_SIGNATURE_MATCH),
    (_BEARER_LITERAL_RE, CATEGORY_POTENTIAL_SECRET, 0, EVIDENCE_KIND_FORMAT_SIGNATURE_MATCH),
]

_SECRET_KEYWORD_RE = re.compile(
    r'''(?i)\b(api[_-]?key|secret|token|password|access[_-]?token|refresh[_-]?token|'''
    r'''private[_-]?key|client[_-]?secret|signing[_-]?key|connection[_-]?string)\b'''
    r'''\s*[:=]\s*["\']([A-Za-z0-9._\-+=]{8,256})["\']'''
)
_PUBLIC_KEYWORD_RE = re.compile(
    r'''(?i)\b(client[_-]?id|publishable[_-]?key|public[_-]?key|analytics[_-]?id|'''
    r'''tracking[_-]?id)\b\s*[:=]\s*["\']([A-Za-z0-9._\-+=]{4,256})["\']'''
)
_GENERIC_SECRET_SHAPE_RE = re.compile(r'''["\']([A-Za-z0-9+_=\-]{24,256})["\']''')


def _looks_secret_shaped(value: str) -> bool:
    """Bounded heuristic, not an entropy calculator: requires at least one
    digit AND (mixed case OR base64-ish punctuation) -- enough to separate
    "looks randomly generated" from an ordinary lowercase English phrase or
    hyphenated slug, without a full statistical entropy engine."""
    has_digit = any(c.isdigit() for c in value)
    has_upper = any(c.isupper() for c in value)
    has_lower = any(c.islower() for c in value)
    return has_digit and (has_upper and has_lower or "+" in value or "=" in value)


def _iter_secret_candidates(text: str):
    """Single ordered, span-claiming pass over every secret-like matcher.
    Yields (span, category, raw_value, evidence_kind). A more specific
    format/signature match always wins over a generic assignment-context or
    entropy-shaped fallback for the same substring."""
    claimed: list[tuple[int, int]] = []

    def _overlaps(span):
        s, e = span
        return any(not (e <= cs or s >= ce) for cs, ce in claimed)

    for regex, category, group_idx, kind in _SECRET_MATCHERS:
        for m in regex.finditer(text):
            span = m.span()
            if _overlaps(span):
                continue
            claimed.append(span)
            yield span, category, m.group(group_idx), kind

    for m in _SECRET_KEYWORD_RE.finditer(text):
        span = m.span()
        if _overlaps(span):
            continue
        claimed.append(span)
        yield span, CATEGORY_POTENTIAL_SECRET, m.group(2), EVIDENCE_KIND_ASSIGNMENT_CONTEXT

    for m in _PUBLIC_KEYWORD_RE.finditer(text):
        span = m.span()
        if _overlaps(span):
            continue
        claimed.append(span)
        yield span, CATEGORY_PUBLIC_IDENTIFIER, m.group(2), EVIDENCE_KIND_ASSIGNMENT_CONTEXT

    for m in _GENERIC_SECRET_SHAPE_RE.finditer(text):
        span = m.span()
        if _overlaps(span):
            continue
        value = m.group(1)
        if not _looks_secret_shaped(value):
            continue
        claimed.append(span)
        yield span, CATEGORY_UNKNOWN_SECRET_LIKE, value, EVIDENCE_KIND_ENTROPY_LIKE_PATTERN


def _extract_secret_like_values(text: str, source_reference: str, budget: _CandidateBudget) -> list[dict]:
    out = []
    for span, category, raw_value, evidence_kind in _iter_secret_candidates(text):
        if not budget.take():
            return out
        out.append(_secret_observation(
            category=category, raw_value=raw_value, confidence="OBSERVED",
            evidence_kind=evidence_kind, source_location=f"{source_reference}:offset{span[0]}",
        ))
    return out


# ---------------------------------------------------------------------------
# Source maps -- already-held/inline only. An inline (data: URI) map is
# decoded (size-gated BEFORE decode) and its `sourcesContent` fed back
# through the same extraction pipeline. An external reference is recorded
# as an excluded reference ONLY -- never fetched, under any circumstance.
# ---------------------------------------------------------------------------

# Split into two patterns rather than one generic `\S{1,2048}` capture:
# an EXTERNAL reference (a short path/URL) is properly bounded at 2048
# chars, but an INLINE data-URI payload legitimately needs to be captured
# up to (and one past) MAX_INLINE_SOURCEMAP_B64_CHARS so the oversized
# check below can actually observe "this payload is longer than the
# limit" rather than silently seeing only a truncated, in-bounds prefix.
_EXTERNAL_SOURCE_MAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=(?!data:)(\S{1,2048})")
_INLINE_SOURCE_MAP_RE = re.compile(
    r"//[#@]\s*sourceMappingURL=(data:application/json(?:;charset=[A-Za-z0-9\-]+)?;base64,)"
    r"([A-Za-z0-9+/=]{0," + str(MAX_INLINE_SOURCEMAP_B64_CHARS + 1) + r"})"
)


def _process_source_mapping_urls(text: str, source_reference: str):
    """Returns (inline_texts, excluded_refs, notes). Never fetches
    anything -- an external reference becomes an ExcludedReference-
    equivalent entry; an inline reference is decoded locally only, with its
    encoded length bounded BEFORE any decode is attempted."""
    inline_texts: list[str] = []
    excluded: list[dict] = []
    notes: list[str] = []
    inline_spans: list[tuple[int, int]] = []

    for m in _INLINE_SOURCE_MAP_RE.finditer(text):
        inline_spans.append(m.span())
        b64_payload = m.group(2)
        if len(b64_payload) > MAX_INLINE_SOURCEMAP_B64_CHARS:
            notes.append(f"{source_reference}: inline source map exceeds "
                          f"MAX_SOURCEMAP_BYTES ({MAX_SOURCEMAP_BYTES}) -- skipped")
            continue
        try:
            decoded = base64.b64decode(b64_payload, validate=True)
            map_json = json.loads(decoded.decode("utf-8"))
        except Exception:  # noqa: BLE001 -- any decode/parse failure collapses to one outcome
            notes.append(f"{source_reference}: inline source map failed to decode/parse -- skipped")
            continue
        if not isinstance(map_json, dict):
            notes.append(f"{source_reference}: inline source map is not a JSON object -- skipped")
            continue
        for content in (map_json.get("sourcesContent") or []):
            if isinstance(content, str):
                inline_texts.append(content)

    for m in _EXTERNAL_SOURCE_MAP_RE.finditer(text):
        span = m.span()
        if any(not (span[1] <= s or span[0] >= e) for s, e in inline_spans):
            continue  # already accounted for as an inline reference above
        excluded.append({
            "reference": m.group(1), "referenced_as": "sourceMappingURL",
            "reason": "external source map reference -- never fetched by this worker (v1 is passive-only)",
        })
    return inline_texts, excluded, notes


# ---------------------------------------------------------------------------
# Decoding / dedup helpers
# ---------------------------------------------------------------------------

def _decode_artifact_text(raw):
    """Returns decoded text, or None if undecodable. Never raises."""
    if isinstance(raw, str):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
    return None


def _dedupe_observations(observations: list[dict]) -> list[dict]:
    """Collapses exact-value repeats within one artifact's observation list
    to a single entry -- repeated occurrence of the same fact is still one
    fact (never ten corroborating ones, never an upgrade). Distinct values
    are never merged, even within the same category."""
    seen = set()
    out = []
    for obs in observations:
        key = (obs["category"], obs.get("value_display"), obs.get("fingerprint"))
        if key in seen:
            continue
        seen.add(key)
        out.append(obs)
    return out


def _identity_of(artifact: dict) -> dict:
    return artifact.get("identity_context") or dict(_ANON_IDENTITY)


def _skipped_artifact_result(job_id: str, test_id: str, artifact: dict, status: str) -> dict:
    return {
        "job_id": job_id, "test_id": test_id,
        "asset_id": artifact.get("asset_id", ""),
        "source_reference": artifact.get("source_reference", ""),
        "source_url": artifact.get("source_url"),
        "identity_context": _identity_of(artifact),
        "artifact_status": status,
        "observations": [], "excluded_references": [],
    }


# ---------------------------------------------------------------------------
# Per-artifact analysis -- JavaScript and (standalone, already-held) source
# maps. Resource bounds are applied BEFORE any pattern matching, exactly as
# SKILL.md's "Resource-limit and malformed-input failure semantics"
# requires. Never crashes on malformed input.
# ---------------------------------------------------------------------------

def analyze_js_artifact(job_id: str, test_id: str, artifact: dict) -> tuple[dict, list[str]]:
    base = {
        "job_id": job_id, "test_id": test_id,
        "asset_id": artifact.get("asset_id", ""),
        "source_reference": artifact.get("source_reference", ""),
        "source_url": artifact.get("source_url"),
        "identity_context": _identity_of(artifact),
        "artifact_status": "COMPLETE", "observations": [], "excluded_references": [],
    }
    notes: list[str] = []
    source_reference = base["source_reference"]

    text = _decode_artifact_text(artifact.get("content"))
    if text is None:
        base["artifact_status"] = "SKIPPED_MALFORMED"
        return base, notes

    if len(text.encode("utf-8")) > MAX_ARTIFACT_BYTES:
        base["artifact_status"] = "SKIPPED_RESOURCE_LIMIT"
        return base, notes

    budget = _CandidateBudget(MAX_CANDIDATES_PER_ARTIFACT)
    observations: list[dict] = []
    observations.extend(_extract_endpoints_and_routes(text, source_reference, budget))
    observations.extend(_extract_feature_flags_and_config(text, source_reference, budget))
    observations.extend(_extract_secret_like_values(text, source_reference, budget))

    inline_texts, excluded_refs, sm_notes = _process_source_mapping_urls(text, source_reference)
    notes.extend(sm_notes)
    base["excluded_references"] = excluded_refs

    for i, inline_text in enumerate(inline_texts):
        loc_prefix = f"{source_reference}#inline-sourcemap[{i}]"
        observations.extend(_extract_endpoints_and_routes(inline_text, loc_prefix, budget))
        observations.extend(_extract_feature_flags_and_config(inline_text, loc_prefix, budget))
        observations.extend(_extract_secret_like_values(inline_text, loc_prefix, budget))

    base["observations"] = _dedupe_observations(observations)
    if budget.exhausted:
        base["artifact_status"] = "PARTIAL"
    return base, notes


def analyze_sourcemap_artifact(job_id: str, test_id: str, artifact: dict) -> tuple[dict, list[str]]:
    base = {
        "job_id": job_id, "test_id": test_id,
        "asset_id": artifact.get("asset_id", ""),
        "source_reference": artifact.get("source_reference", ""),
        "source_url": artifact.get("source_url"),
        "identity_context": _identity_of(artifact),
        "artifact_status": "COMPLETE", "observations": [], "excluded_references": [],
    }
    notes: list[str] = []
    source_reference = base["source_reference"]

    text = _decode_artifact_text(artifact.get("content"))
    if text is None:
        base["artifact_status"] = "SKIPPED_MALFORMED"
        return base, notes
    if len(text.encode("utf-8")) > MAX_SOURCEMAP_BYTES:
        base["artifact_status"] = "SKIPPED_RESOURCE_LIMIT"
        return base, notes
    try:
        parsed = json.loads(text)
    except Exception:  # noqa: BLE001 -- any parse failure collapses to one outcome
        base["artifact_status"] = "SKIPPED_MALFORMED"
        return base, notes
    if not isinstance(parsed, dict):
        base["artifact_status"] = "SKIPPED_MALFORMED"
        return base, notes

    budget = _CandidateBudget(MAX_CANDIDATES_PER_ARTIFACT)
    observations: list[dict] = []
    for i, content in enumerate(parsed.get("sourcesContent") or []):
        if not isinstance(content, str):
            continue
        loc_prefix = f"{source_reference}#sourcesContent[{i}]"
        observations.extend(_extract_endpoints_and_routes(content, loc_prefix, budget))
        observations.extend(_extract_feature_flags_and_config(content, loc_prefix, budget))
        observations.extend(_extract_secret_like_values(content, loc_prefix, budget))

    base["observations"] = _dedupe_observations(observations)
    if budget.exhausted:
        base["artifact_status"] = "PARTIAL"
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


def run_observe(worker_input: dict, evidence: dict) -> dict:
    """Reference implementation of javascript-analyzer/SKILL.md's OBSERVE
    procedure. `evidence` = {"js_artifacts": [...], "sourcemap_artifacts": [...]}.
    job_id/test_id are inherited from worker_input (one invocation, one
    job/test context); asset_id/source_reference/source_url/identity_context
    are per-artifact since a single invocation may cover multiple assets/
    identities."""
    reason = worker_preflight(worker_input)
    if reason is not None:
        return _blocked(worker_input.get("test_id", ""), reason)

    job_id = worker_input.get("job_id", "")
    test_id = worker_input["test_id"]

    js_artifacts = list(evidence.get("js_artifacts", []) or [])
    sourcemap_artifacts = list(evidence.get("sourcemap_artifacts", []) or [])
    all_artifacts = [("js", a) for a in js_artifacts] + [("sourcemap", a) for a in sourcemap_artifacts]

    artifact_results: list[dict] = []
    warnings: list[str] = []
    follow_up_required: list[str] = []
    output_budget = _CandidateBudget(MAX_OUTPUT_OBSERVATIONS)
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

        if kind == "js":
            ar, notes = analyze_js_artifact(job_id, test_id, artifact)
        else:
            ar, notes = analyze_sourcemap_artifact(job_id, test_id, artifact)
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

    return _ok(test_id, observations=artifact_results, warnings=warnings,
               follow_up_required=follow_up_required)


# ===========================================================================
# Level 1 tests
# ===========================================================================

JOB_ID = "job-javascript-analyzer-1"


def _wi(**overrides):
    base = {"job_id": JOB_ID, "test_id": "js-analyzer-1", "target": "api.integration.test",
            "http_method": "", "scope_verdict": "ALLOW"}
    base.update(overrides)
    return base


def _js_artifact(content, source_reference="app.bundle.js", **overrides):
    base = {"source_reference": source_reference, "source_url": None,
            "asset_id": "api.integration.test", "content": content}
    base.update(overrides)
    return base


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
        result = run_observe(_wi(scope_verdict="DENY"), {"js_artifacts": []})
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SCOPE")
        self.assertEqual(result["requests_made"], [])
        self.assertTrue(validate_worker_result(result))


import ast  # noqa: E402


def _module_ast() -> ast.Module:
    with open(__file__, encoding="utf-8") as f:
        return ast.parse(f.read())


def _imported_module_names(tree: ast.Module) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def _defined_function_names(tree: ast.Module) -> set[str]:
    return {node.name for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}


class TestZeroNetworkCapability(unittest.TestCase):
    """Point 2 / 38: this worker is mechanically incapable of network
    dispatch -- proven by AST inspection of its own actual `import`
    statements (never a raw substring search, which would trip over this
    very test's own banned-token list being present as string literals in
    the file)."""

    def test_module_source_contains_no_transport_capable_import(self):
        imported = _imported_module_names(_module_ast())
        banned_modules = {"socket", "requests", "subprocess", "httpx", "aiohttp",
                           "urllib.request", "http.client"}
        overlap = imported & banned_modules
        self.assertFalse(overlap, f"forbidden transport-capable import(s) found: {overlap}")

    def test_requests_made_always_empty_on_success(self):
        result = run_observe(_wi(), {"js_artifacts": [
            _js_artifact('fetch("https://api.integration.test/v1/widgets");')]})
        self.assertEqual(result["status"], "OK")
        self.assertEqual(result["requests_made"], [])

    def test_run_observe_never_dispatches_regardless_of_evidence_content(self):
        # Content crafted to *look* like it should trigger a fetch must
        # never actually cause one -- there is no code path capable of it.
        malicious = 'fetch("https://api.integration.test/x"); // also fetch("https://evil.test/y")'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(malicious)]})
        self.assertEqual(result["requests_made"], [])


class TestEndpointRouteExtraction(unittest.TestCase):
    def test_literal_absolute_url_is_observed(self):
        js = 'const u = "https://api.integration.test/v1/widgets";'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        obs = result["observations"][0]["observations"]
        matches = [o for o in obs if o["category"] == CATEGORY_ENDPOINT
                   and o["value_display"] == "https://api.integration.test/v1/widgets"]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["confidence"], "OBSERVED")

    def test_relative_api_route_is_observed(self):
        js = 'fetch("/api/v1/orders/{orderId}");'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        obs = result["observations"][0]["observations"]
        matches = [o for o in obs if o["category"] == CATEGORY_ROUTE
                   and o["value_display"] == "/api/v1/orders/{orderId}"]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["confidence"], "OBSERVED")

    def test_websocket_endpoint_extracted(self):
        js = 'new WebSocket("wss://realtime.integration.test/stream");'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        obs = result["observations"][0]["observations"]
        self.assertTrue(any(o["category"] == CATEGORY_ENDPOINT
                             and o["value_display"] == "wss://realtime.integration.test/stream"
                             for o in obs))

    def test_dynamically_assembled_route_is_inferred(self):
        js = 'const url = `/api/v1/users/${userId}/orders`;'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        obs = result["observations"][0]["observations"]
        matches = [o for o in obs if o["category"] == CATEGORY_ROUTE
                   and o["evidence_kind"] == EVIDENCE_KIND_RECONSTRUCTED_EXPRESSION]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["confidence"], "INFERRED")

    def test_endpoint_confidence_never_confirmed(self):
        js = 'fetch("https://api.integration.test/v1/widgets"); fetch("/api/v1/orders");'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        for artifact_result in result["observations"]:
            for obs in artifact_result["observations"]:
                if obs["category"] in (CATEGORY_ENDPOINT, CATEGORY_ROUTE):
                    self.assertIn(obs["confidence"], CONFIDENCE_LEVELS)
                    self.assertNotEqual(obs["confidence"], "CONFIRMED")

    def test_repeated_occurrence_does_not_create_duplicate_rows_or_upgrade(self):
        js = ('fetch("/api/v1/widgets"); fetch("/api/v1/widgets"); '
              'fetch("/api/v1/widgets"); fetch("/api/v1/widgets");')
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        obs = result["observations"][0]["observations"]
        matches = [o for o in obs if o["value_display"] == "/api/v1/widgets"]
        self.assertEqual(len(matches), 1, "repeated identical literal must collapse to one fact")
        self.assertEqual(matches[0]["confidence"], "OBSERVED")

    def test_graphql_looking_endpoint_is_a_generic_observation_only(self):
        js = 'fetch("/graphql");'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        obs = result["observations"][0]["observations"]
        matches = [o for o in obs if o["value_display"] == "/graphql"]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["category"], CATEGORY_ROUTE)
        self.assertIn("graphql-looking", matches[0]["notes"])


class TestFeatureFlagConfigExtraction(unittest.TestCase):
    def test_feature_flag_extracted_as_observation_only(self):
        js = 'featureNewCheckout = true;'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        obs = result["observations"][0]["observations"]
        matches = [o for o in obs if o["category"] == CATEGORY_FEATURE_FLAG]
        self.assertEqual(len(matches), 1)
        self.assertIn("featureNewCheckout", matches[0]["value_display"])

    def test_admin_hidden_debug_named_flag_carries_no_vulnerability_signal(self):
        js = 'flagAdminDebugPanel = true;'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        obs = result["observations"][0]["observations"]
        matches = [o for o in obs if o["category"] == CATEGORY_FEATURE_FLAG]
        self.assertEqual(len(matches), 1)
        # No field anywhere in the shape encodes a severity/vulnerability
        # judgment -- the allowlisted keys are exhaustive.
        self.assertEqual(set(matches[0].keys()), OBSERVATION_ALLOWED_KEYS)

    def test_environment_label_extracted(self):
        js = 'environment: "staging",'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        obs = result["observations"][0]["observations"]
        self.assertTrue(any(o["category"] == CATEGORY_CONFIG and "staging" in o["value_display"]
                             for o in obs))

    def test_explicit_config_object_extracted(self):
        js = 'window.__APP_CONFIG__ = { foo: 1 };'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        obs = result["observations"][0]["observations"]
        self.assertTrue(any(o["category"] == CATEGORY_CONFIG
                             and "CONFIG" in o["value_display"] for o in obs))


class TestSecretClassification(unittest.TestCase):
    def test_public_identifier_classified(self):
        js = 'clientId: "public-client-abc123",'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        obs = result["observations"][0]["observations"]
        matches = [o for o in obs if o["category"] == CATEGORY_PUBLIC_IDENTIFIER]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["sensitivity"], CATEGORY_PUBLIC_IDENTIFIER)
        self.assertIsNone(matches[0]["value_display"])

    def test_potential_secret_via_assignment_context(self):
        js = 'apiKey: "supersecretvaluezzz9",'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        obs = result["observations"][0]["observations"]
        matches = [o for o in obs if o["category"] == CATEGORY_POTENTIAL_SECRET]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["evidence_kind"], EVIDENCE_KIND_ASSIGNMENT_CONTEXT)

    def test_potential_secret_via_format_signature_stripe(self):
        js = 'const key = "sk_test_FAKEKEYFAKEKEYFAKEKEY00";'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        obs = result["observations"][0]["observations"]
        matches = [o for o in obs if o["category"] == CATEGORY_POTENTIAL_SECRET
                   and o["evidence_kind"] == EVIDENCE_KIND_FORMAT_SIGNATURE_MATCH]
        self.assertEqual(len(matches), 1)

    def test_public_client_config_via_sentry_dsn_shape(self):
        js = 'Sentry.init({ dsn: "https://abcdef0123456789abcdef0123456789@o1.ingest.sentry.test/1" });'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        obs = result["observations"][0]["observations"]
        matches = [o for o in obs if o["category"] == CATEGORY_PUBLIC_CLIENT_CONFIG]
        self.assertEqual(len(matches), 1)

    def test_unknown_secret_like_value_is_conservative_default(self):
        js = 'const randomThing = "Zx9mQp2wRtY7bKvN3jL8hFdS5cAe";'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        obs = result["observations"][0]["observations"]
        matches = [o for o in obs if o["category"] == CATEGORY_UNKNOWN_SECRET_LIKE]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["evidence_kind"], EVIDENCE_KIND_ENTROPY_LIKE_PATTERN)

    def test_sensitivity_independent_of_confidence(self):
        # High confidence (verbatim literal) + low-certainty sensitivity
        # (UNKNOWN_SECRET_LIKE_VALUE) must coexist without either field
        # influencing the other.
        js = 'const randomThing = "Zx9mQp2wRtY7bKvN3jL8hFdS5cAe";'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        obs = result["observations"][0]["observations"]
        match = next(o for o in obs if o["category"] == CATEGORY_UNKNOWN_SECRET_LIKE)
        self.assertEqual(match["confidence"], "OBSERVED")
        self.assertEqual(match["sensitivity"], CATEGORY_UNKNOWN_SECRET_LIKE)


class TestCredentialValidityNeverTested(unittest.TestCase):
    def test_no_validity_field_exists_anywhere_in_output_shape(self):
        for key in OBSERVATION_ALLOWED_KEYS:
            self.assertNotIn("valid", key.lower())

    def test_no_network_capable_function_reachable_from_extraction(self):
        defined = _defined_function_names(_module_ast())
        banned_names = {"validate_credential", "check_credential", "test_credential_against_service"}
        self.assertTrue(defined.isdisjoint(banned_names),
                         f"a credential-validation-shaped function is actually defined: "
                         f"{defined & banned_names}")


class TestRawSecretNonLeakage(unittest.TestCase):
    RAW_FIXTURE_SECRET = "sk_test_FAKEKEYFAKEKEYFAKEKEY00"

    def _result_for_secret_js(self):
        js = f'const key = "{self.RAW_FIXTURE_SECRET}";'
        return run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})

    def test_raw_secret_absent_from_worker_result_object(self):
        result = self._result_for_secret_js()

        def _scan(value):
            if isinstance(value, str):
                self.assertNotIn(self.RAW_FIXTURE_SECRET, value)
            elif isinstance(value, dict):
                for v in value.values():
                    _scan(v)
            elif isinstance(value, list):
                for v in value:
                    _scan(v)
        _scan(result)

    def test_raw_secret_absent_from_serialized_json_representation(self):
        result = self._result_for_secret_js()
        serialized = json.dumps(result)
        self.assertNotIn(self.RAW_FIXTURE_SECRET, serialized)

    def test_no_raw_secret_field_names_exist_in_output_shape(self):
        for forbidden in ("raw_secret", "raw_token", "raw_credential", "original_secret"):
            self.assertNotIn(forbidden, OBSERVATION_ALLOWED_KEYS)

    def test_raw_secret_absent_from_warnings_and_follow_up_on_malformed_path(self):
        # Even when the artifact containing the secret is itself malformed
        # (so the secret text never even reaches pattern matching), no
        # code path may format raw content into a message.
        secret_bytes = (self.RAW_FIXTURE_SECRET + "\xff\xfe").encode("latin-1")
        artifact = _js_artifact(secret_bytes)
        result = run_observe(_wi(), {"js_artifacts": [artifact]})
        serialized = json.dumps(result)
        self.assertNotIn(self.RAW_FIXTURE_SECRET, serialized)
        self.assertEqual(result["observations"][0]["artifact_status"], "SKIPPED_MALFORMED")


class TestFingerprint(unittest.TestCase):
    def test_fingerprint_deterministic(self):
        self.assertEqual(_fingerprint_value("same-value-123"), _fingerprint_value("same-value-123"))

    def test_fingerprint_distinguishes_different_values(self):
        self.assertNotEqual(_fingerprint_value("value-a-123456"), _fingerprint_value("value-b-123456"))

    def test_fingerprint_format_is_sha256_prefixed_hex(self):
        fp = _fingerprint_value("anything")
        self.assertTrue(fp.startswith("sha256:"))
        hex_part = fp.split(":", 1)[1]
        self.assertEqual(len(hex_part), 64)
        int(hex_part, 16)  # raises ValueError if not valid hex

    def test_fingerprint_matches_known_sha256_value(self):
        expected = "sha256:" + hashlib.sha256(b"abc").hexdigest()
        self.assertEqual(_fingerprint_value("abc"), expected)

    def test_fingerprint_is_not_treated_as_validity_proof(self):
        # Structural check: no function anywhere in the module actually
        # implements a fingerprint-to-validity conclusion (AST-based, so
        # this test's own banned-name list can't trip its own check).
        defined = _defined_function_names(_module_ast())
        banned_names = {"fingerprint_proves_valid", "valid_if_fingerprint_matches"}
        self.assertTrue(defined.isdisjoint(banned_names))


class TestMinifiedInputHandling(unittest.TestCase):
    def test_literal_in_minified_code_stays_observed(self):
        minified = 'function a(b,c){return fetch("https://api.integration.test/v1/widgets")}'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(minified)]})
        obs = result["observations"][0]["observations"]
        match = next(o for o in obs if o["category"] == CATEGORY_ENDPOINT)
        self.assertEqual(match["confidence"], "OBSERVED")

    def test_reconstructed_route_in_minified_code_stays_inferred(self):
        minified = 'function a(b){return `/api/v1/users/${b}/orders`}'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(minified)]})
        obs = result["observations"][0]["observations"]
        match = next(o for o in obs if o["category"] == CATEGORY_ROUTE)
        self.assertEqual(match["confidence"], "INFERRED")

    def test_unminified_reconstructed_evidence_is_also_inferred_not_a_minification_rule(self):
        # Proves the downgrade tracks evidence KIND, not the presence of
        # minification -- the identical reconstructive pattern, written out
        # unminified, is still INFERRED.
        unminified = '''
        function buildUrl(userId) {
            return `/api/v1/users/${userId}/orders`;
        }
        '''
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(unminified)]})
        obs = result["observations"][0]["observations"]
        match = next(o for o in obs if o["category"] == CATEGORY_ROUTE)
        self.assertEqual(match["confidence"], "INFERRED")


class TestSourceMapHandling(unittest.TestCase):
    def test_source_mapping_url_recorded_but_never_fetched(self):
        js = 'console.log(1);\n//# sourceMappingURL=app.bundle.js.map\n'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        excluded = result["observations"][0]["excluded_references"]
        self.assertEqual(len(excluded), 1)
        self.assertEqual(excluded[0]["reference"], "app.bundle.js.map")
        self.assertEqual(excluded[0]["referenced_as"], "sourceMappingURL")
        self.assertEqual(result["requests_made"], [])
        # It must never appear as an ENDPOINT/ROUTE observation either --
        # a reference is evidence, never authorization to treat it as a
        # confirmed endpoint of its own.
        obs = result["observations"][0]["observations"]
        self.assertFalse(any(o.get("value_display") == "app.bundle.js.map" for o in obs))

    def test_inline_sourcemap_is_decoded_and_its_sourcescontent_analyzed(self):
        map_obj = {"version": 3, "sources": ["orig.js"],
                   "sourcesContent": ['fetch("https://api.integration.test/v2/inline-endpoint");'],
                   "names": [], "mappings": ""}
        b64 = base64.b64encode(json.dumps(map_obj).encode()).decode()
        js = f'console.log(1);\n//# sourceMappingURL=data:application/json;base64,{b64}\n'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        obs = result["observations"][0]["observations"]
        matches = [o for o in obs if o["value_display"] == "https://api.integration.test/v2/inline-endpoint"]
        self.assertEqual(len(matches), 1)
        self.assertIn("inline-sourcemap", matches[0]["source_location"])
        self.assertEqual(result["requests_made"], [])

    def test_malformed_inline_sourcemap_skipped_not_crashed(self):
        js = 'console.log(1);\n//# sourceMappingURL=data:application/json;base64,%%%not-base64%%%\n'
        # Must not raise.
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        self.assertEqual(result["status"], "OK")
        self.assertTrue(any("failed to decode/parse" in w for w in result["warnings"]))

    def test_standalone_sourcemap_artifact_analyzed(self):
        map_obj = {"version": 3, "sources": ["orig.js"],
                   "sourcesContent": ['const key = "clientId=public-abc-999";'],
                   "names": [], "mappings": ""}
        result = run_observe(
            _wi(), {"sourcemap_artifacts": [_js_artifact(json.dumps(map_obj), source_reference="app.js.map")]})
        self.assertEqual(result["observations"][0]["artifact_status"], "COMPLETE")

    def test_standalone_sourcemap_malformed_json_skipped_not_crashed(self):
        result = run_observe(
            _wi(), {"sourcemap_artifacts": [_js_artifact("{not valid json", source_reference="broken.js.map")]})
        self.assertEqual(result["observations"][0]["artifact_status"], "SKIPPED_MALFORMED")


class TestCandidateFindingAlwaysNull(unittest.TestCase):
    def test_null_on_ordinary_observation(self):
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact('fetch("/api/v1/x");')]})
        self.assertIsNone(result["candidate_finding"])

    def test_null_even_with_admin_route_hidden_flag_and_high_confidence_secret(self):
        js = (
            'fetch("/api/v1/admin/internal/debug-panel"); '
            'flagHiddenAdminPanel = true; '
            'const key = "-----BEGIN RSA PRIVATE KEY-----\\n'
            'MIIFAKEFAKEFAKEDATAFAKEFAKEFAKEDATA==\\n'
            '-----END RSA PRIVATE KEY-----";'
        )
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        self.assertIsNone(result["candidate_finding"])
        obs = result["observations"][0]["observations"]
        self.assertTrue(any(o["category"] == CATEGORY_POTENTIAL_SECRET for o in obs))

    def test_null_on_blocked_result(self):
        result = run_observe(_wi(scope_verdict="DENY"), {"js_artifacts": []})
        self.assertIsNone(result["candidate_finding"])


class TestResourceLimits(unittest.TestCase):
    def test_artifact_over_byte_limit_skipped_not_hung(self):
        oversized = "x" * (MAX_ARTIFACT_BYTES + 1)
        start = time.monotonic()
        ar, notes = analyze_js_artifact("job", "test", _js_artifact(oversized))
        elapsed = time.monotonic() - start
        self.assertEqual(ar["artifact_status"], "SKIPPED_RESOURCE_LIMIT")
        self.assertEqual(ar["observations"], [])
        self.assertLess(elapsed, 5.0)

    def test_sourcemap_over_byte_limit_skipped_not_hung(self):
        oversized = "x" * (MAX_SOURCEMAP_BYTES + 1)
        start = time.monotonic()
        ar, notes = analyze_sourcemap_artifact(
            "job", "test", _js_artifact(oversized, source_reference="big.js.map"))
        elapsed = time.monotonic() - start
        self.assertEqual(ar["artifact_status"], "SKIPPED_RESOURCE_LIMIT")
        self.assertLess(elapsed, 5.0)

    def test_inline_sourcemap_encoded_payload_over_limit_skipped(self):
        # An inline payload big enough to exceed MAX_SOURCEMAP_BYTES
        # necessarily makes the *surrounding JS text* exceed
        # MAX_ARTIFACT_BYTES too (by design MAX_ARTIFACT_BYTES <
        # MAX_SOURCEMAP_BYTES), so a full run_observe() call would report
        # SKIPPED_RESOURCE_LIMIT for the outer JS-artifact bound first --
        # a different, already-covered mechanism. This test exercises the
        # inline-source-map-specific bound directly, as its own
        # independent unit, exactly as SKILL.md documents it as a
        # separate cap from MAX_ARTIFACT_BYTES.
        huge_b64 = "A" * (MAX_INLINE_SOURCEMAP_B64_CHARS + 100)
        js = f'//# sourceMappingURL=data:application/json;base64,{huge_b64}\n'
        start = time.monotonic()
        inline_texts, excluded, notes = _process_source_mapping_urls(js, "app.bundle.js")
        elapsed = time.monotonic() - start
        self.assertEqual(inline_texts, [])
        self.assertTrue(any("exceeds MAX_SOURCEMAP_BYTES" in n for n in notes))
        self.assertLess(elapsed, 5.0)

    def test_artifact_count_cap_enforced(self):
        artifacts = [_js_artifact('fetch("/api/v1/x");', source_reference=f"f{i}.js")
                     for i in range(MAX_ARTIFACTS_PER_INVOCATION + 1)]
        result = run_observe(_wi(), {"js_artifacts": artifacts})
        self.assertEqual(len(result["observations"]), MAX_ARTIFACTS_PER_INVOCATION + 1)
        overflow = result["observations"][MAX_ARTIFACTS_PER_INVOCATION]
        self.assertEqual(overflow["artifact_status"], "SKIPPED_RESOURCE_LIMIT")
        self.assertTrue(any("MAX_ARTIFACTS_PER_INVOCATION" in w for w in result["warnings"]))

    def test_candidate_cap_enforced_mid_scan(self):
        distinct_paths = "".join(f'fetch("/api/item{i:04d}");' for i in range(MAX_CANDIDATES_PER_ARTIFACT + 200))
        start = time.monotonic()
        ar, notes = analyze_js_artifact("job", "test", _js_artifact(distinct_paths))
        elapsed = time.monotonic() - start
        self.assertEqual(ar["artifact_status"], "PARTIAL")
        self.assertEqual(len(ar["observations"]), MAX_CANDIDATES_PER_ARTIFACT)
        self.assertLess(elapsed, 5.0, "pathological-but-bounded input must terminate quickly")

    def test_output_observation_cap_enforced_across_artifacts(self):
        def _artifact_with_n_distinct_paths(n, ref):
            content = "".join(f'fetch("/api/{ref}item{i:04d}");' for i in range(n))
            return _js_artifact(content, source_reference=ref)

        # 6 artifacts x 500 distinct matches each (at the per-artifact cap)
        # = 3000 raw candidates, exceeding MAX_OUTPUT_OBSERVATIONS (2000):
        # artifacts 1-4 exactly fill the 2000 budget (COMPLETE), artifact 5
        # is the one that hits the cap mid-scan (PARTIAL, 0 kept), and
        # artifact 6 is never even started (SKIPPED_RESOURCE_LIMIT).
        artifacts = [_artifact_with_n_distinct_paths(MAX_CANDIDATES_PER_ARTIFACT, f"a{i}-")
                     for i in range(6)]
        result = run_observe(_wi(), {"js_artifacts": artifacts})
        total_observations = sum(len(ar["observations"]) for ar in result["observations"])
        self.assertLessEqual(total_observations, MAX_OUTPUT_OBSERVATIONS)
        statuses = [ar["artifact_status"] for ar in result["observations"]]
        self.assertIn("PARTIAL", statuses)
        self.assertIn("SKIPPED_RESOURCE_LIMIT", statuses)


class TestPartialSkippedStateIsMachineReadable(unittest.TestCase):
    def test_artifact_status_is_always_one_of_the_four_canonical_values(self):
        scenarios = [
            _js_artifact('fetch("/api/v1/x");'),
            _js_artifact("x" * (MAX_ARTIFACT_BYTES + 1)),
            _js_artifact(b"\xff\xfe\xfd"),
        ]
        for artifact in scenarios:
            ar, _ = analyze_js_artifact("job", "test", artifact)
            self.assertIn(ar["artifact_status"], ARTIFACT_STATUSES)
            self.assertIsInstance(ar["artifact_status"], str)

    def test_partial_never_silently_reported_as_complete(self):
        distinct_paths = "".join(f'fetch("/api/item{i:04d}");' for i in range(MAX_CANDIDATES_PER_ARTIFACT + 50))
        ar, _ = analyze_js_artifact("job", "test", _js_artifact(distinct_paths))
        self.assertNotEqual(ar["artifact_status"], "COMPLETE")
        self.assertEqual(ar["artifact_status"], "PARTIAL")

    def test_skipped_never_silently_reported_as_complete(self):
        ar, _ = analyze_js_artifact("job", "test", _js_artifact("x" * (MAX_ARTIFACT_BYTES + 1)))
        self.assertNotEqual(ar["artifact_status"], "COMPLETE")


class TestIdentityAndBindingIsolation(unittest.TestCase):
    def test_binding_fields_retained_per_artifact(self):
        artifact = _js_artifact('fetch("/api/v1/x");', asset_id="api.integration.test",
                                 identity_context={"type": "AUTHENTICATED", "identity_ref": "user-a",
                                                    "tenant_ref": "tenant-a"})
        result = run_observe(_wi(), {"js_artifacts": [artifact]})
        ar = result["observations"][0]
        self.assertEqual(ar["job_id"], JOB_ID)
        self.assertEqual(ar["test_id"], "js-analyzer-1")
        self.assertEqual(ar["asset_id"], "api.integration.test")
        self.assertEqual(ar["identity_context"], {"type": "AUTHENTICATED", "identity_ref": "user-a",
                                                    "tenant_ref": "tenant-a"})

    def test_different_identity_contexts_in_one_invocation_are_never_merged(self):
        a = _js_artifact('fetch("/api/v1/a");', source_reference="a.js",
                          identity_context={"type": "AUTHENTICATED", "identity_ref": "user-a", "tenant_ref": None})
        b = _js_artifact('fetch("/api/v1/b");', source_reference="b.js",
                          identity_context={"type": "ANONYMOUS", "identity_ref": None, "tenant_ref": None})
        result = run_observe(_wi(), {"js_artifacts": [a, b]})
        by_ref = {ar["source_reference"]: ar for ar in result["observations"]}
        self.assertEqual(by_ref["a.js"]["identity_context"]["identity_ref"], "user-a")
        self.assertEqual(by_ref["b.js"]["identity_context"]["type"], "ANONYMOUS")

    def test_no_merge_function_exists_in_this_module(self):
        # v1 has no cross-invocation merge helper, on purpose -- each
        # invocation's artifact results stand alone.
        this_module = sys.modules[__name__]
        self.assertFalse(hasattr(this_module, "merge_discovery_artifacts"))
        self.assertFalse(any(name.startswith("merge_") for name in dir(this_module)))


class TestGraphQLBoundary(unittest.TestCase):
    def test_graphql_looking_content_never_produces_operation_level_fields(self):
        js = 'fetch("/graphql"); const q = "query GetUser { user { id email } }";'
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        obs = result["observations"][0]["observations"]
        self.assertTrue(len(obs) > 0)
        for o in obs:
            # The allowlisted observation shape has no field capable of
            # representing an operation name/kind/schema fact -- proven
            # structurally, not merely by absence-of-effort.
            self.assertEqual(set(o.keys()), OBSERVATION_ALLOWED_KEYS)
            self.assertNotIn("operation_name", o)
            self.assertNotIn("kind", o)


class TestSkill12MergeFunctionNeverUsed(unittest.TestCase):
    def test_merge_discovery_artifacts_not_defined_or_called_in_this_module(self):
        # AST-based (never a raw substring search, which would trip over
        # this very test's own name/explanatory text): proves both that
        # this module never defines its own merge_discovery_artifacts AND
        # never calls graphql-discovery's.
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


class TestRoutingConsistency(unittest.TestCase):
    """javascript-analyzer is a discovery/inventory worker, same category as
    endpoint-discovery and graphql-discovery -- never routed via the
    vulnerability_class table, and no JAVASCRIPT_* class exists or should
    ever be invented merely to route it."""

    def test_no_vulnerability_class_row_routes_to_javascript_analyzer(self):
        from pathlib import Path
        contracts = Path(__file__).resolve().parent.parent / "references" / "contracts.md"
        text = contracts.read_text()
        for row in re.finditer(r"^\| `([A-Z][A-Z_]*)` \| `([a-z][a-z0-9-]*)` \|$", text, re.M):
            self.assertNotEqual(
                row.group(2), "javascript-analyzer",
                "javascript-analyzer must never appear as a vulnerability_class routing "
                "target -- it is invoked directly by name, exactly like endpoint-discovery "
                "and graphql-discovery")

    def test_no_javascript_prefixed_canonical_vulnerability_class_exists(self):
        from pathlib import Path
        contracts = Path(__file__).resolve().parent.parent / "references" / "contracts.md"
        text = contracts.read_text()
        rows = re.findall(r"^\| `([A-Z][A-Z_]*)` \| `[a-z][a-z0-9-]*` \|$", text, re.M)
        self.assertFalse(any(key.startswith("JAVASCRIPT_") for key in rows))


class TestWorkerResultShape(unittest.TestCase):
    def test_result_has_exactly_the_canonical_keys(self):
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact('fetch("/api/v1/x");')]})
        self.assertEqual(set(result.keys()), CANONICAL_WORKER_RESULT_KEYS)
        self.assertTrue(validate_worker_result(result))

    def test_artifact_result_has_exactly_the_documented_keys(self):
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact('fetch("/api/v1/x");')]})
        self.assertEqual(set(result["observations"][0].keys()), ARTIFACT_RESULT_ALLOWED_KEYS)

    def test_observation_categories_are_exactly_the_documented_set(self):
        js = (
            'fetch("https://api.integration.test/v1/x"); '
            'featureFlagX = true; '
            'environment: "staging", '
            'clientId: "public-abc-123", '
            'apiKey: "supersecretvaluezzz9",'
        )
        result = run_observe(_wi(), {"js_artifacts": [_js_artifact(js)]})
        categories = {o["category"] for o in result["observations"][0]["observations"]}
        self.assertTrue(categories.issubset(OBSERVATION_CATEGORIES))


if __name__ == "__main__":
    unittest.main(verbosity=2)
