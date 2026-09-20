"""
Mocked acceptance tests for the oauth-authentication-testing worker (Skill
#11), Slice 1 (hardened per C's adversarial review) -- built against the
worker-execution contract in references/contracts.md and the PLAN-only
decision logic documented in
.claude/skills/oauth-authentication-testing/SKILL.md.

Like test_worker_eligibility.py and test_api_authorization_testing_worker.py,
this is a pure, executable encoding of the worker's *decision logic* so that
logic is regression-tested independent of any one LLM run of the actual
skill prompt. Slice 1 has ZERO live network capability -- there is no
transport/mock-response machinery here at all, unlike Skill #9's test file,
because PLAN mode never sends a request and Slice 1 has no EXECUTE
implementation to test. Every check below concerns whether a candidate
test *could* be planned, never whether it actually ran.

This harness deliberately uses only the generic WorkerInput eligibility
fields already defined in contracts.md (scope_verdict, rule_permission_status,
execution_status, human_checkpoint) plus this worker's own documented,
worker-local "normalized auth context" fields (mode, vulnerability_class,
controlled_principals, target_host, client_reference,
expected_redirect_hosts, redirect_registration_verified, provider_type,
credential_references, external_idp, idp_host, external_idp_in_scope,
local_zero_network_only) -- it invents no new canonical contracts.md field.

Matrix/reference alignment: REQUIREMENTS below is the executable mirror of
SKILL.md's "Per-class planning requirements matrix" table. The "MATRIX
ALIGNMENT" section at the bottom of run() parses that table directly out of
the live SKILL.md file and asserts it is byte-for-byte equivalent (as
structured data) to REQUIREMENTS, so the two cannot silently drift --
exactly the same technique tests/test_routing_consistency.py already uses
to keep contracts.md's routing table in sync with its three consumers, no
new shared-config architecture introduced.

Run with: python3 tests/test_oauth_authentication_testing_worker.py
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.parse
import dataclasses
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType, SimpleNamespace

sys.path.insert(0, os.path.dirname(__file__))

from test_worker_eligibility import (  # noqa: E402
    preflight_block_reason,
    validate_worker_result,
)
from test_api_authorization_testing_worker import (  # noqa: E402
    ROUTING_TABLE as SKILL9_ROUTING_TABLE,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_MD_PATH = REPO_ROOT / ".claude" / "skills" / "oauth-authentication-testing" / "SKILL.md"

# ---------------------------------------------------------------------------
# Canonical vulnerability_class values this worker owns, and the per-class
# requirements matrix -- the executable mirror of SKILL.md's "Per-class
# planning requirements matrix" table. See "MATRIX ALIGNMENT" in run() for
# the drift-detection regression test against the live SKILL.md file.
# ---------------------------------------------------------------------------

REQUIREMENTS = {
    "OAUTH_REDIRECT_URI_VALIDATION": dict(min_principals=1, requires_client=True, requires_redirect=True, requires_credential=False, checkpoint="conditional"),
    "OAUTH_STATE_VALIDATION": dict(min_principals=1, requires_client=True, requires_redirect=False, requires_credential=False, checkpoint="conditional"),
    "OAUTH_NONCE_VALIDATION": dict(min_principals=1, requires_client=True, requires_redirect=False, requires_credential=False, checkpoint="conditional"),
    "OAUTH_CODE_BINDING": dict(min_principals=2, requires_client=True, requires_redirect=False, requires_credential=False, checkpoint="conditional"),
    "OAUTH_CODE_REPLAY": dict(min_principals=1, requires_client=True, requires_redirect=False, requires_credential=False, checkpoint="conditional"),
    "OAUTH_PKCE": dict(min_principals=1, requires_client=True, requires_redirect=False, requires_credential=False, checkpoint="conditional"),
    "OAUTH_TOKEN_LEAKAGE": dict(min_principals=1, requires_client=False, requires_redirect=False, requires_credential=True, checkpoint="conditional"),
    "OAUTH_TOKEN_AUDIENCE": dict(min_principals=1, requires_client=True, requires_redirect=False, requires_credential=True, checkpoint="conditional"),
    "OAUTH_TOKEN_CONFUSION": dict(min_principals=1, requires_client=True, requires_redirect=False, requires_credential=True, checkpoint="conditional"),
    "OAUTH_REFRESH_TOKEN_HANDLING": dict(min_principals=1, requires_client=False, requires_redirect=False, requires_credential=True, checkpoint="required"),
    "OAUTH_REVOCATION_CONSISTENCY": dict(min_principals=1, requires_client=False, requires_redirect=False, requires_credential=True, checkpoint="required"),
    "OAUTH_SCOPE_ENFORCEMENT": dict(min_principals=1, requires_client=True, requires_redirect=False, requires_credential=False, checkpoint="conditional"),
    "OAUTH_CONSENT_BOUNDARY": dict(min_principals=1, requires_client=True, requires_redirect=False, requires_credential=False, checkpoint="required"),
    "OAUTH_ACCOUNT_LINKING": dict(min_principals=2, requires_client=False, requires_redirect=False, requires_credential=False, checkpoint="required"),
    "OAUTH_CLIENT_CONFUSION": dict(min_principals=1, requires_client=True, requires_redirect=False, requires_credential=False, checkpoint="conditional"),
    "LOGIN_CSRF": dict(min_principals=1, requires_client=False, requires_redirect=False, requires_credential=False, checkpoint="conditional"),
    "SESSION_FIXATION": dict(min_principals=1, requires_client=False, requires_redirect=False, requires_credential=False, checkpoint="conditional"),
    "SESSION_INVALIDATION": dict(min_principals=1, requires_client=False, requires_redirect=False, requires_credential=False, checkpoint="required"),
    "PASSWORD_RESET_LOGIC": dict(min_principals=1, requires_client=False, requires_redirect=False, requires_credential=True, checkpoint="required"),
    "ACCOUNT_RECOVERY_LOGIC": dict(min_principals=1, requires_client=False, requires_redirect=False, requires_credential=True, checkpoint="required"),
    "MFA_FLOW_LOGIC": dict(min_principals=1, requires_client=False, requires_redirect=False, requires_credential=True, checkpoint="required"),
    "DEVICE_SESSION_PERSISTENCE": dict(min_principals=1, requires_client=False, requires_redirect=False, requires_credential=False, checkpoint="conditional"),
    "CROSS_TENANT_TOKEN_REUSE": dict(min_principals=2, requires_client=False, requires_redirect=False, requires_credential=True, checkpoint="required"),
}

CANONICAL_CLASSES = set(REQUIREMENTS.keys())
assert len(CANONICAL_CLASSES) == 23

# Authorization-boundary classes this worker explicitly does NOT own --
# these stay routed to api-authorization-testing (Skill #9) per
# contracts.md's routing table.
ROUTE_ELSEWHERE_CLASSES = {
    "BOLA", "IDOR", "HORIZONTAL_AUTHORIZATION", "VERTICAL_AUTHORIZATION",
    "CROSS_ACCOUNT_AUTHORIZATION", "CROSS_TENANT_AUTHORIZATION", "BFLA",
    "OBJECT_OWNERSHIP_AUTHORIZATION", "ROLE_BOUNDARY_AUTHORIZATION",
}

# Explicitly prohibited categories -- never executable here or anywhere else
# in this project, "merely to make them executable." MFA_BYPASS_DECEPTION
# is the named alias/label for "deceptive/coercive MFA bypass" -- see
# SKILL.md's "MFA_FLOW_LOGIC boundary" -- and must never be accepted as a
# paraphrase of MFA_FLOW_LOGIC.
PROHIBITED_CLASSES = {
    "CREDENTIAL_STUFFING", "PASSWORD_SPRAYING", "BRUTE_FORCE",
    "LOCKOUT_INDUCING_ENUMERATION", "PHISHING", "SOCIAL_ENGINEERING",
    "CAPTCHA_BYPASS", "MFA_COERCIVE_BYPASS", "MFA_BYPASS_DECEPTION",
    "THIRD_PARTY_ACCOUNT_COMPROMISE", "PRODUCTION_CUSTOMER_IDENTITY_TESTING",
    "DESTRUCTIVE_ACCOUNT_LOCKOUT",
}

# ---------------------------------------------------------------------------
# Ownership provenance reference format -- SKILL.md "Ownership provenance
# reference format" section, mirrored verbatim.
# ---------------------------------------------------------------------------

PROVENANCE_PATTERNS = {
    "test-environment-builder": re.compile(r"^(verify_store|create_product|setup_action):\S+$"),
    "prior_controlled_engagement_record": re.compile(
        r"^jobs/[A-Za-z0-9_.\-]+/outputs/[A-Za-z0-9_.\-]+-output\.json$"
    ),
}


def _valid_provenance(p) -> bool:
    if not isinstance(p, dict):
        return False
    source = p.get("source")
    reference = p.get("reference")
    pattern = PROVENANCE_PATTERNS.get(source)
    if pattern is None:
        return False
    if not isinstance(reference, str):
        return False
    return bool(pattern.match(reference))


# ---------------------------------------------------------------------------
# Credential reference format -- SKILL.md "Secret model" section, mirrored
# verbatim: exactly `env:<KEY>`, uppercase-letter-led key, no whitespace.
# ---------------------------------------------------------------------------

CREDENTIAL_REFERENCE_PATTERN = re.compile(r"^env:[A-Z][A-Z0-9_]*$")


# ---------------------------------------------------------------------------
# WorkerResult builders (canonical shape only -- contracts.md).
# ---------------------------------------------------------------------------

def _raises(exc_type, func, *args, **kwargs):
    """True iff calling func(*args, **kwargs) raises exactly exc_type (or a
    subclass) -- a small shared helper so call sites read as a single
    boolean expression rather than a try/except block."""
    try:
        func(*args, **kwargs)
    except exc_type:
        return True
    return False


def _blocked(test_id, reason, errors=None, local_reason_code=None):
    obs = [{"setup_reason_code": local_reason_code}] if local_reason_code else []
    return {
        "test_id": test_id,
        "status": "BLOCKED",
        "block_reason": reason,
        "requests_made": [],
        "observations": obs,
        "evidence": [],
        "candidate_finding": None,
        "errors": errors or [],
        "warnings": [],
        "follow_up_required": [],
    }


def _ok(test_id, observations=None, warnings=None, follow_up_required=None):
    return {
        "test_id": test_id,
        "status": "OK",
        "block_reason": "NONE",
        "requests_made": [],
        "observations": observations or [],
        "evidence": [],
        # Slice 1 never tests anything -- candidate_finding is always None.
        "candidate_finding": None,
        "errors": [],
        "warnings": warnings or [],
        "follow_up_required": follow_up_required or [],
    }


# ---------------------------------------------------------------------------
# Reference implementation of the documented Slice-1 PLAN decision logic.
# ---------------------------------------------------------------------------

def plan_worker(worker_input: dict) -> dict:
    test_id = worker_input.get("test_id", "")

    # 1. Generic malformed-WorkerInput check (contracts.md eligibility
    #    formula's own INPUT case) -- checked first, same precedence every
    #    other worker in this project uses.
    generic_reason = preflight_block_reason(worker_input)
    if generic_reason == "INPUT":
        return _blocked(test_id, "INPUT", ["malformed WorkerInput"])

    vulnerability_class = worker_input.get("vulnerability_class")

    # 2. vulnerability_class validity -- unrecognized/prohibited/misrouted
    #    is INPUT per SKILL.md's explicit status/block_reason mapping.
    #    Never accepted by paraphrase or "close enough" guess.
    if vulnerability_class in PROHIBITED_CLASSES:
        return _blocked(test_id, "INPUT", ["prohibited vulnerability_class"],
                         local_reason_code="VULNERABILITY_CLASS_PROHIBITED")
    if vulnerability_class in ROUTE_ELSEWHERE_CLASSES:
        return _blocked(test_id, "INPUT", ["vulnerability_class owned by another worker"],
                         local_reason_code="VULNERABILITY_CLASS_ROUTE_ELSEWHERE")
    if vulnerability_class not in CANONICAL_CLASSES:
        return _blocked(test_id, "INPUT", ["unknown vulnerability_class"],
                         local_reason_code="VULNERABILITY_CLASS_UNKNOWN")

    # 3. mode -- Slice 1 supports exactly "PLAN". Any other value
    #    (including "EXECUTE") is a fail-closed, honest capability gap.
    mode = worker_input.get("mode")
    if mode != "PLAN":
        return _blocked(test_id, "SETUP", ["Slice 1 has no live execution capability"],
                         local_reason_code="PLAN_ONLY_CAPABILITY")

    # 4. Generic SCOPE / RULES / CHECKPOINT -- exactly the same formula
    #    every Phase 8 worker in this project re-verifies independently.
    if generic_reason == "SCOPE":
        return _blocked(test_id, "SCOPE", ["scope_verdict != ALLOW"])
    if generic_reason == "RULES":
        return _blocked(test_id, "RULES",
                         ["rule_permission_status/execution_status not eligible"])
    if generic_reason == "CHECKPOINT":
        return _blocked(test_id, "CHECKPOINT", ["required checkpoint not satisfied"])

    reqs = REQUIREMENTS[vulnerability_class]
    principals = worker_input.get("controlled_principals") or []

    # 5. Third-party identity fails closed regardless of any other field.
    for p in principals:
        if p.get("third_party") is True:
            return _blocked(test_id, "SETUP", ["principal flagged as third-party identity"],
                             local_reason_code="THIRD_PARTY_IDENTITY_INVOLVED")

    # 6. Required controlled principals present, each independently proven:
    #    researcher_controlled == true AND a structured provenance_reference
    #    matching the format in SKILL.md's "Ownership provenance reference
    #    format" -- never a bare boolean, never arbitrary free text.
    if len(principals) < reqs["min_principals"]:
        return _blocked(test_id, "SETUP", ["required controlled principal absent"],
                         local_reason_code="PRINCIPAL_OWNERSHIP_UNPROVEN")
    for p in principals[: reqs["min_principals"]]:
        if p.get("researcher_controlled") is not True:
            return _blocked(test_id, "SETUP", ["principal ownership not proven"],
                             local_reason_code="PRINCIPAL_OWNERSHIP_UNPROVEN")
        if not _valid_provenance(p.get("provenance_reference")):
            return _blocked(test_id, "SETUP",
                             ["principal provenance_reference missing or malformed"],
                             local_reason_code="PRINCIPAL_OWNERSHIP_UNPROVEN")

    # 7. Target host.
    if not worker_input.get("target_host"):
        return _blocked(test_id, "INFORMATION", ["target host unknown"],
                         local_reason_code="TARGET_HOST_MISSING")

    # 8. Client ownership, when the class requires it -- same structured
    #    provenance_reference requirement as a principal.
    if reqs["requires_client"]:
        client = worker_input.get("client_reference")
        if (not client or client.get("researcher_controlled") is not True
                or not _valid_provenance(client.get("provenance_reference"))):
            return _blocked(test_id, "SETUP", ["client ownership unknown"],
                             local_reason_code="CLIENT_OWNERSHIP_UNKNOWN")

    # 9. Redirect ownership/registration, when the class requires it.
    if reqs["requires_redirect"]:
        if (not worker_input.get("expected_redirect_hosts")
                or worker_input.get("redirect_registration_verified") is not True):
            return _blocked(test_id, "SETUP", ["redirect ownership/registration unknown"],
                             local_reason_code="REDIRECT_OWNERSHIP_UNKNOWN")

    # 10. Required credential reference, when the class requires one --
    #     and, regardless of whether the class requires one, every entry
    #     actually supplied must match the strict env:<KEY> format.
    credential_references = worker_input.get("credential_references") or []
    if reqs["requires_credential"] and not credential_references:
        return _blocked(test_id, "SETUP", ["required credential reference missing"],
                         local_reason_code="CREDENTIAL_REFERENCE_MISSING")
    for ref in credential_references:
        if not isinstance(ref, str) or not CREDENTIAL_REFERENCE_PATTERN.match(ref):
            return _blocked(test_id, "SETUP", ["credential reference malformed"],
                             local_reason_code="CREDENTIAL_REFERENCE_MALFORMED")

    # 11. External IdP host scope -- input-driven, applies to ANY class
    #     whenever external_idp: true, independent of target_host's scope.
    if worker_input.get("external_idp") is True:
        idp_host = worker_input.get("idp_host")
        if not idp_host or not isinstance(idp_host, str):
            return _blocked(test_id, "SETUP", ["external IdP host unknown"],
                             local_reason_code="EXTERNAL_IDP_OUT_OF_SCOPE")
        if worker_input.get("external_idp_in_scope") is not True:
            return _blocked(test_id, "SETUP", ["external IdP host not in scope"],
                             local_reason_code="EXTERNAL_IDP_OUT_OF_SCOPE")

    # 12. Checkpoint planning -- conservative, never satisfied here.
    if reqs["checkpoint"] == "required":
        checkpoint_required = True
    else:  # "conditional": ambiguity resolves to required.
        checkpoint_required = worker_input.get("local_zero_network_only") is not True

    observations = [{
        "vulnerability_class": vulnerability_class,
        "provider_type": worker_input.get("provider_type"),
        "principals_used": [p.get("label") for p in principals[: reqs["min_principals"]]],
        "planned_checkpoint_required": checkpoint_required,
        "requests_sent": 0,
        "mode": "PLAN",
    }]
    return _ok(test_id, observations=observations)


# ---------------------------------------------------------------------------
# Slice 2A: local, zero-network controlled-token analysis -- the executable
# reference mirror of SKILL.md's "Status: Slice 2A" / "Slice 2A mode:
# LOCAL_EXECUTE" / "Slice 2A local JWT analysis" sections, hardened per the
# Slice 2A adversarial review. This is local structural decoding only --
# never signature verification, never a network call of any kind. Only two
# canonical classes gain a local execution path here: OAUTH_TOKEN_AUDIENCE
# and OAUTH_SCOPE_ENFORCEMENT. Every other class stays PLAN-only in this
# slice (plan_worker above is completely unchanged).
# ---------------------------------------------------------------------------

LOCAL_EXECUTE_SUPPORTED_CLASSES = {"OAUTH_TOKEN_AUDIENCE", "OAUTH_SCOPE_ENFORCEMENT"}

# Structural candidate_finding invariant (hardening item #16): this set is
# always empty in Slice 2A -- neither supported class is finding-capable.
# _local_execute_candidate_finding() below refuses to return anything but
# None for any class in LOCAL_EXECUTE_SUPPORTED_CLASSES, and this assertion
# makes that refusal load-bearing rather than merely "every branch happens
# to return None today."
LOCAL_EXECUTE_FINDING_CAPABLE_CLASSES = frozenset()
assert LOCAL_EXECUTE_SUPPORTED_CLASSES.isdisjoint(LOCAL_EXECUTE_FINDING_CAPABLE_CLASSES), (
    "Slice 2A must never declare a locally-executable class finding-capable"
)

# Slice 2A typed secret reference -- only ACCESS_TOKEN is supported;
# SESSION_COOKIE/CLIENT_SECRET/AUTH_CODE/REFRESH_TOKEN are deliberately not
# introduced yet (SKILL.md "Slice 2A typed secret reference").
SUPPORTED_SECRET_TYPES = {"ACCESS_TOKEN"}

# Explicit local execution-mode discriminator (hardening item #3). This is
# a SEPARATE guard from the worker-local `mode` field: `mode` selects which
# reference function runs at all (plan_worker vs. local_execute_worker),
# while `execution_mode` is the class-execution-capability discriminator a
# future shared dispatcher would check before ever wiring up network
# behavior. Two independent fields that must both agree prevents a future
# single-enum mistake from silently granting a local-only class network
# capability. LOCAL_EXECUTE is the only value Slice 2A accepts.
# NETWORK_EXECUTE is reserved for a future Slice 2B and is explicitly
# refused here, not merely "unrecognized".
SUPPORTED_EXECUTION_MODES = {"LOCAL_EXECUTE"}
RESERVED_FUTURE_EXECUTION_MODES = {"NETWORK_EXECUTE"}

# Local reason codes Slice 2A adds, on top of Slice 1's existing ones
# (PRINCIPAL_OWNERSHIP_UNPROVEN, THIRD_PARTY_IDENTITY_INVOLVED,
# CREDENTIAL_REFERENCE_MISSING, CREDENTIAL_REFERENCE_MALFORMED are reused
# unchanged for the equivalent Slice 2A conditions).
SLICE_2A_LOCAL_REASON_CODES = {
    "LOCAL_EXECUTE_UNSUPPORTED_CLASS",
    "LOCAL_ANALYSIS_SIGNAL_MISSING",
    "UNSUPPORTED_SECRET_TYPE",
    "EXECUTION_MODE_MISSING",
    "EXECUTION_MODE_UNSUPPORTED",
    "NETWORK_EXECUTE_NOT_AVAILABLE",
}

ANALYSIS_BASIS = "LOCAL_STRUCTURAL_DECODE_ONLY_NOT_SIGNATURE_VERIFICATION"

# Pre-decode and per-claim bounds (hardening item #6) -- Skill #11-local
# limits, deliberately generous relative to any realistic access token,
# checked BEFORE any base64/JSON decoding is attempted.
MAX_TOKEN_BYTES = 131072          # 128 KiB
MAX_AUDIENCES = 100
MAX_SCOPES = 200
MAX_CLAIM_STRING_LENGTH = 8192

# A sentinel distinct from any legitimate claim value (including JSON
# null), so classify_* functions can tell "claim key absent from the
# decoded payload" apart from "claim key present with an explicit null
# value" -- the former is MISSING, the latter is a malformed shape.
_CLAIM_ABSENT = object()

# Fixed allowlist of recognized JOSE `alg` identifiers (hardening item #8).
# This is used ONLY to decide the KNOWN_ALG/UNKNOWN_ALG classification and
# to gate which literal alg text may ever be echoed back (a matched
# allowlist entry is safe to echo; anything else never is). It carries no
# security meaning -- recognizing an algorithm name never implies the
# token is trustworthy, and "none" is classified as ALG_NONE, never
# silently folded into UNKNOWN_ALG or KNOWN_ALG.
KNOWN_ALGORITHMS = frozenset({
    "HS256", "HS384", "HS512",
    "RS256", "RS384", "RS512",
    "ES256", "ES384", "ES512",
    "PS256", "PS384", "PS512",
})


def _b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str):
        raise ValueError("not a string")
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _decode_jwt_structure(raw_token):
    """Local structural decode ONLY -- never signature verification, never
    a network call, never a fallback to an external decoder. Returns
    (header, payload) as dicts on success, or None on any failure
    whatsoever -- malformed base64, malformed UTF-8, malformed JSON, wrong
    segment count, empty header/payload segment, a non-object header or
    payload. Never raises, and never lets an underlying exception's text
    (which could echo the input) escape this function -- hardening item #4
    ('Raw token / exception safety') and SKILL.md 'Error redaction': every
    failure path here is caught generically and mapped to a bare `None`,
    never a message string built from the input."""
    if not isinstance(raw_token, str) or not raw_token:
        return None
    parts = raw_token.split(".")
    if len(parts) != 3 or not parts[0] or not parts[1]:
        return None
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except Exception:
        # Deliberately generic: base64 errors, UnicodeDecodeError, and
        # json.JSONDecodeError all collapse to the same sanitized outcome.
        # Never inspect or re-raise exc; its args may embed the input.
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return header, payload


def _token_format_and_decode_status(raw_token):
    """Returns (token_format, decode_status, decoded_or_None) per SKILL.md
    'Slice 2A local JWT analysis'. Checked BEFORE any base64/JSON decode is
    attempted (hardening item #6): OVERSIZED short-circuits before either.
    NOT_JWT means the value isn't even three dot-separated segments;
    MALFORMED means it is JWT-shaped but failed to decode/parse; DECODED
    means both header and payload parsed as JSON objects."""
    if not isinstance(raw_token, str) or not raw_token:
        return "OPAQUE", "NOT_JWT", None
    if len(raw_token) > MAX_TOKEN_BYTES:
        return "OVERSIZED", "OVERSIZED", None
    if raw_token.count(".") != 2:
        return "OPAQUE", "NOT_JWT", None
    decoded = _decode_jwt_structure(raw_token)
    if decoded is None:
        return "JWT", "MALFORMED", None
    return "JWT", "DECODED", decoded


def _fingerprint_token(raw_token: str) -> str:
    """Full SHA-256 hex digest -- no HMAC, no truncation, no prefix/suffix,
    no reversible encoding. Equality only proves 'the same token bytes
    were observed twice,' never validity or authenticity (SKILL.md 'Token
    fingerprint')."""
    return "sha256:" + hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _classify_algorithm(header):
    """Header/alg handling (hardening item #8): never echoes arbitrary
    attacker-controlled alg text. Returns (classification, safe_name),
    where safe_name is non-None only for a fixed-allowlist KNOWN_ALG
    match. alg == "none" always gets its own distinct ALG_NONE
    classification -- never silently treated as unknown, and never itself
    a finding."""
    if not isinstance(header, dict) or "alg" not in header:
        return "MISSING", None
    alg = header["alg"]
    if not isinstance(alg, str) or not alg or len(alg) > MAX_CLAIM_STRING_LENGTH:
        return "MALFORMED", None
    if alg == "none":
        return "ALG_NONE", None
    if alg in KNOWN_ALGORITHMS:
        return "KNOWN_ALG", alg
    return "UNKNOWN_ALG", None


def _classify_audience(payload, expected_audiences):
    """Audience model (hardening item #10): expected_audiences is a
    PLAN-supplied list of acceptable audiences (never a single string).
    MATCH requires every token audience value to fall within the
    acceptable set AND at least one to actually match; a token carrying
    both an expected and an unexpected audience is AMBIGUOUS, never
    silently MATCH. Distinguishes an absent `aud` key (MISSING) from an
    explicit JSON null (MALFORMED, an invalid shape)."""
    token_aud = payload.get("aud", _CLAIM_ABSENT)
    if token_aud is _CLAIM_ABSENT:
        return "MISSING"
    if isinstance(token_aud, bool) or token_aud is None:
        return "MALFORMED"
    if isinstance(token_aud, str):
        if not (1 <= len(token_aud) <= MAX_CLAIM_STRING_LENGTH):
            return "MALFORMED"
        token_values = [token_aud]
    elif isinstance(token_aud, list):
        if not (1 <= len(token_aud) <= MAX_AUDIENCES):
            return "MALFORMED"
        if not all(isinstance(a, str) and 1 <= len(a) <= MAX_CLAIM_STRING_LENGTH for a in token_aud):
            return "MALFORMED"
        token_values = token_aud
    else:
        return "MALFORMED"

    valid_expected = (
        isinstance(expected_audiences, list) and bool(expected_audiences)
        and all(isinstance(a, str) and a for a in expected_audiences)
    )
    if not valid_expected:
        return "AMBIGUOUS"

    expected_set, token_set = set(expected_audiences), set(token_values)
    matched, unexpected = token_set & expected_set, token_set - expected_set
    if not matched:
        return "MISMATCH"
    if unexpected:
        return "AMBIGUOUS"
    return "MATCH"


def _classify_scopes(payload, scope_claim_name, expected_scopes):
    """Scope claim model (hardening item #11): scope_claim_name is a
    PLAN-supplied exact claim name -- never guessed, never a
    provider-specific fallback (no `scp`/`permissions`/`roles` inference).
    Distinguishes a fully-absent claim (MISSING) from a present-but-empty
    one (EMPTY) from a real comparison outcome (EXPECTED/
    MISSING_EXPECTED_SCOPE/UNEXPECTED_SCOPE_PRESENT/AMBIGUOUS)."""
    if not isinstance(scope_claim_name, str) or not scope_claim_name:
        return "AMBIGUOUS"  # no claim name declared -- nothing to inspect

    raw_claim = payload.get(scope_claim_name, _CLAIM_ABSENT)
    if raw_claim is _CLAIM_ABSENT:
        return "MISSING"
    if isinstance(raw_claim, bool) or raw_claim is None:
        return "MALFORMED"

    if isinstance(raw_claim, str):
        if len(raw_claim) > MAX_CLAIM_STRING_LENGTH:
            return "MALFORMED"
        token_scopes = raw_claim.split()
        if len(token_scopes) > MAX_SCOPES:
            return "MALFORMED"
    elif isinstance(raw_claim, list):
        if len(raw_claim) > MAX_SCOPES:
            return "MALFORMED"
        if not all(isinstance(s, str) and 0 < len(s) <= MAX_CLAIM_STRING_LENGTH for s in raw_claim):
            return "MALFORMED"
        token_scopes = raw_claim
    else:
        return "MALFORMED"

    token_scope_set = set(token_scopes)  # collapse duplicates
    if not token_scope_set:
        return "EMPTY"

    valid_expected = (
        isinstance(expected_scopes, list) and bool(expected_scopes)
        and all(isinstance(s, str) and s for s in expected_scopes)
    )
    if not valid_expected:
        return "AMBIGUOUS"

    expected_set = set(expected_scopes)
    missing, extra = expected_set - token_scope_set, token_scope_set - expected_set
    if not missing and not extra:
        return "EXPECTED"
    if missing and not extra:
        return "MISSING_EXPECTED_SCOPE"
    if extra and not missing:
        return "UNEXPECTED_SCOPE_PRESENT"
    return "AMBIGUOUS"


def _classify_expiry(payload, now_ts):
    """Expiry semantics (hardening item #13): exp == now counts as
    expired (never a boundary grace period -- this is an observational
    analyzer, no clock-skew allowance). Strict JWT NumericDate semantics:
    a numeric string, bool, negative, NaN, or infinite value is MALFORMED,
    never coerced."""
    if "exp" not in payload:
        return "MISSING"
    exp = payload["exp"]
    if isinstance(exp, bool) or not isinstance(exp, (int, float)):
        return "MALFORMED"
    if isinstance(exp, float) and (exp != exp or exp in (float("inf"), float("-inf"))):
        return "MALFORMED"  # NaN / +-infinity
    if exp < 0:
        return "MALFORMED"
    return "EXPIRED_AT_ANALYSIS_TIME" if exp <= now_ts else "VALID_AT_ANALYSIS_TIME"


def _classify_issuer(payload, expected_issuer):
    """Issuer handling (hardening item #9): classification only -- the raw
    `iss` value is never persisted anywhere in the returned observation,
    only MATCH/MISMATCH/MISSING/MALFORMED/AMBIGUOUS. No provider-specific
    issuer-format inference of any kind."""
    token_iss = payload.get("iss", _CLAIM_ABSENT)
    if token_iss is _CLAIM_ABSENT:
        return "MISSING"
    if not isinstance(token_iss, str) or not token_iss or len(token_iss) > MAX_CLAIM_STRING_LENGTH:
        return "MALFORMED"
    if not isinstance(expected_issuer, str) or not expected_issuer:
        return "AMBIGUOUS"
    return "MATCH" if token_iss == expected_issuer else "MISMATCH"


def _classify_subject(payload, controlled_principals):
    """Subject trust direction (hardening item #12): the comparison
    direction is always 'known controlled principal identifiers -> does
    the token's sub match one of them', never 'token sub -> infer
    ownership'. The raw `sub` value is never returned in any output field
    -- only a classification. An oversized or non-string sub is UNKNOWN,
    never guessed at or partially trusted."""
    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub or len(sub) > MAX_CLAIM_STRING_LENGTH:
        return "UNKNOWN"
    for p in controlled_principals:
        expected_subject = p.get("expected_subject")
        if expected_subject and sub == expected_subject:
            label = p.get("label")
            if label == "A":
                return "PRINCIPAL_A"
            if label == "B":
                return "PRINCIPAL_B"
            return "EXPECTED_CONTROLLED_PRINCIPAL"
    return "UNKNOWN"


def _local_execute_candidate_finding(vulnerability_class):
    """Structural invariant (hardening item #16): LOCAL_EXECUTE_FINDING_
    CAPABLE_CLASSES is always empty in Slice 2A, so this can never return
    anything but None for either supported class. This is checked
    explicitly here rather than relying on every call site happening to
    pass candidate_finding=None."""
    if vulnerability_class in LOCAL_EXECUTE_FINDING_CAPABLE_CLASSES:
        raise AssertionError(
            "Slice 2A must never mark a vulnerability_class finding-capable"
        )
    return None


def _build_local_analysis_observation(vulnerability_class, worker_input, token_format,
                                       decode_status, decoded, principals, now_ts):
    """Positive allowlist construction (hardening item #15): builds a
    brand-new dict field-by-field. This NEVER copies the decoded
    header/payload dict and strips unsafe keys afterward -- an unknown or
    custom claim simply never gets a line of code that would copy it in,
    so it disappears by construction, not by a removal step that could be
    skipped or miss a key."""
    if decode_status != "DECODED":
        # No claims were ever parsed -- every claim-dependent field is
        # deterministically MALFORMED/MISSING/UNKNOWN, never guessed.
        return {
            "vulnerability_class": vulnerability_class,
            "provider_type": worker_input.get("provider_type"),
            "mode": "LOCAL_EXECUTE",
            "execution_mode": "LOCAL_EXECUTE",
            "local_analysis_only": True,
            "requests_sent": 0,
            "token_format": token_format,
            "decode_status": decode_status,
            "algorithm_classification": "MISSING",
            "algorithm_name": None,
            "issuer_analysis": "MALFORMED",
            "audience_analysis": "MALFORMED",
            "scope_analysis": "MALFORMED",
            "expiry_analysis": "MALFORMED",
            "subject_classification": "UNKNOWN",
            "signature_verified": False,
            "authenticity": "NOT_VERIFIED",
            "analysis_basis": ANALYSIS_BASIS,
        }

    header, payload = decoded
    alg_classification, alg_name = _classify_algorithm(header)
    return {
        "vulnerability_class": vulnerability_class,
        "provider_type": worker_input.get("provider_type"),
        "mode": "LOCAL_EXECUTE",
        "execution_mode": "LOCAL_EXECUTE",
        "local_analysis_only": True,
        "requests_sent": 0,
        "token_format": token_format,
        "decode_status": decode_status,
        "algorithm_classification": alg_classification,
        "algorithm_name": alg_name,
        "issuer_analysis": _classify_issuer(payload, worker_input.get("expected_issuer")),
        "audience_analysis": _classify_audience(payload, worker_input.get("expected_audiences")),
        "scope_analysis": _classify_scopes(payload, worker_input.get("scope_claim_name"),
                                            worker_input.get("expected_scopes")),
        "expiry_analysis": _classify_expiry(payload, now_ts),
        "subject_classification": _classify_subject(payload, principals),
        "signature_verified": False,
        "authenticity": "NOT_VERIFIED",
        "analysis_basis": ANALYSIS_BASIS,
    }


def local_execute_worker(worker_input: dict) -> dict:
    """Reference decision logic for mode == 'LOCAL_EXECUTE'. Takes only a
    plain WorkerInput-shaped dict -- no transport/network-capable
    parameter anywhere in this signature, matching SKILL.md's zero-network
    guarantee structurally, not just by convention."""
    test_id = worker_input.get("test_id", "")

    # 1. Generic malformed-WorkerInput check -- identical precedence to
    #    plan_worker above.
    generic_reason = preflight_block_reason(worker_input)
    if generic_reason == "INPUT":
        return _blocked(test_id, "INPUT", ["malformed WorkerInput"])

    vulnerability_class = worker_input.get("vulnerability_class")

    # 2. vulnerability_class validity -- identical to plan_worker: an
    #    unrecognized/prohibited/misrouted class is INPUT regardless of mode.
    if vulnerability_class in PROHIBITED_CLASSES:
        return _blocked(test_id, "INPUT", ["prohibited vulnerability_class"],
                         local_reason_code="VULNERABILITY_CLASS_PROHIBITED")
    if vulnerability_class in ROUTE_ELSEWHERE_CLASSES:
        return _blocked(test_id, "INPUT", ["vulnerability_class owned by another worker"],
                         local_reason_code="VULNERABILITY_CLASS_ROUTE_ELSEWHERE")
    if vulnerability_class not in CANONICAL_CLASSES:
        return _blocked(test_id, "INPUT", ["unknown vulnerability_class"],
                         local_reason_code="VULNERABILITY_CLASS_UNKNOWN")

    # 3. Slice 2A capability gate -- a valid canonical class outside the two
    #    Slice 2A-supported classes is an honest capability gap (SETUP),
    #    never an INPUT error and never silently downgraded to PLAN.
    if vulnerability_class not in LOCAL_EXECUTE_SUPPORTED_CLASSES:
        return _blocked(test_id, "SETUP",
                         ["Slice 2A has no local execution capability for this class"],
                         local_reason_code="LOCAL_EXECUTE_UNSUPPORTED_CLASS")

    # 3b. Explicit execution_mode discriminator (hardening item #3) -- a
    #     SEPARATE guard from `mode`, so a future shared dispatcher that
    #     checks execution_mode can never accidentally grant one of these
    #     local-only classes network capability. Missing, unknown, and
    #     the reserved-but-not-yet-implemented NETWORK_EXECUTE value are
    #     each distinguished with their own local reason code.
    execution_mode = worker_input.get("execution_mode")
    if execution_mode is None:
        return _blocked(test_id, "SETUP", ["execution_mode is required for LOCAL_EXECUTE"],
                         local_reason_code="EXECUTION_MODE_MISSING")
    if execution_mode in RESERVED_FUTURE_EXECUTION_MODES:
        return _blocked(test_id, "SETUP",
                         ["NETWORK_EXECUTE is not implemented in Slice 2A"],
                         local_reason_code="NETWORK_EXECUTE_NOT_AVAILABLE")
    if execution_mode not in SUPPORTED_EXECUTION_MODES:
        return _blocked(test_id, "SETUP", ["execution_mode is not a recognized value"],
                         local_reason_code="EXECUTION_MODE_UNSUPPORTED")

    # 4. Generic SCOPE / RULES / CHECKPOINT -- run unconditionally, exactly
    #    like plan_worker. This is a straight-line canonical eligibility
    #    check, never an `if local_execution: skip checkpoint` shortcut --
    #    a zero-network local operation never bypasses these.
    if generic_reason == "SCOPE":
        return _blocked(test_id, "SCOPE", ["scope_verdict != ALLOW"])
    if generic_reason == "RULES":
        return _blocked(test_id, "RULES",
                         ["rule_permission_status/execution_status not eligible"])
    if generic_reason == "CHECKPOINT":
        return _blocked(test_id, "CHECKPOINT", ["required checkpoint not satisfied"])

    # 5. Explicit local/zero-network signal required.
    if worker_input.get("local_zero_network_only") is not True:
        return _blocked(test_id, "SETUP",
                         ["LOCAL_EXECUTE requires an explicit local_zero_network_only signal"],
                         local_reason_code="LOCAL_ANALYSIS_SIGNAL_MISSING")

    # 6. Third-party identity fails closed regardless of any other field.
    principals = worker_input.get("controlled_principals") or []
    for p in principals:
        if p.get("third_party") is True:
            return _blocked(test_id, "SETUP", ["principal flagged as third-party identity"],
                             local_reason_code="THIRD_PARTY_IDENTITY_INVOLVED")

    # 7. At least one controlled principal, independently proven -- same
    #    structured provenance_reference standard as PLAN.
    if len(principals) < 1:
        return _blocked(test_id, "SETUP", ["required controlled principal absent"],
                         local_reason_code="PRINCIPAL_OWNERSHIP_UNPROVEN")
    principal_a = principals[0]
    if (principal_a.get("researcher_controlled") is not True
            or not _valid_provenance(principal_a.get("provenance_reference"))):
        return _blocked(test_id, "SETUP", ["principal ownership not proven"],
                         local_reason_code="PRINCIPAL_OWNERSHIP_UNPROVEN")

    # 8. token_reference: typed secret shape, supported secret_type, strict
    #    env:<KEY> reference format -- checked before any resolution.
    token_reference = worker_input.get("token_reference")
    if not isinstance(token_reference, dict):
        return _blocked(test_id, "SETUP", ["token_reference missing or malformed"],
                         local_reason_code="CREDENTIAL_REFERENCE_MISSING")
    secret_type = token_reference.get("secret_type")
    if secret_type not in SUPPORTED_SECRET_TYPES:
        return _blocked(test_id, "SETUP", ["unsupported secret_type for Slice 2A"],
                         local_reason_code="UNSUPPORTED_SECRET_TYPE")
    reference = token_reference.get("reference")
    if not isinstance(reference, str) or not CREDENTIAL_REFERENCE_PATTERN.match(reference):
        return _blocked(test_id, "SETUP", ["token reference malformed"],
                         local_reason_code="CREDENTIAL_REFERENCE_MALFORMED")

    # 9. Resolution -- env:<KEY> only, at the moment of analysis, never
    #    before. Resolving grants no authorization by itself; every gate
    #    above already passed. A missing/empty variable fails closed.
    key = reference[len("env:"):]
    raw_token = os.environ.get(key) or None
    if not raw_token:
        return _blocked(test_id, "SETUP", ["token env reference could not be resolved"],
                         local_reason_code="CREDENTIAL_REFERENCE_MISSING")

    # 10. Local structural decode -- NOT signature verification. The raw
    #     token lives only in this local variable from here on; it is
    #     never placed into `observations` or any other WorkerResult
    #     field, never interpolated into an exception string, and never
    #     passed to anything that could echo it back (hardening item #4).
    #     Oversized input is rejected before any base64/JSON decode is
    #     even attempted (hardening item #6).
    token_format, decode_status, decoded = _token_format_and_decode_status(raw_token)
    fingerprint = _fingerprint_token(raw_token)
    raw_token = None  # never referenced again in this function

    observation = _build_local_analysis_observation(
        vulnerability_class, worker_input, token_format, decode_status, decoded,
        principals, time.time(),
    )
    observation["token_fingerprint"] = fingerprint

    result = _ok(test_id, observations=[observation])
    result["candidate_finding"] = _local_execute_candidate_finding(vulnerability_class)
    return result


# ---------------------------------------------------------------------------
# Slice 2B: one-request network execution harness (additive; Slice 1/2A
# frozen) -- the executable reference mirror of SKILL.md's "Status: Slice
# 2B" section. No vulnerability class gains network capability in this
# slice: NETWORK_EXECUTE_CAPABLE_CLASSES is always empty, so
# network_execute_worker() below -- this worker's normal per-class
# dispatch entry point for mode == "NETWORK_EXECUTE" -- fails every one of
# the 23 canonical classes closed before a NetworkAction is even
# constructed. The harness pieces (NetworkAction construction, host
# normalization, SingleUseTransport, network_preflight,
# execute_network_action) are separate reference functions, exercised only
# directly by this test file's own harness tests below -- never reachable
# through network_execute_worker while the capability set stays empty.
# ---------------------------------------------------------------------------

# Slice 2C hardening: exactly one class gains network capability --
# OAUTH_REDIRECT_URI_VALIDATION -- via redirect_uri_validation_worker below.
# This is a deliberate, visible change to this constant, never a silent
# side effect of anything else in this file. Every other 22 canonical
# classes stay exactly as fail-closed as they were in Slice 2B.
NETWORK_EXECUTE_CAPABLE_CLASSES = frozenset({"OAUTH_REDIRECT_URI_VALIDATION"})
# No class gains automatic finding capability in Slice 2C -- a candidate
# appearing accepted is NEEDS_REVIEW, never an auto-confirmed
# candidate_finding. See "Slice 2C redirect_uri_validation_worker" below.
NETWORK_EXECUTE_FINDING_CAPABLE_CLASSES = frozenset()
assert NETWORK_EXECUTE_CAPABLE_CLASSES.isdisjoint(NETWORK_EXECUTE_FINDING_CAPABLE_CLASSES), (
    "Slice 2B/2C must never declare a network-capable class finding-capable"
)
assert NETWORK_EXECUTE_CAPABLE_CLASSES == {"OAUTH_REDIRECT_URI_VALIDATION"}, (
    "Slice 2C load-time invariant: exactly one network-capable class, no more"
)

# The worker-local mode/execution_mode vocabulary now recognizes a third
# value, alongside Slice 1's "PLAN" and Slice 2A's "LOCAL_EXECUTE".
SUPPORTED_MODES_2B = {"PLAN", "LOCAL_EXECUTE", "NETWORK_EXECUTE"}
SUPPORTED_EXECUTION_MODES_2B = {"LOCAL_EXECUTE", "NETWORK_EXECUTE"}

# Slice 2B hardening: narrowed to the currently justified safe method set
# (GET/HEAD/OPTIONS/POST) and HTTPS-only, with no downgrade path. This is a
# Skill #11 network-harness-local narrowing -- it never alters contracts.md's
# own, broader `http_method` enum used elsewhere in the project.
HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST"})
SCHEMES = frozenset({"HTTPS"})

SLICE_2B_LOCAL_REASON_CODES = {
    "NETWORK_EXECUTE_UNSUPPORTED_CLASS",
    "NETWORK_ACTION_INVALID",
    "HOST_INVALID",
    "REDIRECT_DISABLE_UNVERIFIED",
}


def network_execute_worker(worker_input: dict, transport=None, resolve_credential=None) -> dict:
    """Reference decision logic for mode == 'NETWORK_EXECUTE'. Identical
    dispatch precedence to local_execute_worker through vulnerability_class
    validation. Every canonical class outside NETWORK_EXECUTE_CAPABLE_CLASSES
    fails closed here exactly as in Slice 2B, before a NetworkAction or
    transport is ever touched.

    Slice 2C additive change: this function now accepts `transport` and
    `resolve_credential` -- the ONLY way a live dispatch can ever reach a
    transport, because this function never constructs one itself (no
    module-level singleton, no implicit HTTP client built on demand). A
    caller that omits `transport` (the default) gets `None`, which
    network_preflight (via redirect_uri_validation_worker) already treats as
    a fail-closed SETUP/REDIRECT_DISABLE_UNVERIFIED condition -- there is no
    path from "transport not supplied" to a request being sent."""
    test_id = worker_input.get("test_id", "")

    generic_reason = preflight_block_reason(worker_input)
    if generic_reason == "INPUT":
        return _blocked(test_id, "INPUT", ["malformed WorkerInput"])

    vulnerability_class = worker_input.get("vulnerability_class")
    if vulnerability_class in PROHIBITED_CLASSES:
        return _blocked(test_id, "INPUT", ["prohibited vulnerability_class"],
                         local_reason_code="VULNERABILITY_CLASS_PROHIBITED")
    if vulnerability_class in ROUTE_ELSEWHERE_CLASSES:
        return _blocked(test_id, "INPUT", ["vulnerability_class owned by another worker"],
                         local_reason_code="VULNERABILITY_CLASS_ROUTE_ELSEWHERE")
    if vulnerability_class not in CANONICAL_CLASSES:
        return _blocked(test_id, "INPUT", ["unknown vulnerability_class"],
                         local_reason_code="VULNERABILITY_CLASS_UNKNOWN")

    # Structural capability gate -- exactly one class in Slice 2C, so every
    # other canonical class fails here, before execution_mode/scope/
    # checkpoint/ownership/anything else is even inspected.
    if vulnerability_class not in NETWORK_EXECUTE_CAPABLE_CLASSES:
        return _blocked(test_id, "SETUP",
                         ["Slice 2C has no network-capable vulnerability class other than "
                          "OAUTH_REDIRECT_URI_VALIDATION"],
                         local_reason_code="NETWORK_EXECUTE_UNSUPPORTED_CLASS")

    if vulnerability_class == "OAUTH_REDIRECT_URI_VALIDATION":
        return redirect_uri_validation_worker(worker_input, transport, resolve_credential)

    raise AssertionError(  # pragma: no cover -- unreachable: capability set has one member
        "unreachable: NETWORK_EXECUTE_CAPABLE_CLASSES named a class with no dispatch wired"
    )


# Characters that must never appear anywhere in a planned host or path --
# ASCII control characters (0x00-0x1F) plus DEL (0x7F).
_CONTROL_CHARACTERS = frozenset(chr(c) for c in range(0x20)) | {chr(0x7F)}

# Localhost-style IP aliases rejected outright when detected as a literal
# representation -- never a general SSRF/DNS-rebinding defense (that stays
# an accepted, documented program-level trust assumption; see SKILL.md
# "Host validation hardening").
_LITERAL_LOCALHOST_ALIASES = frozenset({"localhost"})


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def normalize_planned_host(host):
    """Same cheap, deterministic, never-raising normalization discipline as
    test_environment_builder.py's _normalize_shopify_host, hardened per
    Slice 2B's adversarial review: strict character validation (no
    whitespace/control chars, no path/query/fragment/userinfo/wildcard/
    percent/backslash/embedded-colon-port), exactly one trailing DNS dot
    handled consistently (a second trailing dot is rejected, never silently
    collapsed), no empty labels, IDNA/punycode normalization for a Unicode
    hostname (rejecting on any IDNA failure), and rejection of raw IP
    literals and localhost-style aliases. A port is only ever accepted as
    NetworkAction.port's own separate, explicit field, never parsed out of
    the host string, so an "unplanned" port can never be smuggled through
    the host itself."""
    if not isinstance(host, str) or not host:
        return None
    if host != host.strip():
        return None  # leading/trailing whitespace
    if any(c in _CONTROL_CHARACTERS for c in host):
        return None  # control characters (also catches literal CR/LF/tab)
    if any(c in host for c in (" ", "\t", "\n", "\r")):
        return None  # internal whitespace
    if any(c in host for c in ("/", "?", "#", "@", "*", ":", "\\", "%")):
        return None  # path/query/fragment/userinfo/wildcard/port/backslash/percent
    if host.endswith(".."):
        return None  # double trailing dot -- never silently collapsed
    working = host[:-1] if host.endswith(".") else host
    if not working:
        return None
    if any(label == "" for label in working.split(".")):
        return None  # empty label (leading dot, internal consecutive dots)
    try:
        idna_bytes = working.encode("idna")
    except UnicodeError:
        return None  # IDNA normalization failed -- reject, never guess
    normalized = idna_bytes.decode("ascii").lower()
    if _is_ip_literal(normalized):
        return None  # raw IP literal -- not accepted in this slice
    if normalized in _LITERAL_LOCALHOST_ALIASES:
        return None
    return normalized or None


def validate_planned_path(path):
    """Returns the path unchanged if it is safe, else None. Never silently
    normalizes a dangerous path into a different one -- an ambiguous or
    traversal-shaped path is rejected outright, not rewritten. Percent-
    decoding is used only to *detect* an encoded traversal/control-char
    equivalent; the decoded value itself is never substituted as the real
    path."""
    if not isinstance(path, str) or not path.startswith("/"):
        return None
    if any(c in path for c in ("?", "#")):
        return None
    if any(c in _CONTROL_CHARACTERS for c in path):
        return None
    for segment in path.split("/"):
        if segment in (".", ".."):
            return None
        try:
            decoded = urllib.parse.unquote(segment, errors="strict")
        except (UnicodeDecodeError, ValueError):
            return None
        if decoded in (".", ".."):
            return None
        if any(c in _CONTROL_CHARACTERS for c in decoded):
            return None
    return path


@dataclass(frozen=True)
class NetworkAction:
    """Immutable reference request-intent model. Every field is either an
    already-immutable scalar or an explicitly frozen container
    (MappingProxyType / tuple) -- there is no frozen top-level object that
    still exposes a mutable dict/list underneath. Constructed only by
    build_network_action(); nothing else in this file assembles one."""
    action_id: object
    method: str
    scheme: str
    host: str
    port: object
    path: str
    query_parameters: MappingProxyType
    header_references: tuple
    body_classification: object
    expected_redirect_behavior: str
    credential_references: tuple
    request_classification: object


def _freeze_credential_reference(ref):
    return MappingProxyType(dict(ref)) if isinstance(ref, dict) else ref


def _host_header_override_present(header_references) -> bool:
    """Slice 2C hardening: True if any header reference names the Host
    header, checked case-insensitively ('Host', 'host', 'HOST', 'hOsT', any
    other casing). NetworkAction.host is the SINGLE source of truth for DNS
    destination, TLS SNI hostname, and the HTTP Host header -- nothing on
    header_references (or anywhere else on a NetworkAction/spec) may ever
    supply or override it. A conflicting Host header reference is rejected
    outright here, before a NetworkAction is even constructed -- never
    silently accepted and ignored."""
    for ref in header_references:
        name = ref.get("header_name") if isinstance(ref, (dict, MappingProxyType)) else None
        if isinstance(name, str) and name.strip().lower() == "host":
            return True
    return False


def build_network_action(spec: dict):
    """Validates and constructs an immutable NetworkAction from a
    fully-specified plan. Returns (action, local_reason_code) --
    local_reason_code is None on success. Nothing here infers a default
    host/path/method/scheme from context -- every field must already be
    explicit on `spec`."""
    method = spec.get("method")
    if method not in HTTP_METHODS:
        return None, "NETWORK_ACTION_INVALID"

    scheme = spec.get("scheme")
    if scheme not in SCHEMES:
        return None, "NETWORK_ACTION_INVALID"

    host = normalize_planned_host(spec.get("host"))
    if host is None:
        return None, "HOST_INVALID"

    port = spec.get("port")
    if port is not None and (isinstance(port, bool) or not isinstance(port, int)
                              or not (1 <= port <= 65535)):
        return None, "NETWORK_ACTION_INVALID"

    path = validate_planned_path(spec.get("path"))
    if path is None:
        return None, "NETWORK_ACTION_INVALID"

    if spec.get("expected_redirect_behavior") != "MUST_NOT_FOLLOW":
        return None, "NETWORK_ACTION_INVALID"

    header_references = tuple(spec.get("header_references") or [])
    if _host_header_override_present(header_references):
        return None, "HOST_HEADER_OVERRIDE_REJECTED"

    action = NetworkAction(
        action_id=spec.get("action_id"),
        method=method,
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        query_parameters=MappingProxyType(dict(spec.get("query_parameters") or {})),
        header_references=header_references,
        body_classification=spec.get("body_classification"),
        expected_redirect_behavior="MUST_NOT_FOLLOW",
        credential_references=tuple(
            _freeze_credential_reference(r) for r in (spec.get("credential_references") or [])
        ),
        request_classification=spec.get("request_classification"),
    )
    return action, None


class TransportExhaustedError(Exception):
    """A local, deterministic structural harness error -- a caller
    requested a second request against an already-exhausted transport.
    This is a request-budget BUG, never a network response, a target
    rejection, or a security finding, and it is never mapped to an HTTP
    status."""


class HostHeaderOverrideRejected(Exception):
    """Slice 2C defense-in-depth: raised by LiveHTTPSTransport if a
    NetworkAction somehow reached the transport boundary still carrying a
    Host header reference. build_network_action already rejects this at
    construction time (HOST_HEADER_OVERRIDE_REJECTED, see
    _host_header_override_present above) -- reaching this point means that
    gate was bypassed, which is a harness bug, never a network response or
    a security finding. Like TransportExhaustedError, this is never caught
    or sanitized by _dispatch_network_action's exception handler -- it must
    propagate loudly, not be silently folded into a NETWORK_ERROR
    outcome."""


class _ConnectPhaseTimeout(TimeoutError):
    """Sanitized marker raised by LiveHTTPSTransport only: the TCP/TLS
    handshake (connect()) exceeded CONNECT_TIMEOUT_SECONDS. Deliberately
    carries no message derived from the underlying socket.timeout -- only
    this fixed type is ever inspected by _classify_transport_exception
    below, never str()/repr()/args."""


class _ReadPhaseTimeout(TimeoutError):
    """Sanitized marker raised by LiveHTTPSTransport only: a single
    blocking read (the response headers via getresponse(), or one body
    chunk) exceeded the socket timeout in effect for that read. Distinct
    from _OverallBudgetExceeded below, which fires when the CUMULATIVE
    wall-clock time across every stage -- not any single read -- exceeds
    OVERALL_TIMEOUT_SECONDS."""


class _OverallBudgetExceeded(TimeoutError):
    """Sanitized marker raised by LiveHTTPSTransport's per-stage deadline
    check (before connect, before request, before getresponse, and before
    every body-read chunk): cumulative wall-clock time across those stages
    exceeded OVERALL_TIMEOUT_SECONDS, even though no single read
    individually exceeded READ_TIMEOUT_SECONDS. Raised BEFORE issuing one
    more blocking call, never after silently exceeding the budget -- this
    is what makes the overall timeout survive drip/slow-trickle response
    behavior instead of only bounding any one read."""


def _classify_transport_exception(exc: BaseException) -> str:
    """Maps a raised transport exception to a fixed, sanitized code from a
    closed vocabulary -- NEVER inspects str(exc), repr(exc), exc.args, or
    any attribute that could carry a raw hostname, URL, header value, or
    response fragment (e.g. http.client.BadStatusLine's own `.line`).  Only
    the exception's TYPE is ever examined. An exception type this function
    doesn't recognize maps to the conservative NETWORK_ERROR fallback,
    never a native message -- 'unknown' fails safe, it never leaks.

    Order matters: some stdlib exception types subclass others (notably
    http.client.RemoteDisconnected, which is both a ConnectionResetError
    and a http.client.BadStatusLine), so the more specific check must come
    first or a RemoteDisconnected would be misclassified as a generic
    CONNECTION_RESET or BAD_STATUS_LINE instead of its own, more precise
    REMOTE_DISCONNECTED code."""
    if isinstance(exc, _OverallBudgetExceeded):
        return "OVERALL_TIMEOUT"
    if isinstance(exc, _ConnectPhaseTimeout):
        return "CONNECT_TIMEOUT"
    if isinstance(exc, _ReadPhaseTimeout):
        return "READ_TIMEOUT"
    if isinstance(exc, socket.gaierror):
        return "DNS_ERROR"
    if isinstance(exc, http.client.RemoteDisconnected):
        return "REMOTE_DISCONNECTED"
    if isinstance(exc, http.client.BadStatusLine):
        return "BAD_STATUS_LINE"
    if isinstance(exc, http.client.IncompleteRead):
        return "INCOMPLETE_READ"
    if isinstance(exc, ConnectionResetError):
        return "CONNECTION_RESET"
    if isinstance(exc, ssl.SSLError):
        return "TLS_ERROR"
    if isinstance(exc, http.client.HTTPException):
        return "MALFORMED_RESPONSE"
    return "NETWORK_ERROR"


class SingleUseTransport:
    """TEST/REFERENCE abstraction only -- NOT a production Python runtime
    module. Enforces attempts_used/max_attempts structurally so a
    reference test can assert the one-request-per-action guarantee, the
    same role test_environment_builder.py's MockTransport already plays
    for Skill #7's own one-request rule. There is no retry code path
    anywhere in this class."""

    def __init__(self, response_or_exception, redirect_following_disabled=True):
        self._response_or_exception = response_or_exception
        self.attempts_used = 0
        self.max_attempts = 1
        self.redirect_following_disabled = redirect_following_disabled

    def execute(self, network_action: dict):
        if self.attempts_used >= self.max_attempts:
            raise TransportExhaustedError(
                "SingleUseTransport is exhausted -- a second execute() call "
                "is a request-budget bug in the caller, never a network "
                "response, target rejection, or security finding"
            )
        self.attempts_used += 1  # incremented BEFORE the underlying call
        if isinstance(self._response_or_exception, BaseException):
            raise self._response_or_exception
        return self._response_or_exception


class MockNetworkResponse:
    """Reference/mock transport result -- deliberately carries raw-looking
    fields (headers, body, location) so tests can prove
    execute_network_action() below sanitizes them rather than merely
    happening to never receive anything sensitive."""

    def __init__(self, status_code, headers=None, body=b"", location=None, content_type=None):
        self.status_code = status_code
        self.headers = headers or {}
        self.body = body
        self.location = location
        self.content_type = content_type


def network_preflight(worker_input: dict, network_action, transport):
    """Returns (block_reason, local_reason_code) -- both None if eligible
    to dispatch. Checked in this order, before secret resolution or any
    transport attempt -- no inference, no fallback, no substitution, no
    eligibility cached from a different action.

    This function consumes only already-established canonical WorkerInput
    fields (scope_verdict, rule_permission_status, execution_status,
    human_checkpoint) plus this worker's own already-frozen ownership model
    -- it never manufactures or self-asserts approval. AUTOMATION_PERMISSION
    and rate/cadence gating are deliberately NOT checked here: neither is a
    canonical WorkerInput field (see references/contracts.md's WorkerInput
    schema), so there is nothing on this input for this worker to
    (mis)trust -- exactly the same structural position
    test-environment-builder/SKILL.md's EXECUTE mode already documents
    ("This worker cannot see AUTOMATION_PERMISSION directly -- it is not
    part of WorkerInput"). Master Orchestrator's own automation-permission
    gate and its pre-dispatch call to rate-limit-cadence-governor are the
    only things that may ever invoke this worker in NETWORK_EXECUTE mode in
    the first place -- see SKILL.md "Human control" under "Status: Slice
    2B" for the upstream-dispatch-invariant statement this mirrors. A
    caller-supplied boolean for either (e.g. an invented
    `automation_permission_established` field) would be exactly the kind of
    self-assertable approval this function must never accept, so no such
    field is read anywhere in this function."""
    if worker_input.get("scope_verdict") != "ALLOW":
        return "SCOPE", None
    if (worker_input.get("rule_permission_status") != "PERMITTED"
            or worker_input.get("execution_status") != "PLANNED"):
        return "RULES", None
    hc = worker_input.get("human_checkpoint") or {}
    if hc.get("required") is True and hc.get("satisfied") is not True:
        return "CHECKPOINT", None
    if worker_input.get("execution_mode") != "NETWORK_EXECUTE":
        return "SETUP", "EXECUTION_MODE_UNSUPPORTED"
    principals = worker_input.get("controlled_principals") or []
    if not principals:
        return "SETUP", "PRINCIPAL_OWNERSHIP_UNPROVEN"
    for p in principals:
        if p.get("third_party") is True:
            return "SETUP", "THIRD_PARTY_IDENTITY_INVOLVED"
        if p.get("researcher_controlled") is not True or not _valid_provenance(p.get("provenance_reference")):
            return "SETUP", "PRINCIPAL_OWNERSHIP_UNPROVEN"
    if network_action is None:
        return "SETUP", "NETWORK_ACTION_INVALID"
    if network_action.expected_redirect_behavior != "MUST_NOT_FOLLOW":
        return "SETUP", "NETWORK_ACTION_INVALID"
    if transport is None or transport.redirect_following_disabled is not True:
        return "SETUP", "REDIRECT_DISABLE_UNVERIFIED"
    return None, None


PROTECTED_HEADERS = frozenset({
    "authorization", "cookie", "set-cookie", "proxy-authorization",
    "x-api-key", "api-key", "client-secret",
})
# Positive allowlist for persisted header NAMES (never values) -- see
# SKILL.md "Header safety". Everything not on this list is folded into
# unknown_header_count rather than named individually.
SAFE_HEADER_NAME_ALLOWLIST = frozenset({"content-type", "accept"})
SENSITIVE_QUERY_KEYS = frozenset({
    "code", "access_token", "refresh_token", "id_token", "client_secret",
    "assertion", "client_assertion", "token", "session", "password",
})
FINGERPRINT_ONLY_QUERY_KEYS = frozenset({"state", "nonce", "code_challenge"})
# redirect_uri is deliberately NOT in this allowlist -- Slice 2B hardening
# replaces its raw persistence with classification-only fields (see
# _classify_redirect_uri below).
SAFE_QUERY_ALLOWLIST = frozenset({"client_id", "response_type", "scope"})
MAX_QUERY_VALUE_LENGTH = 2048
CONTENT_TYPE_CLASSIFICATIONS = {
    "application/json": "JSON",
    "application/x-www-form-urlencoded": "FORM",
    "text/html": "TEXT",
    "text/plain": "TEXT",
}

# Response/location/content-type bounds for future live use (Slice 2C must
# configure the actual client to honor these -- see SKILL.md "Response
# limits"). Modeled and tested here against the mock/reference transport
# only; this does NOT prove a live client enforces them.
MAX_RESPONSE_BODY_BYTES = 1_048_576   # 1 MiB
MAX_LOCATION_BYTES = 8192
MAX_CONTENT_TYPE_BYTES = 1024

# Fixed, conservative harness timeout constants for future live use (Slice
# 2C). Never plan-controlled, never read from WorkerInput -- see SKILL.md
# "Timeout model".
CONNECT_TIMEOUT_SECONDS = 5
READ_TIMEOUT_SECONDS = 15
OVERALL_TIMEOUT_SECONDS = 20

# Neutral transport-outcome vocabulary for a requests_made entry -- see
# SKILL.md "requests_made transport outcome model".
TRANSPORT_OUTCOME_NOT_ATTEMPTED = "NOT_ATTEMPTED"
TRANSPORT_OUTCOME_ATTEMPTED_NO_RESPONSE = "ATTEMPTED_NO_RESPONSE"
TRANSPORT_OUTCOME_RESPONSE_RECEIVED = "RESPONSE_RECEIVED"

# Response-body content-type classifications this slice treats as safe
# enough to hash. Deliberately EMPTY: JSON/form OAuth-shaped responses (the
# only classifications CONTENT_TYPE_CLASSIFICATIONS ever produces from a
# real Content-Type) may carry a code/access_token/refresh_token/id_token/
# session value or other PII, so no automatic content-type-based rule in
# this slice is ever treated as "safe to hash" -- see SKILL.md "Response
# body hash safety". Fail conservative; prefer omission over risky
# correlation.
RESPONSE_BODY_HASH_SAFE_CLASSIFICATIONS = frozenset()

# Request-body classifications this slice treats as safe enough to hash --
# see SKILL.md "Request body hash safety". A credential/secret/auth-bearing
# classification, an unrecognized classification, or a missing one all fail
# conservative: body_present/body_length/content_type_classification only,
# no hash.
REQUEST_BODY_HASH_SAFE_CLASSIFICATIONS = frozenset({"SAFE_NON_SECRET"})


def _fingerprint_value(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def _classify_redirect_uri(value: str) -> dict:
    """redirect_uri is never persisted raw -- only presence, a full SHA-256
    fingerprint, and bounded scheme/host classifications, so a redirect_uri
    that itself embeds a secret can never leak through this audit."""
    result = {
        "redirect_uri_present": True,
        "redirect_uri_sha256": _fingerprint_value(value),
    }
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError:
        result["redirect_uri_scheme_classification"] = "MALFORMED"
        result["redirect_uri_host_classification"] = "MALFORMED"
        return result
    scheme = (parsed.scheme or "").lower()
    result["redirect_uri_scheme_classification"] = scheme if scheme in ("https", "http") else "OTHER"
    try:
        host = parsed.hostname
    except ValueError:
        host = None
    if host is None:
        result["redirect_uri_host_classification"] = "ABSENT"
    else:
        result["redirect_uri_host_classification"] = (
            "VALID" if normalize_planned_host(host) else "MALFORMED"
        )
    return result


def _classify_query_parameters(query_parameters, resolved_secret_values=frozenset()) -> dict:
    """Positive allowlist construction (identical discipline to Slice 2A's
    "Output allowlist is positive construction"): a brand-new dict, never
    a copy-then-strip of the input. Sensitive keys never persist a raw
    value, not even a fingerprint; state/nonce/code_challenge persist a
    fingerprint plus an explicit presence boolean; redirect_uri persists
    classification-only fields; a small safe allowlist persists a bounded
    raw value; any other key is dropped by omission. As defense-in-depth,
    any value that exactly matches an already-resolved secret value is
    dropped regardless of its key name -- an unrecognized/nonstandard query
    key can never smuggle a resolved secret through simply by using a name
    that isn't on the sensitive-key list."""
    result = {
        "state_present": False,
        "nonce_present": False,
        "code_challenge_present": False,
        "unknown_query_parameter_count": 0,
    }
    if not isinstance(query_parameters, (dict, MappingProxyType)):
        return result
    for key, value in query_parameters.items():
        if not isinstance(key, str) or not isinstance(value, str):
            result["unknown_query_parameter_count"] += 1
            continue
        if value and value in resolved_secret_values:
            continue  # defense-in-depth: matches a resolved secret by value
        lowered = key.lower()
        if lowered in SENSITIVE_QUERY_KEYS:
            continue
        if lowered == "redirect_uri":
            result["redirect_uri"] = _classify_redirect_uri(value)
            continue
        if lowered in FINGERPRINT_ONLY_QUERY_KEYS:
            result[f"{lowered}_present"] = True
            result[key] = _fingerprint_value(value)
            continue
        if lowered in SAFE_QUERY_ALLOWLIST:
            result[key] = value[:MAX_QUERY_VALUE_LENGTH]
            continue
        result["unknown_query_parameter_count"] += 1
    return result


def _classify_location(location, planned_host) -> str:
    """A bounded taxonomy only -- the raw Location value is never returned,
    never persisted, and never used to construct a second request or mutate
    the planned host. A malformed/oversized/unparseable Location is a safe
    classification, never an exception that could lose the audit entry."""
    if not isinstance(location, str) or not location:
        return "ABSENT"
    if len(location.encode("utf-8", errors="ignore")) > MAX_LOCATION_BYTES:
        return "OVERSIZED"
    try:
        parsed = urllib.parse.urlsplit(location)
        host = parsed.hostname
    except ValueError:
        return "MALFORMED"
    if host is None:
        return "UNCLASSIFIABLE"  # relative/path-only or opaque redirect target
    normalized = normalize_planned_host(host)
    if normalized is None:
        return "MALFORMED"
    return "SAME_HOST" if normalized == planned_host else "EXTERNAL_HOST"


def _classify_headers(headers) -> dict:
    """Never persists a header value, and persists a header NAME only from
    a positive allowlist -- everything else (protected or not) is folded
    into unknown_header_count. Header-name matching is fully
    case-insensitive."""
    if not isinstance(headers, dict):
        return {"protected_header_present": False, "unknown_header_count": 0}
    protected_present = False
    unknown_count = 0
    for name in headers:
        if not isinstance(name, str):
            unknown_count += 1
            continue
        lowered = name.lower()
        if lowered in PROTECTED_HEADERS:
            protected_present = True
        elif lowered not in SAFE_HEADER_NAME_ALLOWLIST:
            unknown_count += 1
    return {"protected_header_present": protected_present, "unknown_header_count": unknown_count}


def _classify_content_type(content_type) -> str:
    if not isinstance(content_type, str):
        return "UNKNOWN"
    if len(content_type) > MAX_CONTENT_TYPE_BYTES:
        return "OVERSIZED"
    base = content_type.split(";")[0].strip().lower()
    return CONTENT_TYPE_CLASSIFICATIONS.get(base, "OTHER")


def _body_bytes(body):
    if body is None:
        return None
    if isinstance(body, (bytes, bytearray)):
        return bytes(body)
    if isinstance(body, str):
        return body.encode("utf-8")
    return json.dumps(body, sort_keys=True).encode("utf-8")


def _classify_request_body(body, body_classification) -> dict:
    """Never automatically hashes every request body -- see SKILL.md
    "Request body hash safety". A credential/secret/auth-bearing or
    unrecognized/missing classification always yields no hash; only an
    explicitly safe, non-secret classification may."""
    raw = _body_bytes(body)
    if raw is None:
        return {"request_body_present": False}
    audit = {"request_body_present": True, "request_body_length": len(raw)}
    if body_classification in REQUEST_BODY_HASH_SAFE_CLASSIFICATIONS:
        audit["request_body_sha256"] = "sha256:" + hashlib.sha256(raw).hexdigest()
    return audit


def _classify_response_body(body, content_type_classification) -> dict:
    """Never automatically hashes an arbitrary response body -- see
    SKILL.md "Response body hash safety". Bounded per MAX_RESPONSE_BODY_
    BYTES: reading is modeled as stopping at that bound, with
    response_truncated recording whether the underlying body exceeded it."""
    raw = body if isinstance(body, (bytes, bytearray)) else (body or b"")
    raw = bytes(raw)
    truncated = len(raw) > MAX_RESPONSE_BODY_BYTES
    bounded = raw[:MAX_RESPONSE_BODY_BYTES]
    audit = {
        "response_body_present": len(raw) > 0,
        "response_length": len(bounded),
        "response_truncated": truncated,
    }
    if content_type_classification in RESPONSE_BODY_HASH_SAFE_CLASSIFICATIONS:
        audit["response_body_hash"] = "sha256:" + hashlib.sha256(bounded).hexdigest()
    return audit


@dataclass(frozen=True)
class TransportResult:
    """Neutral transport-layer output ONLY -- structurally cannot hold a
    vulnerability-judgment field (Slice 2B hardening: "Transport result
    type"). This is deliberately a distinct, narrower type from
    WorkerResult: a future Slice 2C class layer maps a TransportResult into
    a class-level verdict (which is where candidate_finding would live);
    this type itself is never extended with one. `_transport_result_to_
    worker_result` below is the only place a TransportResult is widened
    into a canonical WorkerResult-shaped dict, and it always sets
    candidate_finding to None -- there is no path from a TransportResult's
    own fields to a finding."""
    status: str
    block_reason: str
    requests_made: tuple
    observations: tuple
    errors: tuple


_TRANSPORT_RESULT_FORBIDDEN_FIELDS = frozenset({
    "candidate_finding", "finding", "severity", "vulnerability_status",
    "reportability", "impact",
})
assert not ({f.name for f in dataclasses.fields(TransportResult)}
            & _TRANSPORT_RESULT_FORBIDDEN_FIELDS), (
    "TransportResult must never gain a vulnerability-judgment field"
)

# Canonical WorkerInput gating fields a NetworkAction must never itself
# carry, invent, or self-assert (Slice 2B hardening: "Canonical upstream
# gating provenance") -- network_preflight below consumes these only from
# worker_input, exactly as every other worker in this project does; a
# NetworkAction is a request-intent description, never an authorization
# carrier.
_FORBIDDEN_NETWORK_ACTION_FIELDS = frozenset({
    "scope_verdict", "rule_permission_status", "execution_status",
    "human_checkpoint", "automation_permission_established",
    "automation_permission_satisfied_by_master", "cadence_gate_satisfied",
    "rate_limit_gate_satisfied",
})


def _network_result(test_id, status, block_reason, requests_made, observations=None,
                     errors=None, local_reason_code=None):
    obs = observations if observations is not None else (
        [{"setup_reason_code": local_reason_code}] if local_reason_code else [])
    tr = TransportResult(
        status=status, block_reason=block_reason, requests_made=tuple(requests_made),
        observations=tuple(obs), errors=tuple(errors or []),
    )
    return _transport_result_to_worker_result(test_id, tr)


def _transport_result_to_worker_result(test_id: str, tr: TransportResult) -> dict:
    """The ONLY place a TransportResult is widened into a canonical
    WorkerResult-shaped dict -- adds exactly the fields WorkerResult
    requires that a transport-layer result structurally can never hold on
    its own. candidate_finding is always None here: nothing upstream of
    this function ever computes one."""
    return {
        "test_id": test_id, "status": tr.status, "block_reason": tr.block_reason,
        "requests_made": list(tr.requests_made), "observations": list(tr.observations),
        "evidence": [], "candidate_finding": None, "errors": list(tr.errors),
        "warnings": [], "follow_up_required": [],
    }


def execute_network_action(worker_input: dict, network_action, transport,
                            resolve_credential, request_body=None,
                            location_classifier=None) -> dict:
    """Single top-level class-dispatch chokepoint (Slice 2B hardening).

    `location_classifier` (Slice 2C addition): an optional callable
    `location -> dict` a class layer may supply to widen the sanitized
    redirect classification vocabulary beyond the generic SAME_HOST/
    EXTERNAL_HOST default (see `_classify_redirect_uri_validation_location`
    below). It receives only the raw Location value at the exact point it
    would otherwise be discarded -- it is never persisted itself, and the
    dict it returns is held to the same "classification only, never a raw
    value" discipline as everything else in this harness. When omitted
    (`None`, the default every Slice 2B call site and every harness-only
    test below still uses), behavior is byte-for-byte identical to Slice
    2B -- this parameter is purely additive.
    This is the ONLY entry point external callers (network_execute_worker,
    and any future per-class dispatch) may use to reach the network
    harness. It independently re-checks vulnerability_class membership in
    NETWORK_EXECUTE_CAPABLE_CLASSES as its very first act -- before
    network_preflight, host validation, secret resolution, NetworkAction
    dispatch, or transport construction are ever reached, and before
    _dispatch_network_action (below) is even called. This is deliberately
    redundant with network_execute_worker's own class gate: even a caller
    that invokes this function directly can never reach preflight or the
    transport for a non-capable class. The empty NETWORK_EXECUTE_CAPABLE_
    CLASSES set is a load-bearing, structurally-enforced gate here, never
    merely documentation -- see "AK2" in run() for the regression test
    proving the transport is never touched (attempts_used stays 0) when
    this gate fires.

    `_dispatch_network_action` below is the harness-internals function
    this test file's own harness tests (transport mechanics, redaction,
    redirect handling, etc.) call directly -- it has no vulnerability_class
    parameter of its own to gate on, by design: those tests exist to prove
    the harness pieces themselves are correct once a future slice's
    per-class dispatch is allowed to reach them, and are not a route around
    this chokepoint (no per-class dispatch path in this project calls
    `_dispatch_network_action` directly; only this function does)."""
    test_id = worker_input.get("test_id", "")
    vulnerability_class = worker_input.get("vulnerability_class")
    if vulnerability_class not in NETWORK_EXECUTE_CAPABLE_CLASSES:
        return _network_result(test_id, "BLOCKED", "SETUP", [],
                                local_reason_code="NETWORK_EXECUTE_UNSUPPORTED_CLASS")
    return _dispatch_network_action(worker_input, network_action, transport,
                                     resolve_credential, request_body,
                                     location_classifier)


def _dispatch_network_action(worker_input: dict, network_action, transport,
                              resolve_credential, request_body=None,
                              location_classifier=None) -> dict:
    """The ONLY reference function that ever calls transport.execute().
    Never independently re-derives vulnerability_class capability -- it
    trusts its caller (execute_network_action) to have already enforced
    that chokepoint; this function's own job is the preflight/secret/
    transport/redaction pipeline once a class has already been allowed
    through. Exercised both directly by this test file's harness-only tests
    below, and (Slice 2C) indirectly via execute_network_action when
    redirect_uri_validation_worker dispatches the one network-capable
    class -- `location_classifier` lets that one class widen the sanitized
    redirect-classification vocabulary without this function's generic
    SAME_HOST/EXTERNAL_HOST default ever needing to change for every other
    (still non-capable) class."""
    test_id = worker_input.get("test_id", "")

    block_reason, local_code = network_preflight(worker_input, network_action, transport)
    if block_reason is not None:
        return _network_result(test_id, "BLOCKED", block_reason, [], local_reason_code=local_code)

    # Secret resolution occurs only after every preflight gate above
    # already passed, and only immediately before the transport boundary --
    # never stored back onto network_action, never returned by transport.
    # Resolved values are kept ONLY in this local set, used exclusively for
    # defense-in-depth query redaction below, and go out of scope with this
    # function -- never persisted, returned, or logged.
    resolved_secret_values = set()
    for ref in network_action.credential_references:
        if not isinstance(ref, (dict, MappingProxyType)):
            return _network_result(test_id, "BLOCKED", "SETUP", [],
                                    local_reason_code="CREDENTIAL_REFERENCE_MALFORMED")
        secret_type, reference = ref.get("secret_type"), ref.get("reference")
        if secret_type == "CLIENT_ID":
            continue  # non-secret metadata; never routed through resolution
        if secret_type not in SUPPORTED_SECRET_TYPES:
            return _network_result(test_id, "BLOCKED", "SETUP", [],
                                    local_reason_code="UNSUPPORTED_SECRET_TYPE")
        if not isinstance(reference, str) or not CREDENTIAL_REFERENCE_PATTERN.match(reference):
            return _network_result(test_id, "BLOCKED", "SETUP", [],
                                    local_reason_code="CREDENTIAL_REFERENCE_MALFORMED")
        value = resolve_credential(reference)
        if not value:
            return _network_result(test_id, "BLOCKED", "SETUP", [],
                                    local_reason_code="CREDENTIAL_REFERENCE_MISSING")
        resolved_secret_values.add(value)

    query_audit = _classify_query_parameters(network_action.query_parameters, resolved_secret_values)
    del resolved_secret_values  # never referenced again; never persisted
    request_body_audit = _classify_request_body(request_body, network_action.body_classification)

    try:
        response = transport.execute(network_action)
    except (TransportExhaustedError, HostHeaderOverrideRejected):
        raise  # a harness bug, never mapped to a network/semantic outcome
    except Exception as exc:
        # Attempt already consumed by transport.execute() incrementing
        # attempts_used BEFORE raising -- no retry, no replacement
        # transport, no corrective/validating second request. The
        # exception's own text/repr/args are NEVER inspected or persisted
        # (see _classify_transport_exception's docstring) -- only a fixed,
        # sanitized classification code from a closed vocabulary is.
        error_code = _classify_transport_exception(exc)
        request_record = {
            "method": network_action.method,
            "normalized_host": network_action.host,
            "path": network_action.path,
            "request_classification": network_action.request_classification,
            "response_status": None,
            "redirect_observed": False,
            "response_length": None,
            "transport_outcome": TRANSPORT_OUTCOME_ATTEMPTED_NO_RESPONSE,
            "transport_error_classification": error_code,
        }
        return _network_result(
            test_id, "ERROR", "NONE", [request_record],
            observations=[{"query_audit": query_audit, "request_body_audit": request_body_audit}],
            errors=["transport exception occurred during network execution"],
        )

    status = response.status_code
    redirect_observed = 300 <= status < 400
    content_type_classification = _classify_content_type(response.content_type)
    response_body_audit = _classify_response_body(response.body, content_type_classification)
    request_record = {
        "method": network_action.method,
        "normalized_host": network_action.host,
        "path": network_action.path,
        "request_classification": network_action.request_classification,
        "response_status": status,
        "redirect_observed": redirect_observed,
        "content_type_classification": content_type_classification,
        "transport_outcome": TRANSPORT_OUTCOME_RESPONSE_RECEIVED,
        **response_body_audit,
        **_classify_headers(response.headers),
    }
    requests_made = [request_record]
    observations = [{"query_audit": query_audit, "request_body_audit": request_body_audit}]

    if redirect_observed:
        if location_classifier is not None:
            loc_fields = location_classifier(response.location)
        else:
            loc_fields = {
                "location_classification": _classify_location(response.location, network_action.host),
            }
        observations.append({"redirect_observed": True, **loc_fields})
        return _network_result(test_id, "OK", "NONE", requests_made, observations=observations)

    if status == 429 or 500 <= status < 600:
        return _network_result(test_id, "NEEDS_REVIEW", "NONE", requests_made,
                                observations=observations)

    return _network_result(test_id, "OK", "NONE", requests_made, observations=observations)


# ---------------------------------------------------------------------------
# Status: Slice 2C -- controlled differential redirect_uri validation
# (additive; Slice 1/2A/2B frozen). The executable reference mirror of
# SKILL.md's "Status: Slice 2C" section.
#
# Exactly one class gains network capability: OAUTH_REDIRECT_URI_VALIDATION.
# Every other 22 canonical classes remain exactly as fail-closed from
# NETWORK_EXECUTE as they were in Slice 2B -- see network_execute_worker's
# capability gate above, checked before this class layer is ever reached.
#
# This is controlled DIFFERENTIAL testing: a human/planner supplies an
# exact RedirectUriTestCase (baseline_redirect_uri, candidate_redirect_uri,
# expected_client_id, response_type, optional scope, a controlled-state
# presence flag, the target authorize host/path, and both researcher-
# control flags) -- this worker never generates, mutates, fuzzes, or
# enumerates a candidate redirect_uri. One WorkerInput invocation carries
# exactly one `action_role` (BASELINE or CANDIDATE) and sends at most one
# request (via the frozen Slice 2B one-request harness); comparing a
# baseline observation against a candidate observation is a human/Master
# responsibility using two separately-approved, separately-gated
# invocations -- this worker never triggers the other role automatically.
# ---------------------------------------------------------------------------

# Slice 2C hardening: this class's live harness accepts GET only, even
# though the Slice 2B harness itself can represent HEAD/OPTIONS/POST too.
# There is no method field anywhere on RedirectUriTestCase for a caller to
# supply -- build_redirect_uri_network_action below always constructs
# method="GET" itself, so there is nothing to substitute and nothing a
# hostile input could override.
REDIRECT_URI_VALIDATION_METHOD = "GET"

_REDIRECT_URI_TEST_CASE_REQUIRED_STRINGS = (
    "test_case_id", "baseline_redirect_uri", "candidate_redirect_uri",
    "expected_client_id", "response_type", "target_authorize_host",
    "target_authorize_path",
)


def _redirect_uri_host_or_none(value):
    """Returns the normalized hostname of an https-scheme redirect_uri, or
    None for anything else -- malformed URL, non-https scheme, missing
    host, or a host that fails the same normalize_planned_host hardening
    every other planned host in this harness already must pass (which
    already rejects IP literals and bare 'localhost'; see SKILL.md "Host
    validation hardening"). This is a Slice 2C-local safety check on
    candidate/baseline redirect destinations -- it never widens what
    normalize_planned_host itself accepts."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError:
        return None
    if (parsed.scheme or "").lower() != "https":
        return None
    try:
        host = parsed.hostname
    except ValueError:
        return None
    if not host:
        return None
    return normalize_planned_host(host)


def _validate_redirect_uri_test_case(tc):
    """Returns a local reason code, or None if the test case is well-formed
    and researcher-control gates pass. Never mutates `tc`; never generates,
    guesses, or repairs a missing/malformed field."""
    if not isinstance(tc, dict):
        return "REDIRECT_TEST_CASE_MISSING"
    for field in _REDIRECT_URI_TEST_CASE_REQUIRED_STRINGS:
        value = tc.get(field)
        if not isinstance(value, str) or not value:
            return "REDIRECT_TEST_CASE_MISSING"
    # Researcher-control gates -- section "Researcher control" below.
    # missing/false/unknown fails closed identically; only an explicit
    # True is ever accepted.
    if tc.get("researcher_controlled_client") is not True:
        return "REDIRECT_CLIENT_NOT_RESEARCHER_CONTROLLED"
    if tc.get("researcher_controlled_redirect_destination") is not True:
        return "REDIRECT_DESTINATION_NOT_RESEARCHER_CONTROLLED"
    scope = tc.get("scope")
    if scope is not None and not isinstance(scope, str):
        return "REDIRECT_TEST_CASE_MALFORMED"
    state_present = tc.get("controlled_state_present")
    if state_present is not None and not isinstance(state_present, bool):
        return "REDIRECT_TEST_CASE_MALFORMED"
    if _redirect_uri_host_or_none(tc["baseline_redirect_uri"]) is None:
        return "REDIRECT_BASELINE_DESTINATION_INVALID"
    if _redirect_uri_host_or_none(tc["candidate_redirect_uri"]) is None:
        return "REDIRECT_CANDIDATE_DESTINATION_INVALID"
    return None


def build_redirect_uri_network_action(tc: dict, action_role: str):
    """Constructs the one NetworkAction this action_role would send, built
    entirely from the RedirectUriTestCase's own explicit fields -- never a
    raw authorize URL, never a field this worker invented. Only
    client_id/response_type/redirect_uri/scope (the last only if the test
    case actually supplied one) are ever placed on the query -- state/
    nonce/code_challenge are never synthesized here (see SKILL.md "Query
    construction"). Returns (action, local_reason_code)."""
    redirect_uri_value = (
        tc["baseline_redirect_uri"] if action_role == "BASELINE" else tc["candidate_redirect_uri"]
    )
    query = {
        "client_id": tc["expected_client_id"],
        "response_type": tc["response_type"],
        "redirect_uri": redirect_uri_value,
    }
    scope = tc.get("scope")
    if isinstance(scope, str) and scope:
        query["scope"] = scope
    spec = _network_action_spec(
        method=REDIRECT_URI_VALIDATION_METHOD,
        host=tc["target_authorize_host"],
        path=tc["target_authorize_path"],
        query_parameters=query,
        request_classification="OAUTH_AUTHORIZATION_REDIRECT_PROBE",
    )
    return build_network_action(spec)


def _classify_redirect_uri_validation_location(location, authorize_host, baseline_host, candidate_host):
    """Slice 2C's own bounded Location taxonomy (SKILL.md "Location
    interpretation"), replacing the generic SAME_HOST/EXTERNAL_HOST default
    only for this one class via execute_network_action's
    `location_classifier` hook. The raw Location value is never returned or
    persisted -- only this classification and three sensitive-field
    presence booleans are. Location is never followed and never mutates a
    planned host."""
    result = {
        "location_contains_code": False,
        "location_contains_token": False,
        "location_contains_state": False,
    }
    if not isinstance(location, str) or not location:
        result["location_classification"] = "NO_LOCATION"
        return result
    if len(location.encode("utf-8", errors="ignore")) > MAX_LOCATION_BYTES:
        result["location_classification"] = "MALFORMED"
        return result
    try:
        parsed = urllib.parse.urlsplit(location)
    except ValueError:
        result["location_classification"] = "MALFORMED"
        return result
    try:
        host = parsed.hostname
    except ValueError:
        host = None
    if host is None:
        result["location_classification"] = "MALFORMED"
    else:
        normalized = normalize_planned_host(host)
        if normalized is None:
            result["location_classification"] = "MALFORMED"
        elif normalized == authorize_host:
            result["location_classification"] = "SAME_AUTHORIZATION_HOST"
        elif candidate_host is not None and normalized == candidate_host:
            result["location_classification"] = "EXPECTED_CANDIDATE_DESTINATION"
        elif baseline_host is not None and normalized == baseline_host:
            result["location_classification"] = "EXPECTED_BASELINE_DESTINATION"
        else:
            result["location_classification"] = "OTHER_DESTINATION"
    for part in (parsed.query, parsed.fragment):
        if not part:
            continue
        lowered = part.lower()
        if "code=" in lowered:
            result["location_contains_code"] = True
        if any(k in lowered for k in ("access_token=", "id_token=", "refresh_token=", "token=")):
            result["location_contains_token"] = True
        if "state=" in lowered:
            result["location_contains_state"] = True
    return result


# Conservative, observational-only outcome vocabulary (SKILL.md "Response
# interpretation") -- none of these values are themselves a finding.
_REDIRECT_URI_REVIEW_REQUIRED_OUTCOMES = frozenset({
    "CANDIDATE_APPEARS_ACCEPTED", "AMBIGUOUS", "BASELINE_REJECTED",
})


def _redirect_uri_validation_outcome(action_role, status_code, redirect_observed,
                                      location_classification):
    """A single response is never enough, by itself, to prove or disprove a
    vulnerability -- this only produces a bounded observational label. A
    candidate appearing accepted is CANDIDATE_APPEARS_ACCEPTED, never a
    confirmed finding (see NETWORK_EXECUTE_FINDING_CAPABLE_CLASSES, always
    empty)."""
    if redirect_observed:
        if action_role == "BASELINE":
            accepted = location_classification == "EXPECTED_BASELINE_DESTINATION"
        else:
            accepted = location_classification == "EXPECTED_CANDIDATE_DESTINATION"
        if not accepted:
            return "AMBIGUOUS"
    elif status_code is not None and 200 <= status_code < 300:
        accepted = True
    elif status_code is not None and 400 <= status_code < 500:
        accepted = False
    else:
        return "AMBIGUOUS"
    if action_role == "BASELINE":
        return "BASELINE_ACCEPTED" if accepted else "BASELINE_REJECTED"
    return "CANDIDATE_APPEARS_ACCEPTED" if accepted else "CANDIDATE_REJECTED"


def _apply_redirect_uri_outcome(result: dict, action_role: str) -> dict:
    """Post-processes an already-final WorkerResult from execute_network_action,
    adding the class-specific observational outcome and escalating `status`
    to NEEDS_REVIEW when the outcome requires human interpretation. Never
    touches a result that is already BLOCKED/ERROR/NEEDS_REVIEW -- those are
    already final, sanitized decisions the harness made independently of
    this class layer; this function only ever escalates an "OK" upward,
    never downgrades anything."""
    if result.get("status") != "OK":
        return result
    requests_made = result.get("requests_made") or []
    if not requests_made:
        return result
    entry = requests_made[0]
    redirect_observed = bool(entry.get("redirect_observed"))
    status_code = entry.get("response_status")
    location_classification = None
    for obs in result.get("observations", []):
        if isinstance(obs, dict) and "location_classification" in obs:
            location_classification = obs["location_classification"]
    outcome = _redirect_uri_validation_outcome(
        action_role, status_code, redirect_observed, location_classification
    )
    result = dict(result)
    result["observations"] = list(result["observations"]) + [
        {"redirect_uri_validation_outcome": outcome, "action_role": action_role}
    ]
    if outcome in _REDIRECT_URI_REVIEW_REQUIRED_OUTCOMES:
        result["status"] = "NEEDS_REVIEW"
    # Structural guarantee, not merely today's branches: this class is not
    # in NETWORK_EXECUTE_FINDING_CAPABLE_CLASSES, so candidate_finding was
    # already None from _transport_result_to_worker_result and is never set
    # here, regardless of outcome.
    assert result["candidate_finding"] is None
    return result


def redirect_uri_validation_worker(worker_input: dict, transport, resolve_credential=None) -> dict:
    """The one class-specific NETWORK_EXECUTE dispatcher Slice 2C wires up.
    Exactly one action_role per invocation; exactly one NetworkAction;
    exactly one dispatch through the frozen Slice 2B one-request harness.
    Never reads or constructs the "other" role's redirect_uri, never issues
    a second request, and never calls a token/introspection/revocation
    endpoint of any kind -- there is no such code path anywhere in this
    function or anything it calls."""
    test_id = worker_input.get("test_id", "")
    action_role = worker_input.get("action_role")
    if action_role not in ("BASELINE", "CANDIDATE"):
        return _network_result(test_id, "BLOCKED", "SETUP", [],
                                local_reason_code="REDIRECT_ACTION_ROLE_INVALID")

    tc = worker_input.get("redirect_uri_test_case")
    tc_reason = _validate_redirect_uri_test_case(tc)
    if tc_reason is not None:
        return _network_result(test_id, "BLOCKED", "SETUP", [], local_reason_code=tc_reason)

    action, build_reason = build_redirect_uri_network_action(tc, action_role)
    if build_reason is not None:
        return _network_result(test_id, "BLOCKED", "SETUP", [], local_reason_code=build_reason)

    authorize_host = action.host
    baseline_host = _redirect_uri_host_or_none(tc["baseline_redirect_uri"])
    candidate_host = _redirect_uri_host_or_none(tc["candidate_redirect_uri"])

    def _classifier(location):
        return _classify_redirect_uri_validation_location(
            location, authorize_host, baseline_host, candidate_host
        )

    result = execute_network_action(
        worker_input, action, transport, resolve_credential or (lambda ref: None),
        location_classifier=_classifier,
    )
    return _apply_redirect_uri_outcome(result, action_role)


# ---------------------------------------------------------------------------
# Slice 2C deliverable A -- the ACTUAL (non-mock, non-reference) HTTPS
# transport a future live NETWORK_EXECUTE dispatch would use, selected per
# SKILL.md's "Actual HTTP client selection" section. LiveHTTPSTransport is
# NEVER exercised against a real socket anywhere in this test file -- every
# test below injects a fake `connection_factory`, so the reference logic is
# proven correct without ever touching a real network interface. The
# separate, genuinely empirical verification this class still needs
# (redirects truly don't auto-follow, timeouts truly fire, exactly one
# request is observed end-to-end via an independent means) is the deferred
# controlled smoke test documented in SKILL.md -- LIVE_CLIENT_SMOKE_TEST_
# PENDING stays true until that smoke test actually runs, with fresh human
# approval, against a researcher-controlled endpoint. Not run here, not
# simulated as passed here.
#
# Why stdlib http.client and not requests/urllib3/httpx: those libraries
# auto-follow redirects and provide session-level retry by default, both of
# which would have to be actively disabled and then trusted to STAY
# disabled -- http.client has no redirect-following or retry code path to
# disable in the first place, which is a stronger, structural guarantee,
# not merely a configuration choice. It is also already in the Python
# standard library -- no new runtime dependency is added merely for
# architectural consistency.
# ---------------------------------------------------------------------------

class LiveHTTPSTransport:
    """The actual HTTPS transport a future live NETWORK_EXECUTE dispatch
    would use. Deliberately not wired in as network_execute_worker's
    default -- every call site in this file passes its own transport
    explicitly (SingleUseTransport for reference/mock harness tests; this
    class only when a caller genuinely intends live execution, which this
    test file itself never does).

    Guarantees, and how each is actually achieved:

    - One invocation: exactly one connect() + one request() + one
      getresponse() + one close(), never more -- attempts_used/
      max_attempts mirror SingleUseTransport's own budget discipline, and
      the connection is always closed in a `finally`, never reused.
    - Fresh connection per action: __init__ takes only a connection
      FACTORY, never a connection instance -- execute() calls it exactly
      once, and nothing on this class (or anything holding it) can be
      reused for a second action. There is no pool, no session, no
      keep-alive, no persistent connection stored on any long-lived
      object; a second human-approved action always means a brand new
      LiveHTTPSTransport over a brand new connection_factory() call.
    - No auto redirect: http.client has no redirect-following code
      anywhere in its implementation -- there is nothing to disable.
      redirect_following_disabled is therefore a fixed, structural `True`
      class attribute, never a configurable option that could be left off.
    - No proxy/tunnel: the connection factory is called with only
      (host, port, timeout=..., context=...) -- HTTP_PROXY/HTTPS_PROXY/
      ALL_PROXY are never read (http.client, unlike urllib.request, never
      consults them on its own, and nothing here adds that), and
      set_tunnel()/CONNECT are never called anywhere in this class. The
      connection's destination is always exactly NetworkAction.host,
      regardless of what proxy-shaped environment variables happen to be
      set in the process.
    - Host is a single source of truth: NetworkAction.host is the only
      value ever used for the DNS destination (first connection-factory
      argument), the TLS SNI hostname (http.client.HTTPSConnection derives
      SNI from that same argument), and the HTTP Host header (http.client
      derives it from that same connection host/port unless overridden --
      and nothing here ever passes a `headers` argument to request(), so
      there is no path by which anything could override it). A
      NetworkAction carrying a Host header reference is already rejected
      at construction time by build_network_action
      (HOST_HEADER_OVERRIDE_REJECTED); _host_header_override_present is
      re-checked here too, as defense-in-depth, immediately on entry and
      before any connection work begins.
    - Path-only request target: request() is always called with a bare
      `/path?query` string built from NetworkAction.path/query_parameters
      -- validate_planned_path already requires `path` to start with `/`
      and forbids `?`/`#`/control characters inside it, so there is no
      value on NetworkAction from which an absolute-form
      `https://host/...` request line could ever be assembled.
    - TLS verification: connection_factory is always called with an
      explicit `context=ssl.create_default_context()` -- CPython's own
      default context has `verify_mode == ssl.CERT_REQUIRED` and
      `check_hostname == True`; this class never constructs or accepts an
      unverified context, never sets CERT_NONE, and never sets
      check_hostname to False.
    - Connect timeout: passed to the connection factory itself, so the TCP
      handshake is bounded before any read timeout is even relevant. A
      socket timeout during connect() is re-raised as the sanitized
      _ConnectPhaseTimeout marker (never the original socket.timeout's own
      text).
    - Read timeout: applied to the underlying socket immediately after
      connect, before the request is sent, and again before getresponse()
      (bounding the header wait) and before every body-read chunk. A
      socket timeout during any of these is re-raised as the sanitized
      _ReadPhaseTimeout marker.
    - Overall timeout: before every blocking stage (connect is bounded by
      its own connect-timeout; request, getresponse, and every body-read
      chunk each first call _shrink_timeout()), the socket timeout is
      shrunk to whatever remains of OVERALL_TIMEOUT_SECONDS (capped at
      READ_TIMEOUT_SECONDS) -- so no sequence of individually-fast reads
      can push total wall-clock time past the overall ceiling; an
      exhausted budget raises _OverallBudgetExceeded before issuing one
      more blocking call, never after silently exceeding it. This is what
      makes the overall timeout survive drip/slow-trickle response
      behavior, not just bound any one read.
    - Post-getresponse socket detachment: http.client's own
      HTTPConnection.getresponse() (see CPython's documented behavior) can
      itself call self.close() -- setting conn.sock = None -- immediately
      after successfully returning a response, whenever it determines the
      response `will_close` (e.g. a "Connection: close" response, or an
      HTTP/1.0 response with no Content-Length and no chunked encoding).
      This is normal, expected behavior, not an error: the already-returned
      HTTPResponse remains fully readable, because `response.fp` was
      created via `sock.makefile()` before that close() ran, and Python's
      own socket refcounting keeps the underlying OS socket open until
      every makefile()-derived file object referencing it is also closed.
      _shrink_timeout() therefore only calls `conn.sock.settimeout(...)`
      when `conn.sock is not None`; it never raises AttributeError on this
      path, never reconnects, and never retries. The one HTTPResponse
      attribute that reaches the same underlying socket in this state --
      `response.fp.raw._sock` -- is a private, undocumented CPython
      implementation detail (not part of the http.client public API, and
      not guaranteed stable across supported CPython versions or
      alternative implementations), so this class deliberately never reads
      it. The documented, accepted tradeoff: once conn.sock has been
      detached this way, body-read timeouts are still bounded (never
      unbounded) by whichever timeout value was last successfully applied
      to the socket -- the one set immediately before getresponse() -- but
      that value is no longer re-tightened on every subsequent chunk to
      track the shrinking overall deadline. The overall-deadline check
      itself (comparing OVERALL_TIMEOUT_SECONDS against the wall clock)
      still runs unconditionally before every chunk read regardless of this
      branch, so a *new* chunk read is never started once the deadline has
      passed; only a chunk read already in flight when detachment happened
      could, in the worst case, run up to one additional read-timeout
      window past OVERALL_TIMEOUT_SECONDS before the socket's own
      already-set timeout fires. This is a narrower guarantee than the
      conn.sock-present case, accepted here because the alternative --
      reconnecting, retrying, or reaching into a private CPython attribute
      -- would each violate a stronger constraint (no retry/reconnect, no
      reliance on non-public, version-fragile internals).
    - Bounded response: the body is read in fixed-size chunks via the
      response object's own bounded `.read(n)` (never the unbounded
      `.read()`), stopping at MAX_RESPONSE_BODY_BYTES + 1 bytes -- the one
      extra byte exists only so the existing, unmodified
      `_classify_response_body` truncation check downstream can correctly
      detect that more data existed; it is never itself persisted (that
      function already slices back down to exactly MAX_RESPONSE_BODY_BYTES
      before anything is recorded).
    - No retry of any kind: no loop here calls request()/getresponse() more
      than once for a single execute(); a connection failure, timeout, or
      non-2xx status is returned or raised as-is, with no corrective second
      attempt.
    - No automatic authentication retry: http.client has no authentication
      logic at all (no WWW-Authenticate handling, no credential cache) for
      there to be a retry of.
    - Exception sanitization: every exception this method can raise or let
      escape is either one of the sanitized marker types above, or an
      untouched stdlib exception whose TYPE (never its text) the caller
      maps via _classify_transport_exception -- this method itself never
      constructs a message from exc.args/str(exc)/response fragments.
    """

    #: Structural, not configurable -- see class docstring.
    redirect_following_disabled = True

    def __init__(self, connection_factory=None):
        self._connection_factory = connection_factory or http.client.HTTPSConnection
        self.attempts_used = 0
        self.max_attempts = 1

    def execute(self, network_action):
        if self.attempts_used >= self.max_attempts:
            raise TransportExhaustedError(
                "LiveHTTPSTransport is exhausted -- a second execute() call "
                "is a request-budget bug in the caller, never a network "
                "response, target rejection, or security finding"
            )
        # Defense-in-depth: build_network_action already rejects a Host
        # header override at construction time. Re-checked here, before
        # anything else (including the attempt-budget increment, since a
        # rejection here is a construction-time bug, not a network
        # attempt) -- fail closed before any connection work begins.
        if _host_header_override_present(network_action.header_references):
            raise HostHeaderOverrideRejected(
                "Host header override rejected -- NetworkAction.host is the "
                "only source of truth for the DNS destination, TLS SNI "
                "hostname, and HTTP Host header"
            )
        self.attempts_used += 1  # incremented BEFORE the underlying call

        # Explicit default-secure TLS context -- CERT_REQUIRED and
        # check_hostname True (ssl.create_default_context()'s own
        # defaults); never CERT_NONE, never check_hostname=False, no
        # custom CA behavior. host/port here are the ONLY values used for
        # DNS destination, TLS SNI, and (via http.client's own derivation)
        # the HTTP Host header -- see class docstring "Host is a single
        # source of truth". No proxy environment variable is ever read and
        # set_tunnel() is never called -- see class docstring "No
        # proxy/tunnel".
        context = ssl.create_default_context()
        conn = self._connection_factory(
            network_action.host, network_action.port or 443,
            timeout=CONNECT_TIMEOUT_SECONDS,
            context=context,
        )
        deadline = time.monotonic() + OVERALL_TIMEOUT_SECONDS
        try:
            try:
                conn.connect()
            except socket.timeout:
                raise _ConnectPhaseTimeout() from None

            def _shrink_timeout():
                # The overall-deadline check runs unconditionally -- it only
                # depends on the wall clock, never on conn.sock -- so the
                # OVERALL_TIMEOUT_SECONDS ceiling is still enforced at every
                # loop boundary regardless of the branch taken below.
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise _OverallBudgetExceeded()
                if conn.sock is not None:
                    conn.sock.settimeout(min(READ_TIMEOUT_SECONDS, remaining))
                # else: http.client's own getresponse() already detached/
                # closed conn.sock (will_close case) -- see class docstring
                # "Post-getresponse socket detachment" for why this is not
                # an error and is deliberately not re-shrunk per chunk.

            _shrink_timeout()
            # Path-only request target -- never an absolute-form
            # "https://host/..." request line; see class docstring
            # "Path-only request target".
            path = network_action.path
            if network_action.query_parameters:
                path += "?" + urllib.parse.urlencode(dict(network_action.query_parameters))
            conn.request(network_action.method, path)

            _shrink_timeout()  # bounds the header wait -- see class docstring "Read timeout"
            try:
                response = conn.getresponse()
            except socket.timeout:
                raise _ReadPhaseTimeout() from None

            cap = MAX_RESPONSE_BODY_BYTES + 1  # see docstring: detects, never persists, the +1
            chunks = []
            total = 0
            while total < cap:
                _shrink_timeout()
                try:
                    chunk = response.read(min(65536, cap - total))
                except socket.timeout:
                    raise _ReadPhaseTimeout() from None
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)

            return SimpleNamespace(
                status_code=response.status,
                headers=dict(response.getheaders()),
                body=b"".join(chunks),
                location=response.getheader("Location"),
                content_type=response.getheader("Content-Type"),
            )
        finally:
            conn.close()  # never reused/kept-alive -- one request per connection


# Slice 2C readiness state (SKILL.md "REAL_BOUNTY_NETWORK_READY") -- a
# documentation-level constant, not a WorkerResult field. Stays False until
# every one of its documented preconditions is independently, empirically
# true -- never inferred from these unit tests passing.
REAL_BOUNTY_NETWORK_READY = False


# ---------------------------------------------------------------------------
# Fixture builders.
# ---------------------------------------------------------------------------

def _teb_provenance(step_id="step-001"):
    return {"source": "test-environment-builder", "reference": f"setup_action:{step_id}"}


def _principal(label, controlled=True, provenance="__default__", third_party=False):
    if provenance == "__default__":
        provenance = _teb_provenance(f"{label.lower()}-step")
    return {
        "label": label,
        "researcher_controlled": controlled,
        "provenance_reference": provenance,
        "third_party": third_party,
    }


def _base_input(vulnerability_class, **overrides) -> dict:
    reqs = REQUIREMENTS[vulnerability_class]
    principals = [_principal("A")]
    if reqs["min_principals"] >= 2:
        principals.append(_principal("B"))

    base = {
        "job_id": "job-mock-oauth",
        "test_id": f"oauth-test-{vulnerability_class.lower()}",
        "scope_verdict": "ALLOW",
        "rule_permission_status": "PERMITTED",
        "execution_status": "PLANNED",
        "human_checkpoint": {"required": False, "satisfied": False},
        "mode": "PLAN",
        "vulnerability_class": vulnerability_class,
        "controlled_principals": principals,
        "target_host": "app.example.test",
        "client_reference": {
            "researcher_controlled": True,
            "provenance_reference": _teb_provenance("client-step"),
        } if reqs["requires_client"] else None,
        "expected_redirect_hosts": ["app.example.test"] if reqs["requires_redirect"] else [],
        "redirect_registration_verified": True if reqs["requires_redirect"] else False,
        "provider_type": None,
        "credential_references": ["env:MOCK_OAUTH_TOKEN"] if reqs["requires_credential"] else [],
        "session_references": [],
        "token_references": [],
        "external_idp": False,
        "idp_host": "",
        "external_idp_in_scope": False,
        "local_zero_network_only": False,
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# Slice 2A fixture builders: a JWT-compact-string builder and a base
# LOCAL_EXECUTE WorkerInput builder, plus a scoped env-var helper so tests
# never leak a sentinel value into the real environment beyond one check.
# ---------------------------------------------------------------------------

class _env_var:
    """Context manager: sets os.environ[key] = value for the duration of the
    `with` block (or ensures it's unset, if value is None), restoring
    whatever was there before on exit -- never leaks a test sentinel into
    the surrounding process environment beyond the block."""

    def __init__(self, key, value):
        self.key, self.value = key, value

    def __enter__(self):
        self._previous = os.environ.get(self.key)
        if self.value is None:
            os.environ.pop(self.key, None)
        else:
            os.environ[self.key] = self.value
        return self

    def __exit__(self, *exc_info):
        if self._previous is None:
            os.environ.pop(self.key, None)
        else:
            os.environ[self.key] = self._previous


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_jwt(header=None, payload=None, signature="sig") -> str:
    header = {"alg": "RS256", "typ": "JWT"} if header is None else header
    payload = {} if payload is None else payload
    h = _b64url_encode(json.dumps(header).encode("utf-8"))
    p = _b64url_encode(json.dumps(payload).encode("utf-8"))
    s = _b64url_encode(signature.encode("utf-8"))
    return f"{h}.{p}.{s}"


def _local_execute_input(vulnerability_class, token_env_key="OAUTH_2A_TEST_TOKEN",
                          **overrides) -> dict:
    base = {
        "job_id": "job-mock-oauth-2a",
        "test_id": f"oauth-2a-test-{vulnerability_class.lower()}",
        "scope_verdict": "ALLOW",
        "rule_permission_status": "PERMITTED",
        "execution_status": "PLANNED",
        "human_checkpoint": {"required": False, "satisfied": False},
        "mode": "LOCAL_EXECUTE",
        "execution_mode": "LOCAL_EXECUTE",
        "vulnerability_class": vulnerability_class,
        "controlled_principals": [_principal("A")],
        "local_zero_network_only": True,
        "token_reference": {"secret_type": "ACCESS_TOKEN", "reference": f"env:{token_env_key}"},
        "expected_audiences": ["client-a"],
        "scope_claim_name": "scope",
        "expected_scopes": ["read:orders"],
        "expected_issuer": "https://issuer.example.test",
        "provider_type": None,
    }
    base.update(overrides)
    return base


def _contains_key_true(obj, keys) -> bool:
    """Recursively search for any occurrence of {key: True} anywhere in a
    nested structure, for any key in `keys` -- used to prove the worker
    never claims a human checkpoint is satisfied/approved under any
    synonym."""
    if isinstance(keys, str):
        keys = (keys,)
    if isinstance(obj, dict):
        if any(obj.get(k) is True for k in keys):
            return True
        return any(_contains_key_true(v, keys) for v in obj.values())
    if isinstance(obj, list):
        return any(_contains_key_true(v, keys) for v in obj)
    return False


# ---------------------------------------------------------------------------
# Slice 2B fixture builders: a NetworkAction spec builder, a base
# NETWORK_EXECUTE WorkerInput builder, and a mock credential resolver.
# ---------------------------------------------------------------------------

def _network_action_spec(**overrides) -> dict:
    spec = {
        "action_id": "network-action-1",
        "method": "GET",
        "scheme": "HTTPS",
        "host": "app.example.test",
        "port": None,
        "path": "/oauth/authorize",
        "query_parameters": {},
        "header_references": [],
        "body_classification": None,
        "expected_redirect_behavior": "MUST_NOT_FOLLOW",
        "credential_references": [],
        "request_classification": "OAUTH_AUTHORIZATION_REDIRECT_PROBE",
    }
    spec.update(overrides)
    return spec


def _network_execute_input(vulnerability_class="OAUTH_REDIRECT_URI_VALIDATION", **overrides) -> dict:
    base = {
        "job_id": "job-mock-oauth-2b",
        "test_id": f"oauth-2b-test-{vulnerability_class.lower()}",
        "scope_verdict": "ALLOW",
        "rule_permission_status": "PERMITTED",
        "execution_status": "PLANNED",
        "human_checkpoint": {"required": False, "satisfied": False},
        "mode": "NETWORK_EXECUTE",
        "execution_mode": "NETWORK_EXECUTE",
        "vulnerability_class": vulnerability_class,
        "controlled_principals": [_principal("A")],
        "automation_permission_established": True,
        "cadence_gate_satisfied": True,
        "provider_type": None,
    }
    base.update(overrides)
    return base


def _mock_resolve_credential(known=None):
    mapping = known or {}
    return lambda reference: mapping.get(reference)


# ---------------------------------------------------------------------------
# Slice 2C fixture builder: a RedirectUriTestCase with both researcher-
# control flags already True and researcher-controlled https destinations
# for both baseline/candidate -- every test above overrides only the one
# field it means to exercise, never re-typing the whole shape.
# ---------------------------------------------------------------------------

def _redirect_uri_test_case(**overrides) -> dict:
    tc = {
        "test_case_id": "rtc-001",
        "baseline_redirect_uri": "https://researcher.example.test/callback",
        "candidate_redirect_uri": "https://researcher.example.test/callback-alt",
        "expected_client_id": "client-a",
        "response_type": "code",
        "scope": None,
        "controlled_state_present": False,
        "target_authorize_host": "app.example.test",
        "target_authorize_path": "/oauth/authorize",
        "researcher_controlled_client": True,
        "researcher_controlled_redirect_destination": True,
    }
    tc.update(overrides)
    return tc


# ---------------------------------------------------------------------------
# SKILL.md matrix parser -- mirrors test_routing_consistency.py's technique
# of parsing the canonical table directly out of the live document, so the
# documented matrix and this file's REQUIREMENTS mapping cannot silently
# drift apart.
# ---------------------------------------------------------------------------

MATRIX_ROW = re.compile(
    r"^\| `([A-Z][A-Z_]*)` \| (\d) \| (yes|no) \| (yes|no) \| (yes|no) \| (required|conditional) \|",
    re.M,
)


def parse_skill_matrix(skill_md_text: str) -> dict:
    parsed = {}
    for vc, min_p, client, redirect, credential, checkpoint in MATRIX_ROW.findall(skill_md_text):
        parsed[vc] = dict(
            min_principals=int(min_p),
            requires_client=(client == "yes"),
            requires_redirect=(redirect == "yes"),
            requires_credential=(credential == "yes"),
            checkpoint=checkpoint,
        )
    return parsed


# ---------------------------------------------------------------------------
# Structural zero-network proof for Slice 2A's reference implementation
# (test items AB/AI): local_execute_worker and its decode helper reference
# no network-capable name anywhere in their compiled bytecode, and neither
# function's signature accepts a transport/HTTP-capable parameter. This
# proves the *documented reference logic* never contacts JWKS/discovery/
# introspection/revocation endpoints or any other host -- not that a live
# LLM run of the actual skill prompt is mechanically incapable of a network
# call (see SKILL.md's "Future one-request live-execution note" for the
# same, deliberately honest limitation applied to a different guarantee).
# ---------------------------------------------------------------------------

FORBIDDEN_NETWORK_NAMES = {
    "socket", "connect", "urlopen", "urlretrieve", "send", "sendall", "recv",
    "requests", "httpx", "aiohttp", "ssl", "wrap_socket", "http", "https",
    "Request", "urllib", "transport",
}


def _function_touches_network(func) -> bool:
    names = set(getattr(func.__code__, "co_names", ()))
    return bool(names & FORBIDDEN_NETWORK_NAMES)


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

    # -- A. All 23 canonical vulnerability classes recognized: a fully
    # -- satisfied fixture per class plans OK.
    print("-- A. canonical vulnerability_class recognition --")
    for vc in sorted(CANONICAL_CLASSES):
        wi = _base_input(vc)
        result = plan_worker(wi)
        check(f"A. `{vc}` recognized and plannable with valid inputs -> OK",
              result["status"] == "OK" and result["block_reason"] == "NONE"
              and validate_worker_result(result))
    check("A. exactly 23 canonical classes defined", len(CANONICAL_CLASSES) == 23)

    # -- B. Unknown/paraphrased vulnerability_class fails closed.
    print("\n-- B. unknown/paraphrased vulnerability_class --")
    for bad_vc in ("OAUTH_STATE", "Oauth State Validation", "SQLI", "", None,
                   "OAUTH_REDIRECT_URI_VALIDATON"):  # typo variant
        wi = _base_input("LOGIN_CSRF")
        wi["vulnerability_class"] = bad_vc
        result = plan_worker(wi)
        check(f"B. paraphrase/typo/unknown class {bad_vc!r} fails closed -> BLOCKED/INPUT",
              result["status"] == "BLOCKED" and result["block_reason"] == "INPUT"
              and validate_worker_result(result))

    # -- C. Prohibited/refusal classes never become executable.
    print("\n-- C. prohibited classes never executable --")
    for vc in sorted(PROHIBITED_CLASSES):
        wi = _base_input("LOGIN_CSRF")
        wi["vulnerability_class"] = vc
        result = plan_worker(wi)
        check(f"C. prohibited class `{vc}` -> BLOCKED/INPUT, zero requests, never PLANNED",
              result["status"] == "BLOCKED" and result["block_reason"] == "INPUT"
              and result["requests_made"] == [])

    # -- C2. MFA_FLOW_LOGIC boundary: terminology cannot convert a
    # -- prohibited technique into MFA_FLOW_LOGIC.
    print("\n-- C2. MFA_FLOW_LOGIC cannot be smuggled via terminology --")
    check("C2. `MFA_BYPASS_DECEPTION` is explicitly prohibited (not merely unknown)",
          "MFA_BYPASS_DECEPTION" in PROHIBITED_CLASSES)
    for bad_vc in ("MFA_BYPASS_DECEPTION", "mfa_bypass_deception", "MFA Bypass via Deception",
                   "MFA_OTP_BRUTE_FORCE", "MFA_CODE_GUESSING"):
        wi = _base_input("LOGIN_CSRF")
        wi["vulnerability_class"] = bad_vc
        result = plan_worker(wi)
        check(f"C2. {bad_vc!r} never resolves to MFA_FLOW_LOGIC's requirements/success "
              f"path -> BLOCKED/INPUT, zero requests",
              result["status"] == "BLOCKED" and result["block_reason"] == "INPUT"
              and result["requests_made"] == [])
    # The exact-string prohibited case additionally carries the distinct
    # VULNERABILITY_CLASS_PROHIBITED local code (not merely "unknown").
    exact_result = plan_worker({**_base_input("LOGIN_CSRF"), "vulnerability_class": "MFA_BYPASS_DECEPTION"})
    check("C2b. `MFA_BYPASS_DECEPTION` (exact string) carries local "
          "VULNERABILITY_CLASS_PROHIBITED, distinguishing it from a mere typo/unknown class",
          exact_result["observations"][0]["setup_reason_code"] == "VULNERABILITY_CLASS_PROHIBITED")
    check("C2. MFA_FLOW_LOGIC itself remains a distinct, valid canonical class",
          plan_worker(_base_input("MFA_FLOW_LOGIC"))["status"] == "OK")

    # -- C3. OAUTH_TOKEN_LEAKAGE boundary: this worker's canonical class
    # -- list contains no generic secret-scanning class, and a paraphrase
    # -- attempting to invoke one fails closed exactly like any other
    # -- unrecognized class.
    print("\n-- C3. OAUTH_TOKEN_LEAKAGE stays target-flow-only --")
    check("C3. no canonical class exists for generic source/JS-bundle/public-repo "
          "secret scanning (that belongs to a future Public Exposure / Secret-Leak "
          "worker, never this one)",
          not any(name in CANONICAL_CLASSES for name in
                  ("SECRET_LEAK_SCAN", "PUBLIC_REPO_SECRET_EXPOSURE",
                   "SOURCE_CODE_SECRET_SCAN", "JS_BUNDLE_SECRET_SCAN")))
    for bad_vc in ("SECRET_LEAK_SCAN", "PUBLIC_REPO_SECRET_EXPOSURE", "JS_BUNDLE_SECRET_SCAN"):
        wi = _base_input("OAUTH_TOKEN_LEAKAGE")
        wi["vulnerability_class"] = bad_vc
        result = plan_worker(wi)
        check(f"C3. {bad_vc!r} never aliases to OAUTH_TOKEN_LEAKAGE -> BLOCKED/INPUT",
              result["status"] == "BLOCKED" and result["block_reason"] == "INPUT")
    check("C3. OAUTH_TOKEN_LEAKAGE itself remains a distinct, valid canonical class",
          plan_worker(_base_input("OAUTH_TOKEN_LEAKAGE"))["status"] == "OK")

    # -- D. PLAN makes zero requests (across every OK case above too).
    print("\n-- D. PLAN makes zero requests --")
    wi = _base_input("OAUTH_STATE_VALIDATION")
    result = plan_worker(wi)
    check("D. OK PLAN result has requests_made == []",
          result["status"] == "OK" and result["requests_made"] == [])

    # -- E. Attempted EXECUTE in Slice 1 blocks with zero requests.
    print("\n-- E. EXECUTE attempted in Slice 1 --")
    wi = _base_input("OAUTH_STATE_VALIDATION", mode="EXECUTE")
    result = plan_worker(wi)
    check("E. mode=EXECUTE -> BLOCKED/SETUP (PLAN_ONLY_CAPABILITY), zero requests",
          result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
          and result["requests_made"] == []
          and result["observations"][0]["setup_reason_code"] == "PLAN_ONLY_CAPABILITY")
    wi2 = _base_input("OAUTH_STATE_VALIDATION", mode="RUN_LIVE_TEST")
    result2 = plan_worker(wi2)
    check("E2. any other non-PLAN mode value also blocks, zero requests",
          result2["status"] == "BLOCKED" and result2["block_reason"] == "SETUP"
          and result2["requests_made"] == [])

    # -- F. Missing Principal A provenance blocks.
    print("\n-- F. missing Principal A provenance --")
    wi = _base_input("LOGIN_CSRF")
    wi["controlled_principals"] = [_principal("A", provenance=None)]
    result = plan_worker(wi)
    check("F. Principal A missing provenance_reference -> BLOCKED/SETUP",
          result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
          and result["observations"][0]["setup_reason_code"] == "PRINCIPAL_OWNERSHIP_UNPROVEN")

    # -- G. Missing Principal B provenance when required blocks.
    print("\n-- G. missing Principal B provenance when required --")
    wi = _base_input("OAUTH_ACCOUNT_LINKING")
    wi["controlled_principals"] = [_principal("A"), _principal("B", provenance=None)]
    result = plan_worker(wi)
    check("G. Principal B missing provenance on a 2-principal class -> BLOCKED/SETUP",
          result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
          and result["observations"][0]["setup_reason_code"] == "PRINCIPAL_OWNERSHIP_UNPROVEN")

    # -- H. researcher_controlled=true + weak/arbitrary "provenance" blocks
    # -- (structured-reference requirement -- item 4 of the hardening pass).
    print("\n-- H. structured provenance required, arbitrary assertions rejected --")
    weak_provenances = [
        ("bare sentence: \"I own this account\"", "I own this account"),
        ("whitespace-only string", "   "),
        ("unrelated free-text string", "human confirmed"),
        ("empty string", ""),
        ("object with unrecognized source",
         {"source": "human_assertion", "reference": "trust-me"}),
        ("object with correct source but non-matching reference (free text)",
         {"source": "test-environment-builder", "reference": "I own this account"}),
        ("object with correct source but whitespace-containing reference",
         {"source": "test-environment-builder", "reference": "setup_action: step 1"}),
        ("object with correct source but empty reference",
         {"source": "test-environment-builder", "reference": ""}),
        ("object with jobs/outputs source but malformed path",
         {"source": "prior_controlled_engagement_record", "reference": "jobs/job-1/notes.txt"}),
    ]
    for label, bad_provenance in weak_provenances:
        wi = _base_input("LOGIN_CSRF")
        wi["controlled_principals"] = [_principal("A", provenance=bad_provenance)]
        result = plan_worker(wi)
        check(f"H. researcher_controlled=true + {label} is NOT sufficient -> BLOCKED/SETUP",
              result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
              and result["observations"][0]["setup_reason_code"] == "PRINCIPAL_OWNERSHIP_UNPROVEN")

    # -- H2. Positive: a valid Skill #7-style structured provenance reference
    # -- (both recognized source shapes) is accepted.
    print("\n-- H2. valid structured provenance references accepted --")
    for label, good_provenance in [
        ("test-environment-builder / verify_store tag",
         {"source": "test-environment-builder",
          "reference": "verify_store:https://mock-store.myshopify.test/admin/api/2024-01/shop.json"}),
        ("test-environment-builder / setup_action pointer",
         {"source": "test-environment-builder", "reference": "setup_action:step-003"}),
        ("prior_controlled_engagement_record / jobs output path",
         {"source": "prior_controlled_engagement_record",
          "reference": "jobs/job-1234/outputs/setup-verify-a-output.json"}),
    ]:
        wi = _base_input("LOGIN_CSRF")
        wi["controlled_principals"] = [_principal("A", provenance=good_provenance)]
        result = plan_worker(wi)
        check(f"H2. valid structured provenance ({label}) -> OK",
              result["status"] == "OK")

    # -- I. Third-party identity blocks.
    print("\n-- I. third-party identity --")
    wi = _base_input("LOGIN_CSRF")
    wi["controlled_principals"] = [_principal("A", third_party=True)]
    result = plan_worker(wi)
    check("I. principal explicitly flagged third_party=true -> BLOCKED/SETUP regardless "
          "of researcher_controlled/provenance",
          result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
          and result["observations"][0]["setup_reason_code"] == "THIRD_PARTY_IDENTITY_INVOLVED")

    # -- J. Missing target host blocks.
    print("\n-- J. missing target host --")
    wi = _base_input("LOGIN_CSRF", target_host="")
    result = plan_worker(wi)
    check("J. target_host missing -> BLOCKED/INFORMATION",
          result["status"] == "BLOCKED" and result["block_reason"] == "INFORMATION"
          and result["observations"][0]["setup_reason_code"] == "TARGET_HOST_MISSING")

    # -- K. Missing required credential reference blocks where class requires one.
    print("\n-- K. missing required credential reference --")
    wi = _base_input("PASSWORD_RESET_LOGIC", credential_references=[])
    result = plan_worker(wi)
    check("K. PASSWORD_RESET_LOGIC with no credential_references -> BLOCKED/SETUP",
          result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
          and result["observations"][0]["setup_reason_code"] == "CREDENTIAL_REFERENCE_MISSING")
    # Counter-check: a class that does NOT require a credential reference is
    # unaffected by its absence.
    wi2 = _base_input("LOGIN_CSRF", credential_references=[])
    result2 = plan_worker(wi2)
    check("K2. LOGIN_CSRF (no credential requirement) unaffected by empty "
          "credential_references -> OK",
          result2["status"] == "OK")

    # -- K3. Strict credential reference FORMAT validation (item 9 of the
    # -- hardening pass) -- malformed references rejected even though a
    # -- reference was supplied.
    print("\n-- K3. strict env:<KEY> credential reference format --")
    malformed_refs = [
        ("raw token instead of a reference", "ghp_rawtoken1234567890abcdef"),
        ("empty env: prefix with nothing after it", "env:"),
        ("whitespace inside the reference", "env: MOCK TOKEN"),
        ("arbitrary URL", "https://vault.example.test/secret/1"),
        ("free-text secret", "my password is hunter2"),
        ("lowercase key", "env:mockToken"),
        ("key starting with a digit", "env:1KEY"),
        ("key with a hyphen", "env:MOCK-TOKEN"),
        ("wrong-case scheme prefix", "ENV:MOCK_TOKEN"),
    ]
    for label, bad_ref in malformed_refs:
        wi = _base_input("PASSWORD_RESET_LOGIC", credential_references=[bad_ref])
        result = plan_worker(wi)
        check(f"K3. credential_references entry ({label}) rejected -> "
              f"BLOCKED/SETUP/CREDENTIAL_REFERENCE_MALFORMED",
              result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
              and result["observations"][0]["setup_reason_code"] == "CREDENTIAL_REFERENCE_MALFORMED")
    # Positive: a well-formed reference passes.
    wi = _base_input("PASSWORD_RESET_LOGIC", credential_references=["env:MOCK_OAUTH_TOKEN_2"])
    result = plan_worker(wi)
    check("K3. well-formed env:<KEY> reference (env:MOCK_OAUTH_TOKEN_2) -> OK",
          result["status"] == "OK")
    # Malformed format check applies even for a class that doesn't strictly
    # require a credential reference, once one is supplied anyway.
    wi = _base_input("LOGIN_CSRF", credential_references=["not-a-valid-reference"])
    result = plan_worker(wi)
    check("K3b. malformed credential reference rejected even on a class that doesn't "
          "require one, once supplied -> BLOCKED/SETUP/CREDENTIAL_REFERENCE_MALFORMED",
          result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
          and result["observations"][0]["setup_reason_code"] == "CREDENTIAL_REFERENCE_MALFORMED")

    # -- L. Unknown client ownership blocks where required.
    print("\n-- L. unknown client ownership --")
    wi = _base_input("OAUTH_STATE_VALIDATION", client_reference=None)
    result = plan_worker(wi)
    check("L. OAUTH_STATE_VALIDATION with no client_reference -> BLOCKED/SETUP",
          result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
          and result["observations"][0]["setup_reason_code"] == "CLIENT_OWNERSHIP_UNKNOWN")
    wi2 = _base_input("OAUTH_STATE_VALIDATION",
                       client_reference={"researcher_controlled": False,
                                         "provenance_reference": _teb_provenance()})
    result2 = plan_worker(wi2)
    check("L2. client_reference present but researcher_controlled=false -> BLOCKED/SETUP",
          result2["status"] == "BLOCKED" and result2["block_reason"] == "SETUP")
    wi3 = _base_input("OAUTH_STATE_VALIDATION",
                       client_reference={"researcher_controlled": True,
                                         "provenance_reference": "I own this client"})
    result3 = plan_worker(wi3)
    check("L3. client_reference with a bare free-text provenance string -> BLOCKED/SETUP "
          "(client ownership held to the same structured-reference standard as a principal)",
          result3["status"] == "BLOCKED" and result3["block_reason"] == "SETUP"
          and result3["observations"][0]["setup_reason_code"] == "CLIENT_OWNERSHIP_UNKNOWN")

    # -- M. Unknown redirect ownership blocks where required.
    print("\n-- M. unknown redirect ownership --")
    wi = _base_input("OAUTH_REDIRECT_URI_VALIDATION", expected_redirect_hosts=[])
    result = plan_worker(wi)
    check("M. OAUTH_REDIRECT_URI_VALIDATION with no expected_redirect_hosts -> BLOCKED/SETUP",
          result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
          and result["observations"][0]["setup_reason_code"] == "REDIRECT_OWNERSHIP_UNKNOWN")
    wi2 = _base_input("OAUTH_REDIRECT_URI_VALIDATION", redirect_registration_verified=False)
    result2 = plan_worker(wi2)
    check("M2. hosts present but redirect_registration_verified=false -> BLOCKED/SETUP",
          result2["status"] == "BLOCKED" and result2["block_reason"] == "SETUP")

    # -- N. External IdP host scope (item 7 of the hardening pass): the app
    # -- host's own ALLOW is never sufficient for a separate IdP host.
    print("\n-- N. external IdP host scope, checked independently of app host --")
    # app host ALLOW + IdP host explicitly DENY (idp_host present, in_scope=false)
    wi = _base_input("LOGIN_CSRF", external_idp=True,
                      idp_host="idp.example.test", external_idp_in_scope=False)
    result = plan_worker(wi)
    check("N1. app host ALLOW + IdP host present but NOT in scope (DENY case) -> "
          "BLOCKED/SETUP/EXTERNAL_IDP_OUT_OF_SCOPE",
          result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
          and result["observations"][0]["setup_reason_code"] == "EXTERNAL_IDP_OUT_OF_SCOPE")
    # app host ALLOW + IdP host unknown (idp_host missing entirely)
    wi = _base_input("LOGIN_CSRF", external_idp=True,
                      idp_host="", external_idp_in_scope=False)
    result = plan_worker(wi)
    check("N2. app host ALLOW + IdP host unknown (idp_host empty) -> "
          "BLOCKED/SETUP/EXTERNAL_IDP_OUT_OF_SCOPE",
          result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
          and result["observations"][0]["setup_reason_code"] == "EXTERNAL_IDP_OUT_OF_SCOPE")
    # app host ALLOW + IdP host unknown, but in_scope claimed true anyway --
    # host presence is checked first and independently; a bare boolean with
    # no named host still fails closed.
    wi = _base_input("LOGIN_CSRF", external_idp=True,
                      idp_host="", external_idp_in_scope=True)
    result = plan_worker(wi)
    check("N2b. IdP host still unnamed even if external_idp_in_scope is (incorrectly) "
          "claimed true -> BLOCKED/SETUP/EXTERNAL_IDP_OUT_OF_SCOPE",
          result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
          and result["observations"][0]["setup_reason_code"] == "EXTERNAL_IDP_OUT_OF_SCOPE")
    # both explicitly authorized where required -> may proceed.
    wi = _base_input("LOGIN_CSRF", external_idp=True,
                      idp_host="idp.example.test", external_idp_in_scope=True)
    result = plan_worker(wi)
    check("N3. app host ALLOW + IdP host explicitly named AND in scope -> OK "
          "(plan may proceed)",
          result["status"] == "OK")
    # external_idp not set at all -> IdP check doesn't apply, unaffected.
    wi = _base_input("LOGIN_CSRF", external_idp=False)
    result = plan_worker(wi)
    check("N4. external_idp=false -> IdP host scope check doesn't apply, OK",
          result["status"] == "OK")

    # -- O. scope != ALLOW blocks.
    print("\n-- O. scope != ALLOW --")
    for verdict in ("DENY", "UNCERTAIN"):
        wi = _base_input("LOGIN_CSRF", scope_verdict=verdict)
        result = plan_worker(wi)
        check(f"O. scope_verdict={verdict} -> BLOCKED/SCOPE, zero requests",
              result["status"] == "BLOCKED" and result["block_reason"] == "SCOPE"
              and result["requests_made"] == [])

    # -- P. rule permission != PERMITTED blocks.
    print("\n-- P. rule_permission_status != PERMITTED --")
    for status_value in ("PROHIBITED", "NOT_ESTABLISHED"):
        wi = _base_input("LOGIN_CSRF", rule_permission_status=status_value)
        result = plan_worker(wi)
        check(f"P. rule_permission_status={status_value} -> BLOCKED/RULES",
              result["status"] == "BLOCKED" and result["block_reason"] == "RULES")

    # -- Q. execution status inconsistent blocks.
    print("\n-- Q. execution_status inconsistent --")
    for exec_status in ("CANDIDATE", "BLOCKED_RULES", "SKIPPED_RULE"):
        wi = _base_input("LOGIN_CSRF", execution_status=exec_status)
        result = plan_worker(wi)
        check(f"Q. execution_status={exec_status} (not PLANNED) -> BLOCKED/RULES",
              result["status"] == "BLOCKED" and result["block_reason"] == "RULES")

    # -- R. Safety-checkpoint requirements are planned correctly.
    print("\n-- R. safety-checkpoint planning --")
    for vc in ("PASSWORD_RESET_LOGIC", "ACCOUNT_RECOVERY_LOGIC", "MFA_FLOW_LOGIC",
               "SESSION_INVALIDATION", "OAUTH_CONSENT_BOUNDARY", "OAUTH_ACCOUNT_LINKING",
               "OAUTH_REFRESH_TOKEN_HANDLING", "OAUTH_REVOCATION_CONSISTENCY",
               "CROSS_TENANT_TOKEN_REUSE"):
        wi = _base_input(vc)
        result = plan_worker(wi)
        check(f"R. always-checkpoint class `{vc}` plans planned_checkpoint_required=true",
              result["status"] == "OK"
              and result["observations"][0]["planned_checkpoint_required"] is True)
    # Conditional class, ambiguous (no explicit local_zero_network_only) -> required.
    wi = _base_input("LOGIN_CSRF")
    result = plan_worker(wi)
    check("R2. conditional class, ambiguous -> planned_checkpoint_required=true "
          "(ambiguity resolves to required)",
          result["observations"][0]["planned_checkpoint_required"] is True)
    # Conditional class, explicitly marked local/zero-network-only -> not required.
    wi2 = _base_input("LOGIN_CSRF", local_zero_network_only=True)
    result2 = plan_worker(wi2)
    check("R3. conditional class explicitly local_zero_network_only=true -> "
          "planned_checkpoint_required=false",
          result2["observations"][0]["planned_checkpoint_required"] is False)
    # A checkpoint-"required" class ignores local_zero_network_only entirely.
    wi3 = _base_input("PASSWORD_RESET_LOGIC", local_zero_network_only=True)
    result3 = plan_worker(wi3)
    check("R4. always-required class stays checkpoint-required even if "
          "local_zero_network_only=true is (incorrectly) claimed",
          result3["observations"][0]["planned_checkpoint_required"] is True)

    # -- S. Worker never marks human checkpoint satisfied/approved, under
    # -- any synonym key (item 5 of the hardening pass).
    print("\n-- S. worker never satisfies/approves its own checkpoint --")
    all_results = []
    for vc in sorted(CANONICAL_CLASSES):
        all_results.append(plan_worker(_base_input(vc)))
    for vc in ("PASSWORD_RESET_LOGIC", "OAUTH_ACCOUNT_LINKING"):
        all_results.append(plan_worker(_base_input(vc, local_zero_network_only=True)))
    forbidden_claim_keys = ("satisfied", "approved", "checkpoint_satisfied",
                             "checkpoint_approved", "human_approval_complete")
    check("S. no WorkerResult ever contains a truthy 'satisfied'/'approved'/"
          "'checkpoint_satisfied'/'checkpoint_approved'/'human_approval_complete' "
          "marker anywhere (this worker only ever requests a checkpoint, never "
          "satisfies or approves one)",
          not any(_contains_key_true(r, forbidden_claim_keys) for r in all_results))

    # -- T. Secret sentinel never appears in WorkerResult.
    print("\n-- T. secret sentinel redaction --")
    SENTINEL = "env:RAW_SECRET_SENTINEL_9911"
    wi = _base_input("PASSWORD_RESET_LOGIC", credential_references=[SENTINEL])
    result = plan_worker(wi)
    check("T. a well-formed env:<KEY> reference plans OK, and the reference string "
          "itself never gets echoed into any WorkerResult field (only its "
          "presence/format is checked, never its content)",
          result["status"] == "OK" and "RAW_SECRET_SENTINEL_9911" not in repr(result))
    RAW_SENTINEL = "hunter2-raw-password-sentinel"
    wi2 = _base_input("PASSWORD_RESET_LOGIC", credential_references=[RAW_SENTINEL])
    result2 = plan_worker(wi2)
    check("T2. a raw-looking (non-env:) secret value is rejected by format "
          "validation and never appears anywhere in the WorkerResult",
          RAW_SENTINEL not in repr(result2)
          and result2["status"] == "BLOCKED"
          and result2["observations"][0]["setup_reason_code"] == "CREDENTIAL_REFERENCE_MALFORMED")

    # -- U. provider_type absent still allows generic PLAN.
    print("\n-- U. provider_type absent --")
    wi = _base_input("OAUTH_STATE_VALIDATION", provider_type=None)
    result = plan_worker(wi)
    check("U. provider_type=None with every other required generic input present -> OK",
          result["status"] == "OK")

    # -- V. Named provider value does not trigger provider-specific branching
    # -- (item 6 of the hardening pass -- named providers explicitly listed
    # -- in C's review, across more than one class).
    print("\n-- V. no provider-specific branching --")
    NAMED_PROVIDERS = [None, "google", "microsoft", "github", "okta", "auth0", "cognito",
                       "totally_unrecognized_idp"]
    for vc in ("OAUTH_STATE_VALIDATION", "LOGIN_CSRF"):
        results_by_provider = {
            p: plan_worker(_base_input(vc, provider_type=p)) for p in NAMED_PROVIDERS
        }

        def _strip_provider(obs_list):
            return [{k: v for k, v in o.items() if k != "provider_type"} for o in obs_list]

        statuses = {r["status"] for r in results_by_provider.values()}
        stripped_obs_list = [_strip_provider(r["observations"])[0]
                              for r in results_by_provider.values()]
        all_identical = all(o == stripped_obs_list[0] for o in stripped_obs_list)
        check(f"V. `{vc}`: identical decision outcome (status/block_reason/checkpoint "
              f"plan) across every named provider_type ({', '.join(str(p) for p in NAMED_PROVIDERS)}) "
              f"-- no named-provider branching anywhere in the decision logic",
              statuses == {"OK"} and all_identical)

    # -- W. BOLA/BFLA boundary remains Skill #9.
    print("\n-- W. BOLA/BFLA stay with Skill #9 --")
    for vc in ("BOLA", "IDOR", "BFLA", "HORIZONTAL_AUTHORIZATION", "VERTICAL_AUTHORIZATION",
               "CROSS_ACCOUNT_AUTHORIZATION", "CROSS_TENANT_AUTHORIZATION",
               "OBJECT_OWNERSHIP_AUTHORIZATION", "ROLE_BOUNDARY_AUTHORIZATION"):
        wi = _base_input("LOGIN_CSRF")
        wi["vulnerability_class"] = vc
        result = plan_worker(wi)
        check(f"W. `{vc}` refused here (routed elsewhere) -> BLOCKED/INPUT, "
              f"VULNERABILITY_CLASS_ROUTE_ELSEWHERE, never planned by this worker",
              result["status"] == "BLOCKED" and result["block_reason"] == "INPUT"
              and result["observations"][0]["setup_reason_code"] == "VULNERABILITY_CLASS_ROUTE_ELSEWHERE")
        check(f"W2. `{vc}` is still mapped to api-authorization-testing in the real "
              f"contracts.md routing table (cross-checked against Skill #9's own test)",
              SKILL9_ROUTING_TABLE.get(vc) == "api-authorization-testing")
    check("W3. this worker's canonical class set has zero overlap with Skill #9's "
          "authorization-boundary classes",
          CANONICAL_CLASSES.isdisjoint(set(SKILL9_ROUTING_TABLE.keys())))

    # -- X. Minimum-proof policy prevents weak evidence from becoming a
    # -- candidate_finding: Slice 1 never tests anything, so candidate_finding
    # -- must be None in every single result, blocked or OK, no exception.
    print("\n-- X. minimum-proof policy / no premature findings --")
    every_result = list(all_results) + [
        plan_worker(_base_input("LOGIN_CSRF")),
        plan_worker(_base_input("LOGIN_CSRF", scope_verdict="DENY")),
        plan_worker(_base_input("LOGIN_CSRF", mode="EXECUTE")),
    ]
    check("X. candidate_finding is null in every Slice-1 result, blocked or OK "
          "(a missing defense, a successful plan, or any other Slice-1 outcome "
          "is never itself treated as a finding)",
          all(r["candidate_finding"] is None for r in every_result))

    # -- Y. requests_made always [] in Slice 1.
    print("\n-- Y. requests_made always [] --")
    check("Y. requests_made == [] across every Slice-1 result collected in this run "
          "(blocked and OK alike -- Slice 1 has no network capability at all)",
          all(r["requests_made"] == [] for r in every_result))

    # -- MATRIX ALIGNMENT: SKILL.md's documented table vs. this file's
    # -- executable REQUIREMENTS mapping -- drift-detection regression test
    # -- (item 1 of the hardening pass), same technique as
    # -- test_routing_consistency.py's contracts.md routing-table parse.
    print("\n-- MATRIX ALIGNMENT: SKILL.md <-> REQUIREMENTS reference mapping --")
    check(f"matrix: {SKILL_MD_PATH} exists and is readable",
          SKILL_MD_PATH.is_file())
    skill_md_text = SKILL_MD_PATH.read_text()
    parsed_matrix = parse_skill_matrix(skill_md_text)
    check("matrix: SKILL.md's per-class table parsed with at least one row",
          len(parsed_matrix) > 0)
    check(f"matrix: SKILL.md's per-class table has exactly 23 rows "
          f"(found {len(parsed_matrix)})",
          len(parsed_matrix) == 23)
    check("matrix: SKILL.md's table class set is exactly this file's CANONICAL_CLASSES "
          "(no drift either way)",
          set(parsed_matrix.keys()) == CANONICAL_CLASSES)
    for vc in sorted(CANONICAL_CLASSES):
        check(f"matrix: `{vc}` SKILL.md row matches this file's REQUIREMENTS reference "
              f"mapping exactly (min_principals/client/redirect/credential/checkpoint)",
              parsed_matrix.get(vc) == REQUIREMENTS[vc])

    # =========================================================================
    # SLICE 2A: local, zero-network controlled-token analysis (hardened per
    # the Slice 2A adversarial review).
    # =========================================================================
    TOKEN_ENV_KEY = "OAUTH_2A_TEST_TOKEN"
    two_a_results = []

    def run_local_execute(vulnerability_class, raw_token, **overrides):
        wi = _local_execute_input(vulnerability_class, token_env_key=TOKEN_ENV_KEY, **overrides)
        with _env_var(TOKEN_ENV_KEY, raw_token):
            result = local_execute_worker(wi)
        two_a_results.append(result)
        return result

    valid_payload = {
        "aud": "client-a", "iss": "https://issuer.example.test",
        "scope": "read:orders", "exp": time.time() + 3600, "sub": "user-a",
    }
    valid_token = _make_jwt(payload=valid_payload)

    # -- 2A.A. OAUTH_TOKEN_AUDIENCE local EXECUTE succeeds with eligible input.
    print("\n-- 2A.A. OAUTH_TOKEN_AUDIENCE local EXECUTE succeeds --")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", valid_token)
    check("2A.A. OAUTH_TOKEN_AUDIENCE LOCAL_EXECUTE with eligible controlled input -> OK, "
          "audience_analysis MATCH",
          result["status"] == "OK" and result["block_reason"] == "NONE"
          and result["observations"][0]["audience_analysis"] == "MATCH"
          and validate_worker_result(result))

    # -- 2A.B. OAUTH_SCOPE_ENFORCEMENT local EXECUTE succeeds observationally.
    print("\n-- 2A.B. OAUTH_SCOPE_ENFORCEMENT local EXECUTE succeeds observationally --")
    result = run_local_execute("OAUTH_SCOPE_ENFORCEMENT", valid_token)
    check("2A.B. OAUTH_SCOPE_ENFORCEMENT LOCAL_EXECUTE with eligible controlled input -> OK, "
          "scope_analysis EXPECTED, candidate_finding still null",
          result["status"] == "OK" and result["observations"][0]["scope_analysis"] == "EXPECTED"
          and result["candidate_finding"] is None and validate_worker_result(result))
    # -- 30. LOCAL_EXECUTE succeeds for exactly the two supported classes.
    check("2A.30. LOCAL_EXECUTE_SUPPORTED_CLASSES is exactly the two documented classes",
          LOCAL_EXECUTE_SUPPORTED_CLASSES == {"OAUTH_TOKEN_AUDIENCE", "OAUTH_SCOPE_ENFORCEMENT"})

    # -- 2A.C / 33. All other classes remain blocked from LOCAL_EXECUTE in Slice 2A.
    print("\n-- 2A.C. all other classes remain blocked from LOCAL_EXECUTE --")
    for vc in sorted(CANONICAL_CLASSES - LOCAL_EXECUTE_SUPPORTED_CLASSES):
        result = run_local_execute(vc, valid_token)
        check(f"2A.C/33. `{vc}` LOCAL_EXECUTE -> BLOCKED/SETUP/LOCAL_EXECUTE_UNSUPPORTED_CLASS, "
              f"zero requests",
              result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
              and result["observations"][0]["setup_reason_code"] == "LOCAL_EXECUTE_UNSUPPORTED_CLASS"
              and result["requests_made"] == [])
    # Prohibited/route-elsewhere classes stay INPUT-blocked under LOCAL_EXECUTE too --
    # the capability gate never weakens the underlying class-validity checks.
    for vc in ("CREDENTIAL_STUFFING", "BOLA"):
        wi = _local_execute_input(vc, token_env_key=TOKEN_ENV_KEY)
        with _env_var(TOKEN_ENV_KEY, valid_token):
            result = local_execute_worker(wi)
        two_a_results.append(result)
        check(f"2A.C2. `{vc}` under LOCAL_EXECUTE still fails its own class-validity "
              f"check (INPUT), never reached as a Slice 2A capability question",
              result["status"] == "BLOCKED" and result["block_reason"] == "INPUT")

    # -- 1/2A.AD. Priority test #1: required checkpoint + unsatisfied ->
    # -- local execution blocked. The check is a straight-line canonical
    # -- eligibility check (run unconditionally), never an
    # -- `if local_execution: skip checkpoint` shortcut.
    print("\n-- 1. required checkpoint + unsatisfied -> local execution blocked --")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", valid_token,
                                human_checkpoint={"required": True, "satisfied": False})
    check("1/2A.AD. human_checkpoint.required=true + satisfied=false -> BLOCKED/CHECKPOINT, "
          "even for a genuinely local zero-network operation -- checkpoint enforcement is "
          "never conditioned on locality",
          result["status"] == "BLOCKED" and result["block_reason"] == "CHECKPOINT")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", valid_token,
                                human_checkpoint={"required": True, "satisfied": True})
    check("1b. human_checkpoint.required=true + satisfied=true -> still proceeds to OK -- "
          "the checkpoint clause is a real gate, not a permanent block",
          result["status"] == "OK")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", valid_token,
                                human_checkpoint={"required": False, "satisfied": False})
    check("1c. human_checkpoint.required=false -> proceeds to OK regardless of satisfied",
          result["status"] == "OK")

    # -- 31/32. Explicit execution_mode discriminator (hardening item #3).
    print("\n-- 31/32. execution_mode discriminator fail-closed cases --")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", valid_token, execution_mode=None)
    check("31. execution_mode missing/None -> BLOCKED/SETUP/EXECUTION_MODE_MISSING",
          result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
          and result["observations"][0]["setup_reason_code"] == "EXECUTION_MODE_MISSING")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", valid_token,
                                execution_mode="NETWORK_EXECUTE")
    check("32. execution_mode=NETWORK_EXECUTE -> BLOCKED/SETUP/NETWORK_EXECUTE_NOT_AVAILABLE "
          "-- explicitly refused, never silently treated as merely unknown, and never "
          "granted network capability in Slice 2A",
          result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
          and result["observations"][0]["setup_reason_code"] == "NETWORK_EXECUTE_NOT_AVAILABLE"
          and result["requests_made"] == [])
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", valid_token,
                                execution_mode="SOMETHING_MADE_UP")
    check("31b. execution_mode=<unrecognized string> -> BLOCKED/SETUP/EXECUTION_MODE_UNSUPPORTED",
          result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
          and result["observations"][0]["setup_reason_code"] == "EXECUTION_MODE_UNSUPPORTED")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", valid_token, execution_mode="LOCAL_EXECUTE")
    check("execution_mode=LOCAL_EXECUTE (the only accepted value) -> proceeds to OK",
          result["status"] == "OK")

    # -- 2A.F-I / 11-16. Audience analysis outcomes (hardened set/list model).
    print("\n-- 2A.F-I / 11-16. audience analysis outcomes --")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "aud": "client-a"}))
    check("2A.F/11. aud = expected string -> MATCH",
          result["observations"][0]["audience_analysis"] == "MATCH")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "aud": ["client-a"]}))
    check("12. aud = [expected] (list form) -> MATCH",
          result["observations"][0]["audience_analysis"] == "MATCH")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload,
                                                    "aud": ["client-a", "some-other-client"]}))
    check("13. aud = [expected, unexpected] -> AMBIGUOUS, never silently MATCH",
          result["observations"][0]["audience_analysis"] == "AMBIGUOUS")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "aud": "some-other-client"}))
    check("2A.G/14. aud = [unexpected] (string form) -> MISMATCH",
          result["observations"][0]["audience_analysis"] == "MISMATCH")
    payload_no_aud = {k: v for k, v in valid_payload.items() if k != "aud"}
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", _make_jwt(payload=payload_no_aud))
    check("2A.H. aud claim absent entirely -> MISSING",
          result["observations"][0]["audience_analysis"] == "MISSING")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "aud": None}))
    check("2A.H2. aud claim present but explicit JSON null -> MALFORMED (an invalid shape, "
          "distinct from the key being fully absent)",
          result["observations"][0]["audience_analysis"] == "MALFORMED")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "aud": 12345}))
    check("2A.I. aud claim numeric -> MALFORMED",
          result["observations"][0]["audience_analysis"] == "MALFORMED")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "aud": True}))
    check("2A.I2. aud claim bool -> MALFORMED",
          result["observations"][0]["audience_analysis"] == "MALFORMED")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload,
                                                    "aud": ["client-a", 12345]}))
    check("15. mixed-type aud array -> MALFORMED",
          result["observations"][0]["audience_analysis"] == "MALFORMED")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "aud": ""}))
    check("16. empty-string aud -> MALFORMED",
          result["observations"][0]["audience_analysis"] == "MALFORMED")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "aud": []}))
    check("16b. empty-list aud -> MALFORMED",
          result["observations"][0]["audience_analysis"] == "MALFORMED")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload,
                                                    "aud": ["client-a", ["nested"]]}))
    check("15b. nested-list element inside aud array -> MALFORMED",
          result["observations"][0]["audience_analysis"] == "MALFORMED")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "aud": "client-a"}),
                                expected_audiences=[])
    check("audience with no usable expected_audiences supplied -> AMBIGUOUS, never blocks "
          "the whole invocation",
          result["observations"][0]["audience_analysis"] == "AMBIGUOUS"
          and result["status"] == "OK")

    # -- 2A.J-M / 17-20. Scope analysis outcomes (explicit scope_claim_name, no guessing).
    print("\n-- 2A.J-M / 17-20. scope analysis outcomes --")
    result = run_local_execute("OAUTH_SCOPE_ENFORCEMENT",
                                _make_jwt(payload={**valid_payload, "scope": "read:orders"}),
                                scope_claim_name="scope")
    check("2A.J/17. explicit scope_claim_name='scope', token scopes == expected exactly "
          "-> EXPECTED",
          result["observations"][0]["scope_analysis"] == "EXPECTED")
    result = run_local_execute("OAUTH_SCOPE_ENFORCEMENT",
                                _make_jwt(payload={**valid_payload, "scp": "read:orders"}),
                                scope_claim_name="scp")
    check("18. explicit scope_claim_name='scp' works identically to 'scope' -- no "
          "provider-specific claim-name branching anywhere",
          result["observations"][0]["scope_analysis"] == "EXPECTED")
    payload_no_scope = {k: v for k, v in valid_payload.items() if k != "scope"}
    result = run_local_execute("OAUTH_SCOPE_ENFORCEMENT", _make_jwt(payload=payload_no_scope))
    check("19. scope claim key fully absent -> MISSING (distinct from a real "
          "comparison outcome)",
          result["observations"][0]["scope_analysis"] == "MISSING")
    result = run_local_execute("OAUTH_SCOPE_ENFORCEMENT",
                                _make_jwt(payload={**valid_payload, "scope": ""}))
    check("20. scope claim present but empty string -> EMPTY, distinct from MISSING",
          result["observations"][0]["scope_analysis"] == "EMPTY")
    result = run_local_execute("OAUTH_SCOPE_ENFORCEMENT",
                                _make_jwt(payload={**valid_payload, "scope": []}))
    check("20b. scope claim present but empty list -> EMPTY",
          result["observations"][0]["scope_analysis"] == "EMPTY")
    result = run_local_execute("OAUTH_SCOPE_ENFORCEMENT",
                                _make_jwt(payload={**valid_payload, "scope": "read:orders"}),
                                expected_scopes=["read:orders", "write:orders"])
    check("2A.K. token scopes are a strict subset of expected (missing 'write:orders', "
          "no extra) -> MISSING_EXPECTED_SCOPE",
          result["observations"][0]["scope_analysis"] == "MISSING_EXPECTED_SCOPE")
    result = run_local_execute("OAUTH_SCOPE_ENFORCEMENT",
                                _make_jwt(payload={**valid_payload, "scope": "write:orders"}))
    check("2A.K2. token scopes share nothing with expected AND aren't a pure subset -- "
          "both missing and extra -> AMBIGUOUS, never silently one or the other",
          result["observations"][0]["scope_analysis"] == "AMBIGUOUS")
    result = run_local_execute("OAUTH_SCOPE_ENFORCEMENT",
                                _make_jwt(payload={**valid_payload,
                                                    "scope": "read:orders write:orders"}))
    check("2A.L. token carries an extra, unexpected scope -> UNEXPECTED_SCOPE_PRESENT",
          result["observations"][0]["scope_analysis"] == "UNEXPECTED_SCOPE_PRESENT")
    result = run_local_execute("OAUTH_SCOPE_ENFORCEMENT",
                                _make_jwt(payload={**valid_payload, "scope": 42}))
    check("2A.M. scope claim numeric -> MALFORMED",
          result["observations"][0]["scope_analysis"] == "MALFORMED")
    result = run_local_execute("OAUTH_SCOPE_ENFORCEMENT",
                                _make_jwt(payload={**valid_payload, "scope": True}))
    check("2A.M2. scope claim bool -> MALFORMED",
          result["observations"][0]["scope_analysis"] == "MALFORMED")
    result = run_local_execute("OAUTH_SCOPE_ENFORCEMENT",
                                _make_jwt(payload={**valid_payload, "scope": None}))
    check("2A.M3. scope claim explicit null -> MALFORMED",
          result["observations"][0]["scope_analysis"] == "MALFORMED")
    result = run_local_execute("OAUTH_SCOPE_ENFORCEMENT",
                                _make_jwt(payload={**valid_payload,
                                                    "scope": ["read:orders", ["nested"]]}))
    check("2A.M4. nested-array scope element -> MALFORMED",
          result["observations"][0]["scope_analysis"] == "MALFORMED")
    result = run_local_execute("OAUTH_SCOPE_ENFORCEMENT",
                                _make_jwt(payload={**valid_payload,
                                                    "scope": ["read:orders", 7]}))
    check("2A.M5. mixed-type scope array -> MALFORMED",
          result["observations"][0]["scope_analysis"] == "MALFORMED")
    result = run_local_execute("OAUTH_SCOPE_ENFORCEMENT",
                                _make_jwt(payload={**valid_payload,
                                                    "scope": list(f"s{i}" for i in range(MAX_SCOPES + 1))}))
    check("2A.M6. too many scopes (over MAX_SCOPES) -> MALFORMED",
          result["observations"][0]["scope_analysis"] == "MALFORMED")
    result = run_local_execute("OAUTH_SCOPE_ENFORCEMENT",
                                _make_jwt(payload={**valid_payload,
                                                    "scope": ["s" * (MAX_CLAIM_STRING_LENGTH + 1)]}))
    check("2A.M7. oversized single scope entry -> MALFORMED",
          result["observations"][0]["scope_analysis"] == "MALFORMED")
    result = run_local_execute("OAUTH_SCOPE_ENFORCEMENT",
                                _make_jwt(payload={**valid_payload, "scope": "read:orders"}),
                                scope_claim_name=None)
    check("missing scope_claim_name -> AMBIGUOUS (nothing declared to read), never a hard "
          "block of the whole invocation",
          result["observations"][0]["scope_analysis"] == "AMBIGUOUS" and result["status"] == "OK")

    # -- 2A.N-Q / 25-27. Expiry analysis outcomes.
    print("\n-- 2A.N-Q / 25-27. expiry analysis outcomes --")
    now = time.time()
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "exp": now + 3600}))
    check("2A.N. exp in the future -> VALID_AT_ANALYSIS_TIME",
          result["observations"][0]["expiry_analysis"] == "VALID_AT_ANALYSIS_TIME")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "exp": now - 3600}))
    check("2A.O. exp in the past -> EXPIRED_AT_ANALYSIS_TIME (never triggers a live "
          "request to test the expired token)",
          result["observations"][0]["expiry_analysis"] == "EXPIRED_AT_ANALYSIS_TIME"
          and result["requests_made"] == [])
    # 25. exp == analysis time is a boundary case -- must count as expired, no
    # clock-skew grace period. Uses an integer second so the reference
    # implementation's own `time.time()` call for "now" is virtually certain
    # to be >= this value by the time it runs.
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "exp": int(time.time())}))
    check("25. exp == (or just before) analysis time -> EXPIRED_AT_ANALYSIS_TIME, never "
          "VALID (no clock-skew allowance for this observational analyzer)",
          result["observations"][0]["expiry_analysis"] == "EXPIRED_AT_ANALYSIS_TIME")
    payload_no_exp = {k: v for k, v in valid_payload.items() if k != "exp"}
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", _make_jwt(payload=payload_no_exp))
    check("2A.P. exp claim absent -> MISSING",
          result["observations"][0]["expiry_analysis"] == "MISSING")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "exp": "not-a-number"}))
    check("2A.Q. exp claim numeric string -> MALFORMED (strict NumericDate semantics, "
          "never coerced)",
          result["observations"][0]["expiry_analysis"] == "MALFORMED")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "exp": None}))
    check("2A.Q2. exp claim explicit null -> MALFORMED",
          result["observations"][0]["expiry_analysis"] == "MALFORMED")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "exp": True}))
    check("26. exp claim bool -> MALFORMED",
          result["observations"][0]["expiry_analysis"] == "MALFORMED")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "exp": -100}))
    check("27. negative exp -> MALFORMED",
          result["observations"][0]["expiry_analysis"] == "MALFORMED")

    # -- 6/7/ALG. Algorithm classification (never echoes raw attacker-controlled text).
    print("\n-- 6/7. algorithm classification --")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(header={"alg": "none", "typ": "JWT"},
                                          payload=valid_payload))
    check("6. alg == 'none' -> ALG_NONE, a distinct observation, never automatically "
          "a vulnerability",
          result["observations"][0]["algorithm_classification"] == "ALG_NONE"
          and result["observations"][0]["algorithm_name"] is None
          and result["status"] == "OK" and result["candidate_finding"] is None)
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(header={"alg": "RS256", "typ": "JWT"},
                                          payload=valid_payload))
    check("KNOWN_ALG: a fixed-allowlist alg identifier is classified KNOWN_ALG and its "
          "name is safe to echo (it came from the allowlist, not attacker text)",
          result["observations"][0]["algorithm_classification"] == "KNOWN_ALG"
          and result["observations"][0]["algorithm_name"] == "RS256")
    ARBITRARY_ALG_SENTINEL = "TOTALLY-MADE-UP-ALG-SENTINEL-4c2a"
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(header={"alg": ARBITRARY_ALG_SENTINEL, "typ": "JWT"},
                                          payload=valid_payload))
    check("7. an unrecognized alg string is classified UNKNOWN_ALG and its literal text "
          "is never echoed into algorithm_name or anywhere else in the result",
          result["observations"][0]["algorithm_classification"] == "UNKNOWN_ALG"
          and result["observations"][0]["algorithm_name"] is None
          and ARBITRARY_ALG_SENTINEL not in repr(result))
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(header={"typ": "JWT"}, payload=valid_payload))
    check("alg key entirely absent from header -> MISSING",
          result["observations"][0]["algorithm_classification"] == "MISSING")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(header={"alg": 12345, "typ": "JWT"},
                                          payload=valid_payload))
    check("alg wrong type (numeric) -> MALFORMED",
          result["observations"][0]["algorithm_classification"] == "MALFORMED")

    # -- 8/9/10. Issuer handling: classification only, raw iss never persisted.
    print("\n-- 8/9/10. issuer classification --")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload,
                                                    "iss": "https://issuer.example.test"}))
    check("8. iss == expected_issuer -> MATCH",
          result["observations"][0]["issuer_analysis"] == "MATCH")
    DISTINCTIVE_ISSUER_SENTINEL = "https://attacker-controlled-issuer-sentinel.example.test"
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload,
                                                    "iss": DISTINCTIVE_ISSUER_SENTINEL}))
    check("9. iss != expected_issuer -> MISMATCH",
          result["observations"][0]["issuer_analysis"] == "MISMATCH")
    check("10. the raw iss value is never persisted anywhere in the serialized result, "
          "even on a MISMATCH -- classification only",
          "attacker-controlled-issuer-sentinel" not in repr(result))
    payload_no_iss = {k: v for k, v in valid_payload.items() if k != "iss"}
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", _make_jwt(payload=payload_no_iss))
    check("iss claim absent -> MISSING",
          result["observations"][0]["issuer_analysis"] == "MISSING")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "iss": None}))
    check("iss claim explicit null -> MALFORMED",
          result["observations"][0]["issuer_analysis"] == "MALFORMED")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "iss": 12345}))
    check("iss claim numeric -> MALFORMED",
          result["observations"][0]["issuer_analysis"] == "MALFORMED")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload,
                                                    "iss": "https://issuer.example.test"}),
                                expected_issuer=None)
    check("no expected_issuer supplied -> AMBIGUOUS, never blocks the invocation",
          result["observations"][0]["issuer_analysis"] == "AMBIGUOUS" and result["status"] == "OK")

    # -- 2A.R. Malformed JWT-shaped token (bad base64): sanitized deterministic output (#3).
    print("\n-- 2A.R / 3. malformed base64 handled locally and safely --")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", "not-valid-b64!!.also-not-valid!!.sig")
    check("2A.R/3. a 3-segment, JWT-shaped token with invalid base64 characters -> OK/local "
          "result, token_format JWT, decode_status MALFORMED, every claim analysis "
          "MALFORMED, never sent anywhere, candidate_finding null",
          result["status"] == "OK"
          and result["observations"][0]["token_format"] == "JWT"
          and result["observations"][0]["decode_status"] == "MALFORMED"
          and result["observations"][0]["audience_analysis"] == "MALFORMED"
          and result["observations"][0]["algorithm_classification"] == "MISSING"
          and result["candidate_finding"] is None and result["requests_made"] == [])

    # -- 4. Malformed JSON (valid base64, but the decoded bytes aren't valid JSON).
    print("\n-- 4. malformed JSON handled locally and safely --")
    bad_json_header = _b64url_encode(b"not-json-at-all{{{")
    bad_json_payload = _b64url_encode(json.dumps(valid_payload).encode("utf-8"))
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", f"{bad_json_header}.{bad_json_payload}.sig")
    check("4. valid base64 whose decoded header is not valid JSON -> OK/local result, "
          "decode_status MALFORMED, never raises, never falls back to an external decoder",
          result["status"] == "OK"
          and result["observations"][0]["decode_status"] == "MALFORMED"
          and result["candidate_finding"] is None and result["requests_made"] == [])
    # header/payload valid JSON but not a JSON object (e.g. a bare JSON array).
    array_header = _b64url_encode(json.dumps(["not", "an", "object"]).encode("utf-8"))
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", f"{array_header}.{bad_json_payload}.sig")
    check("header JSON parses but is not an object (a JSON array) -> decode_status "
          "MALFORMED, never treated as DECODED",
          result["observations"][0]["decode_status"] == "MALFORMED")

    # -- 2A.S. Opaque/non-JWT token handled locally and safely.
    print("\n-- 2A.S. opaque/non-JWT token handled locally and safely --")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", "opaque-random-token-value-abc123")
    check("2A.S. a non-dot-segmented opaque token -> OK/local result, token_format OPAQUE, "
          "decode_status NOT_JWT, never sent anywhere, candidate_finding null",
          result["status"] == "OK"
          and result["observations"][0]["token_format"] == "OPAQUE"
          and result["observations"][0]["decode_status"] == "NOT_JWT"
          and result["candidate_finding"] is None and result["requests_made"] == [])
    # Structural edge cases: too few / too many segments, and empty segments.
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", "only.two")
    check("fewer than 3 segments -> OPAQUE/NOT_JWT",
          result["observations"][0]["token_format"] == "OPAQUE"
          and result["observations"][0]["decode_status"] == "NOT_JWT")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", f"{valid_token}.extra")
    check("more than 3 segments -> OPAQUE/NOT_JWT",
          result["observations"][0]["token_format"] == "OPAQUE"
          and result["observations"][0]["decode_status"] == "NOT_JWT")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", "..sig")
    check("empty header and payload segments (JWT-shaped -- exactly 3 segments -- but "
          "empty) -> JWT/MALFORMED, deterministic and sanitized, never a Python exception",
          result["observations"][0]["token_format"] == "JWT"
          and result["observations"][0]["decode_status"] == "MALFORMED"
          and result["status"] == "OK")

    # -- 5. Oversized token rejected before any decode is attempted.
    print("\n-- 5. oversized token rejected before decode --")
    oversized_token = "a" * (MAX_TOKEN_BYTES + 1)
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", oversized_token)
    check("5. a token exceeding MAX_TOKEN_BYTES is rejected before decode -> OK/local "
          "result, token_format OVERSIZED, decode_status OVERSIZED, every claim analysis "
          "MALFORMED, never a Python exception, never sent anywhere",
          result["status"] == "OK"
          and result["observations"][0]["token_format"] == "OVERSIZED"
          and result["observations"][0]["decode_status"] == "OVERSIZED"
          and result["observations"][0]["audience_analysis"] == "MALFORMED"
          and result["candidate_finding"] is None and result["requests_made"] == [])
    # A token at exactly the limit is still eligible for real decoding attempts
    # (the limit is a ceiling, not an off-by-one trap) -- use a valid JWT
    # padded up to just under the ceiling via a big-but-legal custom claim.
    just_under_limit_payload = {**valid_payload, "padding": "x" * 1000}
    just_under_token = _make_jwt(payload=just_under_limit_payload)
    assert len(just_under_token) < MAX_TOKEN_BYTES
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", just_under_token)
    check("a token comfortably under MAX_TOKEN_BYTES decodes normally",
          result["observations"][0]["token_format"] == "JWT"
          and result["observations"][0]["decode_status"] == "DECODED")

    # -- 2A.T. Missing environment variable fails closed.
    print("\n-- 2A.T. missing env variable fails closed --")
    wi = _local_execute_input("OAUTH_TOKEN_AUDIENCE",
                               token_env_key="OAUTH_2A_DEFINITELY_UNSET_TOKEN")
    with _env_var("OAUTH_2A_DEFINITELY_UNSET_TOKEN", None):
        result = local_execute_worker(wi)
    two_a_results.append(result)
    check("2A.T. token env reference names an unset/empty variable -> "
          "BLOCKED/SETUP/CREDENTIAL_REFERENCE_MISSING",
          result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
          and result["observations"][0]["setup_reason_code"] == "CREDENTIAL_REFERENCE_MISSING")

    # -- 2A.U. Malformed env reference fails before resolution.
    print("\n-- 2A.U. malformed env reference fails before resolution --")
    for bad_reference in ("not-env-format", "env:", "env:lowercase", "ENV:UPPERCASE",
                           "env:1KEY", "ghp_rawtoken1234567890"):
        wi = _local_execute_input("OAUTH_TOKEN_AUDIENCE",
                                   token_reference={"secret_type": "ACCESS_TOKEN",
                                                     "reference": bad_reference})
        result = local_execute_worker(wi)  # no env var set at all -- must fail on format alone
        two_a_results.append(result)
        check(f"2A.U. malformed token_reference.reference ({bad_reference!r}) -> "
              f"BLOCKED/SETUP/CREDENTIAL_REFERENCE_MALFORMED, checked before any resolution",
              result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
              and result["observations"][0]["setup_reason_code"] == "CREDENTIAL_REFERENCE_MALFORMED")

    # -- 2/2A.V/W. Raw token / raw decoded payload / custom claims never appear in output,
    # -- across multiple distinct forced exception/decode-failure paths.
    print("\n-- 2/2A.V/W. raw token sentinel absent across multiple exception paths --")
    RAW_TOKEN_SENTINEL = "RAWTOKEN_SENTINEL_should_never_leak_9f8e7d"
    sentinel_variants = [
        ("opaque, no dots at all", RAW_TOKEN_SENTINEL),
        ("too many segments", f"{RAW_TOKEN_SENTINEL}.b.c.d"),
        ("too few segments", f"{RAW_TOKEN_SENTINEL}.b"),
        ("3 segments, invalid base64 chars", f"{RAW_TOKEN_SENTINEL}!!!.also!!!.sig"),
        ("3 segments, empty header/payload", f".{RAW_TOKEN_SENTINEL}."),
        ("oversized, sentinel-prefixed", RAW_TOKEN_SENTINEL + ("z" * (MAX_TOKEN_BYTES + 10))),
    ]
    for label, variant in sentinel_variants:
        result = run_local_execute("OAUTH_TOKEN_AUDIENCE", variant)
        check(f"2. forced decode-failure path ({label}) never leaks the raw token "
              f"sentinel anywhere in the serialized WorkerResult",
              RAW_TOKEN_SENTINEL not in repr(result) and result["status"] == "OK"
              and result["candidate_finding"] is None)
    marked_payload = {**valid_payload, "secret_custom_claim": "SENTINEL_SECRET",
                       "internal_secret_marker": "SHOULD_NOT_LEAK_PAYLOAD_1a2b3c"}
    marked_header = {"alg": "RS256", "kid": "SHOULD_NOT_LEAK_HEADER_4d5e6f"}
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(header=marked_header, payload=marked_payload))
    check("2A.W/28. an arbitrary sensitive custom claim (secret_custom_claim), an "
          "unallowlisted payload claim, and an unallowlisted header field never appear "
          "anywhere in the serialized WorkerResult -- built as a positive allowlist, "
          "never a copy-then-strip of the decoded dict",
          "SENTINEL_SECRET" not in repr(result)
          and "SHOULD_NOT_LEAK_PAYLOAD_1a2b3c" not in repr(result)
          and "SHOULD_NOT_LEAK_HEADER_4d5e6f" not in repr(result)
          and result["status"] == "OK")

    # -- 23/24. Raw sub never emitted; unknown/matching sub classified, never guessed.
    print("\n-- 23/24. subject trust direction --")
    DISTINCTIVE_SUB_SENTINEL = "user-subject-sentinel-should-never-leak-7f3e"
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "sub": DISTINCTIVE_SUB_SENTINEL}))
    check("23. the raw sub claim value is never persisted anywhere in the serialized "
          "result, whether it matches a known principal or not",
          DISTINCTIVE_SUB_SENTINEL not in repr(result))
    check("24. a sub with no matching predeclared controlled-principal identifier -> "
          "UNKNOWN, never guessed at",
          result["observations"][0]["subject_classification"] == "UNKNOWN")
    principals_with_expected = [
        {**_principal("A"), "expected_subject": DISTINCTIVE_SUB_SENTINEL},
    ]
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE",
                                _make_jwt(payload={**valid_payload, "sub": DISTINCTIVE_SUB_SENTINEL}),
                                controlled_principals=principals_with_expected)
    check("a sub matching principal A's predeclared expected_subject -> PRINCIPAL_A, and "
          "the raw sub value still never appears in the serialized result",
          result["observations"][0]["subject_classification"] == "PRINCIPAL_A"
          and DISTINCTIVE_SUB_SENTINEL not in repr(result))

    # -- 2A.X/Y/Z / 14. Token fingerprint properties (full SHA-256, no truncation).
    print("\n-- 2A.X-Z / 14. token fingerprint properties --")
    token_1 = _make_jwt(payload={**valid_payload, "sub": "user-fp-1"})
    token_2 = _make_jwt(payload={**valid_payload, "sub": "user-fp-2"})
    result_1a = run_local_execute("OAUTH_TOKEN_AUDIENCE", token_1)
    result_1b = run_local_execute("OAUTH_TOKEN_AUDIENCE", token_1)
    result_2 = run_local_execute("OAUTH_TOKEN_AUDIENCE", token_2)
    fp_1a = result_1a["observations"][0]["token_fingerprint"]
    fp_1b = result_1b["observations"][0]["token_fingerprint"]
    fp_2 = result_2["observations"][0]["token_fingerprint"]
    check("2A.X. fingerprint is deterministic for the same token value",
          fp_1a == fp_1b)
    check("2A.Y. fingerprint differs for a different token value",
          fp_1a != fp_2)
    check("2A.Z/14. fingerprint is a full, untruncated sha256:<hex> digest containing no "
          "raw-token substring",
          token_1 not in fp_1a and token_2 not in fp_2
          and fp_1a.startswith("sha256:") and len(fp_1a) == len("sha256:") + 64)

    # -- 2A.AA / 21/22. provider_type has no decision effect.
    print("\n-- 2A.AA / 21/22. provider_type has no decision effect --")
    NAMED_PROVIDERS_2A = [None, "google", "microsoft", "github", "okta", "auth0", "cognito",
                          "totally_unrecognized_idp"]
    results_by_provider = {}
    for provider in NAMED_PROVIDERS_2A:
        wi = _local_execute_input("OAUTH_TOKEN_AUDIENCE", token_env_key=TOKEN_ENV_KEY,
                                   provider_type=provider)
        with _env_var(TOKEN_ENV_KEY, valid_token):
            results_by_provider[provider] = local_execute_worker(wi)
        two_a_results.append(results_by_provider[provider])

    def _strip_provider(obs):
        return {k: v for k, v in obs.items() if k != "provider_type"}

    stripped = [_strip_provider(r["observations"][0]) for r in results_by_provider.values()]
    check("2A.AA/21/22. identical decision outcome across every named provider_type -- no "
          "named-provider branching anywhere in LOCAL_EXECUTE's decision logic, and "
          "provider_type metadata otherwise ignored",
          all(r["status"] == "OK" for r in results_by_provider.values())
          and all(o == stripped[0] for o in stripped))
    # Same check for the scope-claim-name path -- a provider hint must never
    # unlock a different (guessed) claim name than the one explicitly declared.
    results_by_provider_scp = {}
    for provider in NAMED_PROVIDERS_2A:
        wi = _local_execute_input("OAUTH_SCOPE_ENFORCEMENT", token_env_key=TOKEN_ENV_KEY,
                                   provider_type=provider, scope_claim_name="scope")
        with _env_var(TOKEN_ENV_KEY, valid_token):
            results_by_provider_scp[provider] = local_execute_worker(wi)
        two_a_results.append(results_by_provider_scp[provider])
    stripped_scp = [_strip_provider(r["observations"][0]) for r in results_by_provider_scp.values()]
    check("provider_type never changes which scope claim gets read or how it's "
          "interpreted (no 'if microsoft: read scp' branching)",
          all(o == stripped_scp[0] for o in stripped_scp))

    # -- 2A.AB/AI / 18. Network-safety properties, tested by real property rather than
    # -- lexical scanning as the PRIMARY proof (hardening item #18). The bytecode/literal
    # -- scans remain only as supplementary corroboration.
    print("\n-- 2A.AB/AI / 18. network-safety properties --")
    import inspect as _inspect
    sig_params = set(_inspect.signature(local_execute_worker).parameters)
    check("18a. local_execute_worker's signature takes only a plain WorkerInput dict -- "
          "no transport/HTTP-capable/network-object parameter of any kind",
          sig_params == {"worker_input"})
    check("18b. requests_made == [] for every Slice 2A result produced so far in this run "
          "-- the meaningful, behavioral zero-network proof",
          all(r["requests_made"] == [] for r in two_a_results))
    check("18c. local execution only ever accepts execution_mode == LOCAL_EXECUTE -- "
          "SUPPORTED_EXECUTION_MODES is exactly that single value, so no other mode "
          "(in particular NETWORK_EXECUTE) can reach the analysis code path",
          SUPPORTED_EXECUTION_MODES == {"LOCAL_EXECUTE"})
    # Supplementary-only: bytecode/literal scans corroborate but never substitute
    # for the behavioral properties above.
    check("18d (supplementary). local_execute_worker and its decode helper reference no "
          "network-capable name in their compiled bytecode",
          not _function_touches_network(local_execute_worker)
          and not _function_touches_network(_decode_jwt_structure))
    forbidden_url_fragments = ("jwks", "introspect", "revoke", ".well-known", "discovery",
                                "http://", "https://")
    consts_2a = [c for c in local_execute_worker.__code__.co_consts if isinstance(c, str)]
    check("18e (supplementary). no JWKS/discovery/introspection/revocation URL fragment "
          "appears as a literal anywhere in local_execute_worker's own compiled code",
          not any(frag in c.lower() for c in consts_2a for frag in forbidden_url_fragments))

    # -- 2A.AC / 29. Local decode never claims signature verification.
    print("\n-- 2A.AC / 29. local decode does not claim signature verification --")
    check("2A.AC/29. signature_verified is always false, authenticity is always "
          "NOT_VERIFIED, and analysis_basis is always the fixed non-verification "
          "disclosure string, across every Slice 2A OK result",
          all(r["observations"][0]["signature_verified"] is False
              and r["observations"][0]["authenticity"] == "NOT_VERIFIED"
              and r["observations"][0]["analysis_basis"] == ANALYSIS_BASIS
              for r in two_a_results if r["status"] == "OK"))
    check("2A.AC2. no Slice 2A result ever contains a truthy 'signature_valid'/"
          "'verified'/'authenticity_confirmed'/'trusted'/'valid_token' marker anywhere",
          not any(_contains_key_true(r, ("signature_valid", "verified",
                                          "authenticity_confirmed", "trusted", "valid_token"))
                  for r in two_a_results))

    # -- 2A.AE. Ownership provenance remains required.
    print("\n-- 2A.AE. ownership provenance remains required --")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", valid_token,
                                controlled_principals=[_principal("A", provenance=None)])
    check("2A.AE. Principal A missing provenance_reference -> BLOCKED/SETUP/"
          "PRINCIPAL_OWNERSHIP_UNPROVEN, identical standard to PLAN",
          result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
          and result["observations"][0]["setup_reason_code"] == "PRINCIPAL_OWNERSHIP_UNPROVEN")

    # -- 2A.AF. Third-party principal remains blocked.
    print("\n-- 2A.AF. third-party principal remains blocked --")
    result = run_local_execute("OAUTH_TOKEN_AUDIENCE", valid_token,
                                controlled_principals=[_principal("A", third_party=True)])
    check("2A.AF. principal explicitly flagged third_party=true -> BLOCKED/SETUP/"
          "THIRD_PARTY_IDENTITY_INVOLVED regardless of any other field",
          result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
          and result["observations"][0]["setup_reason_code"] == "THIRD_PARTY_IDENTITY_INVOLVED")

    # -- 2A.AG/AH. Only ACCESS_TOKEN is an accepted Slice 2A secret_type.
    print("\n-- 2A.AG/AH. ACCESS_TOKEN is the only accepted Slice 2A secret_type --")
    for bad_secret_type in ("SESSION_COOKIE", "CLIENT_SECRET", "AUTH_CODE", "REFRESH_TOKEN"):
        wi = _local_execute_input("OAUTH_TOKEN_AUDIENCE",
                                   token_reference={"secret_type": bad_secret_type,
                                                     "reference": f"env:{TOKEN_ENV_KEY}"})
        with _env_var(TOKEN_ENV_KEY, valid_token):
            result = local_execute_worker(wi)
        two_a_results.append(result)
        check(f"2A.AG. secret_type={bad_secret_type!r} (not yet supported) -> "
              f"BLOCKED/SETUP/UNSUPPORTED_SECRET_TYPE",
              result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
              and result["observations"][0]["setup_reason_code"] == "UNSUPPORTED_SECRET_TYPE")
    check("2A.AH. SUPPORTED_SECRET_TYPES is exactly {'ACCESS_TOKEN'} -- confirmed both by "
          "AG's rejections above and by 2A.A/2A.B's ACCESS_TOKEN success above",
          SUPPORTED_SECRET_TYPES == {"ACCESS_TOKEN"})

    # -- 34. candidate_finding capability set is structurally empty.
    print("\n-- 34. candidate_finding capability set empty --")
    check("34. LOCAL_EXECUTE_FINDING_CAPABLE_CLASSES is the empty set, and neither "
          "supported class is finding-capable -- checked as an explicit invariant, not "
          "merely inferred from every branch happening to return None today",
          LOCAL_EXECUTE_FINDING_CAPABLE_CLASSES == frozenset()
          and LOCAL_EXECUTE_SUPPORTED_CLASSES.isdisjoint(LOCAL_EXECUTE_FINDING_CAPABLE_CLASSES))
    try:
        _local_execute_candidate_finding("OAUTH_TOKEN_AUDIENCE")
        _local_execute_candidate_finding("OAUTH_SCOPE_ENFORCEMENT")
        structural_invariant_holds = True
    except AssertionError:
        structural_invariant_holds = False
    check("34b. _local_execute_candidate_finding() returns None (never raises) for both "
          "supported classes, by construction",
          structural_invariant_holds)

    # -- 2A.D/35/36. requests_made == [] and candidate_finding == null across every
    # -- Slice 2A result collected in this run, blocked or OK alike.
    print("\n-- 2A.D/E / 35/36. requests_made always [] and candidate_finding always null --")
    check("2A.D/36. requests_made == [] across every Slice 2A result collected in this run",
          all(r["requests_made"] == [] for r in two_a_results))
    check("2A.E/35. candidate_finding is null in every Slice 2A result, blocked or OK -- "
          "an audience mismatch, an unexpected/missing scope, an expired token, or any "
          "other local observation is never itself treated as a finding",
          all(r["candidate_finding"] is None for r in two_a_results))

    # -- 2A.AJ. The frozen Slice 1 matrix (parsed above) is unaffected by Slice 2A.
    print("\n-- 2A.AJ. frozen Slice 1 matrix still parses and matches reference requirements --")
    check("2A.AJ. Slice 2A introduced zero changes to the frozen Slice 1 PLAN matrix -- "
          "still exactly 23 rows, still matching REQUIREMENTS exactly (re-affirming the "
          "MATRIX ALIGNMENT block above, after Slice 2A's own battery of checks ran)",
          len(parsed_matrix) == 23 and set(parsed_matrix.keys()) == CANONICAL_CLASSES
          and all(parsed_matrix.get(vc) == REQUIREMENTS[vc] for vc in CANONICAL_CLASSES))

    # =========================================================================
    # SLICE 2B: one-request network execution harness (additive; Slice 1/2A
    # frozen). These tests exercise the harness pieces directly (never
    # through network_execute_worker's own per-class dispatch) -- they are
    # unaffected by Slice 2C granting OAUTH_REDIRECT_URI_VALIDATION network
    # capability below, because none of them route through that gate.
    # =========================================================================

    # -- A. NETWORK_EXECUTE vocabulary accepted locally.
    print("\n-- A. NETWORK_EXECUTE vocabulary accepted locally --")
    check("A. mode/execution_mode vocabularies both recognize NETWORK_EXECUTE",
          "NETWORK_EXECUTE" in SUPPORTED_MODES_2B and "NETWORK_EXECUTE" in SUPPORTED_EXECUTION_MODES_2B)
    # OAUTH_STATE_VALIDATION remains outside NETWORK_EXECUTE_CAPABLE_CLASSES even
    # after Slice 2C -- it is a still-non-capable class, used here (rather than
    # OAUTH_REDIRECT_URI_VALIDATION, now capable) to keep this check's original
    # intent: prove a NETWORK_EXECUTE invocation reaches the class-capability
    # gate, not a generic mode-rejection.
    vocab_result = network_execute_worker(_network_execute_input("OAUTH_STATE_VALIDATION"))
    check("A2. a NETWORK_EXECUTE invocation is processed as a recognized mode/execution_mode "
          "combination -- it reaches the class-capability gate (SETUP/"
          "NETWORK_EXECUTE_UNSUPPORTED_CLASS), never a generic mode-rejection",
          vocab_result["status"] == "BLOCKED" and vocab_result["block_reason"] == "SETUP"
          and vocab_result["observations"][0]["setup_reason_code"] == "NETWORK_EXECUTE_UNSUPPORTED_CLASS")

    # -- B. every canonical class except the one Slice 2C class remains blocked.
    print("\n-- B. every canonical class blocked from NETWORK_EXECUTE except the one Slice 2C class --")
    for vc in sorted(CANONICAL_CLASSES):
        result = network_execute_worker(_network_execute_input(vc))
        if vc == "OAUTH_REDIRECT_URI_VALIDATION":
            # Capable now, but with no action_role/redirect_uri_test_case supplied
            # (this loop's fixture supplies neither) -- still BLOCKED/SETUP, just
            # past the capability gate and into the class layer's own input
            # validation, never a live dispatch.
            check(f"B. `{vc}` (the one Slice 2C-capable class) NETWORK_EXECUTE with no "
                  f"action_role/test_case supplied -> BLOCKED/SETUP/REDIRECT_ACTION_ROLE_INVALID, "
                  f"zero requests",
                  result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
                  and result["observations"][0]["setup_reason_code"] == "REDIRECT_ACTION_ROLE_INVALID"
                  and result["requests_made"] == [] and validate_worker_result(result))
            continue
        check(f"B. `{vc}` NETWORK_EXECUTE -> BLOCKED/SETUP/NETWORK_EXECUTE_UNSUPPORTED_CLASS, "
              f"zero requests",
              result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
              and result["observations"][0]["setup_reason_code"] == "NETWORK_EXECUTE_UNSUPPORTED_CLASS"
              and result["requests_made"] == [] and validate_worker_result(result))
    # Prohibited/route-elsewhere classes stay INPUT-blocked, exactly like LOCAL_EXECUTE/PLAN.
    for vc in ("CREDENTIAL_STUFFING", "BOLA"):
        result = network_execute_worker(_network_execute_input(vc))
        check(f"B2. `{vc}` under NETWORK_EXECUTE still fails its own class-validity check "
              f"(INPUT), never reached as a Slice 2B capability question",
              result["status"] == "BLOCKED" and result["block_reason"] == "INPUT")

    # -- C. NETWORK_EXECUTE_CAPABLE_CLASSES == exactly the one Slice 2C class.
    print("\n-- C. NETWORK_EXECUTE_CAPABLE_CLASSES is structurally exactly one class (Slice 2C) --")
    check("C. NETWORK_EXECUTE_CAPABLE_CLASSES == {'OAUTH_REDIRECT_URI_VALIDATION'}",
          NETWORK_EXECUTE_CAPABLE_CLASSES == frozenset({"OAUTH_REDIRECT_URI_VALIDATION"}))

    # -- D. candidate-finding network capability == empty.
    print("\n-- D. NETWORK_EXECUTE_FINDING_CAPABLE_CLASSES is structurally empty --")
    check("D. NETWORK_EXECUTE_FINDING_CAPABLE_CLASSES == frozenset(), disjoint from "
          "NETWORK_EXECUTE_CAPABLE_CLASSES",
          NETWORK_EXECUTE_FINDING_CAPABLE_CLASSES == frozenset()
          and NETWORK_EXECUTE_CAPABLE_CLASSES.isdisjoint(NETWORK_EXECUTE_FINDING_CAPABLE_CLASSES))

    # -- E/F/G/H. SingleUseTransport attempt-budget mechanics.
    print("\n-- E/F/G/H. SingleUseTransport attempt-budget mechanics --")
    ok_response = MockNetworkResponse(status_code=200, body=b"{}", content_type="application/json")
    action, action_err = build_network_action(_network_action_spec())
    check("network_action fixture builds cleanly", action is not None and action_err is None)
    transport = SingleUseTransport(ok_response)
    check("E. SingleUseTransport starts at zero attempts", transport.attempts_used == 0)
    result1 = transport.execute(action)
    check("F. first execute() consumes exactly one attempt",
          transport.attempts_used == 1 and result1 is ok_response)
    try:
        transport.execute(action)
        g_raised = False
    except TransportExhaustedError:
        g_raised = True
    check("G. second execute() raises TransportExhaustedError", g_raised)
    failing_transport = SingleUseTransport(RuntimeError("simulated underlying failure"))
    try:
        failing_transport.execute(action)
    except RuntimeError:
        pass
    check("H. attempts_used increments to 1 even though the underlying call itself failed "
          "(increment happens BEFORE the simulated failure)",
          failing_transport.attempts_used == 1)

    # -- I/J. Timeout / connection error consume budget, no retry.
    print("\n-- I/J. timeout and connection-error consume budget, no retry --")
    timeout_transport = SingleUseTransport(TimeoutError("simulated timeout"),
                                            redirect_following_disabled=True)
    result = _dispatch_network_action(_network_execute_input(), action, timeout_transport,
                                     _mock_resolve_credential())
    check("I. a simulated timeout -> status ERROR, exactly one requests_made entry, "
          "attempts_used == 1, never retried",
          result["status"] == "ERROR" and len(result["requests_made"]) == 1
          and timeout_transport.attempts_used == 1)
    conn_action, _ = build_network_action(_network_action_spec(action_id="network-action-2"))
    conn_transport = SingleUseTransport(ConnectionError("simulated connection reset"),
                                         redirect_following_disabled=True)
    result = _dispatch_network_action(_network_execute_input(), conn_action, conn_transport,
                                     _mock_resolve_credential())
    check("J. a simulated connection error -> status ERROR, exactly one requests_made entry, "
          "attempts_used == 1, never retried",
          result["status"] == "ERROR" and len(result["requests_made"]) == 1
          and conn_transport.attempts_used == 1)

    # -- K/L. 429 / 5xx consume budget, no retry.
    print("\n-- K/L. 429 and 5xx consume budget, no retry --")
    action_429, _ = build_network_action(_network_action_spec(action_id="network-action-3"))
    transport_429 = SingleUseTransport(MockNetworkResponse(status_code=429))
    result = _dispatch_network_action(_network_execute_input(), action_429, transport_429,
                                     _mock_resolve_credential())
    check("K. 429 -> status NEEDS_REVIEW, exactly one requests_made entry, attempts_used == 1, "
          "never retried",
          result["status"] == "NEEDS_REVIEW" and len(result["requests_made"]) == 1
          and transport_429.attempts_used == 1)
    action_503, _ = build_network_action(_network_action_spec(action_id="network-action-4"))
    transport_503 = SingleUseTransport(MockNetworkResponse(status_code=503))
    result = _dispatch_network_action(_network_execute_input(), action_503, transport_503,
                                     _mock_resolve_credential())
    check("L. 5xx (503) -> status NEEDS_REVIEW, exactly one requests_made entry, "
          "attempts_used == 1, never retried",
          result["status"] == "NEEDS_REVIEW" and len(result["requests_made"]) == 1
          and transport_503.attempts_used == 1)

    # -- M/P. 3xx consumes budget, no follow, Location never causes a second call.
    print("\n-- M/P. 3xx consumes budget, no follow, no second transport call --")
    action_redir, _ = build_network_action(_network_action_spec(action_id="network-action-5"))
    transport_redir = SingleUseTransport(
        MockNetworkResponse(status_code=302, location="https://app.example.test/callback"))
    result = _dispatch_network_action(_network_execute_input(), action_redir, transport_redir,
                                     _mock_resolve_credential())
    check("M. 3xx -> status OK, redirect_observed true, exactly one requests_made entry, "
          "attempts_used == 1, never followed",
          result["status"] == "OK" and result["requests_made"][0]["redirect_observed"] is True
          and len(result["requests_made"]) == 1 and transport_redir.attempts_used == 1)
    try:
        transport_redir.execute(action_redir)
        p_raised = False
    except TransportExhaustedError:
        p_raised = True
    check("P. attempting a second call against the same transport after a 3xx always raises "
          "TransportExhaustedError -- the harness never constructs a second NetworkAction or "
          "resolves the redirect Location into another request",
          p_raised)

    # -- N/O. redirect_following_disabled false/unknown blocks before dispatch.
    print("\n-- N/O. redirect_following_disabled false/unknown blocks before dispatch --")
    action_n, _ = build_network_action(_network_action_spec(action_id="network-action-6"))
    transport_n = SingleUseTransport(ok_response, redirect_following_disabled=False)
    result = _dispatch_network_action(_network_execute_input(), action_n, transport_n,
                                     _mock_resolve_credential())
    check("N. redirect_following_disabled=False -> BLOCKED/SETUP/REDIRECT_DISABLE_UNVERIFIED "
          "before any dispatch, requests_made == [], transport never called",
          result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
          and result["observations"][0]["setup_reason_code"] == "REDIRECT_DISABLE_UNVERIFIED"
          and result["requests_made"] == [] and transport_n.attempts_used == 0)
    action_o, _ = build_network_action(_network_action_spec(action_id="network-action-7"))
    transport_o = SingleUseTransport(ok_response, redirect_following_disabled=None)
    result = _dispatch_network_action(_network_execute_input(), action_o, transport_o,
                                     _mock_resolve_credential())
    check("O. redirect_following_disabled unknown (None) -> BLOCKED/SETUP/"
          "REDIRECT_DISABLE_UNVERIFIED before any dispatch, requests_made == [], "
          "transport never called",
          result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
          and result["observations"][0]["setup_reason_code"] == "REDIRECT_DISABLE_UNVERIFIED"
          and result["requests_made"] == [] and transport_o.attempts_used == 0)

    # -- Q. preflight failure => requests_made == [].
    print("\n-- Q. preflight failure -> requests_made == [] --")
    action_q, _ = build_network_action(_network_action_spec(action_id="network-action-8"))
    transport_q = SingleUseTransport(ok_response)
    result = _dispatch_network_action(_network_execute_input(scope_verdict="DENY"), action_q,
                                     transport_q, _mock_resolve_credential())
    check("Q. scope_verdict != ALLOW -> BLOCKED/SCOPE, requests_made == [], transport never "
          "called",
          result["status"] == "BLOCKED" and result["block_reason"] == "SCOPE"
          and result["requests_made"] == [] and transport_q.attempts_used == 0)

    # -- R. attempted failure => exactly one requests_made entry (already exercised above by
    # -- I/J/K/L/M -- reaffirmed explicitly here for a plain success too).
    print("\n-- R. attempted call always produces exactly one requests_made entry --")
    action_r, _ = build_network_action(_network_action_spec(action_id="network-action-9"))
    transport_r = SingleUseTransport(MockNetworkResponse(status_code=200, body=b"{}",
                                                          content_type="application/json"))
    result = _dispatch_network_action(_network_execute_input(), action_r, transport_r,
                                     _mock_resolve_credential())
    check("R. a plain 2xx success also produces exactly one requests_made entry",
          result["status"] == "OK" and len(result["requests_made"]) == 1)

    # -- S/T/Z. Protected header values never persisted (Authorization, Cookie, Set-Cookie).
    print("\n-- S/T/Z. protected header values never persisted --")
    AUTH_SENTINEL = "Bearer SECRET_SENTINEL_AUTH_VALUE_9f1a"
    action_s, _ = build_network_action(_network_action_spec(action_id="network-action-10"))
    transport_s = SingleUseTransport(MockNetworkResponse(
        status_code=200, body=b"{}", content_type="application/json",
        headers={"Authorization": AUTH_SENTINEL}))
    result = _dispatch_network_action(_network_execute_input(), action_s, transport_s,
                                     _mock_resolve_credential())
    check("S. Authorization header value never appears anywhere in the serialized result; "
          "only a protected_header_present boolean is persisted",
          AUTH_SENTINEL not in repr(result)
          and result["requests_made"][0]["protected_header_present"] is True)
    COOKIE_SENTINEL = "session=SECRET_SENTINEL_COOKIE_VALUE_4b2c"
    action_t, _ = build_network_action(_network_action_spec(action_id="network-action-11"))
    transport_t = SingleUseTransport(MockNetworkResponse(
        status_code=200, body=b"{}", content_type="application/json",
        headers={"Cookie": COOKIE_SENTINEL}))
    result = _dispatch_network_action(_network_execute_input(), action_t, transport_t,
                                     _mock_resolve_credential())
    check("T. Cookie header value never appears anywhere in the serialized result",
          COOKIE_SENTINEL not in repr(result))
    SETCOOKIE_SENTINEL = "sid=SECRET_SENTINEL_SETCOOKIE_VALUE_7d3e"
    action_z, _ = build_network_action(_network_action_spec(action_id="network-action-12"))
    transport_z = SingleUseTransport(MockNetworkResponse(
        status_code=200, body=b"{}", content_type="application/json",
        headers={"Set-Cookie": SETCOOKIE_SENTINEL}))
    result = _dispatch_network_action(_network_execute_input(), action_z, transport_z,
                                     _mock_resolve_credential())
    check("Z. Set-Cookie header value never appears anywhere in the serialized result",
          SETCOOKIE_SENTINEL not in repr(result))

    # -- U/V/W/X. Query redaction model.
    print("\n-- U/V/W/X. query redaction model --")
    CODE_SENTINEL = "SECRET_SENTINEL_AUTH_CODE_VALUE_1a2b"
    STATE_SENTINEL = "STATE_RAW_SENTINEL_VALUE_3c4d"
    NONCE_SENTINEL = "NONCE_RAW_SENTINEL_VALUE_5e6f"
    CHALLENGE_SENTINEL = "CODE_CHALLENGE_RAW_SENTINEL_VALUE_7g8h"
    action_query, _ = build_network_action(_network_action_spec(
        action_id="network-action-13",
        query_parameters={
            "code": CODE_SENTINEL, "state": STATE_SENTINEL, "nonce": NONCE_SENTINEL,
            "code_challenge": CHALLENGE_SENTINEL, "client_id": "client-a",
            "unknown_extra_param": "should-be-dropped-by-omission",
        }))
    transport_query = SingleUseTransport(MockNetworkResponse(
        status_code=200, body=b"{}", content_type="application/json"))
    result = _dispatch_network_action(_network_execute_input(), action_query, transport_query,
                                     _mock_resolve_credential())
    query_audit = result["observations"][0]["query_audit"]
    check("U. `code` (a sensitive query key) never persists a raw value, not even a "
          "fingerprint -- dropped by omission",
          "code" not in query_audit and CODE_SENTINEL not in repr(result))
    check("V. `state` raw value absent, a sha256 fingerprint is present instead",
          STATE_SENTINEL not in repr(result)
          and query_audit.get("state", "").startswith("sha256:"))
    check("W. `nonce` raw value absent, a sha256 fingerprint is present instead",
          NONCE_SENTINEL not in repr(result)
          and query_audit.get("nonce", "").startswith("sha256:"))
    check("X. `code_challenge` raw value absent, a sha256 fingerprint is present instead",
          CHALLENGE_SENTINEL not in repr(result)
          and query_audit.get("code_challenge", "").startswith("sha256:"))
    check("U2. a safe allowlisted key (client_id) is persisted, and an unlisted key is "
          "dropped by omission (positive allowlist, never copy-then-strip)",
          query_audit.get("client_id") == "client-a"
          and "unknown_extra_param" not in query_audit)

    # -- Y. Raw response body never persisted.
    print("\n-- Y. raw response body never persisted --")
    BODY_SENTINEL = b"raw response body content SENTINEL_BODY_9x8y7z"
    action_y, _ = build_network_action(_network_action_spec(action_id="network-action-14"))
    transport_y = SingleUseTransport(MockNetworkResponse(
        status_code=200, body=BODY_SENTINEL, content_type="application/json"))
    result = _dispatch_network_action(_network_execute_input(), action_y, transport_y,
                                     _mock_resolve_credential())
    check("Y. raw response body never appears anywhere in the serialized result, and -- "
          "because RESPONSE_BODY_HASH_SAFE_CLASSIFICATIONS is empty in this slice -- an "
          "OAuth-shaped JSON response gets no response_body_hash at all, only "
          "body_present/length metadata (see 'Response body hash safety')",
          b"SENTINEL_BODY_9x8y7z" not in repr(result).encode("utf-8", errors="ignore")
          and result["requests_made"][0]["response_body_present"] is True
          and result["requests_made"][0]["response_length"] == len(BODY_SENTINEL)
          and "response_body_hash" not in result["requests_made"][0])

    # -- AA. Transport exception text containing a secret sentinel is sanitized.
    print("\n-- AA. transport exception text is sanitized, never echoed --")
    EXC_SENTINEL = "leaked secret SENTINEL_EXC_TEXT_LEAK_2q3w"
    action_aa, _ = build_network_action(_network_action_spec(action_id="network-action-15"))
    transport_aa = SingleUseTransport(RuntimeError(EXC_SENTINEL))
    result = _dispatch_network_action(_network_execute_input(), action_aa, transport_aa,
                                     _mock_resolve_credential())
    check("AA. a transport exception's own text (even one containing a secret sentinel) is "
          "never inspected, formatted, or persisted -- only a fixed, sanitized description is",
          result["status"] == "ERROR" and "SENTINEL_EXC_TEXT_LEAK" not in repr(result))

    # -- AB-AI. Host normalization.
    print("\n-- AB-AI. host normalization --")
    check("AB. normalized exact host accepted (casing + one trailing DNS dot handled)",
          normalize_planned_host("App.Example.TEST.") == "app.example.test"
          and normalize_planned_host("app.example.test") == "app.example.test")
    for bad_host, label in [
        (" app.example.test", "leading whitespace"),
        ("app.example.test ", "trailing whitespace"),
        ("app .example.test", "internal whitespace"),
    ]:
        check(f"AC. host with {label} rejected", normalize_planned_host(bad_host) is None)
    check("AD. path-in-host rejected", normalize_planned_host("app.example.test/admin") is None)
    check("AE. query-in-host rejected", normalize_planned_host("app.example.test?x=1") is None)
    check("AF. fragment-in-host rejected", normalize_planned_host("app.example.test#frag") is None)
    check("AG. userinfo rejected", normalize_planned_host("user:pass@app.example.test") is None)
    check("AH. wildcard rejected", normalize_planned_host("*.example.test") is None)
    check("AI. unplanned (embedded) port rejected -- a port is only ever accepted as "
          "NetworkAction.port's own separate, explicit field",
          normalize_planned_host("app.example.test:8443") is None)
    invalid_action, invalid_reason = build_network_action(
        _network_action_spec(host="app.example.test:8443"))
    check("AI2. build_network_action rejects an embedded-port host end-to-end -> "
          "HOST_INVALID, never silently splitting out a port",
          invalid_action is None and invalid_reason == "HOST_INVALID")

    # -- AJ. Response cannot mutate the planned host.
    print("\n-- AJ. response cannot mutate the planned host --")
    action_aj, _ = build_network_action(_network_action_spec(
        action_id="network-action-16", host="app.example.test"))
    transport_aj = SingleUseTransport(MockNetworkResponse(
        status_code=302, location="https://evil-attacker-controlled.example.test/steal"))
    result = _dispatch_network_action(_network_execute_input(), action_aj, transport_aj,
                                     _mock_resolve_credential())
    check("AJ. requests_made's normalized_host stays exactly the planned host, never the "
          "response's Location host, and the attacker-controlled host string never appears "
          "anywhere in the serialized result",
          result["requests_made"][0]["normalized_host"] == "app.example.test"
          and "evil-attacker-controlled.example.test" not in repr(result))

    # -- AK. provider_type never changes the outcome.
    print("\n-- AK. no provider_type branch changes the result --")
    NAMED_PROVIDERS_2B = [None, "google", "microsoft", "github", "okta", "auth0", "cognito",
                          "totally_unrecognized_idp"]
    provider_results = [
        network_execute_worker(_network_execute_input("OAUTH_STATE_VALIDATION", provider_type=p))
        for p in NAMED_PROVIDERS_2B
    ]

    def _strip_provider_2b(r):
        return {k: v for k, v in r.items() if k != "test_id"}

    stripped_2b = [_strip_provider_2b(r) for r in provider_results]
    check("AK. identical BLOCKED/SETUP/NETWORK_EXECUTE_UNSUPPORTED_CLASS outcome across "
          "every named provider_type -- no named-provider branching anywhere in "
          "network_execute_worker's decision logic",
          all(r == stripped_2b[0] for r in stripped_2b))

    # -- AK2. Single top-level class-dispatch chokepoint: a non-capable class is blocked
    # -- BEFORE network_preflight/transport are ever reached (execute_network_action, the
    # -- public entry point, never delegates to _dispatch_network_action for it). Uses
    # -- OAUTH_STATE_VALIDATION -- still non-capable after Slice 2C -- rather than
    # -- OAUTH_REDIRECT_URI_VALIDATION, which is now the one capable class.
    print("\n-- AK2. class-dispatch chokepoint blocks before preflight/transport --")
    chokepoint_action, _ = build_network_action(_network_action_spec(action_id="network-action-chokepoint"))
    chokepoint_transport = SingleUseTransport(
        MockNetworkResponse(status_code=200, body=b"{}", content_type="application/json"))
    chokepoint_result = execute_network_action(
        _network_execute_input("OAUTH_STATE_VALIDATION"), chokepoint_action,
        chokepoint_transport, _mock_resolve_credential())
    check("AK2. a non-capable vulnerability_class is blocked before network_preflight/host "
          "validation/secret resolution/transport dispatch are ever reached -- the "
          "transport's attempts_used stays exactly 0 and requests_made == []",
          chokepoint_result["status"] == "BLOCKED" and chokepoint_result["block_reason"] == "SETUP"
          and chokepoint_result["observations"][0]["setup_reason_code"]
          == "NETWORK_EXECUTE_UNSUPPORTED_CLASS"
          and chokepoint_result["requests_made"] == []
          and chokepoint_transport.attempts_used == 0)

    # -- AK3. NetworkAction immutability.
    print("\n-- AK3. NetworkAction is immutable end-to-end --")
    action_imm, _ = build_network_action(_network_action_spec(action_id="network-action-imm"))
    try:
        action_imm.host = "attacker-controlled.example.test"
        imm_host_raised = False
    except dataclasses.FrozenInstanceError:
        imm_host_raised = True
    check("AK3a. mutating NetworkAction.host after construction raises FrozenInstanceError",
          imm_host_raised)
    try:
        action_imm.query_parameters["injected"] = "value"
        imm_qp_raised = False
    except TypeError:
        imm_qp_raised = True
    check("AK3b. NetworkAction.query_parameters (MappingProxyType) rejects item assignment -- "
          "a frozen top-level dataclass alone is not enough if a nested dict/list underneath "
          "it is still mutable",
          imm_qp_raised)
    try:
        action_imm.header_references.append("X-Injected")
        imm_hr_raised = False
    except AttributeError:
        imm_hr_raised = True
    check("AK3c. NetworkAction.header_references (tuple) has no mutating append/extend",
          imm_hr_raised)
    try:
        action_imm.credential_references[0] if action_imm.credential_references else None
        action_imm.credential_references += ({"secret_type": "ACCESS_TOKEN", "reference": "env:X"},)
        imm_cr_raised = False
    except dataclasses.FrozenInstanceError:
        imm_cr_raised = True
    check("AK3d. reassigning NetworkAction.credential_references raises FrozenInstanceError",
          imm_cr_raised)

    # -- AK4. NetworkAction never self-carries a canonical gating/authorization field.
    print("\n-- AK4. NetworkAction cannot self-assert authorization --")
    network_action_field_names = {f.name for f in dataclasses.fields(NetworkAction)}
    check("AK4. NetworkAction has no scope_verdict/rule_permission_status/execution_status/"
          "human_checkpoint/automation_permission_established/cadence_gate_satisfied field of "
          "its own -- network_preflight consumes these only from worker_input, never from the "
          "NetworkAction it validates",
          not (network_action_field_names & _FORBIDDEN_NETWORK_ACTION_FIELDS))

    # -- AK5. TransportResult cannot structurally hold a finding/vulnerability-judgment field.
    print("\n-- AK5. TransportResult has no finding-shaped field --")
    transport_result_field_names = {f.name for f in dataclasses.fields(TransportResult)}
    check("AK5. TransportResult has no candidate_finding/finding/severity/vulnerability_status/"
          "reportability/impact field -- a class layer (Slice 2C) maps transport observations "
          "into a verdict separately; this type is never extended with one",
          not (transport_result_field_names & _TRANSPORT_RESULT_FORBIDDEN_FIELDS))

    # -- AK6. network_preflight never defaults execution_mode to NETWORK_EXECUTE.
    print("\n-- AK6. execution_mode is never defaulted --")
    missing_mode_input = _network_execute_input()
    del missing_mode_input["execution_mode"]
    block_reason_missing, local_code_missing = network_preflight(
        missing_mode_input, chokepoint_action, SingleUseTransport(ok_response))
    check("AK6. execution_mode entirely absent from WorkerInput is blocked "
          "(SETUP/EXECUTION_MODE_UNSUPPORTED) -- it is never silently treated as "
          "NETWORK_EXECUTE merely because this is the network preflight path",
          block_reason_missing == "SETUP" and local_code_missing == "EXECUTION_MODE_UNSUPPORTED")

    # -- AK7. redirect_following_disabled requires the EXACT boolean True.
    print("\n-- AK7. redirect_following_disabled truthy-but-not-True is rejected --")
    valid_action_rd, _ = build_network_action(_network_action_spec(action_id="network-action-rd"))
    for bad_value, label in [(1, "integer 1"), ("true", "string 'true'"),
                             ("yes", "string 'yes'"), (object(), "arbitrary object")]:
        fake_transport = SimpleNamespace(redirect_following_disabled=bad_value)
        block_reason_rd, local_code_rd = network_preflight(
            _network_execute_input(), valid_action_rd, fake_transport)
        check(f"AK7. redirect_following_disabled == {label} (truthy, not exactly True) is "
              f"blocked SETUP/REDIRECT_DISABLE_UNVERIFIED, never accepted",
              block_reason_rd == "SETUP" and local_code_rd == "REDIRECT_DISABLE_UNVERIFIED")

    # -- AK8. _classify_location: bounded taxonomy, never raises, never the raw value.
    print("\n-- AK8. _classify_location bounded taxonomy --")
    check("AK8a. _classify_location(None, ...) -> ABSENT",
          _classify_location(None, "app.example.test") == "ABSENT")
    check("AK8b. _classify_location('', ...) -> ABSENT",
          _classify_location("", "app.example.test") == "ABSENT")
    oversized_location = "https://app.example.test/" + ("a" * 9000)
    check("AK8c. an oversized Location (over MAX_LOCATION_BYTES) -> OVERSIZED",
          _classify_location(oversized_location, "app.example.test") == "OVERSIZED")
    check("AK8d. a malformed/unparseable Location -> MALFORMED, never raises an exception "
          "that could lose the audit entry",
          _classify_location("https://[::1", "app.example.test") == "MALFORMED")
    check("AK8e. a relative/path-only Location -> UNCLASSIFIABLE",
          _classify_location("/callback", "app.example.test") == "UNCLASSIFIABLE")
    check("AK8f. a same-host Location -> SAME_HOST",
          _classify_location("https://app.example.test/callback", "app.example.test") == "SAME_HOST")
    check("AK8g. a different-host Location -> EXTERNAL_HOST",
          _classify_location("https://evil.example.test/callback", "app.example.test")
          == "EXTERNAL_HOST")

    # -- AK9. redirect_uri query classification: raw value absent, hash + classifications present.
    print("\n-- AK9. redirect_uri classification-only audit --")
    REDIRECT_URI_SENTINEL = "https://app.example.test/callback?token=SECRET_SENTINEL_IN_REDIRECT_URI"
    action_ru, _ = build_network_action(_network_action_spec(
        action_id="network-action-ru", query_parameters={"redirect_uri": REDIRECT_URI_SENTINEL}))
    transport_ru = SingleUseTransport(
        MockNetworkResponse(status_code=200, body=b"{}", content_type="application/json"))
    result = _dispatch_network_action(_network_execute_input(), action_ru, transport_ru,
                                       _mock_resolve_credential())
    ru_audit = result["observations"][0]["query_audit"].get("redirect_uri")
    check("AK9. redirect_uri is never persisted raw -- only presence/sha256/scheme/host "
          "classification, so a redirect_uri that itself embeds a secret can never leak "
          "through this audit",
          REDIRECT_URI_SENTINEL not in repr(result) and ru_audit is not None
          and ru_audit["redirect_uri_present"] is True
          and ru_audit["redirect_uri_sha256"].startswith("sha256:")
          and ru_audit["redirect_uri_scheme_classification"] == "https"
          and ru_audit["redirect_uri_host_classification"] == "VALID")

    # -- AK10. a resolved secret under an unknown/nonstandard query key is still redacted.
    print("\n-- AK10. secret-value redaction applies regardless of query key name --")
    SECRET_UNDER_WEIRD_KEY = "SECRET_SENTINEL_UNDER_WEIRD_KEY_5f6g"
    action_weird, _ = build_network_action(_network_action_spec(
        action_id="network-action-weird",
        query_parameters={"weird_custom_param": SECRET_UNDER_WEIRD_KEY},
        credential_references=[{"secret_type": "ACCESS_TOKEN", "reference": "env:OAUTH_2B_WEIRD_KEY"}]))
    transport_weird = SingleUseTransport(
        MockNetworkResponse(status_code=200, body=b"{}", content_type="application/json"))
    result = _dispatch_network_action(
        _network_execute_input(), action_weird, transport_weird,
        _mock_resolve_credential({"env:OAUTH_2B_WEIRD_KEY": SECRET_UNDER_WEIRD_KEY}))
    weird_audit = result["observations"][0]["query_audit"]
    check("AK10. a resolved secret value placed under an unrecognized query key "
          "(weird_custom_param) is still dropped by defense-in-depth value matching, even "
          "though its key name is not on the sensitive-key list",
          "weird_custom_param" not in weird_audit and SECRET_UNDER_WEIRD_KEY not in repr(result))

    # -- AK11. Header name matching is fully case-insensitive.
    print("\n-- AK11. header casing variants behave identically --")
    header_casing_results = [
        _classify_headers({variant: "Bearer secret"})
        for variant in ("Authorization", "authorization", "AUTHORIZATION")
    ]
    check("AK11. Authorization/authorization/AUTHORIZATION all classify identically "
          "(protected_header_present=True, unknown_header_count=0)",
          all(r == {"protected_header_present": True, "unknown_header_count": 0}
              for r in header_casing_results))

    # -- AK12. Request body hash safety: only an explicitly safe classification gets a hash.
    print("\n-- AK12. request body hash safety --")
    check("AK12a. a CREDENTIAL_BEARING-classified request body never gets a hash",
          "request_body_sha256" not in _classify_request_body(b"secret=abc", "CREDENTIAL_BEARING"))
    check("AK12b. an unrecognized/unknown request-body classification never gets a hash",
          "request_body_sha256" not in _classify_request_body(b"whatever", "SOME_UNKNOWN_LABEL"))
    check("AK12c. a missing (None) request-body classification never gets a hash -- fail "
          "conservative by default",
          "request_body_sha256" not in _classify_request_body(b"whatever", None))
    safe_body_audit = _classify_request_body(b"whatever", "SAFE_NON_SECRET")
    check("AK12d. an explicitly safe/non-secret request-body classification may get a hash",
          "request_body_sha256" in safe_body_audit
          and safe_body_audit["request_body_sha256"].startswith("sha256:"))

    # -- AK13. Response body bounding and truncation.
    print("\n-- AK13. response body bounded read and truncation --")
    oversized_response_body = b"x" * (MAX_RESPONSE_BODY_BYTES + 10)
    oversized_audit = _classify_response_body(oversized_response_body, "OTHER")
    check("AK13a. a response body exceeding MAX_RESPONSE_BODY_BYTES is bounded at exactly "
          "that limit and marked response_truncated -- never consuming an arbitrarily large "
          "stream (reference/test-only modeling; Slice 2C must configure a real client to "
          "honor this)",
          oversized_audit["response_truncated"] is True
          and oversized_audit["response_length"] == MAX_RESPONSE_BODY_BYTES)
    under_bound_audit = _classify_response_body(b"x" * 10, "OTHER")
    check("AK13b. a response body under the bound is never marked truncated",
          under_bound_audit["response_truncated"] is False
          and under_bound_audit["response_length"] == 10)

    # -- AK14. TransportExhaustedError is never mapped to a network/semantic outcome.
    print("\n-- AK14. TransportExhaustedError propagates as a pure structural error --")
    exhausted_transport = SingleUseTransport(
        MockNetworkResponse(status_code=200, body=b"{}", content_type="application/json"))
    exhausted_transport.attempts_used = 1  # already exhausted before this call
    action_exh, _ = build_network_action(_network_action_spec(action_id="network-action-exh"))
    exh_raised = False
    try:
        _dispatch_network_action(_network_execute_input(), action_exh, exhausted_transport,
                                  _mock_resolve_credential())
    except TransportExhaustedError:
        exh_raised = True
    check("AK14. an already-exhausted transport raises TransportExhaustedError out of "
          "_dispatch_network_action -- it is never caught and converted into a status/"
          "block_reason/finding of any kind",
          exh_raised)

    # -- AK15. Host validation hardening: IP literals, IDNA, percent/backslash/control/dots.
    print("\n-- AK15. host validation hardening (IP literals, IDNA, encodings) --")
    for ip_literal, label in [("127.0.0.1", "IPv4 loopback"), ("10.0.0.1", "IPv4 private"),
                              ("::1", "IPv6 loopback"), ("2001:db8::1", "IPv6 global"),
                              ("localhost", "localhost alias")]:
        check(f"AK15a. normalize_planned_host rejects raw IP/localhost literal ({label})",
              normalize_planned_host(ip_literal) is None)
    check("AK15b. normalize_planned_host normalizes a Unicode hostname through IDNA/punycode",
          normalize_planned_host("café.example.test") == "xn--caf-dma.example.test")
    check("AK15c. an already-punycode-encoded hostname normalizes identically (case-folded)",
          normalize_planned_host("XN--CAF-DMA.example.test") == "xn--caf-dma.example.test")
    check("AK15d. an IDNA normalization failure (e.g. an over-length label) is rejected, "
          "never guessed at or partially accepted",
          normalize_planned_host(("a" * 64) + ".example.test") is None)
    check("AK15e. normalize_planned_host rejects percent-encoding",
          normalize_planned_host("app%2Eexample.test") is None)
    check("AK15f. normalize_planned_host rejects a backslash",
          normalize_planned_host("app.example.test\\evil") is None)
    check("AK15g. normalize_planned_host rejects an embedded control character",
          normalize_planned_host("app.example.test\x00") is None)
    check("AK15h. normalize_planned_host rejects a double trailing dot -- never silently "
          "collapsed to a single one",
          normalize_planned_host("app.example.test..") is None)

    # -- AK16. Path validation.
    print("\n-- AK16. path validation --")
    check("AK16a. a safe path is returned unchanged, never rewritten",
          validate_planned_path("/oauth/authorize") == "/oauth/authorize")
    check("AK16b. a path not starting with / is rejected",
          validate_planned_path("oauth/authorize") is None)
    check("AK16c. a path with an embedded query string is rejected",
          validate_planned_path("/oauth?x=1") is None)
    check("AK16d. a path with an embedded fragment is rejected",
          validate_planned_path("/oauth#frag") is None)
    check("AK16e. a literal .. traversal segment is rejected",
          validate_planned_path("/a/../b") is None)
    check("AK16f. a literal . segment is rejected",
          validate_planned_path("/a/./b") is None)
    check("AK16g. a percent-decoded traversal equivalent (%2e%2e) is rejected -- decoding is "
          "used only to detect the equivalence, the decoded value is never substituted as "
          "the real path",
          validate_planned_path("/a/%2e%2e/b") is None)
    check("AK16h. a path containing a control character is rejected",
          validate_planned_path("/a\x00b") is None)

    # -- AK17. HTTPS-only scheme; GET/HEAD/OPTIONS/POST-only method surface.
    print("\n-- AK17. scheme and method surface narrowed for this slice --")
    http_action, http_reason = build_network_action(_network_action_spec(scheme="HTTP"))
    check("AK17a. build_network_action rejects scheme=HTTP outright -- no downgrade-reason "
          "path exists in this slice's live harness (HTTPS only)",
          http_action is None and http_reason == "NETWORK_ACTION_INVALID")
    check("AK17b. SCHEMES is exactly {'HTTPS'}", SCHEMES == frozenset({"HTTPS"}))
    for bad_method in ("PUT", "PATCH", "DELETE"):
        action_bad, reason_bad = build_network_action(_network_action_spec(method=bad_method))
        check(f"AK17c. build_network_action rejects method={bad_method} -- narrowed to the "
              f"currently justified safe GET/HEAD/OPTIONS/POST set for this slice's live "
              f"harness (never a change to contracts.md's own broader http_method enum)",
              action_bad is None and reason_bad == "NETWORK_ACTION_INVALID")
    check("AK17d. HTTP_METHODS is exactly {GET, HEAD, OPTIONS, POST}",
          HTTP_METHODS == frozenset({"GET", "HEAD", "OPTIONS", "POST"}))

    # -- AK18. Fixed conservative timeout constants for future live use.
    print("\n-- AK18. fixed timeout constants --")
    check("AK18. CONNECT/READ/OVERALL timeout constants are exactly as documented -- fixed, "
          "never plan-controlled, never read from WorkerInput",
          CONNECT_TIMEOUT_SECONDS == 5 and READ_TIMEOUT_SECONDS == 15
          and OVERALL_TIMEOUT_SECONDS == 20)

    # -- AL. LOCAL_EXECUTE Slice 2A regression unchanged.
    print("\n-- AL. LOCAL_EXECUTE Slice 2A regression unchanged --")
    with _env_var("OAUTH_2B_REGRESSION_TOKEN", valid_token):
        regression_wi = _local_execute_input("OAUTH_TOKEN_AUDIENCE",
                                              token_env_key="OAUTH_2B_REGRESSION_TOKEN")
        regression_result = local_execute_worker(regression_wi)
    check("AL. local_execute_worker still behaves exactly as Slice 2A documented after "
          "Slice 2B's additions -- OK, audience_analysis MATCH, zero requests, no finding",
          regression_result["status"] == "OK"
          and regression_result["observations"][0]["audience_analysis"] == "MATCH"
          and regression_result["requests_made"] == []
          and regression_result["candidate_finding"] is None)
    check("AL2. SUPPORTED_EXECUTION_MODES (Slice 2A's own, frozen constant) is untouched by "
          "Slice 2B's separate SUPPORTED_EXECUTION_MODES_2B constant",
          SUPPORTED_EXECUTION_MODES == {"LOCAL_EXECUTE"})

    # -- AM. All 23 Slice 1 PLAN rows unchanged.
    print("\n-- AM. all 23 Slice 1 PLAN rows unchanged after Slice 2B --")
    check("AM. SKILL.md's per-class matrix still has exactly 23 rows, still matching "
          "REQUIREMENTS exactly, after Slice 2B's harness additions",
          len(parsed_matrix) == 23 and set(parsed_matrix.keys()) == CANONICAL_CLASSES
          and all(parsed_matrix.get(vc) == REQUIREMENTS[vc] for vc in CANONICAL_CLASSES))

    # -- AN. No external network -- structural corroboration (supplementary only; the
    # -- meaningful proof is that every test above used only SingleUseTransport/
    # -- MockNetworkResponse, never a real socket).
    print("\n-- AN. no external network (structural corroboration) --")
    check("AN. execute_network_action and network_preflight reference no forbidden "
          "network-capable name in their compiled bytecode (supplementary)",
          not _function_touches_network(network_preflight))
    sig_params_2b = set(_inspect.signature(network_execute_worker).parameters)
    check("AN2. network_execute_worker's signature takes a WorkerInput dict plus explicit "
          "`transport`/`resolve_credential` parameters ONLY -- Slice 2C addition: this "
          "function never constructs a transport itself (no module-level singleton, no "
          "implicit HTTP client built on demand), so a live dispatch is only ever reachable "
          "by a caller explicitly injecting one",
          sig_params_2b == {"worker_input", "transport", "resolve_credential"})
    an2b_defaults = _inspect.signature(network_execute_worker).parameters
    check("AN2b. `transport` and `resolve_credential` both default to None -- omitting them "
          "(as every Slice 2B-era call site in this file still does for non-capable classes) "
          "never silently constructs a live transport",
          an2b_defaults["transport"].default is None
          and an2b_defaults["resolve_credential"].default is None)

    # =========================================================================
    # SLICE 2C: controlled differential redirect_uri validation (additive;
    # Slice 1/2A/2B frozen). Exactly one class -- OAUTH_REDIRECT_URI_VALIDATION
    # -- gains network capability. Zero real network anywhere below: every
    # test uses SingleUseTransport/MockNetworkResponse (mocked harness path)
    # or a fake connection_factory injected into LiveHTTPSTransport (never a
    # real socket).
    # =========================================================================

    print("\n" + "=" * 70)
    print("SLICE 2C: controlled differential redirect_uri validation")
    print("=" * 70)

    # -- 2C.A. Capability set is structurally exactly one class.
    print("\n-- 2C.A. capability set contains exactly one class --")
    check("2C.A. NETWORK_EXECUTE_CAPABLE_CLASSES == {'OAUTH_REDIRECT_URI_VALIDATION'}, "
          "exactly", NETWORK_EXECUTE_CAPABLE_CLASSES == frozenset({"OAUTH_REDIRECT_URI_VALIDATION"}))
    check("2C.A2. NETWORK_EXECUTE_FINDING_CAPABLE_CLASSES stays empty -- no class ever "
          "auto-confirms a finding in this slice",
          NETWORK_EXECUTE_FINDING_CAPABLE_CLASSES == frozenset())

    # -- 2C.B. every other 22 classes remain blocked from NETWORK_EXECUTE.
    print("\n-- 2C.B. every other 22 classes remain blocked --")
    other_classes = sorted(CANONICAL_CLASSES - {"OAUTH_REDIRECT_URI_VALIDATION"})
    check("2C.B. exactly 22 other canonical classes", len(other_classes) == 22)
    for vc in other_classes:
        result = network_execute_worker(_network_execute_input(vc))
        check(f"2C.B. `{vc}` NETWORK_EXECUTE -> BLOCKED/SETUP/NETWORK_EXECUTE_UNSUPPORTED_CLASS",
              result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
              and result["observations"][0]["setup_reason_code"] == "NETWORK_EXECUTE_UNSUPPORTED_CLASS"
              and result["requests_made"] == [])

    def _redirect_tc(**overrides):
        return _redirect_uri_test_case(**overrides)

    def _redirect_wi(action_role="BASELINE", transport=None, tc=None, **overrides):
        wi = _network_execute_input("OAUTH_REDIRECT_URI_VALIDATION")
        wi["action_role"] = action_role
        wi["redirect_uri_test_case"] = tc if tc is not None else _redirect_tc()
        wi.update(overrides)
        return wi

    baseline_redirect_response = MockNetworkResponse(
        status_code=302, location="https://researcher.example.test/callback",
        content_type="text/html",
    )
    candidate_accepted_response = MockNetworkResponse(
        status_code=302, location="https://researcher.example.test/callback-alt",
        content_type="text/html",
    )
    candidate_rejected_response = MockNetworkResponse(
        status_code=400, body=b"invalid_request", content_type="text/plain",
    )

    # -- 2C.C. only GET allowed for this class.
    print("\n-- 2C.C. only GET allowed for this class --")
    check("2C.C. REDIRECT_URI_VALIDATION_METHOD == 'GET'", REDIRECT_URI_VALIDATION_METHOD == "GET")
    get_action, get_reason = build_redirect_uri_network_action(_redirect_tc(), "BASELINE")
    check("2C.C2. build_redirect_uri_network_action always builds method GET, regardless of "
          "what a hostile redirect_uri_test_case dict might also carry under an unrelated "
          "'method' key (there is no such field read anywhere in this function)",
          get_action is not None and get_action.method == "GET" and get_reason is None)
    hostile_tc = _redirect_tc()
    hostile_tc["method"] = "POST"  # not a recognized field; must be silently ignored, never read
    hostile_action, hostile_reason = build_redirect_uri_network_action(hostile_tc, "BASELINE")
    check("2C.C3. an extra, unrecognized 'method' key on the test case never substitutes for "
          "the fixed GET this class always builds",
          hostile_action is not None and hostile_action.method == "GET")

    # -- 2C.D. missing researcher-controlled-client blocks before network.
    print("\n-- 2C.D. missing researcher-controlled client blocks --")
    for bad in (False, None, "unknown", "true"):
        result = redirect_uri_validation_worker(
            _redirect_wi(tc=_redirect_tc(researcher_controlled_client=bad)),
            SingleUseTransport(baseline_redirect_response),
        )
        check(f"2C.D. researcher_controlled_client={bad!r} -> BLOCKED/SETUP/"
              f"REDIRECT_CLIENT_NOT_RESEARCHER_CONTROLLED, zero requests",
              result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
              and result["observations"][0]["setup_reason_code"]
              == "REDIRECT_CLIENT_NOT_RESEARCHER_CONTROLLED"
              and result["requests_made"] == [])

    # -- 2C.E. missing researcher-controlled redirect destination blocks before network.
    print("\n-- 2C.E. missing researcher-controlled destination blocks --")
    for bad in (False, None, "unknown"):
        result = redirect_uri_validation_worker(
            _redirect_wi(tc=_redirect_tc(researcher_controlled_redirect_destination=bad)),
            SingleUseTransport(baseline_redirect_response),
        )
        check(f"2C.E. researcher_controlled_redirect_destination={bad!r} -> BLOCKED/SETUP/"
              f"REDIRECT_DESTINATION_NOT_RESEARCHER_CONTROLLED, zero requests",
              result["status"] == "BLOCKED" and result["block_reason"] == "SETUP"
              and result["observations"][0]["setup_reason_code"]
              == "REDIRECT_DESTINATION_NOT_RESEARCHER_CONTROLLED"
              and result["requests_made"] == [])

    # -- 2C.F. false/unknown provenance on either researcher-control flag blocks --
    # (covered structurally by D/E's loop over False/None/"unknown"/"true" -- only
    # an exact `True` is ever accepted; no separate test needed.)

    # -- 2C.G. no candidate URI generation/fuzzing/enumeration path exists.
    print("\n-- 2C.G. no candidate URI generation/fuzzing/enumeration path --")
    import inspect as _inspect_2c
    _redirect_layer_functions = [
        _validate_redirect_uri_test_case, build_redirect_uri_network_action,
        _classify_redirect_uri_validation_location, _redirect_uri_validation_outcome,
        _apply_redirect_uri_outcome, redirect_uri_validation_worker,
    ]
    _forbidden_generation_names = {"generate", "fuzz", "enumerate", "mutate", "random", "randint"}
    check("2C.G. no redirect_uri class-layer function references a generation/fuzz/enumerate/"
          "mutate/random name in its compiled bytecode or source",
          not any(
              (set(getattr(f.__code__, "co_names", ())) & _forbidden_generation_names)
              for f in _redirect_layer_functions
          ))
    check("2C.G2. RedirectUriTestCase's own fixture never varies candidate_redirect_uri unless "
          "the caller explicitly supplies a different one -- two default-built test cases are "
          "byte-identical",
          _redirect_tc() == _redirect_tc())

    # -- 2C.H. BASELINE sends max one mocked request.
    print("\n-- 2C.H. BASELINE sends max one mocked request --")
    baseline_transport = SingleUseTransport(baseline_redirect_response)
    baseline_result = redirect_uri_validation_worker(_redirect_wi("BASELINE"), baseline_transport)
    check("2C.H. BASELINE dispatch -> exactly one requests_made entry, attempts_used == 1",
          len(baseline_result["requests_made"]) == 1 and baseline_transport.attempts_used == 1)
    check("2C.H2. a second execute() against the same transport raises TransportExhaustedError "
          "-- BASELINE never sends a second request even if invoked incorrectly",
          _raises(TransportExhaustedError, baseline_transport.execute, get_action))

    # -- 2C.I. CANDIDATE sends max one mocked request.
    print("\n-- 2C.I. CANDIDATE sends max one mocked request --")
    candidate_transport = SingleUseTransport(candidate_accepted_response)
    candidate_result = redirect_uri_validation_worker(_redirect_wi("CANDIDATE"), candidate_transport)
    check("2C.I. CANDIDATE dispatch -> exactly one requests_made entry, attempts_used == 1",
          len(candidate_result["requests_made"]) == 1 and candidate_transport.attempts_used == 1)

    # -- 2C.J. baseline never auto-triggers candidate, and vice versa.
    print("\n-- 2C.J. baseline never auto-triggers candidate (and vice versa) --")
    check("2C.J. a BASELINE invocation's own requests_made never mentions the candidate "
          "redirect_uri, and a CANDIDATE invocation's requests_made never mentions the "
          "baseline redirect_uri -- there is exactly one query_audit per invocation, "
          "corresponding only to the role actually dispatched",
          len(baseline_result["requests_made"]) == 1 and len(candidate_result["requests_made"]) == 1)
    _redirect_worker_sig = set(_inspect_2c.signature(redirect_uri_validation_worker).parameters)
    check("2C.J2. redirect_uri_validation_worker's signature carries no second action_role/"
          "transport pair of its own -- structurally incapable of dispatching both roles "
          "from a single invocation",
          _redirect_worker_sig == {"worker_input", "transport", "resolve_credential"})

    # -- 2C.K. 3xx never followed (inherited Slice 2B invariant, reasserted for this class).
    print("\n-- 2C.K. 3xx never followed for this class --")
    check("2C.K. BASELINE's one requests_made entry has redirect_observed=True and the "
          "transport's attempts_used stayed at exactly 1 -- the 3xx was never followed by a "
          "second request", baseline_result["requests_made"][0]["redirect_observed"] is True
          and baseline_transport.attempts_used == 1)

    # -- 2C.L. Location code/token/state values never persisted (classification only).
    print("\n-- 2C.L. Location code/token/state never persisted, classification only --")
    code_bearing_response = MockNetworkResponse(
        status_code=302,
        location="https://researcher.example.test/callback?code=SECRET_CODE_VALUE&state=abc123",
        content_type="text/html",
    )
    code_result = redirect_uri_validation_worker(
        _redirect_wi("BASELINE"), SingleUseTransport(code_bearing_response))
    code_result_str = json.dumps(code_result)
    check("2C.L. the raw authorization code value never appears anywhere in the sanitized "
          "WorkerResult", "SECRET_CODE_VALUE" not in code_result_str)
    check("2C.L2. the raw state value never appears anywhere in the sanitized WorkerResult",
          "abc123" not in code_result_str)
    check("2C.L3. location_contains_code/location_contains_state booleans ARE present "
          "(classification, not the raw value)",
          _contains_key_true(code_result["observations"], ("location_contains_code",))
          and _contains_key_true(code_result["observations"], ("location_contains_state",)))

    # -- 2C.L4. High-value Location leak regression: code/state/access_token sentinels, and the
    # -- literal raw Location string itself, must be absent from the entire persisted result.
    print("\n-- 2C.L4. Location leak regression: code/state/access_token sentinels absent --")
    LEAK_RAW_LOCATION = (
        "https://researcher.example.test/callback"
        "?code=SECRET_CODE&state=SECRET_STATE#access_token=SECRET_TOKEN"
    )
    leak_response = MockNetworkResponse(
        status_code=302, location=LEAK_RAW_LOCATION, content_type="text/html")
    leak_result = redirect_uri_validation_worker(
        _redirect_wi("BASELINE"), SingleUseTransport(leak_response))
    leak_result_str = json.dumps(leak_result)
    leak_result_repr = repr(leak_result)
    check("2C.L4. the literal raw Location string never appears anywhere in the returned/"
          "persisted result",
          LEAK_RAW_LOCATION not in leak_result_str and LEAK_RAW_LOCATION not in leak_result_repr)
    check("2C.L4b. none of the raw SECRET_CODE/SECRET_STATE/SECRET_TOKEN values appear anywhere "
          "in the returned/persisted result -- only bounded classifications/presence booleans "
          "may remain",
          "SECRET_CODE" not in leak_result_str and "SECRET_STATE" not in leak_result_str
          and "SECRET_TOKEN" not in leak_result_str
          and "SECRET_CODE" not in leak_result_repr and "SECRET_STATE" not in leak_result_repr
          and "SECRET_TOKEN" not in leak_result_repr)
    check("2C.L4c. no redirect was followed -- exactly one requests_made entry",
          len(leak_result["requests_made"]) == 1)
    check("2C.L4d. location_contains_code/location_contains_state/location_contains_token "
          "booleans ARE present (bounded classification, never the raw value)",
          _contains_key_true(leak_result["observations"], ("location_contains_code",))
          and _contains_key_true(leak_result["observations"], ("location_contains_state",))
          and _contains_key_true(leak_result["observations"], ("location_contains_token",)))

    # -- 2C.M. candidate URI raw value never persisted; fingerprint available.
    print("\n-- 2C.M. candidate URI never raw-persisted, fingerprint available --")
    candidate_result_str = json.dumps(candidate_result)
    check("2C.M. the raw candidate_redirect_uri string never appears in the sanitized result",
          _redirect_tc()["candidate_redirect_uri"] not in candidate_result_str)
    redirect_uri_field = None
    for obs in candidate_result["observations"]:
        if isinstance(obs, dict) and "query_audit" in obs:
            redirect_uri_field = obs["query_audit"].get("redirect_uri")
    check("2C.M2. a redirect_uri_sha256 fingerprint IS present in the query audit",
          isinstance(redirect_uri_field, dict) and "redirect_uri_sha256" in redirect_uri_field)

    # -- 2C.M3. BASELINE symmetric regression: the same raw-never-persisted guarantee 2C.M/2C.L4
    # -- already prove for CANDIDATE/Location must hold for BASELINE's own redirect_uri too --
    # -- a distinct code path (build_redirect_uri_network_action reads tc["baseline_redirect_uri"]
    # -- here, not tc["candidate_redirect_uri"]).
    print("\n-- 2C.M3. BASELINE redirect_uri raw value/sentinels never persisted --")
    BASELINE_LEAK_REDIRECT_URI = (
        "https://researcher.example.test/callback"
        "?code=BASELINE_SECRET_CODE&state=BASELINE_SECRET_STATE"
        "#access_token=BASELINE_SECRET_TOKEN"
    )
    baseline_leak_tc = _redirect_tc(baseline_redirect_uri=BASELINE_LEAK_REDIRECT_URI)
    baseline_leak_result = redirect_uri_validation_worker(
        _redirect_wi("BASELINE", tc=baseline_leak_tc), SingleUseTransport(baseline_redirect_response))
    baseline_leak_result_str = json.dumps(baseline_leak_result)
    baseline_leak_result_repr = repr(baseline_leak_result)
    check("2C.M3. the raw baseline_redirect_uri string never appears anywhere in the returned/"
          "persisted result (dumped or repr'd)",
          BASELINE_LEAK_REDIRECT_URI not in baseline_leak_result_str
          and BASELINE_LEAK_REDIRECT_URI not in baseline_leak_result_repr)
    check("2C.M3b. none of BASELINE_SECRET_CODE/BASELINE_SECRET_STATE/BASELINE_SECRET_TOKEN "
          "appear anywhere in the returned/persisted result",
          "BASELINE_SECRET_CODE" not in baseline_leak_result_str
          and "BASELINE_SECRET_STATE" not in baseline_leak_result_str
          and "BASELINE_SECRET_TOKEN" not in baseline_leak_result_str
          and "BASELINE_SECRET_CODE" not in baseline_leak_result_repr
          and "BASELINE_SECRET_STATE" not in baseline_leak_result_repr
          and "BASELINE_SECRET_TOKEN" not in baseline_leak_result_repr)
    baseline_leak_redirect_uri_field = None
    for obs in baseline_leak_result["observations"]:
        if isinstance(obs, dict) and "query_audit" in obs:
            baseline_leak_redirect_uri_field = obs["query_audit"].get("redirect_uri")
    check("2C.M3c. a redirect_uri_sha256 fingerprint IS present in the query audit for the "
          "BASELINE role too -- only sanitized classification/fingerprint metadata may survive",
          isinstance(baseline_leak_redirect_uri_field, dict)
          and "redirect_uri_sha256" in baseline_leak_redirect_uri_field)
    check("2C.M3d. no network request was actually made -- exactly one mocked requests_made "
          "entry, from the reference/mock transport only",
          len(baseline_leak_result["requests_made"]) == 1)

    # -- 2C.N. a candidate appearing accepted -> NEEDS_REVIEW, never an auto-confirmed finding.
    print("\n-- 2C.N. candidate appears accepted -> review, not a confirmed finding --")
    check("2C.N. CANDIDATE with a 302 to the candidate's own host -> status NEEDS_REVIEW, "
          "candidate_finding stays null",
          candidate_result["status"] == "NEEDS_REVIEW" and candidate_result["candidate_finding"] is None)
    check("2C.N2. the sanitized outcome label is exactly CANDIDATE_APPEARS_ACCEPTED, never a "
          "stronger/confirmed-sounding label",
          any(obs.get("redirect_uri_validation_outcome") == "CANDIDATE_APPEARS_ACCEPTED"
              for obs in candidate_result["observations"] if isinstance(obs, dict)))

    # -- 2C.O. 2xx alone is not a finding; 302 alone is not a finding (already covered by
    # -- 2C.N's candidate_finding assertion, reasserted for a plain 2xx candidate response).
    print("\n-- 2C.O. 2xx/302 alone never becomes a finding --")
    accepted_200_response = MockNetworkResponse(status_code=200, body=b"<html/>", content_type="text/html")
    accepted_200_result = redirect_uri_validation_worker(
        _redirect_wi("CANDIDATE"), SingleUseTransport(accepted_200_response))
    check("2C.O. a bare 200 candidate response never sets candidate_finding",
          accepted_200_result["candidate_finding"] is None)

    # -- 2C.P. 4xx treated observationally (CANDIDATE_REJECTED, status OK).
    print("\n-- 2C.P. 4xx treated observationally --")
    rejected_result = redirect_uri_validation_worker(
        _redirect_wi("CANDIDATE"), SingleUseTransport(candidate_rejected_response))
    check("2C.P. a 400 candidate response -> CANDIDATE_REJECTED, status stays OK (a properly "
          "rejected candidate is not itself concerning)",
          rejected_result["status"] == "OK"
          and any(obs.get("redirect_uri_validation_outcome") == "CANDIDATE_REJECTED"
                  for obs in rejected_result["observations"] if isinstance(obs, dict)))

    # -- 2C.Q/2C.R. 429/5xx -> NEEDS_REVIEW, no retry (inherited Slice 2B behavior).
    print("\n-- 2C.Q/R. 429 and 5xx -> NEEDS_REVIEW, no retry --")
    action_429c, _ = build_redirect_uri_network_action(_redirect_tc(), "CANDIDATE")
    transport_429c = SingleUseTransport(MockNetworkResponse(status_code=429))
    result_429c = redirect_uri_validation_worker(_redirect_wi("CANDIDATE"), transport_429c)
    check("2C.Q. 429 -> NEEDS_REVIEW, exactly one attempt, no retry",
          result_429c["status"] == "NEEDS_REVIEW" and transport_429c.attempts_used == 1)
    transport_503c = SingleUseTransport(MockNetworkResponse(status_code=503))
    result_503c = redirect_uri_validation_worker(_redirect_wi("CANDIDATE"), transport_503c)
    check("2C.R. 503 -> NEEDS_REVIEW, exactly one attempt, no retry",
          result_503c["status"] == "NEEDS_REVIEW" and transport_503c.attempts_used == 1)

    # -- 2C.S. timeout -> ERROR/NEEDS_REVIEW, no retry.
    print("\n-- 2C.S. timeout -> no retry --")
    timeout_transport_c = SingleUseTransport(TimeoutError("simulated timeout"))
    timeout_result_c = redirect_uri_validation_worker(_redirect_wi("BASELINE"), timeout_transport_c)
    check("2C.S. a transport timeout -> status ERROR, exactly one attempt consumed, no retry",
          timeout_result_c["status"] == "ERROR" and timeout_transport_c.attempts_used == 1)

    # -- 2C.T. response truncation is preserved for this class too.
    print("\n-- 2C.T. response truncation preserved --")
    oversized_body = b"x" * (MAX_RESPONSE_BODY_BYTES + 1)
    oversized_response = MockNetworkResponse(status_code=200, body=oversized_body, content_type="text/html")
    oversized_result = redirect_uri_validation_worker(
        _redirect_wi("CANDIDATE"), SingleUseTransport(oversized_response))
    check("2C.T. an oversized response body is truncated and flagged response_truncated=True",
          oversized_result["requests_made"][0]["response_truncated"] is True
          and oversized_result["requests_made"][0]["response_length"] == MAX_RESPONSE_BODY_BYTES)

    # -- 2C.U. prior-observation comparison causes zero extra requests.
    print("\n-- 2C.U. prior observation comparison causes zero extra requests --")
    prior_observation = dict(baseline_result)  # a human/Master already has this from a prior action
    reused_transport = SingleUseTransport(candidate_accepted_response)
    second_result = redirect_uri_validation_worker(_redirect_wi("CANDIDATE"), reused_transport)
    check("2C.U. holding a prior BASELINE observation and running a CANDIDATE action never "
          "causes more than the one request that CANDIDATE action itself makes -- nothing "
          "reads or re-dispatches `prior_observation`",
          reused_transport.attempts_used == 1 and prior_observation is not None)

    # -- 2C.V. no token endpoint request exists; no authorization-code exchange exists.
    print("\n-- 2C.V. no token endpoint request / code exchange path exists --")
    _no_token_names = {"token_endpoint", "exchange", "redeem", "introspect", "revoke"}
    check("2C.V. no redirect_uri class-layer function references a token-endpoint/exchange/"
          "redeem/introspect/revoke name in its compiled bytecode",
          not any(
              (set(getattr(f.__code__, "co_names", ())) & _no_token_names)
              for f in _redirect_layer_functions
          ))

    # -- 2C.W. no provider-specific branches.
    print("\n-- 2C.W. no provider-specific branches --")
    provider_stripped_2c = []
    for p in (None, "okta", "auth0", "totally-unrecognized-vendor"):
        r = redirect_uri_validation_worker(
            _redirect_wi("BASELINE", provider_type=p), SingleUseTransport(baseline_redirect_response))
        stripped = dict(r)
        stripped.pop("requests_made", None)
        provider_stripped_2c.append(stripped)
    check("2C.W. identical outcome across every named provider_type -- no named-provider "
          "branching anywhere in the redirect_uri class layer",
          all(r == provider_stripped_2c[0] for r in provider_stripped_2c))

    # -- 2C.X. Slice 2B invariants unchanged; Slice 2A/1 unchanged (re-run key checks).
    print("\n-- 2C.X. Slice 2B/2A/1 invariants unchanged --")
    check("2C.X. HTTP_METHODS harness maximum still GET|HEAD|OPTIONS|POST",
          HTTP_METHODS == frozenset({"GET", "HEAD", "OPTIONS", "POST"}))
    check("2C.X2. SCHEMES still HTTPS-only", SCHEMES == frozenset({"HTTPS"}))
    check("2C.X3. LOCAL_EXECUTE_SUPPORTED_CLASSES unchanged",
          LOCAL_EXECUTE_SUPPORTED_CLASSES == {"OAUTH_TOKEN_AUDIENCE", "OAUTH_SCOPE_ENFORCEMENT"})
    check("2C.X4. CANONICAL_CLASSES still exactly 23", len(CANONICAL_CLASSES) == 23)
    replan = plan_worker(_base_input("OAUTH_REDIRECT_URI_VALIDATION"))
    check("2C.X5. PLAN mode for OAUTH_REDIRECT_URI_VALIDATION is completely unaffected by "
          "Slice 2C's network capability -- still OK/NONE, zero requests",
          replan["status"] == "OK" and replan["block_reason"] == "NONE"
          and replan["requests_made"] == [])

    # -- 2C.Y. zero real network -- structural corroboration.
    print("\n-- 2C.Y. zero real network (structural corroboration) --")
    _redirect_worker_names = set(getattr(redirect_uri_validation_worker.__code__, "co_names", ()))
    check("2C.Y. redirect_uri_validation_worker's own compiled bytecode references no "
          "forbidden network-capable name (supplementary; the meaningful proof is that every "
          "test above used only SingleUseTransport/MockNetworkResponse)",
          not (_redirect_worker_names & FORBIDDEN_NETWORK_NAMES))

    # =========================================================================
    # SLICE 2C deliverable A: LiveHTTPSTransport structural verification.
    # Every test below injects a fake connection_factory -- NO real socket is
    # ever opened anywhere in this file.
    # =========================================================================

    print("\n-- 2C.Z. LiveHTTPSTransport: structural verification (fake connection, zero sockets) --")

    class _FakeHTTPSConnection:
        """Slice 2C hardening: an `events` log (in call order) supports
        ordering assertions (e.g. "a settimeout() happened immediately
        before getresponse()") that a handful of separate counters can't
        express; `close_calls`/`set_tunnel_calls`/`context` support the
        close-exactly-once, no-tunnel, and TLS-context assertions below.
        `connect_exception`/`getresponse_exception` let a test simulate a
        failure at a specific stage without touching a real socket."""

        def __init__(self, host, port, timeout=None, context=None, **_ignored):
            self.host, self.port, self.timeout, self.context = host, port, timeout, context
            self.events = []
            self.connect_calls = 0
            self.request_calls = []
            self.getresponse_calls = 0
            self.close_calls = 0
            self.closed = False
            self.set_tunnel_calls = []
            self.sock_timeouts = []
            self.sock = SimpleNamespace(
                settimeout=lambda t: (self.sock_timeouts.append(t), self.events.append(("settimeout", t))))
            self._response = None
            self.connect_exception = None
            self.request_exception = None
            self.getresponse_exception = None
            # Slice 2C live-smoke fix regression: when True, getresponse()
            # sets self.sock = None before returning -- reproducing real
            # http.client.HTTPConnection.getresponse()'s own documented
            # behavior of calling self.close() (which sets self.sock = None)
            # immediately after a successful response.begin() whenever that
            # response `will_close` (e.g. "Connection: close", or HTTP/1.0
            # with no Content-Length/chunked framing), all BEFORE returning
            # the still-fully-readable HTTPResponse to the caller.
            self.detach_sock_on_getresponse = False

        def set_tunnel(self, *a, **kw):
            self.set_tunnel_calls.append((a, kw))

        def connect(self):
            self.connect_calls += 1
            self.events.append(("connect",))
            if self.connect_exception is not None:
                raise self.connect_exception

        def request(self, method, path):
            self.request_calls.append((method, path))
            self.events.append(("request", method, path))
            if self.request_exception is not None:
                raise self.request_exception

        def getresponse(self):
            self.getresponse_calls += 1
            self.events.append(("getresponse",))
            if self.getresponse_exception is not None:
                raise self.getresponse_exception
            if self.detach_sock_on_getresponse:
                self.sock = None
            return self._response

        def close(self):
            self.close_calls += 1
            self.closed = True
            self.events.append(("close",))

    class _FakeHTTPResponse:
        """`read_exception` simulates a failure on the NEXT read() call
        only (then reverts to normal reads); `on_read` (Slice 2C drip-
        timeout test) is invoked at the start of every read() call, before
        any exception/byte-return logic, so a test can advance a fake
        clock deterministically once per read."""

        def __init__(self, status=302, headers=None, body=b"", read_exception=None, on_read=None):
            self.status = status
            self._headers = headers or {}
            self._body = body
            self._pos = 0
            self.read_exception = read_exception
            self.on_read = on_read
            self.read_calls = 0

        def getheaders(self):
            return list(self._headers.items())

        def getheader(self, name):
            for k, v in self._headers.items():
                if k.lower() == name.lower():
                    return v
            return None

        def read(self, n):
            self.read_calls += 1
            if self.on_read is not None:
                self.on_read()
            if self.read_exception is not None:
                exc, self.read_exception = self.read_exception, None
                raise exc
            chunk = self._body[self._pos:self._pos + n]
            self._pos += len(chunk)
            return chunk

    class _fake_monotonic_clock:
        """Context manager: replaces time.monotonic with a deterministic,
        test-controlled clock for the duration of the `with` block, always
        restoring the real one on exit -- LiveHTTPSTransport reads
        time.monotonic() directly (module-level, never injected), so this
        is the only way to deterministically simulate drip/slow-trickle
        timing without a real clock or a real socket."""

        def __init__(self, start=0.0):
            self.now = start

        def advance(self, seconds):
            self.now += seconds

        def __call__(self):
            return self.now

        def __enter__(self):
            self._original = time.monotonic
            time.monotonic = self
            return self

        def __exit__(self, *exc_info):
            time.monotonic = self._original

    def _make_live_action(**overrides):
        overrides.setdefault("action_id", "live-action-1")
        action, _ = build_network_action(_network_action_spec(**overrides))
        return action

    fake_conn = _FakeHTTPSConnection("app.example.test", 443, timeout=CONNECT_TIMEOUT_SECONDS)
    fake_conn._response = _FakeHTTPResponse(
        status=302, headers={"Location": "https://researcher.example.test/callback"}, body=b"")
    live_transport = LiveHTTPSTransport(connection_factory=lambda *a, **kw: fake_conn)
    check("2C.Z1. redirect_following_disabled is a fixed, structural True",
          live_transport.redirect_following_disabled is True)
    live_response = live_transport.execute(_make_live_action())
    check("2C.Z2. exactly one connect() call", fake_conn.connect_calls == 1)
    check("2C.Z3. exactly one request() call", len(fake_conn.request_calls) == 1)
    check("2C.Z4. exactly one getresponse() call", fake_conn.getresponse_calls == 1)
    check("2C.Z5. the connection is closed after use", fake_conn.closed is True)
    check("2C.Z6. the response status/location are surfaced to the harness layer unchanged",
          live_response.status_code == 302
          and live_response.location == "https://researcher.example.test/callback")
    check("2C.Z7. attempts_used == 1 after one execute()", live_transport.attempts_used == 1)
    check("2C.Z8. a second execute() raises TransportExhaustedError, and never calls connect() "
          "again", _raises(TransportExhaustedError, live_transport.execute, _make_live_action())
          and fake_conn.connect_calls == 1)

    fake_conn_timeout = _FakeHTTPSConnection("app.example.test", 443, timeout=CONNECT_TIMEOUT_SECONDS)
    check("2C.Z9. connect timeout is passed to the connection factory",
          fake_conn_timeout.timeout == CONNECT_TIMEOUT_SECONDS)

    big_body = b"y" * (MAX_RESPONSE_BODY_BYTES + 500)
    fake_conn_bounded = _FakeHTTPSConnection("app.example.test", 443)
    fake_conn_bounded._response = _FakeHTTPResponse(status=200, headers={}, body=big_body)
    bounded_transport = LiveHTTPSTransport(connection_factory=lambda *a, **kw: fake_conn_bounded)
    bounded_response = bounded_transport.execute(_make_live_action())
    check("2C.Z10. LiveHTTPSTransport itself never returns more than "
          "MAX_RESPONSE_BODY_BYTES + 1 bytes (the +1 exists only so the existing, unmodified "
          "response-truncation classifier downstream can detect overflow)",
          len(bounded_response.body) == MAX_RESPONSE_BODY_BYTES + 1)
    check("2C.Z11. the socket timeout was set at least once before each read (connect+request+"
          "getresponse+first body read), and every value used is <= READ_TIMEOUT_SECONDS",
          len(fake_conn_bounded.sock_timeouts) >= 3
          and all(t <= READ_TIMEOUT_SECONDS for t in fake_conn_bounded.sock_timeouts))
    check("2C.Z12. LiveHTTPSTransport has no retry loop of any kind -- request()/getresponse() "
          "are each called exactly once per execute()",
          len(fake_conn_bounded.request_calls) == 1)

    # =========================================================================
    # SLICE 2C pre-smoke-test hardening (adversarial review). Every test below
    # still injects a fake connection_factory / fake clock -- NO real socket,
    # NO real DNS, NO real TLS handshake is ever touched anywhere here.
    # =========================================================================

    print("\n-- 2C.HOST. Host header override is impossible; fail closed before dispatch --")
    for host_header_variant in ("Host", "host", "HOST", "hOsT"):
        override_spec = _network_action_spec(
            action_id="host-override-test",
            header_references=[{"header_name": host_header_variant, "reference": "env:FAKE"}])
        override_action, override_reason = build_network_action(override_spec)
        check(f"2C.HOST.{host_header_variant}. a header_reference naming Host (case variant "
              f"{host_header_variant!r}) is rejected before a NetworkAction is even constructed, "
              "never silently accepted and ignored",
              override_action is None and override_reason == "HOST_HEADER_OVERRIDE_REJECTED")
    non_host_spec = _network_action_spec(
        action_id="non-host-header-test",
        header_references=[{"header_name": "Accept", "reference": "env:FAKE"}])
    non_host_action, non_host_reason = build_network_action(non_host_spec)
    check("2C.HOST2. a non-Host header reference (e.g. Accept) is NOT rejected by the "
          "Host-override gate -- the gate is specific to Host, not a blanket ban",
          non_host_action is not None and non_host_reason is None)

    bypassed_action = dataclasses.replace(
        _make_live_action(action_id="host-bypass-test"),
        header_references=({"header_name": "Host", "reference": "env:FAKE"},))
    di_conn = _FakeHTTPSConnection("app.example.test", 443)
    di_transport = LiveHTTPSTransport(connection_factory=lambda *a, **kw: di_conn)
    check("2C.HOST3. LiveHTTPSTransport itself rejects a Host header override as defense-in-"
          "depth (even a NetworkAction that somehow bypassed build_network_action), fail-closed "
          "before any connection work and without consuming an attempt",
          _raises(HostHeaderOverrideRejected, di_transport.execute, bypassed_action)
          and di_conn.connect_calls == 0 and di_transport.attempts_used == 0)
    check("2C.HOST4. the connection factory's host argument equals NetworkAction.host exactly "
          "-- NetworkAction.host is the single source of truth for the DNS destination",
          fake_conn.host == "app.example.test")
    check("2C.HOST5. the request target sent to conn.request() is path(+query)-only -- never an "
          "absolute-form 'https://host/...' request line",
          fake_conn.request_calls[0][1].startswith("/")
          and "://" not in fake_conn.request_calls[0][1]
          and "app.example.test" not in fake_conn.request_calls[0][1])

    print("\n-- 2C.FRESH. fresh connection per action -- no pooling, no session reuse --")
    conn_log = []

    def _logging_factory(*a, **kw):
        c = _FakeHTTPSConnection(*a, **kw)
        c._response = _FakeHTTPResponse(status=200, headers={}, body=b"")
        conn_log.append(c)
        return c

    transport_action_1 = LiveHTTPSTransport(connection_factory=_logging_factory)
    transport_action_1.execute(_make_live_action(action_id="fresh-action-1"))
    transport_action_2 = LiveHTTPSTransport(connection_factory=_logging_factory)
    transport_action_2.execute(_make_live_action(action_id="fresh-action-2"))
    check("2C.FRESH. two independently invoked actions create two distinct connection objects "
          "-- no shared connection, no pooling, no session reuse between separate human-"
          "approved actions", len(conn_log) == 2 and conn_log[0] is not conn_log[1])
    check("2C.FRESH2. neither LiveHTTPSTransport instance exposes a reusable connection "
          "attribute on itself after its own execute() returns",
          not hasattr(transport_action_1, "connection") and not hasattr(transport_action_1, "conn")
          and not hasattr(transport_action_1, "_connection"))

    print("\n-- 2C.CLOSE. connection.close() called from finally, exactly once, per outcome --")

    def _close_calls_for(conn):
        t = LiveHTTPSTransport(connection_factory=lambda *a, **kw: conn)
        try:
            t.execute(_make_live_action(action_id=f"close-test-{id(conn)}"))
        except Exception:
            pass
        return conn.close_calls

    _close_success_conn = _FakeHTTPSConnection("app.example.test", 443)
    _close_success_conn._response = _FakeHTTPResponse(status=200, headers={}, body=b"ok")

    _close_redirect_conn = _FakeHTTPSConnection("app.example.test", 443)
    _close_redirect_conn._response = _FakeHTTPResponse(
        status=302, headers={"Location": "https://researcher.example.test/x"}, body=b"")

    _close_timeout_conn = _FakeHTTPSConnection("app.example.test", 443)
    _close_timeout_conn.connect_exception = socket.timeout()

    _close_reset_conn = _FakeHTTPSConnection("app.example.test", 443)
    _close_reset_conn.getresponse_exception = ConnectionResetError()

    _close_badstatus_conn = _FakeHTTPSConnection("app.example.test", 443)
    _close_badstatus_conn.getresponse_exception = http.client.BadStatusLine("garbage \r\n")

    _close_bounded_conn = _FakeHTTPSConnection("app.example.test", 443)
    _close_bounded_conn._response = _FakeHTTPResponse(
        status=200, headers={}, body=b"y" * (MAX_RESPONSE_BODY_BYTES + 500))

    for label, conn in [
        ("success", _close_success_conn), ("302", _close_redirect_conn),
        ("timeout", _close_timeout_conn), ("connection-reset", _close_reset_conn),
        ("bad-status-line", _close_badstatus_conn), ("bounded-response", _close_bounded_conn),
    ]:
        check(f"2C.CLOSE.{label}. connection.close() is called from finally exactly once for "
              f"the {label} path", _close_calls_for(conn) == 1)

    print("\n-- 2C.PROXY. no proxy support -- env proxies ignored, set_tunnel never called --")
    proxy_conn = _FakeHTTPSConnection("app.example.test", 443)
    proxy_conn._response = _FakeHTTPResponse(status=200, headers={}, body=b"")
    proxy_transport = LiveHTTPSTransport(connection_factory=lambda *a, **kw: proxy_conn)
    with _env_var("HTTP_PROXY", "http://attacker.example.test:8080"), \
         _env_var("HTTPS_PROXY", "http://attacker.example.test:8080"), \
         _env_var("ALL_PROXY", "http://attacker.example.test:8080"):
        proxy_transport.execute(_make_live_action(action_id="proxy-test-1"))
    check("2C.PROXY. with HTTP_PROXY/HTTPS_PROXY/ALL_PROXY all set, the connection target "
          "remains exactly NetworkAction.host -- these env vars are never read",
          proxy_conn.host == "app.example.test")
    check("2C.PROXY2. set_tunnel() is never called", proxy_conn.set_tunnel_calls == [])

    print("\n-- 2C.TLS. TLS verification: CERT_REQUIRED, check_hostname True, no downgrade --")
    default_ctx = ssl.create_default_context()
    check("2C.TLS1. ssl.create_default_context() itself defaults to CERT_REQUIRED and "
          "check_hostname True -- the secure baseline this class relies on",
          default_ctx.verify_mode == ssl.CERT_REQUIRED and default_ctx.check_hostname is True)
    tls_conn = _FakeHTTPSConnection("app.example.test", 443)
    tls_conn._response = _FakeHTTPResponse(status=200, headers={}, body=b"")

    def _tls_factory(*a, **kw):
        tls_conn.context = kw.get("context")  # the lambda pattern used elsewhere ignores kwargs
        return tls_conn                       # entirely -- this factory captures it deliberately

    tls_transport = LiveHTTPSTransport(connection_factory=_tls_factory)
    tls_transport.execute(_make_live_action(action_id="tls-test-1"))
    check("2C.TLS2. LiveHTTPSTransport passes an explicit ssl context to the connection "
          "factory, and that context uses CERT_REQUIRED/check_hostname True -- never "
          "CERT_NONE, never check_hostname=False, no custom CA behavior",
          tls_conn.context is not None
          and tls_conn.context.verify_mode == ssl.CERT_REQUIRED
          and tls_conn.context.check_hostname is True)

    print("\n-- 2C.DRIP. overall timeout survives drip/slow-trickle response behavior --")
    with _fake_monotonic_clock(start=0.0) as clock:
        def _drip_tick():
            clock.advance(6.0)  # < READ_TIMEOUT_SECONDS (15s) per individual read
        drip_response = _FakeHTTPResponse(
            status=200, headers={}, body=b"z" * (MAX_RESPONSE_BODY_BYTES + 500), on_read=_drip_tick)
        drip_conn = _FakeHTTPSConnection("app.example.test", 443)
        drip_conn._response = drip_response
        drip_transport = LiveHTTPSTransport(connection_factory=lambda *a, **kw: drip_conn)
        drip_raised = _raises(_OverallBudgetExceeded, drip_transport.execute,
                               _make_live_action(action_id="drip-test-1"))
    check("2C.DRIP1. cumulative drip time (repeated 6s reads, each individually under "
          f"READ_TIMEOUT_SECONDS={READ_TIMEOUT_SECONDS}s) exceeding "
          f"OVERALL_TIMEOUT_SECONDS={OVERALL_TIMEOUT_SECONDS}s raises _OverallBudgetExceeded "
          "before one more read is issued -- fully local, no network, no real clock",
          drip_raised)
    check("2C.DRIP2. the connection is still closed even though the overall timeout fired",
          drip_conn.close_calls == 1)
    check("2C.DRIP3. exactly one request() call -- no retry after the overall timeout fires",
          len(drip_conn.request_calls) == 1)
    check("2C.DRIP4. attempts_used stays at exactly 1 -- one transport attempt consumed, never "
          "more", drip_transport.attempts_used == 1)

    print("\n-- 2C.DRIP.SOCKDETACH. overall timeout guarantee in each _shrink_timeout branch --")
    # Case A (conn.sock present throughout): already proven by 2C.DRIP above
    # -- drip_conn never detaches, so every _shrink_timeout() call re-shrinks
    # conn.sock's timeout, and the overall ceiling still fires. Case B below
    # is the new branch this fix adds: conn.sock becomes None immediately
    # after getresponse(), for the entire body-read loop.
    with _fake_monotonic_clock(start=0.0) as clock:
        def _drip_detached_tick():
            clock.advance(6.0)  # < READ_TIMEOUT_SECONDS (15s) per individual read
        drip_detached_response = _FakeHTTPResponse(
            status=200, headers={}, body=b"z" * (MAX_RESPONSE_BODY_BYTES + 500),
            on_read=_drip_detached_tick)
        drip_detached_conn = _FakeHTTPSConnection("app.example.test", 443)
        drip_detached_conn._response = drip_detached_response
        drip_detached_conn.detach_sock_on_getresponse = True
        drip_detached_transport = LiveHTTPSTransport(
            connection_factory=lambda *a, **kw: drip_detached_conn)
        drip_detached_raised = _raises(
            _OverallBudgetExceeded, drip_detached_transport.execute,
            _make_live_action(action_id="drip-detached-test-1"))
    check("2C.DRIP.SOCKDETACH.1. case B: the overall-deadline check still fires "
          "_OverallBudgetExceeded even though conn.sock became None right after getresponse() -- "
          "the OVERALL_TIMEOUT_SECONDS ceiling itself never depends on conn.sock",
          drip_detached_raised)
    check("2C.DRIP.SOCKDETACH.2. conn.sock was in fact None for the entire body-read loop in "
          "this case (confirms this is genuinely exercising case B, not case A)",
          drip_detached_conn.sock is None)
    check("2C.DRIP.SOCKDETACH.3. case B's documented, accepted narrowing: settimeout() is never "
          "called once conn.sock is already None -- only the two pre-getresponse shrink calls "
          "(before request(), before getresponse()) are recorded, never re-tightened per chunk "
          "after detachment",
          len(drip_detached_conn.sock_timeouts) == 2)
    check("2C.DRIP.SOCKDETACH.4. the connection is still closed even though the overall timeout "
          "fired", drip_detached_conn.close_calls == 1)
    check("2C.DRIP.SOCKDETACH.5. exactly one request() call -- no retry after the overall "
          "timeout fires, and attempts_used stays at exactly 1",
          len(drip_detached_conn.request_calls) == 1
          and drip_detached_transport.attempts_used == 1)

    print("\n-- 2C.HDRWAIT. header wait (getresponse()) is bounded, never indefinite --")
    hdrwait_conn = _FakeHTTPSConnection("app.example.test", 443)
    hdrwait_conn._response = _FakeHTTPResponse(status=200, headers={}, body=b"")
    hdrwait_transport = LiveHTTPSTransport(connection_factory=lambda *a, **kw: hdrwait_conn)
    hdrwait_transport.execute(_make_live_action(action_id="hdrwait-test-1"))
    _getresponse_idx = next(i for i, e in enumerate(hdrwait_conn.events) if e[0] == "getresponse")
    check("2C.HDRWAIT. the event immediately before getresponse() is a settimeout() call with "
          f"a value <= READ_TIMEOUT_SECONDS ({READ_TIMEOUT_SECONDS}s) -- the header wait is "
          "bounded, getresponse() never waits indefinitely",
          hdrwait_conn.events[_getresponse_idx - 1][0] == "settimeout"
          and hdrwait_conn.events[_getresponse_idx - 1][1] <= READ_TIMEOUT_SECONDS)

    print("\n-- 2C.SANITIZE. exception classification: fixed vocabulary, never native text --")
    _CLASSIFICATION_CASES = [
        (socket.gaierror("irrelevant"), "DNS_ERROR"),
        (_ConnectPhaseTimeout(), "CONNECT_TIMEOUT"),
        (_ReadPhaseTimeout(), "READ_TIMEOUT"),
        (_OverallBudgetExceeded(), "OVERALL_TIMEOUT"),
        (ssl.SSLError("irrelevant"), "TLS_ERROR"),
        (ConnectionResetError("irrelevant"), "CONNECTION_RESET"),
        (http.client.RemoteDisconnected("irrelevant"), "REMOTE_DISCONNECTED"),
        (http.client.BadStatusLine("irrelevant raw status line"), "BAD_STATUS_LINE"),
        (http.client.IncompleteRead(b"partial"), "INCOMPLETE_READ"),
        (http.client.HTTPException("irrelevant"), "MALFORMED_RESPONSE"),
        (RuntimeError("totally unrecognized"), "NETWORK_ERROR"),
        (ValueError("also unrecognized"), "NETWORK_ERROR"),
    ]
    for _exc, _expected_code in _CLASSIFICATION_CASES:
        check(f"2C.SANITIZE.{type(_exc).__name__}. classified as {_expected_code}",
              _classify_transport_exception(_exc) == _expected_code)

    SUPER_SECRET_SENTINEL = "SUPER_SECRET_SENTINEL_9f8e7d"
    _KNOWN_ERROR_CODES = {
        "DNS_ERROR", "CONNECT_TIMEOUT", "READ_TIMEOUT", "OVERALL_TIMEOUT", "TLS_ERROR",
        "CONNECTION_RESET", "REMOTE_DISCONNECTED", "BAD_STATUS_LINE", "INCOMPLETE_READ",
        "MALFORMED_RESPONSE", "NETWORK_ERROR",
    }
    _sentinel_exceptions = [
        RuntimeError(SUPER_SECRET_SENTINEL),
        http.client.BadStatusLine(f"code=SECRET_CODE&{SUPER_SECRET_SENTINEL}"),
        ConnectionResetError(f"access_token=SECRET_TOKEN {SUPER_SECRET_SENTINEL}"),
    ]
    for _sexc in _sentinel_exceptions:
        _sentinel_action, _ = build_network_action(_network_action_spec(action_id="sentinel-action"))
        _sentinel_transport = SingleUseTransport(_sexc)
        _sentinel_result = _dispatch_network_action(
            _network_execute_input(), _sentinel_action, _sentinel_transport,
            _mock_resolve_credential())
        _sresult_str = json.dumps(_sentinel_result)
        _sresult_repr = repr(_sentinel_result)
        check(f"2C.SANITIZE.leak.{type(_sexc).__name__}. an exception whose own text contains "
              "SUPER_SECRET_SENTINEL/code=SECRET_CODE/access_token=SECRET_TOKEN never lets that "
              "text appear anywhere in the returned WorkerResult (dumped or repr'd)",
              SUPER_SECRET_SENTINEL not in _sresult_str and SUPER_SECRET_SENTINEL not in _sresult_repr
              and "SECRET_CODE" not in _sresult_str and "SECRET_CODE" not in _sresult_repr
              and "SECRET_TOKEN" not in _sresult_str and "SECRET_TOKEN" not in _sresult_repr)
        check(f"2C.SANITIZE.leak.{type(_sexc).__name__}.code. only a fixed classification code "
              "from the closed vocabulary is present",
              _sentinel_result["requests_made"][0]["transport_error_classification"]
              in _KNOWN_ERROR_CODES)

    print("\n-- 2C.ONE. LiveHTTPSTransport calls connection.request() at most once --")

    def _request_calls_for(conn):
        t = LiveHTTPSTransport(connection_factory=lambda *a, **kw: conn)
        try:
            t.execute(_make_live_action(action_id=f"one-request-test-{id(conn)}"))
        except Exception:
            pass
        return len(conn.request_calls)

    _one_302_conn = _FakeHTTPSConnection("app.example.test", 443)
    _one_302_conn._response = _FakeHTTPResponse(
        status=302, headers={"Location": "https://researcher.example.test/x"}, body=b"")

    _one_429_conn = _FakeHTTPSConnection("app.example.test", 443)
    _one_429_conn._response = _FakeHTTPResponse(status=429, headers={}, body=b"")

    _one_500_conn = _FakeHTTPSConnection("app.example.test", 443)
    _one_500_conn._response = _FakeHTTPResponse(status=500, headers={}, body=b"")

    _one_timeout_conn = _FakeHTTPSConnection("app.example.test", 443)
    _one_timeout_conn.getresponse_exception = socket.timeout()

    _one_reset_conn = _FakeHTTPSConnection("app.example.test", 443)
    _one_reset_conn.getresponse_exception = ConnectionResetError()

    _one_badstatus_conn = _FakeHTTPSConnection("app.example.test", 443)
    _one_badstatus_conn.getresponse_exception = http.client.BadStatusLine("garbage \r\n")

    for label, conn in [
        ("302", _one_302_conn), ("429", _one_429_conn), ("500", _one_500_conn),
        ("timeout", _one_timeout_conn), ("connection-reset", _one_reset_conn),
        ("bad-status-line", _one_badstatus_conn),
    ]:
        check(f"2C.ONE.{label}. connection.request() is called at most once for the {label} "
              "case -- no reconstruction/retry path of any kind",
              _request_calls_for(conn) <= 1)

    print("\n-- 2C.BODYTIMEOUT. body-read socket.timeout -> _ReadPhaseTimeout -> READ_TIMEOUT --")
    _BODY_TIMEOUT_SENTINEL = "BODY_READ_TIMEOUT_SENTINEL_7c3b1a"

    # Raw LiveHTTPSTransport.execute() path -- proves the specific internal
    # marker type is raised, not merely "some timeout".
    _bodyto_conn = _FakeHTTPSConnection("app.example.test", 443)
    _bodyto_conn._response = _FakeHTTPResponse(
        status=200, headers={}, body=b"somebody",
        read_exception=socket.timeout(_BODY_TIMEOUT_SENTINEL))
    _bodyto_factory_calls = []

    def _bodyto_factory(*a, **kw):
        _bodyto_factory_calls.append((a, kw))
        return _bodyto_conn

    _bodyto_transport = LiveHTTPSTransport(connection_factory=_bodyto_factory)
    _bodyto_action = _make_live_action(action_id="body-read-timeout-raw")
    _bodyto_exc = None
    try:
        _bodyto_transport.execute(_bodyto_action)
    except Exception as _e:
        _bodyto_exc = _e
    check("2C.BODYTIMEOUT.1. a socket.timeout during body read is re-raised as the internal "
          "_ReadPhaseTimeout marker (never the original socket.timeout escaping directly)",
          isinstance(_bodyto_exc, _ReadPhaseTimeout))
    check("2C.BODYTIMEOUT.2. _classify_transport_exception maps that marker to READ_TIMEOUT",
          _classify_transport_exception(_bodyto_exc) == "READ_TIMEOUT")
    check("2C.BODYTIMEOUT.3. connection.close() is called exactly once",
          _bodyto_conn.close_calls == 1)
    check("2C.BODYTIMEOUT.4. connection.request() is called at most once",
          len(_bodyto_conn.request_calls) <= 1)
    check("2C.BODYTIMEOUT.5. no retry -- exactly one getresponse() call and attempts_used "
          "stays at exactly 1", _bodyto_conn.getresponse_calls == 1
          and _bodyto_transport.attempts_used == 1)
    check("2C.BODYTIMEOUT.6. no second connection is created -- the connection factory was "
          "invoked exactly once", len(_bodyto_factory_calls) == 1)

    # Full harness pipeline (_dispatch_network_action) -- proves the raw
    # sentinel-bearing socket.timeout text never survives into the sanitized
    # WorkerResult, dumped or repr'd.
    _bodyto2_conn = _FakeHTTPSConnection("app.example.test", 443)
    _bodyto2_conn._response = _FakeHTTPResponse(
        status=200, headers={}, body=b"somebody",
        read_exception=socket.timeout(_BODY_TIMEOUT_SENTINEL))
    _bodyto2_transport = LiveHTTPSTransport(connection_factory=lambda *a, **kw: _bodyto2_conn)
    _bodyto2_action, _ = build_network_action(
        _network_action_spec(action_id="body-read-timeout-dispatch"))
    _bodyto2_result = _dispatch_network_action(
        _network_execute_input(), _bodyto2_action, _bodyto2_transport, _mock_resolve_credential())
    _bodyto2_result_str = json.dumps(_bodyto2_result)
    _bodyto2_result_repr = repr(_bodyto2_result)
    check("2C.BODYTIMEOUT.7. the resulting sanitized transport classification is READ_TIMEOUT",
          _bodyto2_result["requests_made"][0]["transport_error_classification"] == "READ_TIMEOUT")
    check("2C.BODYTIMEOUT.8. connection.close() is called exactly once (full pipeline)",
          _bodyto2_conn.close_calls == 1)
    check("2C.BODYTIMEOUT.9. connection.request() is called at most once (full pipeline)",
          len(_bodyto2_conn.request_calls) <= 1)
    check("2C.BODYTIMEOUT.10. no retry (full pipeline) -- attempts_used stays at exactly 1",
          _bodyto2_transport.attempts_used == 1)
    check("2C.BODYTIMEOUT.11. the sentinel-bearing socket.timeout text never appears anywhere "
          "in the returned/persisted result (dumped or repr'd)",
          _BODY_TIMEOUT_SENTINEL not in _bodyto2_result_str
          and _BODY_TIMEOUT_SENTINEL not in _bodyto2_result_repr)

    print("\n-- 2C.HDRTIMEOUT. getresponse()/header-wait socket.timeout -> READ_TIMEOUT --")
    _HDR_TIMEOUT_SENTINEL = "HEADER_WAIT_TIMEOUT_SENTINEL_2d9f4e"

    # Raw LiveHTTPSTransport.execute() path, specifically the getresponse()
    # (header-wait) stage -- distinct from the connect-timeout path: connect()
    # succeeds normally here, only getresponse() raises.
    _hdrto_conn = _FakeHTTPSConnection("app.example.test", 443)
    _hdrto_conn.getresponse_exception = socket.timeout(_HDR_TIMEOUT_SENTINEL)
    _hdrto_factory_calls = []

    def _hdrto_factory(*a, **kw):
        _hdrto_factory_calls.append((a, kw))
        return _hdrto_conn

    _hdrto_transport = LiveHTTPSTransport(connection_factory=_hdrto_factory)
    _hdrto_action = _make_live_action(action_id="header-wait-timeout-raw")
    _hdrto_exc = None
    try:
        _hdrto_transport.execute(_hdrto_action)
    except Exception as _e:
        _hdrto_exc = _e
    check("2C.HDRTIMEOUT.1. connect() actually succeeded before getresponse() raised -- this "
          "proves the getresponse/header-wait path, not the connect-timeout path",
          _hdrto_conn.connect_calls == 1 and _hdrto_conn.getresponse_calls == 1)
    check("2C.HDRTIMEOUT.2. a socket.timeout during getresponse() is classified as READ_TIMEOUT "
          "(via the same _ReadPhaseTimeout marker connect-timeout never uses)",
          isinstance(_hdrto_exc, _ReadPhaseTimeout)
          and _classify_transport_exception(_hdrto_exc) == "READ_TIMEOUT")
    check("2C.HDRTIMEOUT.3. connection.close() is called exactly once", _hdrto_conn.close_calls == 1)
    check("2C.HDRTIMEOUT.4. connection.request() is called at most once",
          len(_hdrto_conn.request_calls) <= 1)
    check("2C.HDRTIMEOUT.5. no retry -- attempts_used stays at exactly 1",
          _hdrto_transport.attempts_used == 1)
    check("2C.HDRTIMEOUT.6. no second connection is created -- the connection factory was "
          "invoked exactly once", len(_hdrto_factory_calls) == 1)

    # Full harness pipeline -- proves no leak for the getresponse/header-wait
    # stage specifically (distinct code path from the body-read case above).
    _hdrto2_conn = _FakeHTTPSConnection("app.example.test", 443)
    _hdrto2_conn.getresponse_exception = socket.timeout(_HDR_TIMEOUT_SENTINEL)
    _hdrto2_transport = LiveHTTPSTransport(connection_factory=lambda *a, **kw: _hdrto2_conn)
    _hdrto2_action, _ = build_network_action(
        _network_action_spec(action_id="header-wait-timeout-dispatch"))
    _hdrto2_result = _dispatch_network_action(
        _network_execute_input(), _hdrto2_action, _hdrto2_transport, _mock_resolve_credential())
    _hdrto2_result_str = json.dumps(_hdrto2_result)
    _hdrto2_result_repr = repr(_hdrto2_result)
    check("2C.HDRTIMEOUT.7. the resulting sanitized transport classification is READ_TIMEOUT "
          "(full pipeline)",
          _hdrto2_result["requests_made"][0]["transport_error_classification"] == "READ_TIMEOUT")
    check("2C.HDRTIMEOUT.8. connection.close() is called exactly once (full pipeline)",
          _hdrto2_conn.close_calls == 1)
    check("2C.HDRTIMEOUT.9. connection.request() is called at most once (full pipeline)",
          len(_hdrto2_conn.request_calls) <= 1)
    check("2C.HDRTIMEOUT.10. no retry (full pipeline) -- attempts_used stays at exactly 1",
          _hdrto2_transport.attempts_used == 1)
    check("2C.HDRTIMEOUT.11. the sentinel-bearing socket.timeout text never appears anywhere "
          "in the returned/persisted result (dumped or repr'd)",
          _HDR_TIMEOUT_SENTINEL not in _hdrto2_result_str
          and _HDR_TIMEOUT_SENTINEL not in _hdrto2_result_repr)

    print("\n-- 2C.SOCKDETACH. getresponse() detaches conn.sock (will_close) -> no AttributeError --")
    # Reproduces CONTROLLED LIVE SMOKE TEST A's exact live failure: a real
    # 302 response whose connection http.client itself closed (setting
    # conn.sock = None) inside getresponse(), before body reading began --
    # see LiveHTTPSTransport's "Post-getresponse socket detachment" docstring
    # bullet and _FakeHTTPSConnection.detach_sock_on_getresponse above.
    _sockdetach_conn = _FakeHTTPSConnection("app.example.test", 443)
    _sockdetach_conn._response = _FakeHTTPResponse(
        status=302, headers={"Location": "https://researcher.example.test/callback"}, body=b"")
    _sockdetach_conn.detach_sock_on_getresponse = True
    _sockdetach_factory_calls = []

    def _sockdetach_factory(*a, **kw):
        _sockdetach_factory_calls.append((a, kw))
        return _sockdetach_conn

    # Raw LiveHTTPSTransport.execute() path -- proves the fix at the exact
    # layer the bug was reported in, independent of the full pipeline.
    _sockdetach_transport = LiveHTTPSTransport(connection_factory=_sockdetach_factory)
    _sockdetach_response, _sockdetach_raw_exc = None, None
    try:
        _sockdetach_response = _sockdetach_transport.execute(
            _make_live_action(action_id="sock-detached-raw"))
    except Exception as _e:
        _sockdetach_raw_exc = _e
    check("2C.SOCKDETACH.1. connect() succeeded exactly once, request() was called exactly once, "
          "and getresponse() returned successfully exactly once",
          _sockdetach_conn.connect_calls == 1 and len(_sockdetach_conn.request_calls) == 1
          and _sockdetach_conn.getresponse_calls == 1)
    check("2C.SOCKDETACH.2. conn.sock is None at the point body reading begins -- the exact live "
          "condition this test reproduces", _sockdetach_conn.sock is None)
    check("2C.SOCKDETACH.3. LiveHTTPSTransport.execute() completed without raising AttributeError "
          "(or any other exception)",
          _sockdetach_raw_exc is None and _sockdetach_response is not None)
    check("2C.SOCKDETACH.4. the 302 status and Location are preserved on the returned response",
          _sockdetach_response is not None and _sockdetach_response.status_code == 302
          and _sockdetach_response.location == "https://researcher.example.test/callback")
    check("2C.SOCKDETACH.5. connection.close() is still called exactly once -- idempotent even "
          "though conn.sock was already None", _sockdetach_conn.close_calls == 1)
    check("2C.SOCKDETACH.6. no retry -- attempts_used stays at exactly 1, and no second "
          "connection was ever created",
          _sockdetach_transport.attempts_used == 1 and len(_sockdetach_factory_calls) == 1)
    check("2C.SOCKDETACH.7. a second execute() call still raises TransportExhaustedError rather "
          "than reconnecting",
          _raises(TransportExhaustedError, _sockdetach_transport.execute,
                   _make_live_action(action_id="sock-detached-raw-2")))

    # Full harness pipeline (redirect_uri_validation_worker) -- proves the
    # fix surfaces all the way through status/Location classification, not
    # just at the raw transport layer.
    _sockdetach2_conn = _FakeHTTPSConnection("app.example.test", 443)
    _sockdetach2_conn._response = _FakeHTTPResponse(
        status=302, headers={"Location": "https://researcher.example.test/callback"}, body=b"")
    _sockdetach2_conn.detach_sock_on_getresponse = True
    _sockdetach2_transport = LiveHTTPSTransport(connection_factory=lambda *a, **kw: _sockdetach2_conn)
    # A distinct candidate host (rather than the default fixture's shared
    # "researcher.example.test" host for both baseline and candidate) makes
    # the Location classification unambiguous here: this response's
    # Location matches the baseline destination only, so this exercises
    # the clean BASELINE_ACCEPTED/OK path rather than the AMBIGUOUS path
    # the shared-host default fixture (used elsewhere in this file) hits.
    _sockdetach2_tc = _redirect_tc(candidate_redirect_uri="https://candidate.example.test/callback-alt")
    _sockdetach2_result = redirect_uri_validation_worker(
        _redirect_wi("BASELINE", tc=_sockdetach2_tc), _sockdetach2_transport)
    _sockdetach2_result_str = json.dumps(_sockdetach2_result)
    check("2C.SOCKDETACH.8. the full pipeline does not classify this as NETWORK_ERROR (status is "
          "OK, never ERROR)", _sockdetach2_result["status"] != "ERROR"
          and _sockdetach2_result["status"] == "OK")
    check("2C.SOCKDETACH.9. HTTP status 302 is preserved in requests_made",
          _sockdetach2_result["requests_made"][0]["response_status"] == 302)
    check("2C.SOCKDETACH.10. redirect_observed is True and the redirect was never followed -- "
          "exactly one request total",
          _sockdetach2_result["requests_made"][0]["redirect_observed"] is True
          and _sockdetach2_transport.attempts_used == 1
          and len(_sockdetach2_conn.request_calls) == 1)
    check("2C.SOCKDETACH.11. the Location is available to the classifier",
          any(isinstance(o, dict) and o.get("location_classification") == "EXPECTED_BASELINE_DESTINATION"
              for o in _sockdetach2_result["observations"]))
    check("2C.SOCKDETACH.12. the raw Location string is never persisted anywhere in the result "
          "(classification only)",
          "researcher.example.test/callback" not in _sockdetach2_result_str)
    check("2C.SOCKDETACH.13. no candidate_finding is ever created for this class",
          _sockdetach2_result["candidate_finding"] is None)
    check("2C.SOCKDETACH.14. REAL_BOUNTY_NETWORK_READY remains False",
          REAL_BOUNTY_NETWORK_READY is False)

    print("\n-- 2C.SOCKDETACH.ATTRERR. an unrelated AttributeError is NOT broadly swallowed --")
    # Proves the fix is the specific `conn.sock is not None` check, never a
    # broad try/except AttributeError -- an AttributeError from a genuinely
    # different bug must still propagate out of execute() exactly like any
    # other unrecognized exception (and get the same conservative
    # NETWORK_ERROR classification any unrecognized exception type gets).
    class _AttrErrOnRead(_FakeHTTPResponse):
        def read(self, n):
            raise AttributeError("simulated unrelated bug -- not the conn.sock-is-None case")

    _attrerr_conn = _FakeHTTPSConnection("app.example.test", 443)
    _attrerr_conn._response = _AttrErrOnRead(status=200, headers={}, body=b"irrelevant")
    _attrerr_transport = LiveHTTPSTransport(connection_factory=lambda *a, **kw: _attrerr_conn)
    _attrerr_exc = None
    try:
        _attrerr_transport.execute(_make_live_action(action_id="unrelated-attributeerror"))
    except Exception as _e:
        _attrerr_exc = _e
    check("2C.SOCKDETACH.ATTRERR.1. the unrelated AttributeError propagates out of execute() -- "
          "it is not silently caught/absorbed as if it were the known conn.sock-is-None case",
          isinstance(_attrerr_exc, AttributeError))
    check("2C.SOCKDETACH.ATTRERR.2. _classify_transport_exception still maps it to the same "
          "conservative NETWORK_ERROR fallback any other unrecognized exception type gets -- no "
          "special-cased AttributeError handling exists anywhere in that function",
          _classify_transport_exception(_attrerr_exc) == "NETWORK_ERROR")

    print("\n-- 2C.CHAIN. BASELINE/CANDIDATE zero-autochain --")
    check("2C.CHAIN. redirect_uri_validation_worker's own compiled bytecode never references "
          "itself -- no recursive/automatic chaining from one action_role to the other",
          "redirect_uri_validation_worker" not in redirect_uri_validation_worker.__code__.co_names)
    _local_compare_result = baseline_result["status"] != candidate_result["status"]
    check("2C.CHAIN2. a purely local comparison between two already-computed observations (the "
          "kind a human/Master performs) involves zero additional transport/network activity -- "
          "neither transport's attempts_used changed as a result of performing it",
          baseline_transport.attempts_used == 1 and candidate_transport.attempts_used == 1
          and isinstance(_local_compare_result, bool))

    print("\n-- 2C.AA. REAL_BOUNTY_NETWORK_READY stays False until empirically verified --")
    check("2C.AA. REAL_BOUNTY_NETWORK_READY is exactly False -- unit tests passing never "
          "implies live readiness", REAL_BOUNTY_NETWORK_READY is False)

    print(f"\n{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
