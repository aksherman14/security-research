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

import os
import re
import sys
from pathlib import Path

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

    print(f"\n{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
