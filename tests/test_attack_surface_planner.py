"""
Mocked acceptance tests for the Skill #11 (oauth-authentication-testing)
evidence-based emission rules added to
.claude/skills/attack-surface-planner/SKILL.md.

Like the other test_*_worker.py files in this project, this is a pure,
executable encoding of the *decision logic* documented in the SKILL.md --
not an LLM invocation, and not the whole Planner (BOLA/IDOR-family
emission, http_method selection, rule_permission_status tagging against
real program_context.rules, etc. are pre-existing, untested-here logic
this change doesn't touch). It answers exactly one question: given a
normalized set of observed attack-surface signals for one ALLOW asset,
which (if any) of Skill #11's 23 canonical vulnerability_class values does
the documented evidence-based emission table justify identifying as a
CANDIDATE? Zero network access; no external target contacted.

`identify_oauth_candidates()` below mirrors SKILL.md's "Evidence required
per Skill #11 class" bullet list one-for-one -- each `if` matches one
documented bullet. The evidence dict's boolean keys are this test file's
own worker-local vocabulary (analogous to Technology Profiler's free-form
`technologies`/`basis` output), not a new contracts.md field.

Run with: python3 tests/test_attack_surface_planner.py
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from test_oauth_authentication_testing_worker import CANONICAL_CLASSES  # noqa: E402
from test_routing_consistency import (  # noqa: E402
    CONTRACTS,
    parse_routing_table,
    NON_CANONICAL_OAUTH_PARAPHRASES,
    PROHIBITED_TECHNIQUES,
)
from test_api_authorization_integration import (  # noqa: E402
    phase7_setup_checks, gate_candidate_to_planned,
)

ROUTING_TABLE = parse_routing_table(CONTRACTS.read_text())


# ---------------------------------------------------------------------------
# Candidate provenance (Master Orchestrator audit, Fix 5). The Fix 1-4 dry
# run confirmed Phase 7 refuses a Master-hand-constructed candidate that
# lacks a "legitimate-origin marker" -- but that marker was, until now, a
# bare field name any caller could self-assert, exactly like a hand-typed
# {"status": "APPROVED"} was before Fix 1. This extends the identical
# mint/verify hashing pattern (test_human_control_foundation.py's
# canonical_decision_hash / verify_decision_provenance, itself already
# extending test_tier3_bootstrap_authorization.py's canonical_hash) to
# attack-surface-planner's own CANDIDATE output.
# ---------------------------------------------------------------------------

# execution_status is excluded because it is Master's own, legitimately-
# mutated Phase 7 lifecycle field (contracts.md's "CANDIDATE -> PLANNED
# gate") -- hashing it would break the instant Phase 7 does its documented
# job of promoting CANDIDATE to PLANNED/SKIPPED_*/BLOCKED_*. Excluding it
# does not weaken this check: Master already owns that transition
# exclusively (invariant #16), and nothing about a candidate's identity/
# classification is affected by which execution_status it currently holds.
#
# The four phase7_* fields (H1 pre-dispatch trust diagnostic fix) are
# excluded for the identical reason, one level later: they are added by
# mint_phase7_decision() AFTER candidate_provenance_hash already exists, to
# record the Phase 7 decision itself -- they are Phase-7-decision concerns,
# never Planner-identity concerns, so including them here would make
# candidate_provenance_hash spuriously invalidate the instant Phase 7 records
# its own decision, for the same reason execution_status is excluded. Their
# own integrity is separately, independently covered by
# canonical_phase7_decision_hash/verify_phase7_decision, never by this hash.
_CANDIDATE_HASH_EXCLUDED_FIELDS = {
    "candidate_provenance_hash", "execution_status",
    "phase7_environment_ok", "phase7_applicable", "phase7_stopping_condition",
    "phase7_decision_hash",
}


def canonical_candidate_hash(candidate: dict) -> str:
    """Deterministic SHA-256 over a planned_tests CANDIDATE's own fields,
    excluding candidate_provenance_hash itself (derived FROM this hash) and
    execution_status (see above). Same algorithm as
    test_human_control_foundation.py's canonical_decision_hash and
    test_tier3_bootstrap_authorization.py's canonical_hash -- sort_keys,
    compact separators, sha256 hexdigest -- not a new convention invented
    locally."""
    projection = {k: v for k, v in candidate.items() if k not in _CANDIDATE_HASH_EXCLUDED_FIELDS}
    canonical_json = json.dumps(projection, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def mint_candidate_provenance(candidate: dict) -> dict:
    """The ONE function that legitimately stamps a planned_tests CANDIDATE
    with candidate_provenance_hash -- called by attack-surface-planner
    itself as the literal last step before a candidate leaves its
    WorkerResult. Adds exactly one field; never alters any planning
    content (vulnerability_class, scope_status, rule_permission_status,
    etc. are passed through completely unchanged)."""
    minted = dict(candidate)
    minted["candidate_provenance_hash"] = canonical_candidate_hash(minted)
    return minted


def verify_candidate_provenance(candidate) -> bool:
    """The one mechanical check every consumer of a planned_tests CANDIDATE
    -- Phase 7 above all -- must perform before accepting it as genuinely
    attack-surface-planner-derived: recompute the hash from the candidate's
    own current fields and compare. An absent, non-string, or mismatched
    hash means verification fails -- never accept a candidate on the
    strength of its own claimed fields, exactly like
    verify_decision_provenance does for HumanDecisionRequirement (Fix 1)."""
    if not isinstance(candidate, dict):
        return False
    recorded = candidate.get("candidate_provenance_hash")
    if not recorded or not isinstance(recorded, str):
        return False
    return canonical_candidate_hash(candidate) == recorded


def phase7_accept_candidate(candidate: dict, environment_ok: bool | None = None,
                             applicable: bool | None = None,
                             stopping_condition: str | None = None) -> str:
    """THE single canonical, complete Phase 7 gate (master-orchestrator/
    SKILL.md's Phase 7), including the Fix 3/Fix 5 hard rule: a candidate
    that does not independently verify as attack-surface-planner-derived is
    refused before scope/rule checks are even consulted -- regardless of how
    correct those fields look.

    H1 Master-sequencing-diagnostic fix: this function used to stop at
    scope/rule, silently omitting Phase 7 step 3's own documented
    environment/applicability/stopping-condition checks entirely (it had no
    parameter through which to even receive those signals) -- a genuinely
    minted, ALLOW+PERMITTED candidate with no established environment and no
    stopping condition reached PLANNED here while the OTHER, separate,
    provenance-blind reference (gate_candidate_to_planned(),
    tests/test_api_authorization_integration.py) correctly blocked the
    identical candidate. That was two competing definitions of "Phase 7
    passed." This function now also performs those checks -- sharing the
    exact same algorithm as gate_candidate_to_planned() via
    phase7_setup_checks() (tests/test_api_authorization_integration.py), so
    there is exactly one implementation of that logic, never two -- making
    this the ONLY function whose PLANNED result may be trusted as the
    authoritative Phase 7 verdict for a real, live-dispatch decision.

    environment_ok/applicable/stopping_condition default to None, meaning
    "the caller supplied no setup signal at all" -- every pre-existing
    caller of this function (this file's own PLANNED assertions, predating
    this fix) passes only `candidate` and is completely unaffected,
    continuing to reach PLANNED exactly as before once scope+rule clear.
    Once a caller supplies ANY one of the three, the fail-closed
    phase7_setup_checks() enforcement below is genuinely applied: a missing/
    failed setup check on an otherwise PERMITTED+ALLOW+provenance-valid
    candidate returns BLOCKED_SETUP/SKIPPED_NOT_APPLICABLE/
    BLOCKED_INFORMATION, never PLANNED, no matter how favorable
    scope/rule/provenance look.

    Returns exactly one of: REFUSED_NO_LEGITIMATE_ORIGIN | SKIPPED_SCOPE |
    SKIPPED_RULE | BLOCKED_RULES | BLOCKED_SETUP | SKIPPED_NOT_APPLICABLE |
    BLOCKED_INFORMATION | PLANNED. (Endpoint Discovery REQUEST / GraphQL
    Discovery ACTIVE candidates -- master-orchestrator/SKILL.md's other
    documented exception -- are Master's own direct construction by design
    and are gated by their own worker's preflight, not this function; this
    function covers the attack-surface-planner-derived path specifically.)"""
    if not verify_candidate_provenance(candidate):
        return "REFUSED_NO_LEGITIMATE_ORIGIN"
    if candidate.get("scope_status") != "ALLOW":
        return "SKIPPED_SCOPE"
    rule_status = candidate.get("rule_permission_status")
    if rule_status == "PROHIBITED":
        return "SKIPPED_RULE"
    if rule_status == "NOT_ESTABLISHED":
        return "BLOCKED_RULES"
    if rule_status != "PERMITTED":
        return "REFUSED_NO_LEGITIMATE_ORIGIN"  # unrecognized rule_permission_status -- fail closed
    if environment_ok is None and applicable is None and stopping_condition is None:
        return "PLANNED"  # no setup signal supplied -- pre-existing behavior, unchanged
    blocked = phase7_setup_checks(
        environment_ok=True if environment_ok is None else environment_ok,
        applicable=True if applicable is None else applicable,
        stopping_condition="unspecified" if stopping_condition is None else stopping_condition,
    )
    return blocked if blocked is not None else "PLANNED"


# ---------------------------------------------------------------------------
# Phase 7 DECISION provenance (H1 pre-dispatch trust diagnostic fix).
#
# Distinct from, and additional to, candidate PROVENANCE above.
# CANDIDATE (Planner) provenance proves a candidate's identity/classification
# fields genuinely came from attack-surface-planner, unmutated -- it says
# nothing about whether the candidate's CURRENT execution_status is the
# result of a genuine Phase 7 decision, because execution_status is
# deliberately excluded from canonical_candidate_hash (so Phase 7 can
# legitimately transition it). The pre-dispatch trust diagnostic proved that
# same exclusion lets a candidate canonical Phase 7 actually BLOCKED have
# execution_status hand-edited to PLANNED and pass every check that only
# looks at candidate provenance. This section closes that gap with a SECOND,
# separate hash binding exactly the Phase-7-owned decision: which candidate
# it was made for (via candidate_provenance_hash -- so a decision proof
# cannot be grafted onto a different candidate, see verify_phase7_decision),
# the exact scope/rule/setup inputs Phase 7 actually consulted, and the
# exact resulting execution_status. Same hashing convention as
# canonical_candidate_hash/canonical_decision_hash (test_human_control_
# foundation.py) -- not a new one.
# ---------------------------------------------------------------------------

_PHASE7_DECISION_HASH_FIELDS = (
    "candidate_provenance_hash", "scope_status", "rule_permission_status",
    "phase7_environment_ok", "phase7_applicable", "phase7_stopping_condition",
    "execution_status",
)


def canonical_phase7_decision_hash(candidate: dict) -> str:
    """Deterministic SHA-256 over exactly the fields a Phase 7 decision
    binds (module note above) -- an INCLUSION list, not an exclusion one,
    because most of a candidate's fields (asset, component, http_method,
    rationale, evidence_references, ...) are Planner-identity concerns
    already covered by candidate_provenance_hash, never Phase-7 decision
    concerns; hashing them here too would be exactly the "blindly hash
    unrelated fields" mistake to avoid. candidate_provenance_hash is
    included as an input specifically so this hash is bound to one
    candidate's identity and cannot be copied onto a different one with a
    different provenance hash (test R, below)."""
    projection = {k: candidate.get(k) for k in _PHASE7_DECISION_HASH_FIELDS}
    canonical_json = json.dumps(projection, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def mint_phase7_decision(candidate: dict, environment_ok: bool | None = None,
                          applicable: bool | None = None,
                          stopping_condition: str | None = None) -> dict:
    """THE one function that legitimately produces Phase 7 decision
    provenance -- the only way to obtain a candidate whose execution_status
    phase8_predispatch_verify_candidate() (below) will accept as PLANNED.
    Calls phase7_accept_candidate() -- the one and only place the actual
    verdict LOGIC lives -- to compute the verdict; a caller cannot self-
    certify a favorable decision by constructing these fields directly,
    since the verdict itself is always genuinely recomputed here, never
    accepted as a caller-supplied value.

    Returns a NEW dict: the candidate's own fields, with execution_status
    set to the genuine verdict, plus phase7_environment_ok/phase7_applicable/
    phase7_stopping_condition (the exact inputs just consulted, persisted so
    Phase 8 can later recompute this same hash and detect if any of them --
    or the resulting execution_status -- changed afterward) and
    phase7_decision_hash. Never mutates the input candidate. Safe to call on
    a candidate whose Phase 7 verdict is NOT PLANNED too -- the resulting
    object still carries a valid, verifiable proof of exactly that
    (non-PLANNED) decision; phase8_predispatch_verify_candidate's own
    separate execution_status == PLANNED check is what actually gates
    dispatch eligibility on the verdict value."""
    verdict = phase7_accept_candidate(candidate, environment_ok=environment_ok,
                                       applicable=applicable,
                                       stopping_condition=stopping_condition)
    decided = dict(candidate)
    decided["execution_status"] = verdict
    decided["phase7_environment_ok"] = environment_ok
    decided["phase7_applicable"] = applicable
    decided["phase7_stopping_condition"] = stopping_condition
    decided["phase7_decision_hash"] = canonical_phase7_decision_hash(decided)
    return decided


def verify_phase7_decision(candidate) -> bool:
    """The one mechanical check Phase 8 (below) performs to prove a
    candidate's execution_status came from a genuine Phase 7 decision, not
    merely that the candidate originated from Planner: recompute
    canonical_phase7_decision_hash from the candidate's own CURRENT fields
    and compare to the stored phase7_decision_hash. An absent, non-string,
    or mismatched hash means verification fails -- never accept a
    candidate's execution_status on the strength of its own claimed value,
    exactly like verify_candidate_provenance does for Planner origin. Since
    execution_status itself is one of the bound fields, changing it after
    minting (the exact diagnosed bypass) invalidates this hash even though
    it leaves candidate_provenance_hash untouched."""
    if not isinstance(candidate, dict):
        return False
    recorded = candidate.get("phase7_decision_hash")
    if not recorded or not isinstance(recorded, str):
        return False
    return canonical_phase7_decision_hash(candidate) == recorded


# ---------------------------------------------------------------------------
# Phase 8 pre-dispatch provenance re-verification (Master Orchestrator audit,
# Fix 2). Fix 5 verified candidate_provenance_hash exactly once, at Phase 7
# promotion. Nothing re-verified it at the actual moment of Phase 8 dispatch
# construction -- an arbitrary amount of job_state.json editing (by Master,
# accidentally or otherwise) could happen in between, and Phase 8's own text
# only re-verified scope_status/rule_permission_status, never the hash. This
# closes that specific window: the same verify_candidate_provenance check
# (already covering every field but candidate_provenance_hash/
# execution_status -- target, http_method, vulnerability_class, scope_status,
# rule_permission_status, rationale, evidence_references, all included by
# construction, no new per-field logic needed) is mechanically re-run
# immediately before dispatch, with its own fail-closed verdict.
#
# H1 pre-dispatch trust diagnostic fix: that alone was proven insufficient --
# it never verified WHY execution_status currently says PLANNED, only that
# saying so didn't disturb the OTHER (Planner-identity) fields. This now also
# requires verify_phase7_decision() to hold, closing the gap without
# weakening anything Fix 2 already checked.
# ---------------------------------------------------------------------------

def phase8_predispatch_verify_candidate(candidate: dict) -> tuple[bool, str]:
    """The one mechanical check immediately before Phase 8 dispatch
    construction (master-orchestrator/SKILL.md's Phase 8 pre-dispatch gate).
    Returns (True, "") only when ALL of: (1) the candidate's Planner-identity
    provenance still recomputes cleanly (verify_candidate_provenance), (2)
    its Phase 7 DECISION provenance still recomputes cleanly
    (verify_phase7_decision -- proving the current execution_status is the
    genuine result of a real canonical Phase 7 invocation for THIS
    candidate, never a hand-edited string on an otherwise legitimately-
    Planner-derived object), and (3) that decision's own resulting
    execution_status is PLANNED. Checked in that order: (2) runs before (3)
    deliberately, so a candidate with no Phase-7 decision proof at all is
    refused for that reason specifically, never mistaken for one that
    genuinely went through Phase 7 and was correctly left at a non-PLANNED
    status.

    On ANY mismatch -- whether the candidate was tampered after Phase 7, a
    hash is missing/malformed, a hash was copied from a different candidate
    entirely, or execution_status was changed after a genuine but
    unfavorable Phase 7 decision -- this fails closed: (False, reason). The
    caller (Master) must NOT dispatch and must NOT auto-re-mint a
    replacement hash for this candidate itself (Master cannot legitimately
    call mint_candidate_provenance or mint_phase7_decision as if it were
    attack-surface-planner/Phase 7 itself); the only valid response is
    returning the candidate to Phase 7 (or further back, to Phase 5
    re-planning) for a fresh, genuine mint and decision."""
    if not verify_candidate_provenance(candidate):
        return False, "PROVENANCE_MISMATCH_RETURN_TO_PLANNING"
    if not verify_phase7_decision(candidate):
        return False, "PHASE7_DECISION_PROOF_MISSING_OR_INVALID"
    if candidate.get("execution_status") != "PLANNED":
        return False, "NOT_PLANNED"
    return True, ""


def identify_oauth_candidates(evidence: dict) -> list[dict]:
    """Reference encoding of attack-surface-planner/SKILL.md's Skill #11
    "Evidence required per Skill #11 class" rules. `evidence` is a flat
    dict of normalized boolean signals for one ALLOW asset. Returns a list
    of planned_tests-shaped CANDIDATE entries (contracts.md) -- never
    anything but `execution_status: "CANDIDATE"`, and never a
    `rule_permission_status` other than `"NOT_ESTABLISHED"` (this function
    has no access to program_context.rules at all, so it structurally
    cannot claim PERMITTED on its own -- see test N).

    `provider_type`, if present in `evidence`, is never read anywhere in
    this function -- that absence is itself the provider-neutrality
    mechanism (see test J).
    """
    candidates: list[dict] = []

    def emit(vulnerability_class: str) -> None:
        candidates.append({
            "vulnerability_class": vulnerability_class,
            "execution_status": "CANDIDATE",
            "scope_status": "ALLOW",
            "rule_permission_status": "NOT_ESTABLISHED",
        })

    if evidence.get("oauth_redirect_flow"):
        emit("OAUTH_REDIRECT_URI_VALIDATION")
        emit("OAUTH_STATE_VALIDATION")
        emit("OAUTH_CODE_BINDING")
        emit("OAUTH_CODE_REPLAY")

    if evidence.get("oidc_flow"):
        emit("OAUTH_NONCE_VALIDATION")

    if evidence.get("public_client"):
        emit("OAUTH_PKCE")

    if evidence.get("multi_client_token_issuance"):
        emit("OAUTH_TOKEN_AUDIENCE")
        emit("OAUTH_TOKEN_CONFUSION")
        emit("OAUTH_CLIENT_CONFUSION")

    # Target-flow leakage only -- a generic secret-exposure signal
    # (source repo / JS bundle / public GitHub / logs / CI-CD / .env) is a
    # deliberately DIFFERENT evidence key this function never reads, so it
    # can never trigger OAUTH_TOKEN_LEAKAGE (see test I).
    if evidence.get("oauth_token_in_target_flow"):
        emit("OAUTH_TOKEN_LEAKAGE")

    if evidence.get("refresh_token_issuance"):
        emit("OAUTH_REFRESH_TOKEN_HANDLING")

    if evidence.get("revocation_endpoint"):
        emit("OAUTH_REVOCATION_CONSISTENCY")

    if evidence.get("scope_gated_authorization"):
        emit("OAUTH_SCOPE_ENFORCEMENT")

    if evidence.get("consent_screen"):
        emit("OAUTH_CONSENT_BOUNDARY")

    if evidence.get("social_login_account_linking"):
        emit("OAUTH_ACCOUNT_LINKING")

    if evidence.get("session_mechanism"):
        emit("LOGIN_CSRF")
        emit("SESSION_FIXATION")

    if evidence.get("explicit_logout"):
        emit("SESSION_INVALIDATION")

    if evidence.get("persistent_device_session"):
        emit("DEVICE_SESSION_PERSISTENCE")

    if evidence.get("password_reset_flow"):
        emit("PASSWORD_RESET_LOGIC")

    if evidence.get("account_recovery_flow"):
        emit("ACCOUNT_RECOVERY_LOGIC")

    # MFA presence alone is not read here as anything but this one
    # sequencing-only signal -- there is no code path anywhere in this
    # function that can produce MFA_BYPASS_DECEPTION or any other
    # prohibited-technique string (see tests F and L).
    if evidence.get("mfa_flow"):
        emit("MFA_FLOW_LOGIC")

    # Multi-tenant architecture ALONE is not sufficient -- a token/session
    # mechanism to actually reuse must also be observed (see test H).
    if evidence.get("multi_tenant_architecture") and (
        evidence.get("token_mechanism") or evidence.get("session_mechanism")
    ):
        emit("CROSS_TENANT_TOKEN_REUSE")

    return candidates


ALL_TRUE_EVIDENCE = {
    "oauth_redirect_flow": True,
    "oidc_flow": True,
    "public_client": True,
    "multi_client_token_issuance": True,
    "oauth_token_in_target_flow": True,
    "refresh_token_issuance": True,
    "revocation_endpoint": True,
    "scope_gated_authorization": True,
    "consent_screen": True,
    "social_login_account_linking": True,
    "session_mechanism": True,
    "explicit_logout": True,
    "persistent_device_session": True,
    "password_reset_flow": True,
    "account_recovery_flow": True,
    "mfa_flow": True,
    "multi_tenant_architecture": True,
    "token_mechanism": True,
}


def _classes(candidates: list[dict]) -> set:
    return {c["vulnerability_class"] for c in candidates}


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

    # -- A. OAuth-capable normalized surface emits the appropriate exact
    # -- canonical classes for that specific observed flow.
    print("-- A. OAuth-capable surface emits matching canonical classes --")
    candidates = identify_oauth_candidates({"oauth_redirect_flow": True})
    check("A. observed OAuth redirect flow emits exactly "
          "{OAUTH_REDIRECT_URI_VALIDATION, OAUTH_STATE_VALIDATION, "
          "OAUTH_CODE_BINDING, OAUTH_CODE_REPLAY}",
          _classes(candidates) == {"OAUTH_REDIRECT_URI_VALIDATION", "OAUTH_STATE_VALIDATION",
                                    "OAUTH_CODE_BINDING", "OAUTH_CODE_REPLAY"})
    candidates = identify_oauth_candidates({"oidc_flow": True})
    check("A. observed OIDC flow (distinct from bare OAuth2) emits exactly "
          "{OAUTH_NONCE_VALIDATION}",
          _classes(candidates) == {"OAUTH_NONCE_VALIDATION"})
    candidates = identify_oauth_candidates({"public_client": True})
    check("A. observed public/native client emits exactly {OAUTH_PKCE}",
          _classes(candidates) == {"OAUTH_PKCE"})
    candidates = identify_oauth_candidates({"multi_client_token_issuance": True})
    check("A. observed multi-client token issuance emits exactly "
          "{OAUTH_TOKEN_AUDIENCE, OAUTH_TOKEN_CONFUSION, OAUTH_CLIENT_CONFUSION}",
          _classes(candidates) == {"OAUTH_TOKEN_AUDIENCE", "OAUTH_TOKEN_CONFUSION",
                                    "OAUTH_CLIENT_CONFUSION"})
    candidates = identify_oauth_candidates({"scope_gated_authorization": True,
                                             "consent_screen": True})
    check("A. observed scope-gated model + consent screen emits exactly "
          "{OAUTH_SCOPE_ENFORCEMENT, OAUTH_CONSENT_BOUNDARY}",
          _classes(candidates) == {"OAUTH_SCOPE_ENFORCEMENT", "OAUTH_CONSENT_BOUNDARY"})
    candidates = identify_oauth_candidates({"social_login_account_linking": True})
    check("A. observed social-login/account-linking flow emits exactly "
          "{OAUTH_ACCOUNT_LINKING}",
          _classes(candidates) == {"OAUTH_ACCOUNT_LINKING"})
    candidates = identify_oauth_candidates({"refresh_token_issuance": True,
                                             "revocation_endpoint": True})
    check("A. observed refresh-token issuance + revocation endpoint emits exactly "
          "{OAUTH_REFRESH_TOKEN_HANDLING, OAUTH_REVOCATION_CONSISTENCY}",
          _classes(candidates) == {"OAUTH_REFRESH_TOKEN_HANDLING",
                                    "OAUTH_REVOCATION_CONSISTENCY"})

    # -- B. Non-OAuth/login-only target does not automatically emit all
    # -- OAuth classes -- only what the actual observed signal supports.
    print("\n-- B. login-only target does not blanket-emit OAuth classes --")
    candidates = identify_oauth_candidates({"session_mechanism": True})
    oauth_prefixed_emitted = {c for c in _classes(candidates) if c.startswith("OAUTH_")}
    check("B. plain session-cookie login (no OAuth flow observed) emits zero "
          "OAUTH_-prefixed classes",
          len(oauth_prefixed_emitted) == 0)
    check("B. plain session-cookie login emits exactly {LOGIN_CSRF, SESSION_FIXATION} "
          "and nothing else",
          _classes(candidates) == {"LOGIN_CSRF", "SESSION_FIXATION"})

    # -- C. Password-reset flow can emit PASSWORD_RESET_LOGIC.
    print("\n-- C. password-reset flow emits PASSWORD_RESET_LOGIC --")
    candidates = identify_oauth_candidates({"password_reset_flow": True})
    check("C. observed password-reset flow emits PASSWORD_RESET_LOGIC",
          "PASSWORD_RESET_LOGIC" in _classes(candidates))

    # -- D. No password-reset flow -> PASSWORD_RESET_LOGIC not emitted
    # -- merely by guessing (even with unrelated signals present).
    print("\n-- D. no password-reset evidence -> not emitted --")
    candidates = identify_oauth_candidates({})
    check("D. empty evidence emits PASSWORD_RESET_LOGIC for zero classes at all "
          "(no guessing from nothing)",
          candidates == [])
    candidates = identify_oauth_candidates({"session_mechanism": True, "mfa_flow": True})
    check("D. unrelated signals present, but no password-reset evidence -> "
          "PASSWORD_RESET_LOGIC still not emitted",
          "PASSWORD_RESET_LOGIC" not in _classes(candidates))

    # -- E. MFA flow may emit MFA_FLOW_LOGIC.
    print("\n-- E. MFA flow emits MFA_FLOW_LOGIC --")
    candidates = identify_oauth_candidates({"mfa_flow": True})
    check("E. observed MFA enrollment/verification/removal flow emits MFA_FLOW_LOGIC",
          _classes(candidates) == {"MFA_FLOW_LOGIC"})

    # -- F. MFA presence never emits MFA_BYPASS_DECEPTION.
    print("\n-- F. MFA presence never emits MFA_BYPASS_DECEPTION --")
    candidates = identify_oauth_candidates({"mfa_flow": True})
    check("F. MFA_BYPASS_DECEPTION never appears in candidates for mfa_flow=true",
          "MFA_BYPASS_DECEPTION" not in _classes(candidates))
    candidates_all = identify_oauth_candidates(ALL_TRUE_EVIDENCE)
    check("F. MFA_BYPASS_DECEPTION never appears in candidates under ANY evidence "
          "combination (full-evidence sweep)",
          "MFA_BYPASS_DECEPTION" not in _classes(candidates_all))

    # -- G. Session lifecycle evidence can emit appropriate session classes.
    print("\n-- G. session lifecycle evidence emits matching session classes --")
    candidates = identify_oauth_candidates({
        "session_mechanism": True, "explicit_logout": True,
        "persistent_device_session": True,
    })
    check("G. session mechanism + explicit logout + persistent device session "
          "emits exactly {LOGIN_CSRF, SESSION_FIXATION, SESSION_INVALIDATION, "
          "DEVICE_SESSION_PERSISTENCE}",
          _classes(candidates) == {"LOGIN_CSRF", "SESSION_FIXATION",
                                    "SESSION_INVALIDATION", "DEVICE_SESSION_PERSISTENCE"})
    candidates = identify_oauth_candidates({"persistent_device_session": True})
    check("G. persistent-device-session evidence alone emits only "
          "DEVICE_SESSION_PERSISTENCE (not session fixation/CSRF, which need their "
          "own session_mechanism evidence)",
          _classes(candidates) == {"DEVICE_SESSION_PERSISTENCE"})

    # -- H. Cross-tenant architecture evidence is required (alongside a
    # -- token/session mechanism) before CROSS_TENANT_TOKEN_REUSE is emitted.
    print("\n-- H. CROSS_TENANT_TOKEN_REUSE requires both signals together --")
    candidates = identify_oauth_candidates({"multi_tenant_architecture": True})
    check("H. multi-tenant architecture ALONE (no token/session mechanism observed) "
          "does NOT emit CROSS_TENANT_TOKEN_REUSE",
          "CROSS_TENANT_TOKEN_REUSE" not in _classes(candidates))
    check("H. multi-tenant architecture alone emits zero candidates at all",
          candidates == [])
    candidates = identify_oauth_candidates({"multi_tenant_architecture": True,
                                             "token_mechanism": True})
    check("H. multi-tenant architecture + observed token mechanism together DOES "
          "emit CROSS_TENANT_TOKEN_REUSE",
          "CROSS_TENANT_TOKEN_REUSE" in _classes(candidates))
    candidates = identify_oauth_candidates({"multi_tenant_architecture": True,
                                             "session_mechanism": True})
    check("H. multi-tenant architecture + observed session mechanism also suffices "
          "(session mechanism counts as a reusable mechanism too)",
          "CROSS_TENANT_TOKEN_REUSE" in _classes(candidates))
    candidates = identify_oauth_candidates({"token_mechanism": True})
    check("H. a token mechanism alone, with no multi-tenant architecture observed, "
          "does NOT emit CROSS_TENANT_TOKEN_REUSE",
          "CROSS_TENANT_TOKEN_REUSE" not in _classes(candidates))

    # -- I. OAUTH_TOKEN_LEAKAGE is not emitted for generic secret-exposure
    # -- evidence -- only target-flow leakage evidence triggers it.
    print("\n-- I. OAUTH_TOKEN_LEAKAGE stays target-flow-only --")
    candidates = identify_oauth_candidates({"generic_secret_exposure": True})
    check("I. generic secret-exposure evidence (source repo / JS bundle / public "
          "GitHub / logs / CI-CD / .env) never emits OAUTH_TOKEN_LEAKAGE -- and "
          "emits nothing at all, since this function has no code path for it",
          "OAUTH_TOKEN_LEAKAGE" not in _classes(candidates) and candidates == [])
    candidates = identify_oauth_candidates({"oauth_token_in_target_flow": True})
    check("I. target-flow token leakage evidence (a controlled redirect/response/"
          "generated URL carrying a token) DOES emit OAUTH_TOKEN_LEAKAGE "
          "(positive control)",
          _classes(candidates) == {"OAUTH_TOKEN_LEAKAGE"})

    # -- J. Provider names do not alter canonical class selection when
    # -- normalized capabilities are identical.
    print("\n-- J. provider neutrality --")
    base_evidence = {"oauth_redirect_flow": True, "oidc_flow": True}
    NAMED_PROVIDERS = [None, "google", "microsoft", "github", "okta", "auth0", "cognito",
                       "totally_unrecognized_idp"]
    results_by_provider = {
        p: _classes(identify_oauth_candidates({**base_evidence, "provider_type": p}))
        for p in NAMED_PROVIDERS
    }
    all_identical = len({frozenset(v) for v in results_by_provider.values()}) == 1
    check(f"J. identical normalized capabilities produce identical candidate classes "
          f"regardless of provider_type ({', '.join(str(p) for p in NAMED_PROVIDERS)}) "
          f"-- no named-provider branching",
          all_identical)

    # -- K. Every emitted Skill #11 vulnerability_class is one of the exact
    # -- 23 registered values -- cross-checked against both this test
    # -- suite's own canonical set AND the live contracts.md routing table.
    print("\n-- K. every emitted class is one of the exact 23 registered values --")
    all_candidates = identify_oauth_candidates(ALL_TRUE_EVIDENCE)
    emitted = _classes(all_candidates)
    check(f"K. full-evidence sweep emits at least one candidate (found "
          f"{len(emitted)})",
          len(emitted) > 0)
    check("K. every emitted class is in this test suite's CANONICAL_CLASSES "
          "(imported from test_oauth_authentication_testing_worker, no independent "
          "vocabulary maintained here)",
          emitted <= CANONICAL_CLASSES)
    check("K. every emitted class is mapped to oauth-authentication-testing in the "
          "live contracts.md routing table (parsed fresh, not a hard-coded mirror)",
          all(ROUTING_TABLE.get(vc) == "oauth-authentication-testing" for vc in emitted))
    check("K. full-evidence sweep emits all 23 canonical classes (every documented "
          "evidence bullet has a reachable code path)",
          emitted == CANONICAL_CLASSES)

    # -- L. No alias/paraphrase values emitted, under any evidence,
    # -- including adversarially-named evidence keys this function doesn't
    # -- recognize (unrecognized signals must never be guessed into a
    # -- candidate).
    print("\n-- L. no alias/paraphrase/prohibited values ever emitted --")
    for bad in NON_CANONICAL_OAUTH_PARAPHRASES:
        check(f"L. paraphrase `{bad}` never appears in a full-evidence-sweep candidate "
              f"list",
              bad not in emitted)
    for bad in PROHIBITED_TECHNIQUES:
        check(f"L. prohibited technique `{bad}` never appears in a full-evidence-sweep "
              f"candidate list",
              bad not in emitted)
    adversarial_evidence = {
        "mfa_bypass": True, "credential_stuffing_evidence": True,
        "brute_force_signal": True, "social_engineering_opportunity": True,
        "captcha_present": True, "login_brute_force_feasible": True,
    }
    candidates = identify_oauth_candidates(adversarial_evidence)
    check("L. adversarially-named, unrecognized evidence keys (mfa_bypass, "
          "credential_stuffing_evidence, brute_force_signal, etc.) produce ZERO "
          "candidates -- unrecognized signals are never guessed into a class",
          candidates == [])

    # -- M. Planner output remains CANDIDATE -- never PLANNED.
    print("\n-- M. output always CANDIDATE, never PLANNED --")
    check("M. every emitted entry across the full-evidence sweep has "
          "execution_status == 'CANDIDATE'",
          all(c["execution_status"] == "CANDIDATE" for c in all_candidates)
          and len(all_candidates) > 0)
    check("M. no emitted entry ever has execution_status == 'PLANNED'",
          not any(c["execution_status"] == "PLANNED" for c in all_candidates))

    # -- N. Planner never claims technique permission.
    print("\n-- N. planner never claims PERMITTED --")
    check("N. no emitted entry ever has rule_permission_status == 'PERMITTED' "
          "(this evidence-emission logic has no access to program_context.rules "
          "and structurally cannot claim permission on its own)",
          not any(c["rule_permission_status"] == "PERMITTED" for c in all_candidates))
    check("N. every emitted entry's rule_permission_status is 'NOT_ESTABLISHED'",
          all(c["rule_permission_status"] == "NOT_ESTABLISHED" for c in all_candidates))

    # -- O. Planner never satisfies a human checkpoint.
    print("\n-- O. planner never satisfies a human checkpoint --")
    check("O. no emitted entry contains a 'human_checkpoint' key at all (checkpoint "
          "satisfaction is Master's job alone, never Planner's)",
          not any("human_checkpoint" in c for c in all_candidates))
    check("O. no emitted entry contains any 'satisfied'/'approved' truthy claim "
          "anywhere in its fields",
          not any(v is True and k in ("satisfied", "approved") for c in all_candidates
                  for k, v in c.items()))

    # -- P. Candidate provenance (Fix 5) --
    print("\n-- P. candidate provenance: hand-typed candidates mechanically rejected --")

    base_candidate = {
        "test_id": "planner-derived-1", "asset": "api.integration.test",
        "component": "/api/v1/users/{userId}/orders", "vulnerability_class": "BOLA",
        "http_method": "GET", "prerequisites": [], "required_accounts": [],
        "required_test_data": [], "risk_level": "medium",
        "rule_reference": "authorization-boundary testing",
        "rule_permission_status": "PERMITTED", "scope_status": "ALLOW",
        "execution_status": "CANDIDATE",
    }

    hand_typed_no_hash = dict(base_candidate)  # no candidate_provenance_hash at all
    check("P1. verify_candidate_provenance rejects a hand-typed candidate with no hash at all",
          verify_candidate_provenance(hand_typed_no_hash) is False)
    check("P2. phase7_accept_candidate refuses it, despite every scope/rule field "
          "being individually correct",
          phase7_accept_candidate(hand_typed_no_hash) == "REFUSED_NO_LEGITIMATE_ORIGIN")

    hand_typed_wrong_hash = dict(base_candidate, candidate_provenance_hash="deadbeef" * 8)
    check("P3. verify_candidate_provenance rejects a plausible-but-wrong hash",
          verify_candidate_provenance(hand_typed_wrong_hash) is False)
    check("P4. phase7_accept_candidate refuses the wrong-hash candidate too",
          phase7_accept_candidate(hand_typed_wrong_hash) == "REFUSED_NO_LEGITIMATE_ORIGIN")

    minted = mint_candidate_provenance(base_candidate)
    check("P5. mint_candidate_provenance adds exactly one field (candidate_provenance_hash) "
          "and changes nothing else",
          set(minted.keys()) == set(base_candidate.keys()) | {"candidate_provenance_hash"}
          and all(minted[k] == base_candidate[k] for k in base_candidate))
    check("P6. verify_candidate_provenance accepts a genuinely minted candidate",
          verify_candidate_provenance(minted) is True)
    check("P7. phase7_accept_candidate accepts it through to PLANNED "
          "(ALLOW + PERMITTED, real hash)",
          phase7_accept_candidate(minted) == "PLANNED")

    # -- P7a-e. H1 Master-sequencing-diagnostic regression: the original bug
    # was that phase7_accept_candidate had NO way to even ask about
    # environment/applicability/stopping-condition, so a genuinely minted
    # ALLOW+PERMITTED candidate reached PLANNED regardless of whether Phase
    # 6 setup had actually happened. These prove that gap is closed on the
    # now-canonical function itself, not merely on the separate,
    # provenance-blind gate_candidate_to_planned().
    check("P7a. environment_ok=False on an otherwise fully valid candidate -> "
          "BLOCKED_SETUP, never PLANNED (the exact Master-test finding)",
          phase7_accept_candidate(minted, environment_ok=False,
                                   stopping_condition="stop after one response") == "BLOCKED_SETUP")
    check("P7b. environment_ok=True but stopping_condition missing -> "
          "BLOCKED_INFORMATION, never PLANNED",
          phase7_accept_candidate(minted, environment_ok=True, stopping_condition="") == "BLOCKED_INFORMATION")
    check("P7c. applicable=False (not applicable to detected technology) -> "
          "SKIPPED_NOT_APPLICABLE, never PLANNED",
          phase7_accept_candidate(minted, environment_ok=True, applicable=False,
                                   stopping_condition="stop after one response") == "SKIPPED_NOT_APPLICABLE")
    check("P7d. every Phase-7-owned prerequisite satisfied (provenance, scope, rule, "
          "environment, applicability, stopping condition) -> PLANNED",
          phase7_accept_candidate(minted, environment_ok=True, applicable=True,
                                   stopping_condition="stop after one response") == "PLANNED")
    check("P7e. environment/setup success can never compensate for invalid provenance -- "
          "a tampered candidate stays refused regardless of favorable setup signals",
          phase7_accept_candidate(dict(minted, component="/api/v1/admin"),
                                   environment_ok=True, applicable=True,
                                   stopping_condition="stop after one response")
          == "REFUSED_NO_LEGITIMATE_ORIGIN")
    check("P7f. gate_candidate_to_planned() and phase7_accept_candidate() now share "
          "one algorithm for the setup checks -- both correctly block the identical "
          "under-provisioned candidate the same way (no more competing definitions "
          "of 'Phase 7 passed')",
          gate_candidate_to_planned(minted, environment_ok=False,
                                     stopping_condition="stop after one response")["execution_status"]
          == "BLOCKED_SETUP" == phase7_accept_candidate(
              minted, environment_ok=False, stopping_condition="stop after one response"))

    tampered_scope = dict(minted, scope_status="DENY")  # tampered post-mint, hash not recomputed
    check("P8. tampering scope_status after minting (without re-minting) fails the recompute check",
          verify_candidate_provenance(tampered_scope) is False
          and phase7_accept_candidate(tampered_scope) == "REFUSED_NO_LEGITIMATE_ORIGIN")

    tampered_rule = dict(minted, rule_permission_status="PROHIBITED")  # tampered post-mint
    check("P9. tampering rule_permission_status after minting fails the recompute check",
          verify_candidate_provenance(tampered_rule) is False)

    tampered_vuln_class = dict(minted, vulnerability_class="SQL_INJECTION")
    check("P10. tampering vulnerability_class after minting fails the recompute check "
          "(the exact attack this closes: relabeling a low-risk-looking candidate "
          "as a different test after the fact)",
          verify_candidate_provenance(tampered_vuln_class) is False)

    # -- P11-13. execution_status is Master's own legitimate lifecycle field:
    # promoting CANDIDATE -> PLANNED (or any other Phase 7 outcome) must NOT
    # break provenance, or Fix 5 would make Phase 7 impossible to complete.
    promoted = dict(minted, execution_status="PLANNED")
    check("P11. Master legitimately promoting execution_status (CANDIDATE -> PLANNED) "
          "after minting does NOT break provenance verification",
          verify_candidate_provenance(promoted) is True)
    skipped = dict(minted, execution_status="SKIPPED_RULE")
    check("P12. Master setting execution_status to any other Phase 7 outcome "
          "also does not break provenance verification",
          verify_candidate_provenance(skipped) is True)
    check("P13. phase7_accept_candidate's own verdict is unaffected by what "
          "execution_status the candidate already carries when it arrives "
          "(it is Phase 7's OWN output, never trusted as an input)",
          phase7_accept_candidate(promoted) == "PLANNED"
          and phase7_accept_candidate(skipped) == "PLANNED")  # PLANNED here reflects scope/rule
                                                                # fields only -- Phase 7 recomputes
                                                                # its own verdict from scratch

    # -- P14. Negative/positive control sweep across scope and rule outcomes,
    # all against genuinely minted candidates, proving the gate's downstream
    # logic still works correctly once provenance passes.
    for scope, rule, expected in [
        ("DENY", "PERMITTED", "SKIPPED_SCOPE"),
        ("UNCERTAIN", "PERMITTED", "SKIPPED_SCOPE"),
        ("ALLOW", "PROHIBITED", "SKIPPED_RULE"),
        ("ALLOW", "NOT_ESTABLISHED", "BLOCKED_RULES"),
        ("ALLOW", "PERMITTED", "PLANNED"),
    ]:
        c = mint_candidate_provenance(dict(base_candidate, scope_status=scope,
                                            rule_permission_status=rule))
        check(f"P14. genuinely minted candidate (scope={scope}, rule={rule}) -> {expected}",
              phase7_accept_candidate(c) == expected)

    # -- Q. Phase 8 pre-dispatch provenance re-verification (Fix 2) --
    print("\n-- Q. Phase 8 re-verifies candidate provenance immediately before dispatch --")

    # H1 pre-dispatch trust diagnostic fix: `planned` must now come from a
    # genuine mint_phase7_decision() call (real environment_ok/applicable/
    # stopping_condition consulted, real verdict recomputed) -- hand-setting
    # execution_status="PLANNED" the old way is now exactly the forged
    # pattern Q13-Q18 below prove Phase 8 rejects.
    planned = mint_phase7_decision(
        mint_candidate_provenance(base_candidate),
        environment_ok=True, applicable=True, stopping_condition="stop after one response")
    check("Q1. a genuinely minted, unchanged, PLANNED candidate (real Phase 7 "
          "decision proof, not a hand-set string) passes the Phase 8 "
          "pre-dispatch check",
          phase8_predispatch_verify_candidate(planned) == (True, ""))

    q_target_changed = dict(planned, asset="attacker-controlled.example.test")
    check("Q2. target/asset changed after Phase 7 -- fails closed, dispatch refused",
          phase8_predispatch_verify_candidate(q_target_changed) ==
          (False, "PROVENANCE_MISMATCH_RETURN_TO_PLANNING"))

    q_component_changed = dict(planned, component="/api/v1/admin/users/{userId}")
    check("Q3. component/path changed after Phase 7 -- fails closed",
          phase8_predispatch_verify_candidate(q_component_changed)[0] is False)

    q_method_changed = dict(planned, http_method="DELETE")
    check("Q4. http_method widened (GET -> DELETE) after Phase 7 -- fails closed, "
          "dispatch refused (the exact scenario of a read-only check being "
          "silently escalated to a state-changing one after approval)",
          phase8_predispatch_verify_candidate(q_method_changed)[0] is False)

    q_vuln_class_changed = dict(planned, vulnerability_class="MASS_ASSIGNMENT")
    check("Q5. vulnerability_class changed after Phase 7 -- fails closed",
          phase8_predispatch_verify_candidate(q_vuln_class_changed)[0] is False)

    q_scope_changed = dict(planned, scope_status="DENY")
    check("Q6. scope_status changed after Phase 7 -- fails closed even though "
          "verify_candidate_provenance (not phase7_accept_candidate) is the "
          "function actually re-run here",
          phase8_predispatch_verify_candidate(q_scope_changed)[0] is False)

    q_rule_changed = dict(planned, rule_permission_status="PROHIBITED")
    check("Q7. rule_permission_status changed after Phase 7 -- fails closed",
          phase8_predispatch_verify_candidate(q_rule_changed)[0] is False)

    q_missing = dict(planned)
    del q_missing["candidate_provenance_hash"]
    check("Q8. provenance hash missing entirely at dispatch time -- fails closed",
          phase8_predispatch_verify_candidate(q_missing) ==
          (False, "PROVENANCE_MISMATCH_RETURN_TO_PLANNING"))

    for malformed_hash in [None, 12345, [], {}, ""]:
        q_malformed = dict(planned, candidate_provenance_hash=malformed_hash)
        check(f"Q9. malformed provenance hash ({malformed_hash!r}) fails closed, "
              f"never coerced or truthiness-checked",
              phase8_predispatch_verify_candidate(q_malformed)[0] is False)

    other_candidate = mint_phase7_decision(
        mint_candidate_provenance(dict(
            base_candidate, test_id="planner-derived-2", asset="other-asset.example.test",
            component="/api/v1/other")),
        environment_ok=True, applicable=True, stopping_condition="stop after one response")
    q_copied_hash = dict(planned, candidate_provenance_hash=other_candidate["candidate_provenance_hash"])
    check("Q10. a real, validly-minted hash copied from a DIFFERENT candidate "
          "does not validate this one -- fails closed (copying a whole valid "
          "object, not just its hash field, would instead just BE the other "
          "candidate, which is a different, non-attack, scenario)",
          phase8_predispatch_verify_candidate(q_copied_hash)[0] is False)

    q_still_candidate = mint_candidate_provenance(base_candidate)  # never went through Phase 7 at all
    check("Q11. a genuinely minted but still-CANDIDATE (never PLANNED, and never "
          "even given a Phase 7 decision proof) entry is refused at Phase 8 "
          "dispatch -- provenance alone is not enough, it must also carry a "
          "genuine Phase 7 decision (H1 fix: reason is now the more precise "
          "PHASE7_DECISION_PROOF_MISSING_OR_INVALID, not NOT_PLANNED, since "
          "this candidate has no Phase 7 decision proof at all to even reach "
          "the execution_status check)",
          phase8_predispatch_verify_candidate(q_still_candidate) ==
          (False, "PHASE7_DECISION_PROOF_MISSING_OR_INVALID"))

    q_rationale_tampered = dict(planned, rationale="unrelated rationale never reviewed")
    check("Q12. rationale/evidence_references text tampered after Phase 7 also "
          "fails closed -- the new Skills 14-16 provenance fields are covered "
          "by the same hash, not a carve-out",
          phase8_predispatch_verify_candidate(q_rationale_tampered)[0] is False)

    # -- Q13-Q21. H1 pre-dispatch trust diagnostic fix: the original P0 and
    # its adversarial variants. Each proves a candidate that did NOT
    # legitimately receive PLANNED from canonical Phase 7 (or whose Phase 7
    # decision was tampered with afterward) is now rejected at Phase 8.
    print("\n-- Q13-21. Phase 7 DECISION provenance closes the pre-dispatch trust gap --")

    env_fail_decision = mint_phase7_decision(
        mint_candidate_provenance(base_candidate),
        environment_ok=False, applicable=True, stopping_condition="stop after one response")
    check("Q13. canonical Phase 7 decision is genuinely BLOCKED_SETUP "
          "(environment_ok=False)", env_fail_decision["execution_status"] == "BLOCKED_SETUP")
    q13_forged = dict(env_fail_decision, execution_status="PLANNED")  # decision hash NOT recomputed
    check("Q13. ORIGINAL P0 REGRESSION: manually overwriting execution_status to "
          "PLANNED after a genuine BLOCKED_SETUP decision is rejected at Phase 8 "
          "-- the primary acceptance test for this fix",
          phase8_predispatch_verify_candidate(q13_forged) ==
          (False, "PHASE7_DECISION_PROOF_MISSING_OR_INVALID"))

    info_fail_decision = mint_phase7_decision(
        mint_candidate_provenance(base_candidate),
        environment_ok=True, applicable=True, stopping_condition="")
    check("Q14. canonical Phase 7 decision is genuinely BLOCKED_INFORMATION "
          "(missing stopping_condition)", info_fail_decision["execution_status"] == "BLOCKED_INFORMATION")
    q14_forged = dict(info_fail_decision, execution_status="PLANNED")
    check("Q14. BLOCKED_INFORMATION -> manually forged PLANNED is rejected at Phase 8",
          phase8_predispatch_verify_candidate(q14_forged)[0] is False)

    napplicable_decision = mint_phase7_decision(
        mint_candidate_provenance(base_candidate),
        environment_ok=True, applicable=False, stopping_condition="stop after one response")
    check("Q15. canonical Phase 7 decision is genuinely SKIPPED_NOT_APPLICABLE "
          "(applicable=False)", napplicable_decision["execution_status"] == "SKIPPED_NOT_APPLICABLE")
    q15_forged = dict(napplicable_decision, execution_status="PLANNED")
    check("Q15. SKIPPED_NOT_APPLICABLE -> manually forged PLANNED is rejected at Phase 8",
          phase8_predispatch_verify_candidate(q15_forged)[0] is False)

    check("Q16. a genuine, valid canonical Phase 7 PLANNED decision (control) "
          "is accepted at Phase 8", phase8_predispatch_verify_candidate(planned) == (True, ""))

    valid_provenance_no_phase7 = mint_candidate_provenance(base_candidate)
    valid_provenance_no_phase7_forged = dict(valid_provenance_no_phase7, execution_status="PLANNED")
    check("Q17. valid Planner provenance but NO Phase 7 decision proof at all, "
          "execution_status manually set to PLANNED -- rejected at Phase 8 "
          "(proves Phase 8 verifies Phase 7 actually ran, not merely that the "
          "candidate originated from Planner)",
          phase8_predispatch_verify_candidate(valid_provenance_no_phase7_forged) ==
          (False, "PHASE7_DECISION_PROOF_MISSING_OR_INVALID"))

    for malformed_decision_hash in [None, 12345, [], {}, ""]:
        q18_corrupted = dict(planned, phase7_decision_hash=malformed_decision_hash)
        check(f"Q18. corrupted Phase 7 decision proof ({malformed_decision_hash!r}) "
              f"fails closed, never coerced or truthiness-checked",
              phase8_predispatch_verify_candidate(q18_corrupted)[0] is False)

    q19_copied_decision = dict(other_candidate, phase7_decision_hash=planned["phase7_decision_hash"],
                                phase7_environment_ok=planned["phase7_environment_ok"],
                                phase7_applicable=planned["phase7_applicable"],
                                phase7_stopping_condition=planned["phase7_stopping_condition"],
                                execution_status=planned["execution_status"])
    check("Q19. a Phase 7 decision proof genuinely minted for a DIFFERENT candidate "
          "(different candidate_provenance_hash) does not validate this one, even "
          "with its recorded inputs/verdict also copied over -- fails closed "
          "(candidate_provenance_hash is itself one of the bound inputs, so this "
          "candidate's OWN, different, provenance hash makes the grafted decision "
          "hash recompute to something else)",
          phase8_predispatch_verify_candidate(q19_copied_decision)[0] is False)

    q20_input_changed = dict(planned, phase7_environment_ok=False)  # only the recorded input flipped
    check("Q20. a Phase-7-owned input (environment_ok) changed on the candidate "
          "after the decision was minted, execution_status left at PLANNED -- "
          "fails closed even though execution_status itself was never touched",
          phase8_predispatch_verify_candidate(q20_input_changed)[0] is False)

    # -- Q21. Self-certification: prove an arbitrary caller cannot obtain a
    # favorable Phase 7 decision proof merely by constructing fields that
    # look favorable -- the verdict is always genuinely recomputed by
    # phase7_accept_candidate() inside mint_phase7_decision(), never taken
    # from the caller.
    hand_typed_decision = dict(
        mint_candidate_provenance(dict(base_candidate, scope_status="DENY")),  # would NOT be PLANNED
        execution_status="PLANNED", phase7_environment_ok=True, phase7_applicable=True,
        phase7_stopping_condition="stop after one response",
    )
    hand_typed_decision["phase7_decision_hash"] = canonical_phase7_decision_hash(hand_typed_decision)
    check("Q21. SELF-CERTIFICATION LIMITATION: hand-computing phase7_decision_hash "
          "over self-declared favorable fields (never calling phase7_accept_candidate) "
          "produces a hash that PASSES verify_phase7_decision's own recompute -- "
          "the hash function has no way to distinguish this from a genuine call, "
          "since everything here is a public, callable test helper, not a "
          "privileged/sealed minting service. This is a real architectural "
          "limitation of this reference implementation, stated explicitly rather "
          "than claiming stronger security than it provides.",
          verify_phase7_decision(hand_typed_decision) is True)
    check("Q21b. ...but mint_phase7_decision() itself -- the one legitimate, "
          "documented path -- NEVER produces this outcome: calling it for real "
          "on the same DENY-scoped candidate genuinely recomputes SKIPPED_SCOPE, "
          "never PLANNED, regardless of what fields a caller hoped for",
          mint_phase7_decision(mint_candidate_provenance(dict(base_candidate, scope_status="DENY")),
                                environment_ok=True, applicable=True,
                                stopping_condition="stop after one response")["execution_status"]
          == "SKIPPED_SCOPE")

    print(f"\n{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
