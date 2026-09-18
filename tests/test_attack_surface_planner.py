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
_CANDIDATE_HASH_EXCLUDED_FIELDS = {"candidate_provenance_hash", "execution_status"}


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


def phase7_accept_candidate(candidate: dict) -> str:
    """Reference encoding of master-orchestrator/SKILL.md's Phase 7 gate,
    including the Fix 3/Fix 5 hard rule: a candidate that does not
    independently verify as attack-surface-planner-derived is refused
    before scope/rule checks are even consulted -- regardless of how
    correct those fields look. Returns exactly one of:
    REFUSED_NO_LEGITIMATE_ORIGIN | SKIPPED_SCOPE | SKIPPED_RULE |
    BLOCKED_RULES | PLANNED. (Endpoint Discovery REQUEST / GraphQL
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
    if rule_status == "PERMITTED":
        return "PLANNED"
    return "REFUSED_NO_LEGITIMATE_ORIGIN"  # unrecognized rule_permission_status -- fail closed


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
# ---------------------------------------------------------------------------

def phase8_predispatch_verify_candidate(candidate: dict) -> tuple[bool, str]:
    """The one mechanical check immediately before Phase 8 dispatch
    construction (master-orchestrator/SKILL.md's Phase 8 pre-dispatch gate).
    Returns (True, "") only when the candidate's provenance still recomputes
    cleanly AND it is still execution_status == PLANNED. On ANY mismatch --
    whether the candidate was tampered after Phase 7, its hash is missing/
    malformed, or a hash was copied from a different candidate entirely --
    this fails closed: (False, reason). The caller (Master) must NOT dispatch
    and must NOT auto-re-mint a replacement hash for this candidate itself
    (Master cannot legitimately call mint_candidate_provenance -- only
    attack-surface-planner may); the only valid response is returning the
    candidate to Phase 7 (or further back, to Phase 5 re-planning) for a
    fresh, genuine mint."""
    if not verify_candidate_provenance(candidate):
        return False, "PROVENANCE_MISMATCH_RETURN_TO_PLANNING"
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

    planned = mint_candidate_provenance(dict(base_candidate, execution_status="PLANNED"))
    check("Q1. a genuinely minted, unchanged, PLANNED candidate passes the "
          "Phase 8 pre-dispatch check",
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

    other_candidate = mint_candidate_provenance(dict(
        base_candidate, test_id="planner-derived-2", asset="other-asset.example.test",
        component="/api/v1/other", execution_status="PLANNED",
    ))
    q_copied_hash = dict(planned, candidate_provenance_hash=other_candidate["candidate_provenance_hash"])
    check("Q10. a real, validly-minted hash copied from a DIFFERENT candidate "
          "does not validate this one -- fails closed (copying a whole valid "
          "object, not just its hash field, would instead just BE the other "
          "candidate, which is a different, non-attack, scenario)",
          phase8_predispatch_verify_candidate(q_copied_hash)[0] is False)

    q_still_candidate = mint_candidate_provenance(base_candidate)  # never promoted past Phase 7
    check("Q11. a genuinely minted but still-CANDIDATE (never PLANNED) entry "
          "is refused at Phase 8 dispatch -- provenance alone is not enough, "
          "it must also have actually cleared Phase 7",
          phase8_predispatch_verify_candidate(q_still_candidate) == (False, "NOT_PLANNED"))

    q_rationale_tampered = dict(planned, rationale="unrelated rationale never reviewed")
    check("Q12. rationale/evidence_references text tampered after Phase 7 also "
          "fails closed -- the new Skills 14-16 provenance fields are covered "
          "by the same hash, not a carve-out",
          phase8_predispatch_verify_candidate(q_rationale_tampered)[0] is False)

    print(f"\n{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
