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

    print(f"\n{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
