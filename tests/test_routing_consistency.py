"""
Regression test guarding against drift between the single canonical
`vulnerability_class` -> Phase 8 worker routing table in
references/contracts.md and the places that must stay in sync with it:

- .claude/skills/master-orchestrator/SKILL.md   (Phase 8 routing instructions)
- .claude/skills/attack-surface-planner/SKILL.md (canonical class emission rules)
- .claude/skills/api-authorization-testing/SKILL.md (Skill #9's own declared
  canonical class list)
- .claude/skills/oauth-authentication-testing/SKILL.md (Skill #11's own
  declared canonical class list)

This test parses contracts.md's routing table as the single source of truth
and does not maintain an independent hard-coded vocabulary list of its own --
it fails if any consumer document falls out of sync with that table: a class
added/removed/renamed there but not reflected in Master Orchestrator's
routing text, a non-canonical class referenced by Attack-Surface Planner, a
canonical authorization class no longer mapped to api-authorization-testing,
or a canonical OAuth/authentication class no longer mapped to
oauth-authentication-testing (or accidentally mapped to a different worker).

Run with: python3 tests/test_routing_consistency.py
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CONTRACTS = REPO_ROOT / "references" / "contracts.md"
MASTER_ORCHESTRATOR = REPO_ROOT / ".claude" / "skills" / "master-orchestrator" / "SKILL.md"
ATTACK_SURFACE_PLANNER = REPO_ROOT / ".claude" / "skills" / "attack-surface-planner" / "SKILL.md"
API_AUTHZ_WORKER = REPO_ROOT / ".claude" / "skills" / "api-authorization-testing" / "SKILL.md"
OAUTH_AUTH_WORKER = REPO_ROOT / ".claude" / "skills" / "oauth-authentication-testing" / "SKILL.md"

# Paraphrase/typo variants that must NEVER silently resolve to a canonical
# class -- only an exact string routes (see contracts.md's own "no match"
# rule). None of these may ever appear as a key in the parsed routing table.
NON_CANONICAL_OAUTH_PARAPHRASES = (
    "OAUTH_REDIRECT_VALIDATION", "OAUTH_STATE_CHECK", "MFA_BYPASS",
    "TOKEN_LEAK", "LOGIN_CSRF_TEST",
)

# Explicitly prohibited techniques (see oauth-authentication-testing's
# "Explicit refusal boundary") -- must never be routed to ANY worker,
# including this one, "merely to make them executable."
PROHIBITED_TECHNIQUES = (
    "LOGIN_BRUTE_FORCE", "CREDENTIAL_STUFFING", "PASSWORD_SPRAYING",
    "MFA_BYPASS_DECEPTION", "SOCIAL_ENGINEERING",
)

# Matches exactly the data rows of contracts.md's routing table, e.g.:
#   | `BOLA` | `api-authorization-testing` |
# Does not match the header row (has trailing prose, not a plain identifier)
# or the `|---|---|` separator row.
ROUTING_TABLE_ROW = re.compile(r"^\| `([A-Z][A-Z_]*)` \| `([a-z][a-z0-9-]*)` \|$", re.M)

BACKTICK_UPPER_TOKEN = re.compile(r"`([A-Z][A-Z_]*)`")


def parse_routing_table(contracts_text: str) -> dict:
    """The canonical vulnerability_class -> worker mapping, parsed directly
    from contracts.md's routing table -- the single source of truth. No
    independent hard-coded vocabulary is maintained in this test."""
    rows = ROUTING_TABLE_ROW.findall(contracts_text)
    return dict(rows)


def extract_after(text: str, start_marker: str, stop_at: str = ".") -> str:
    """Returns the text between start_marker and the next occurrence of
    stop_at, or "" if start_marker isn't found -- used to scope token
    extraction to the specific sentence/paragraph that lists canonical
    vulnerability_class values, so unrelated backtick-quoted enums
    elsewhere in the same file (e.g. execution_status values) are never
    picked up."""
    idx = text.find(start_marker)
    if idx == -1:
        return ""
    rest = text[idx + len(start_marker):]
    end = rest.find(stop_at)
    if end == -1:
        return ""
    return rest[:end]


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

    contracts_text = CONTRACTS.read_text()
    master_orch_text = MASTER_ORCHESTRATOR.read_text()
    asp_text = ATTACK_SURFACE_PLANNER.read_text()
    skill9_text = API_AUTHZ_WORKER.read_text()

    routing_table = parse_routing_table(contracts_text)
    check("contracts.md: canonical routing table parsed with at least one row",
          len(routing_table) > 0)

    authz_classes = {vc for vc, worker in routing_table.items()
                      if worker == "api-authorization-testing"}
    check("contracts.md: at least one canonical class is mapped to "
          "api-authorization-testing",
          len(authz_classes) > 0)

    # -- No canonical authorization class has been silently remapped away
    # -- from api-authorization-testing.
    for vc in sorted(authz_classes):
        check(f"routing table: `{vc}` is still mapped to api-authorization-testing",
              routing_table[vc] == "api-authorization-testing")

    # -- Master Orchestrator's Phase 8 routing text must name every
    # -- canonical authorization class currently in the table. If a class
    # -- is added/removed/renamed in the table but this text isn't updated,
    # -- this fails (superset check -- the paragraph may also mention other
    # -- non-vulnerability_class tokens like NOT_RUN; that's fine).
    mo_routing_text = extract_after(master_orch_text, "**Routing.**", "misrouting it.")
    check("master-orchestrator/SKILL.md: Phase 8 has a 'Routing.' paragraph",
          bool(mo_routing_text))

    mo_tokens = set(BACKTICK_UPPER_TOKEN.findall(mo_routing_text))
    for vc in sorted(authz_classes):
        check(f"master-orchestrator/SKILL.md Phase 8 routing recognizes `{vc}`",
              vc in mo_tokens)

    check("master-orchestrator/SKILL.md Phase 8 routing names "
          "api-authorization-testing as the mapped worker",
          "api-authorization-testing" in mo_routing_text)

    # -- Attack-Surface Planner must reference only canonical classes for
    # -- the authorization category -- never a paraphrase and never a class
    # -- outside the routing table (subset check, unlike Master
    # -- Orchestrator's superset check above).
    asp_class_text = extract_after(asp_text, "this means exactly one of:", ".")
    check("attack-surface-planner/SKILL.md: canonical-class-emission text found",
          bool(asp_class_text))

    asp_tokens = set(BACKTICK_UPPER_TOKEN.findall(asp_class_text))
    check("attack-surface-planner/SKILL.md references at least one canonical class",
          len(asp_tokens) > 0)
    for token in sorted(asp_tokens):
        check(f"attack-surface-planner/SKILL.md class `{token}` is canonical "
              "(present in contracts.md's routing table)",
              token in routing_table)
    for vc in sorted(authz_classes):
        check(f"attack-surface-planner/SKILL.md instructs emitting `{vc}` verbatim",
              vc in asp_tokens)

    # -- api-authorization-testing/SKILL.md's own declared class list must
    # -- match the table's authorization classes exactly -- neither missing
    # -- one it owns, nor claiming one it doesn't.
    skill9_class_text = extract_after(skill9_text, "are exactly:", ".")
    check("api-authorization-testing/SKILL.md: own canonical class list found",
          bool(skill9_class_text))

    skill9_tokens = set(BACKTICK_UPPER_TOKEN.findall(skill9_class_text))
    check("api-authorization-testing/SKILL.md's declared class list exactly "
          "matches contracts.md's authorization classes (no drift either way)",
          skill9_tokens == authz_classes)

    # -- Skill #11 (oauth-authentication-testing) routing amendment --
    oauth_text = OAUTH_AUTH_WORKER.read_text()

    # A. All 23 classes map to oauth-authentication-testing in contracts.md.
    oauth_classes = {vc for vc, worker in routing_table.items()
                      if worker == "oauth-authentication-testing"}
    check("A. contracts.md: at least one canonical class is mapped to "
          "oauth-authentication-testing",
          len(oauth_classes) > 0)
    check(f"A. contracts.md: exactly 23 canonical classes are mapped to "
          f"oauth-authentication-testing (found {len(oauth_classes)})",
          len(oauth_classes) == 23)
    for vc in sorted(oauth_classes):
        check(f"A. routing table: `{vc}` is mapped to oauth-authentication-testing",
              routing_table[vc] == "oauth-authentication-testing")

    # B. Master contains the matching Skill #11 routing/dispatch declaration.
    for vc in sorted(oauth_classes):
        check(f"B. master-orchestrator/SKILL.md Phase 8 routing recognizes `{vc}`",
              vc in mo_tokens)
    check("B. master-orchestrator/SKILL.md Phase 8 routing names "
          "oauth-authentication-testing as the mapped worker",
          "oauth-authentication-testing" in mo_routing_text)

    # C. contracts and Master remain synchronized (superset check: every
    # class mo_tokens claims to route to oauth-authentication-testing must
    # actually be one of the 23 canonical classes -- no invented class name
    # slipped into Master's routing prose).
    mo_oauth_claimed = mo_tokens & (oauth_classes | set(NON_CANONICAL_OAUTH_PARAPHRASES)
                                     | set(PROHIBITED_TECHNIQUES))
    check("C. every OAuth/auth-shaped token master-orchestrator/SKILL.md's routing "
          "text mentions that looks like it could route to oauth-authentication-testing "
          "is one of the 23 canonical classes -- no paraphrase or prohibited-technique "
          "name leaked into Master's routing prose",
          mo_oauth_claimed == oauth_classes)

    # C2. attack-surface-planner/SKILL.md's Skill #11 emission text must
    # reference exactly the 23 canonical classes -- same subset-then-exact-
    # match discipline already applied to its BOLA-family emission text
    # above (asp_tokens/authz_classes), mirrored here for Skill #11.
    asp_oauth_class_text = extract_after(asp_text, "the exact canonical values are:", ".")
    check("C2. attack-surface-planner/SKILL.md: Skill #11 canonical-class-emission "
          "text found",
          bool(asp_oauth_class_text))

    asp_oauth_tokens = set(BACKTICK_UPPER_TOKEN.findall(asp_oauth_class_text))
    for token in sorted(asp_oauth_tokens):
        check(f"C2. attack-surface-planner/SKILL.md Skill #11 class `{token}` is "
              "canonical (present in contracts.md's routing table, mapped to "
              "oauth-authentication-testing)",
              routing_table.get(token) == "oauth-authentication-testing")
    check("C2. attack-surface-planner/SKILL.md's Skill #11 emission text exactly "
          "matches contracts.md's OAuth/authentication classes (no drift either way)",
          asp_oauth_tokens == oauth_classes)

    # D. No Skill #11 canonical class maps to Skill #9 (api-authorization-testing)
    # or any worker other than oauth-authentication-testing.
    check("D. Skill #11's canonical classes have zero overlap with Skill #9's "
          "authorization-boundary classes",
          oauth_classes.isdisjoint(authz_classes))
    for vc in sorted(oauth_classes):
        check(f"D. `{vc}` does not map to api-authorization-testing or any worker "
              f"other than oauth-authentication-testing",
              routing_table[vc] not in ("api-authorization-testing",)
              and routing_table[vc] == "oauth-authentication-testing")

    # E. BOLA/IDOR/BFLA classes remain mapped exactly as before -- unaffected
    # by the Skill #11 addition (exact-set check, not just "still present").
    EXPECTED_AUTHZ_CLASSES = {
        "BOLA", "IDOR", "HORIZONTAL_AUTHORIZATION", "VERTICAL_AUTHORIZATION",
        "CROSS_ACCOUNT_AUTHORIZATION", "CROSS_TENANT_AUTHORIZATION", "BFLA",
        "OBJECT_OWNERSHIP_AUTHORIZATION", "ROLE_BOUNDARY_AUTHORIZATION",
    }
    check("E. api-authorization-testing's canonical class set is unchanged by the "
          "Skill #11 routing amendment (exact set match, not merely 'still present')",
          authz_classes == EXPECTED_AUTHZ_CLASSES)

    # F. Unknown/paraphrased OAuth/auth classes are not guessed -- only exact
    # canonical names route, ever.
    for paraphrase in NON_CANONICAL_OAUTH_PARAPHRASES:
        check(f"F. paraphrase/typo `{paraphrase}` is NOT a key in the routing table "
              f"(never silently mapped to any worker)",
              paraphrase not in routing_table)

    # G. Prohibited techniques remain unrouted / fail closed -- never added
    # to oauth-authentication-testing or any other worker's routing entry.
    for prohibited in PROHIBITED_TECHNIQUES:
        check(f"G. prohibited technique `{prohibited}` is NOT a key in the routing "
              f"table (never routed to any worker, including "
              f"oauth-authentication-testing)",
              prohibited not in routing_table)

    # oauth-authentication-testing/SKILL.md's own declared class list must
    # match the table's OAuth/auth classes exactly -- same discipline as the
    # skill9_tokens == authz_classes check above.
    oauth_class_text = extract_after(oauth_text, "are exactly:", ".")
    check("oauth-authentication-testing/SKILL.md: own canonical class list found",
          bool(oauth_class_text))

    oauth_tokens = set(BACKTICK_UPPER_TOKEN.findall(oauth_class_text))
    check("oauth-authentication-testing/SKILL.md's declared class list exactly "
          "matches contracts.md's OAuth/authentication classes (no drift either way)",
          oauth_tokens == oauth_classes)

    # H. graphql-discovery (Skill 12) is a discovery/inventory worker, same
    # category as endpoint-discovery -- contracts.md's own rule is that such
    # a worker is invoked directly by name and NEVER needs (or gets) a row
    # in this table. Guards against a future edit accidentally adding one,
    # which would misroute a capability-mapping action through the
    # vulnerability-testing dispatch path.
    check("H. `graphql-discovery` is NOT a routing target in the canonical "
          "vulnerability_class table -- it is invoked directly by name, exactly "
          "like `endpoint-discovery`",
          "graphql-discovery" not in routing_table.values())
    check("H2. no GraphQL-prefixed string is a canonical vulnerability_class key "
          "(GraphQL Discovery's three sanctioned active classes are discovery "
          "action classes, never Phase 8 vulnerability_class values)",
          not any(key.startswith("GRAPHQL_") for key in routing_table))

    # I. javascript-analyzer (Skill 13) is a discovery/inventory worker,
    # same category as endpoint-discovery/graphql-discovery -- it is
    # invoked directly by name and NEVER needs (or gets) a row in this
    # table. Guards against a future edit accidentally adding one, which
    # would misroute a static-analysis/classification action through the
    # vulnerability-testing dispatch path.
    check("I. `javascript-analyzer` is NOT a routing target in the canonical "
          "vulnerability_class table -- it is invoked directly by name, exactly "
          "like `endpoint-discovery` and `graphql-discovery`",
          "javascript-analyzer" not in routing_table.values())
    check("I2. no JAVASCRIPT-prefixed string is a canonical vulnerability_class key "
          "(javascript-analyzer's observation categories -- ENDPOINT, ROUTE, "
          "FEATURE_FLAG, CONFIG, POTENTIAL_SECRET, etc. -- are discovery output "
          "categories, never Phase 8 vulnerability_class values)",
          not any(key.startswith("JAVASCRIPT_") for key in routing_table))

    # J. parameter-mapper (Skill 14) is a discovery/inventory worker, same
    # category as endpoint-discovery/graphql-discovery/javascript-analyzer --
    # it is invoked directly by name and NEVER needs (or gets) a row in this
    # table. Guards against a future edit accidentally adding one, which
    # would misroute a parameter-classification action through the
    # vulnerability-testing dispatch path.
    check("J. `parameter-mapper` is NOT a routing target in the canonical "
          "vulnerability_class table -- it is invoked directly by name, exactly "
          "like `endpoint-discovery`, `graphql-discovery`, and `javascript-analyzer`",
          "parameter-mapper" not in routing_table.values())
    check("J2. no PARAMETER-prefixed string is a canonical vulnerability_class key "
          "(parameter-mapper's location taxonomy -- QUERY, PATH, FORM_FIELD, "
          "JSON_BODY, GRAPHQL_VARIABLE, HEADER, COOKIE, etc. -- are discovery "
          "output categories, never Phase 8 vulnerability_class values)",
          not any(key.startswith("PARAMETER_") for key in routing_table))

    # K. role-permission-mapper (Skill 15) is a discovery/inventory worker,
    # same category as endpoint-discovery/graphql-discovery/
    # javascript-analyzer/parameter-mapper -- it is invoked directly by
    # name and NEVER needs (or gets) a row in this table. Guards against a
    # future edit accidentally adding one, which would misroute an
    # identity/role/permission-inventory action through the
    # vulnerability-testing dispatch path. Deliberately does not check a
    # bare "ROLE_" prefix: `ROLE_BOUNDARY_AUTHORIZATION` is an existing,
    # legitimate api-authorization-testing class unrelated to this worker.
    check("K. `role-permission-mapper` is NOT a routing target in the canonical "
          "vulnerability_class table -- it is invoked directly by name, exactly "
          "like `endpoint-discovery`, `graphql-discovery`, `javascript-analyzer`, "
          "and `parameter-mapper`",
          "role-permission-mapper" not in routing_table.values())
    check("K2. no PERMISSION- or MEMBERSHIP-prefixed string is a canonical "
          "vulnerability_class key (role-permission-mapper's entity/relationship "
          "taxonomy -- IDENTITY, ROLE, PERMISSION, ORGANIZATION, TEAM, WORKSPACE, "
          "ACCOUNT, GROUP, IDENTITY_HAS_ROLE, ROLE_HAS_PERMISSION, etc. -- are "
          "discovery output categories, never Phase 8 vulnerability_class values)",
          not any(key.startswith(("PERMISSION_", "MEMBERSHIP_")) for key in routing_table))
    check("K3. `ROLE_BOUNDARY_AUTHORIZATION` still routes only to "
          "`api-authorization-testing` -- unaffected by role-permission-mapper's "
          "own entity/relationship taxonomy sharing the ROLE_ word",
          routing_table.get("ROLE_BOUNDARY_AUTHORIZATION") == "api-authorization-testing")

    # L. workflow-mapper (Skill 16) is a discovery/inventory worker, same
    # category as endpoint-discovery/graphql-discovery/javascript-analyzer/
    # parameter-mapper/role-permission-mapper -- it is invoked directly by
    # name and NEVER needs (or gets) a row in this table. Guards against a
    # future edit accidentally adding one, which would misroute a
    # workflow-definition-inventory action through the vulnerability-testing
    # dispatch path. No worker currently owns generic business-logic/
    # workflow-abuse vulnerability classes (refund abuse, cancellation
    # bypass, etc.) -- this guard also confirms none has been silently
    # invented under a WORKFLOW_ prefix merely to route this worker.
    check("L. `workflow-mapper` is NOT a routing target in the canonical "
          "vulnerability_class table -- it is invoked directly by name, exactly "
          "like `endpoint-discovery`, `graphql-discovery`, `javascript-analyzer`, "
          "`parameter-mapper`, and `role-permission-mapper`",
          "workflow-mapper" not in routing_table.values())
    check("L2. no WORKFLOW-prefixed string is a canonical vulnerability_class key "
          "(workflow-mapper's workflow/state/transition taxonomy is a discovery "
          "output category, never a Phase 8 vulnerability_class value)",
          not any(key.startswith("WORKFLOW_") for key in routing_table))

    print(f"\n{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
