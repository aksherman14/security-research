"""
Regression test guarding against drift between the single canonical
`vulnerability_class` -> Phase 8 worker routing table in
references/contracts.md and the three places that must stay in sync with it:

- .claude/skills/master-orchestrator/SKILL.md   (Phase 8 routing instructions)
- .claude/skills/attack-surface-planner/SKILL.md (canonical class emission rules)
- .claude/skills/api-authorization-testing/SKILL.md (the worker's own declared
  canonical class list)

This test parses contracts.md's routing table as the single source of truth
and does not maintain an independent hard-coded vocabulary list of its own --
it fails if any of the three consumer documents falls out of sync with that
table: a class added/removed/renamed there but not reflected in Master
Orchestrator's routing text, a non-canonical class referenced by Attack-
Surface Planner, or a canonical authorization class no longer mapped to
api-authorization-testing.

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

    print(f"\n{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
