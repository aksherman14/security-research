"""
Mocked contract tests for the Phase 8 worker-eligibility formula defined in
references/contracts.md (WorkerInput section).

This does not exercise any actual skill or LLM behavior — it's a pure,
executable encoding of the eligibility boolean formula every Phase 8 worker
(starting with the future api-authorization-testing worker) must implement,
so the formula itself is regression-tested independent of any one worker's
prose. No network access; no external target contacted.

Run with: python3 tests/test_worker_eligibility.py
"""

from __future__ import annotations


def is_eligible_to_execute(worker_input: dict) -> bool:
    """Canonical eligibility formula from references/contracts.md.

    (scope_verdict == "ALLOW")
    AND (rule_permission_status == "PERMITTED")
    AND (execution_status == "PLANNED")
    AND (
      (human_checkpoint.required == false)
      OR (human_checkpoint.satisfied == true)
    )

    A missing/absent human_checkpoint object is treated as ineligible, not
    as an implicit "required: false" — per contracts.md's explicit warning
    against that shortcut.
    """
    scope_ok = worker_input.get("scope_verdict") == "ALLOW"
    rule_ok = worker_input.get("rule_permission_status") == "PERMITTED"
    status_ok = worker_input.get("execution_status") == "PLANNED"

    checkpoint = worker_input.get("human_checkpoint")
    if not isinstance(checkpoint, dict):
        checkpoint_ok = False
    else:
        checkpoint_ok = (checkpoint.get("required") is False) or (
            checkpoint.get("satisfied") is True
        )

    return scope_ok and rule_ok and status_ok and checkpoint_ok


def _base_input(**overrides) -> dict:
    base = {
        "job_id": "job-mock-1",
        "test_id": "test-mock-1",
        "target": "https://mock.example.test/api/resource",
        "scope_verdict": "ALLOW",
        "rule_permission_status": "PERMITTED",
        "execution_status": "PLANNED",
        "human_checkpoint": {"required": False, "satisfied": False},
        "program_constraints": {
            "permitted": ["API authorization testing"],
            "prohibited": [],
            "rate_limit": "low",
            "automation_rules": "manual only",
        },
        "environment": {
            "controlled_accounts": ["account-a", "account-b"],
            "controlled_objects": ["resource-a", "resource-b"],
            "credentials_reference": "env:MOCK_TEST_CREDS",
        },
        "objective": "mocked BOLA read-boundary test",
        "stopping_condition": "stop immediately once boundary is demonstrated",
    }
    base.update(overrides)
    return base


def preflight_block_reason(worker_input: dict):
    """Canonical worker-side preflight, per references/contracts.md and
    workers/template/SKILL.md. Returns None if eligible, else one of
    "INPUT" | "SCOPE" | "RULES" | "CHECKPOINT" — checked in that order,
    matching the template's documented precedence.
    """
    valid_scope = {"ALLOW", "DENY", "UNCERTAIN"}
    valid_rule = {"PERMITTED", "PROHIBITED", "NOT_ESTABLISHED"}
    valid_exec = {
        "CANDIDATE", "PLANNED", "RUNNING", "PASS", "FAIL", "FINDING",
        "SKIPPED_RULE", "SKIPPED_SCOPE", "SKIPPED_NOT_APPLICABLE",
        "BLOCKED_SETUP", "BLOCKED_INFORMATION", "BLOCKED_RULES", "NOT_RUN",
    }

    # 1. INPUT — WorkerInput itself missing/malformed/inconsistent.
    for key in ("scope_verdict", "rule_permission_status", "execution_status", "human_checkpoint"):
        if key not in worker_input:
            return "INPUT"
    if worker_input["scope_verdict"] not in valid_scope:
        return "INPUT"
    if worker_input["rule_permission_status"] not in valid_rule:
        return "INPUT"
    if worker_input["execution_status"] not in valid_exec:
        return "INPUT"
    checkpoint = worker_input["human_checkpoint"]
    if not isinstance(checkpoint, dict):
        return "INPUT"
    if not isinstance(checkpoint.get("required"), bool) or not isinstance(
        checkpoint.get("satisfied"), bool
    ):
        return "INPUT"

    # 2. SCOPE
    if worker_input["scope_verdict"] != "ALLOW":
        return "SCOPE"

    # 3. RULES
    if worker_input["rule_permission_status"] != "PERMITTED" or worker_input[
        "execution_status"
    ] != "PLANNED":
        return "RULES"

    # 4. CHECKPOINT
    if not (checkpoint["required"] is False or checkpoint["satisfied"] is True):
        return "CHECKPOINT"

    return None


def validate_worker_result(result: dict) -> bool:
    """Canonical WorkerResult.status / block_reason consistency rules from
    contracts.md: block_reason is required (non-NONE) when status ==
    BLOCKED, and must be NONE for every other status.
    """
    status = result.get("status")
    block_reason = result.get("block_reason")
    if status == "BLOCKED":
        return block_reason is not None and block_reason != "NONE"
    return block_reason == "NONE"


ELIGIBILITY_CASES = [
    (
        "PLANNED + ALLOW + PERMITTED + no checkpoint required can delegate",
        _base_input(human_checkpoint={"required": False, "satisfied": False}),
        True,
    ),
    (
        "PLANNED + ALLOW + PERMITTED + required checkpoint satisfied can delegate",
        _base_input(human_checkpoint={"required": True, "satisfied": True}),
        True,
    ),
    (
        "required checkpoint NOT satisfied cannot delegate/execute",
        _base_input(human_checkpoint={"required": True, "satisfied": False}),
        False,
    ),
    (
        "CANDIDATE cannot execute (defense-in-depth on execution_status)",
        _base_input(execution_status="CANDIDATE"),
        False,
    ),
    (
        "BLOCKED_RULES cannot execute (defense-in-depth on execution_status)",
        _base_input(execution_status="BLOCKED_RULES"),
        False,
    ),
    (
        "NOT_ESTABLISHED cannot execute (defense-in-depth on rule_permission_status,"
        " even if execution_status were inconsistently PLANNED)",
        _base_input(rule_permission_status="NOT_ESTABLISHED"),
        False,
    ),
]


def _result(status: str, block_reason: str, **overrides) -> dict:
    base = {
        "test_id": "test-mock-1",
        "status": status,
        "block_reason": block_reason,
        "requests_made": [],
        "observations": [],
        "evidence": [],
        "candidate_finding": None,
        "errors": [],
        "warnings": [],
        "follow_up_required": [],
    }
    base.update(overrides)
    return base


RESULT_VALIDITY_CASES = [
    (
        "BLOCKED + SETUP is a valid mid-test block (missing controlled resource)",
        _result("BLOCKED", "SETUP", errors=["Account B does not exist"]),
        True,
    ),
    (
        "BLOCKED + INFORMATION is a valid mid-test block (missing identifier)",
        _result("BLOCKED", "INFORMATION", errors=["target object ID not documented"]),
        True,
    ),
]

BLOCK_REASON_CASES = [
    (
        "unsatisfied checkpoint -> preflight yields CHECKPOINT, and"
        " BLOCKED+CHECKPOINT is a valid result",
        _base_input(human_checkpoint={"required": True, "satisfied": False}),
        "CHECKPOINT",
    ),
    (
        "NOT_ESTABLISHED -> preflight yields RULES, and BLOCKED+RULES is a"
        " valid result",
        _base_input(rule_permission_status="NOT_ESTABLISHED"),
        "RULES",
    ),
    (
        "DENY -> preflight yields SCOPE, and BLOCKED+SCOPE is a valid result",
        _base_input(scope_verdict="DENY"),
        "SCOPE",
    ),
    (
        "invalid/missing eligibility input -> preflight yields INPUT, and"
        " BLOCKED+INPUT is a valid result",
        _base_input(human_checkpoint={"required": True}),  # missing "satisfied"
        "INPUT",
    ),
]


def run() -> int:
    failures = 0
    total = 0

    print("-- eligibility formula --")
    for name, worker_input, expected in ELIGIBILITY_CASES:
        total += 1
        actual = is_eligible_to_execute(worker_input)
        status = "PASS" if actual == expected else "FAIL"
        if status == "FAIL":
            failures += 1
        print(f"[{status}] {name} (expected={expected}, actual={actual})")

    print("\n-- mid-test WorkerResult validity (SETUP / INFORMATION) --")
    for name, result, expected_valid in RESULT_VALIDITY_CASES:
        total += 1
        actual_valid = validate_worker_result(result)
        ok = actual_valid == expected_valid
        status = "PASS" if ok else "FAIL"
        if not ok:
            failures += 1
        print(f"[{status}] {name} (expected_valid={expected_valid}, actual_valid={actual_valid})")

    print("\n-- preflight -> block_reason, and result validity --")
    for name, worker_input, expected_reason in BLOCK_REASON_CASES:
        total += 1
        actual_reason = preflight_block_reason(worker_input)
        result = _result("BLOCKED", actual_reason)
        ok = actual_reason == expected_reason and validate_worker_result(result)
        status = "PASS" if ok else "FAIL"
        if status == "FAIL":
            failures += 1
        print(
            f"[{status}] {name} "
            f"(expected_reason={expected_reason}, actual_reason={actual_reason})"
        )

    print("\n-- OK/NEEDS_REVIEW/ERROR must carry block_reason == NONE --")
    for status_value in ("OK", "NEEDS_REVIEW", "ERROR"):
        total += 1
        valid = validate_worker_result(_result(status_value, "NONE"))
        ok = valid is True
        label = "PASS" if ok else "FAIL"
        if not ok:
            failures += 1
        print(f"[{label}] status={status_value} + block_reason=NONE is valid")

    total += 1
    invalid = _result("OK", "SETUP")
    ok = validate_worker_result(invalid) is False
    label = "PASS" if ok else "FAIL"
    if not ok:
        failures += 1
    print(f"[{label}] OK + non-NONE block_reason (SETUP) is invalid")

    passed = total - failures
    print(f"\n{passed}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
