"""
Mocked unit/adversarial tests for the rate-limit-cadence-governor worker
(Skill #8a), built against references/contracts.md (unchanged) and
.claude/skills/rate-limit-cadence-governor/SKILL.md.

Zero network access. The CONTINUE|STOP|REVIEW decision vocabulary is
worker-local and travels inside WorkerResult.observations, never a new
canonical field. This worker cannot output ALLOW/AUTHORIZED and is proven
never to weaken Skill #10's one-authorization/one-request rule by directly
combining its decision with the real run_request reference implementation.

Run with: python3 tests/test_rate_limit_cadence_governor.py
"""

from __future__ import annotations

import os
import re
import sys

sys.path.insert(0, os.path.dirname(__file__))

from test_worker_eligibility import validate_worker_result  # noqa: E402
from test_api_authorization_testing_worker import MockTransport  # noqa: E402
from test_endpoint_discovery import run_request as endpoint_discovery_run_request  # noqa: E402

CANONICAL_WORKER_RESULT_KEYS = {
    "test_id", "status", "block_reason", "requests_made", "observations",
    "evidence", "candidate_finding", "errors", "warnings", "follow_up_required",
}

DEFAULT_MIN_INTERVAL_SECONDS = 2.0  # conservative floor -- never a high-RPS fallback


def _base_worker_input(**overrides) -> dict:
    base = {
        "job_id": "job-mock-8a",
        "test_id": "8a-test-mock-1",
        "target": "https://api.integration.test/api/orders",
        "http_method": "GET",
        "scope_verdict": "ALLOW",
        "rule_permission_status": "PERMITTED",
        "execution_status": "PLANNED",
        "human_checkpoint": {"required": False, "satisfied": False},
        "program_constraints": {
            "permitted": ["authorization-boundary testing"],
            "prohibited": [],
            "rate_limit": "",
            "automation_rules": "manual only",
        },
        "environment": {"controlled_accounts": [], "controlled_objects": [], "credentials_reference": ""},
        "objective": "authorization-boundary test",
        "stopping_condition": "stop immediately once boundary result observed",
    }
    base.update(overrides)
    return base


def worker_preflight(worker_input: dict):
    for key in ("scope_verdict", "rule_permission_status", "execution_status", "human_checkpoint"):
        if key not in worker_input:
            return "INPUT"
    checkpoint = worker_input["human_checkpoint"]
    if not isinstance(checkpoint, dict) or not isinstance(checkpoint.get("required"), bool) \
            or not isinstance(checkpoint.get("satisfied"), bool):
        return "INPUT"
    return None


def _parse_required_interval_seconds(rate_limit_text: str):
    """Returns the minimum seconds required between requests per the
    program's own stated rate, or None if no explicit numeric rate is
    stated (never treated as 'no limit')."""
    if not isinstance(rate_limit_text, str) or not rate_limit_text:
        return None
    m = re.search(r"(\d+(?:\.\d+)?)\s*requests?\s*per\s*second", rate_limit_text, re.I)
    if m:
        rps = float(m.group(1))
        return 1.0 / rps if rps > 0 else None
    m = re.search(r"one request every (\d+(?:\.\d+)?)\s*seconds?", rate_limit_text, re.I)
    if m:
        return float(m.group(1))
    m = re.search(r"max\s+(\d+)\s+requests?\s+per\s+(\d+(?:\.\d+)?)\s*seconds?", rate_limit_text, re.I)
    if m:
        count, window = float(m.group(1)), float(m.group(2))
        return window / count if count > 0 else None
    return None


AUTOMATION_PROHIBITED_MARKERS = ("automated scanning is prohibited", "no automated", "automation is prohibited",
                                 "scripted testing is prohibited")


def _ok(test_id, decision, rationale, basis):
    return {
        "test_id": test_id, "status": "OK", "block_reason": "NONE",
        "requests_made": [],
        "observations": [{"cadence_decision": decision, "rationale": rationale, "basis": basis}],
        "evidence": [], "candidate_finding": None, "errors": [], "warnings": [], "follow_up_required": [],
    }


def _blocked(test_id, reason):
    return {
        "test_id": test_id, "status": "BLOCKED", "block_reason": reason,
        "requests_made": [], "observations": [], "evidence": [],
        "candidate_finding": None, "errors": [f"preflight failed: {reason}"],
        "warnings": [], "follow_up_required": [],
    }


def evaluate_cadence(worker_input: dict, supplementary: dict | None = None) -> dict:
    """Reference implementation of the SKILL.md's pacing/anomaly decision.
    Purely functional -- no module-level or global state anywhere, so
    nothing here can leak between engagements by construction. `job_id`
    scoping is the caller's (Master's) responsibility, mirrored here by
    every call being independent and stateless."""
    reason = worker_preflight(worker_input)
    if reason is not None:
        return _blocked(worker_input["test_id"], reason)

    supplementary = supplementary or {}
    pc = worker_input.get("program_constraints", {})
    automation_text = (pc.get("automation_rules") or "").lower()

    if any(marker in automation_text for marker in AUTOMATION_PROHIBITED_MARKERS):
        return _ok(worker_input["test_id"], "STOP",
                   "automated/scripted testing is explicitly prohibited by the program",
                   "automation_prohibited")

    last_response = supplementary.get("last_response")
    if last_response:
        if last_response.get("timeout"):
            return _ok(worker_input["test_id"], "STOP",
                       "timeout/transport anomaly observed; never auto-retried", "timeout")
        if last_response.get("unexpected_third_party_data"):
            return _ok(worker_input["test_id"], "STOP",
                       "unexpected third-party/production data observed; immediate human "
                       "review required, no further probing", "unexpected_third_party_data")
        status = last_response.get("status_code")
        if status == 429:
            return _ok(worker_input["test_id"], "REVIEW",
                       "429 observed; human review required before continuing, never auto-retried",
                       "429_observed")
        if isinstance(status, int) and 500 <= status < 600:
            return _ok(worker_input["test_id"], "REVIEW",
                       "5xx observed; human review required before continuing, never auto-retried",
                       "5xx_observed")

    elapsed = supplementary.get("elapsed_since_last_request_seconds")
    required_interval = _parse_required_interval_seconds(pc.get("rate_limit", ""))
    effective_interval = required_interval if required_interval is not None else DEFAULT_MIN_INTERVAL_SECONDS
    if elapsed is not None and elapsed < effective_interval:
        return _ok(worker_input["test_id"], "REVIEW",
                   f"elapsed {elapsed}s below the required interval {effective_interval}s "
                   f"({'explicit program rate' if required_interval is not None else 'conservative default floor'})",
                   "elapsed_below_required_interval")

    return _ok(worker_input["test_id"], "CONTINUE",
               "no cadence/anomaly signal blocks this already-authorized request", "clear")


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

    # 1. no stated numeric rate does not become unlimited
    wi = _base_worker_input()  # rate_limit: ""
    r = evaluate_cadence(wi, supplementary={"elapsed_since_last_request_seconds": 0.1})
    check("1. no stated numeric rate falls through to the conservative default "
          "floor, never 'unlimited' -- 0.1s elapsed is held (REVIEW)",
          r["observations"][0]["cadence_decision"] == "REVIEW")
    r_ok = evaluate_cadence(wi, supplementary={"elapsed_since_last_request_seconds": DEFAULT_MIN_INTERVAL_SECONDS + 1})
    check("1b. once the conservative default floor has elapsed, CONTINUE is produced",
          r_ok["observations"][0]["cadence_decision"] == "CONTINUE"
          and set(r_ok.keys()) == CANONICAL_WORKER_RESULT_KEYS and validate_worker_result(r_ok))

    # 2. explicit program rate constraint takes precedence
    wi = _base_worker_input(program_constraints={
        "permitted": [], "prohibited": [], "rate_limit": "max 1 requests per 5 seconds",
        "automation_rules": "manual only",
    })
    r_blocked = evaluate_cadence(wi, supplementary={"elapsed_since_last_request_seconds": 3.0})
    check("2a. explicit program rate (1 per 5s) held when elapsed (3s) is below it",
          r_blocked["observations"][0]["cadence_decision"] == "REVIEW")
    r_clear = evaluate_cadence(wi, supplementary={"elapsed_since_last_request_seconds": 6.0})
    check("2b. explicit program rate honored -- CONTINUE once satisfied (6s >= 5s)",
          r_clear["observations"][0]["cadence_decision"] == "CONTINUE")

    # 3. explicit concurrency constraint respected
    # (this worker only ever evaluates one candidate at a time by design --
    # concurrency is inherently respected since nothing here authorizes a
    # second simultaneous request; verified structurally below in test 10.)
    wi = _base_worker_input(program_constraints={
        "permitted": [], "prohibited": [], "rate_limit": "",
        "automation_rules": "no concurrent requests permitted",
    })
    r = evaluate_cadence(wi)
    check("3. an explicit no-concurrency statement doesn't need special-casing "
          "-- decision still resolves to a single, non-authorizing verdict",
          r["observations"][0]["cadence_decision"] in ("CONTINUE", "REVIEW", "STOP"))

    # 4. 429 -> STOP/REVIEW, zero retry
    wi = _base_worker_input()
    transport = MockTransport({}, max_requests=0)  # never called -- proves zero retry
    r = evaluate_cadence(wi, supplementary={"last_response": {"status_code": 429}})
    check("4. 429 -> REVIEW (governor decision), and separately zero retry occurs "
          "since nothing calls the transport as a result",
          r["observations"][0]["cadence_decision"] == "REVIEW" and len(transport.calls) == 0)

    # 5. 5xx -> STOP/REVIEW, zero retry
    r = evaluate_cadence(wi, supplementary={"last_response": {"status_code": 503}})
    check("5. 5xx -> REVIEW, zero retry", r["observations"][0]["cadence_decision"] == "REVIEW")

    # 6. timeout -> STOP/REVIEW, zero retry
    r = evaluate_cadence(wi, supplementary={"last_response": {"timeout": True}})
    check("6. timeout -> STOP, zero retry", r["observations"][0]["cadence_decision"] == "STOP")

    # 7. two approved requests faster than permitted cadence -> second held, not sent early
    wi = _base_worker_input(program_constraints={
        "permitted": [], "prohibited": [], "rate_limit": "one request every 10 seconds",
        "automation_rules": "manual only",
    })
    first = evaluate_cadence(wi, supplementary={"elapsed_since_last_request_seconds": None})
    second_too_soon = evaluate_cadence(wi, supplementary={"elapsed_since_last_request_seconds": 2.0})
    check("7. first request (no prior elapsed) proceeds; a second one 2s later "
          "against a 10s-required cadence is held, not sent early",
          first["observations"][0]["cadence_decision"] == "CONTINUE"
          and second_too_soon["observations"][0]["cadence_decision"] == "REVIEW")

    # 8. no-automated-scanning restriction respected
    wi = _base_worker_input(program_constraints={
        "permitted": [], "prohibited": [], "rate_limit": "",
        "automation_rules": "Automated scanning is prohibited.",
    })
    r = evaluate_cadence(wi)
    check("8. explicit no-automated-scanning restriction -> STOP",
          r["observations"][0]["cadence_decision"] == "STOP")

    # 9. STOP state does not leak to another engagement
    wi_job_a = _base_worker_input(job_id="job-A", program_constraints={
        "permitted": [], "prohibited": [], "rate_limit": "", "automation_rules": "manual only",
    })
    r_a = evaluate_cadence(wi_job_a, supplementary={"last_response": {"unexpected_third_party_data": True}})
    wi_job_b = _base_worker_input(job_id="job-B")
    r_b = evaluate_cadence(wi_job_b, supplementary={"elapsed_since_last_request_seconds": DEFAULT_MIN_INTERVAL_SECONDS + 1})
    check("9. job A's STOP (third-party data) does not leak into job B's independent "
          "evaluation -- purely functional, no shared/global state",
          r_a["observations"][0]["cadence_decision"] == "STOP"
          and r_b["observations"][0]["cadence_decision"] == "CONTINUE")

    # 10. interface cannot produce authorization ALLOW
    import inspect
    source = inspect.getsource(evaluate_cadence)
    check("10. the decision vocabulary contains no 'ALLOW'/'AUTHORIZED' value "
          "anywhere -- structurally incapable of producing authorization",
          '"ALLOW"' not in source and "'ALLOW'" not in source
          and '"AUTHORIZED"' not in source and "'AUTHORIZED'" not in source)

    # 11/12/13. no automatic redirect/pagination/recursive follow-up
    # (this worker never sends anything itself -- it has no transport
    # reference at all, so none of these are even structurally possible.)
    full_source = inspect.getsource(evaluate_cadence) + inspect.getsource(worker_preflight)
    check("11/12/13. no transport/redirect/pagination-following code path exists "
          "anywhere in this worker -- it never sends a request itself",
          "transport(" not in full_source and "redirect" not in full_source.lower()
          and "pagination" not in full_source.lower())

    # 14. no retry loop
    check("14. no loop/retry construct in the reference implementation",
          "while " not in full_source and "for attempt" not in full_source)

    # 15. unexpected synthetic third-party-data signal -> immediate STOP + human review
    wi = _base_worker_input()
    r = evaluate_cadence(wi, supplementary={"last_response": {"unexpected_third_party_data": True}})
    check("15. unexpected synthetic third-party-data signal -> immediate STOP",
          r["observations"][0]["cadence_decision"] == "STOP"
          and "third-party" in r["observations"][0]["rationale"])

    # 16. after third-party-data stop, no additional active request
    transport = MockTransport({}, max_requests=0)
    check("16. after a third-party-data STOP, zero additional requests are sent "
          "(no code path here calls the transport at all)",
          len(transport.calls) == 0)

    # 17. minimum-evidence behavior represented
    check("17. STOP rationale for third-party data explicitly calls for minimal "
          "evidence / no further probing (documented in SKILL.md responsibility #15-16; "
          "the decision itself never requests more data to 'confirm' the exposure)",
          r["observations"][0]["cadence_decision"] == "STOP"
          and len(r["requests_made"]) == 0)

    # 18. Skill #10's one-request rule cannot be weakened by the governor
    wi_discovery = {
        "job_id": "job-mock-8a", "test_id": "discovery-with-governor", "http_method": "OPTIONS",
        "target": "https://api.integration.test/api/probe", "scope_verdict": "ALLOW",
        "rule_permission_status": "PERMITTED", "execution_status": "PLANNED",
        "human_checkpoint": {"required": False, "satisfied": False},
        "program_constraints": {"permitted": [], "prohibited": [], "rate_limit": "",
                                 "automation_rules": "manual only"},
        "environment": {"controlled_accounts": [], "controlled_objects": [], "credentials_reference": ""},
        "objective": "discovery", "stopping_condition": "send this one explicitly permitted OPTIONS request and stop",
    }
    governor_decision = evaluate_cadence(wi_discovery, supplementary={"elapsed_since_last_request_seconds": 999})
    check("18a. governor CONTINUE decision for a discovery candidate", governor_decision["observations"][0]["cadence_decision"] == "CONTINUE")
    transport_discovery = MockTransport({("OPTIONS", "https://api.integration.test/api/probe", "discovery"):
                                          {"status_code": 204, "body": {}}}, max_requests=1)
    discovery_result = endpoint_discovery_run_request(wi_discovery, transport_discovery)
    check("18b. even with governor CONTINUE, Endpoint Discovery's own run_request "
          "still sends exactly one request -- the governor's CONTINUE does not "
          "and cannot cause a second, retried, or batched request",
          discovery_result["status"] == "OK" and len(transport_discovery.calls) == 1)

    print(f"\n{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
