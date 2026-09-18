"""
Dedicated Tier-3 NONCE_ECHO local route -- `/h1-tier3-nonce-echo` -- for the
operator-controlled local origin (127.0.0.1:8765) behind a pinned external
tunnel, implementing exactly the response contract
`tests/test_corroboration_executor.py:execute_tier3_corroboration` already
expects and independently re-verifies (`response.get("body").get(
"nonce_echo")`, then `attempt_nonce_corroboration`/
`accept_tier3_corroboration_evidence` for acceptance -- neither of which
this module touches or weakens).

No running server, no socket, no HTTP framework anywhere in this repository
-- confirmed by repository-wide search before writing this file (no Flask/
BaseHTTPRequestHandler/socketserver/wsgiref usage exists). Every other
"worker" in this project is a plain Python reference implementation living
in a test_*.py module and exercised by direct function calls, never a real
listening process (test_api_authorization_testing_worker.py's MockTransport,
test_corroboration_executor.py's own executor, etc.) -- this route follows
the exact same convention rather than inventing a new one. `H1Tier3NonceEchoService`
below is the "local service"; `as_transport()` adapts it to the same
`transport(method, url, principal) -> {"status_code", "body"}` callable
shape `execute_tier3_corroboration` already accepts, so it composes with the
real executor in-process with zero sockets, zero DNS, zero real network --
never `LiveHTTPSTransport`, never `execute_network_action`.

Design note -- why this is NOT a general-purpose echo facility: a route that
echoed back whatever nonce value a caller supplied (e.g. a `?nonce=...`
query parameter) would prove nothing about origin control -- anyone who
learned the nonce value (which the researcher's own local tooling holds, not
a secret reachable by hitting the tunnel) could satisfy it without ever
controlling the origin. Genuine proof-of-control requires the SERVER to
already know the value independently of the incoming request. This route
therefore never reads a nonce from the request at all: the researcher's own
local controller (whatever locally invoked `open_tier3_challenge`) must
separately call `load_pending_nonce(...)` -- a local, non-HTTP method on
this same service object -- BEFORE the one gated GET round trip is
dispatched. The route only ever serves back that pre-loaded value, exactly
once (single-use, cleared on read), and refuses to serve anything when no
challenge is currently pending. This is the minimum needed for the Tier-3
challenge and nothing more -- no other path, method, or data is exposed.

Zero network access anywhere in this module. Zero sockets. Zero DNS. The
in-process transport adapter never sends the nonce anywhere over the
network; it is purely a local Python method call standing in for what would,
in a live-authorized dispatch, cross the pinned external tunnel.

Run with: python3 tests/test_h1_tier3_nonce_echo_route.py
"""

from __future__ import annotations

import os
import sys
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(__file__))

from test_corroboration_executor import (  # noqa: E402
    open_tier3_challenge, execute_tier3_corroboration, accept_tier3_corroboration_evidence,
)
from test_human_control_foundation import (  # noqa: E402
    HUMAN_DECISION_CHANNEL, create_decision_request, transition_decision,
)
from test_worker_eligibility import validate_worker_result  # noqa: E402

# The one, and only, dedicated route this service ever serves. Bound to the
# declared local origin 127.0.0.1:8765 conceptually (this module never opens
# a real socket on that or any port -- see module docstring); the pinned
# external tunnel endpoint this route corresponds to over the tunnel is
# https://playtime-punctual-spearfish.ngrok-free.dev/h1-tier3-nonce-echo,
# reachable only via an already-authorized, separately-gated live dispatch
# this module never performs itself.
NONCE_ECHO_ROUTE_PATH = "/h1-tier3-nonce-echo"
NONCE_ECHO_ROUTE_METHOD = "GET"


class H1Tier3NonceEchoService:
    """The dedicated local service/handler. Holds at most one pending nonce
    at a time, loaded only through `load_pending_nonce` (a local method call
    -- never reachable via `handle_request`, i.e. never settable by an
    incoming request). `handle_request` is the entire HTTP-shaped surface:
    exactly one path, exactly one method, and a response body that carries
    nothing beyond `nonce_echo`."""

    def __init__(self):
        self._pending_nonce = None

    def load_pending_nonce(self, nonce: str) -> None:
        """Local-only seam -- called by the researcher's own controller code
        (whatever locally ran `open_tier3_challenge`) before the one gated
        GET round trip is dispatched. Never called from `handle_request`;
        there is no code path here that derives this value from an incoming
        request."""
        if not isinstance(nonce, str) or not nonce:
            raise ValueError("load_pending_nonce requires a non-empty nonce string")
        self._pending_nonce = nonce

    def handle_request(self, method: str, path: str, query: dict | None = None) -> dict:
        """Returns `{"status_code": int, "body": dict}` -- the exact shape
        `execute_tier3_corroboration` already consumes
        (`response.get("body").get("nonce_echo")`,
        `response.get("status_code")`). Any caller-supplied `query` is
        accepted only to prove it is never honored (see module docstring);
        it never influences the response body."""
        if method != NONCE_ECHO_ROUTE_METHOD or path != NONCE_ECHO_ROUTE_PATH:
            return {"status_code": 404, "body": {}}

        if self._pending_nonce is None:
            return {"status_code": 404, "body": {"reason": "no_pending_challenge"}}

        nonce = self._pending_nonce
        self._pending_nonce = None  # single-use: cleared on read
        return {"status_code": 200, "body": {"nonce_echo": nonce}}

    def as_transport(self):
        """Adapts this service to the same `transport(method, url,
        principal) -> response` callable shape
        `execute_tier3_corroboration` already accepts (see
        test_api_authorization_testing_worker.py's MockTransport for the
        same convention). Parses only the path out of `url` -- host/scheme
        are never dialed, no socket is ever opened, this is a plain
        in-process function call standing in for a pinned external tunnel
        round trip this module never performs."""

        def _transport(method: str, url: str, principal: dict) -> dict:
            path = urlsplit(url).path
            return self.handle_request(method, path)

        return _transport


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

    LOCAL_ORIGIN = "127.0.0.1:8765"
    PINNED_ENDPOINT = "https://playtime-punctual-spearfish.ngrok-free.dev" + NONCE_ECHO_ROUTE_PATH

    # === Route pinning ========================================================
    svc = H1Tier3NonceEchoService()
    r_wrong_path = svc.handle_request("GET", "/redirect")
    r_wrong_path2 = svc.handle_request("GET", "/destination")
    r_wrong_method = svc.handle_request("POST", NONCE_ECHO_ROUTE_PATH)
    check("1. GET /redirect is refused -- this route never doubles as TEST A's target",
          r_wrong_path["status_code"] == 404 and r_wrong_path["body"] == {})
    check("2. GET /destination is refused -- this route never doubles as the out-of-scope path",
          r_wrong_path2["status_code"] == 404 and r_wrong_path2["body"] == {})
    check("3. POST to the correct path is refused -- exact method pinning, not just path pinning",
          r_wrong_method["status_code"] == 404 and r_wrong_method["body"] == {})

    # === No pending challenge -> refused, never fabricated ===================
    r_empty = svc.handle_request("GET", NONCE_ECHO_ROUTE_PATH)
    check("4. GET with no pending challenge loaded returns a distinct refusal, "
          "never a fabricated/placeholder nonce_echo value",
          r_empty["status_code"] == 404 and "nonce_echo" not in r_empty["body"])

    # === Never a general-purpose echo: caller-supplied query is ignored ======
    svc.load_pending_nonce("genuine-preloaded-nonce")
    r_ignored_query = svc.handle_request(
        "GET", NONCE_ECHO_ROUTE_PATH, query={"nonce": "attacker-supplied-guess"})
    check("5. a caller-supplied query-string nonce is never echoed back -- only the "
          "locally pre-loaded value is ever served, proving this is not a general-"
          "purpose echo facility",
          r_ignored_query["body"].get("nonce_echo") == "genuine-preloaded-nonce")

    # === Response shape is minimal -- no unrelated data =======================
    check("6. the response body carries exactly one key (nonce_echo) -- no headers, "
          "no internal state, no unrelated data ever exposed",
          set(r_ignored_query["body"].keys()) == {"nonce_echo"})

    # === Single-use: served nonce is cleared on read ==========================
    r_second_read = svc.handle_request("GET", NONCE_ECHO_ROUTE_PATH)
    check("7. a second GET immediately after a successful read finds nothing pending "
          "-- the served nonce was consumed, not left servable indefinitely",
          r_second_read["status_code"] == 404 and "nonce_echo" not in r_second_read["body"])

    # === load_pending_nonce is never reachable from handle_request ===========
    import inspect
    handle_source = inspect.getsource(H1Tier3NonceEchoService.handle_request)
    check("8. handle_request's own source never calls load_pending_nonce -- the pending "
          "value can only ever be set by the local controller seam, never derived from "
          "an incoming request",
          "load_pending_nonce" not in handle_source)

    # === Full local round trip through the real CorroborationExecutor,
    # in-process, zero sockets =================================================
    JOB_ID, TEST_ID = "route-selftest-job", "route-selftest-test"
    CANDIDATE_ID = "route-selftest-candidate"
    ENDPOINT_HOST, ORIGIN_HOST, SESSION_ID = (
        "playtime-punctual-spearfish.ngrok-free.dev", "127.0.0.1", "route-selftest-session")

    def _approved(decision_type, applies_to):
        req = create_decision_request(decision_type, applies_to)
        return transition_decision(req, channel=HUMAN_DECISION_CHANNEL, new_status="APPROVED",
                                    decided_by="route-selftest", decided_at="2026-01-01T00:00:00Z")

    svc2 = H1Tier3NonceEchoService()
    challenge = open_tier3_challenge(
        job_id=JOB_ID, test_id=TEST_ID, endpoint_host=ENDPOINT_HOST,
        origin_host=ORIGIN_HOST, session_id=SESSION_ID)
    svc2.load_pending_nonce(challenge["nonce"])  # local seam only -- never via handle_request

    exec_wi = {
        "job_id": JOB_ID, "test_id": TEST_ID, "target": PINNED_ENDPOINT,
        "scope_verdict": "ALLOW", "rule_permission_status": "PERMITTED",
        "execution_status": "PLANNED", "human_checkpoint": {"required": False, "satisfied": False},
    }
    exec_result = execute_tier3_corroboration(
        exec_wi, automation_permission=_approved("AUTOMATION_PERMISSION", CANDIDATE_ID),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT", CANDIDATE_ID),
        approved_endpoint=PINNED_ENDPOINT, transport=svc2.as_transport(),
        endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST, session_id=SESSION_ID,
        expected_fingerprint=challenge["expected_fingerprint"], consumed_fingerprints=set(),
    )
    check("9. end-to-end (self-test only, isolated job/test/candidate IDs, never the "
          "real job's decisions): the real execute_tier3_corroboration accepts this "
          "route's response and independently verifies it",
          exec_result["status"] == "OK"
          and exec_result["observations"][0]["corroboration_evidence"]["verified"] is True)
    check("9b. WorkerResult is canonically shaped", validate_worker_result(exec_result))

    evidence = exec_result["observations"][0]["corroboration_evidence"]
    accepted = accept_tier3_corroboration_evidence(
        evidence, expected_fingerprint=challenge["expected_fingerprint"], job_id=JOB_ID,
        test_id=TEST_ID, endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST, session_id=SESSION_ID,
    )
    check("10. OPR's own independent evidence acceptance (stage c) also accepts this "
          "route's genuine response -- not merely the executor's own verified flag",
          accepted is True)

    # === Adversarial: forged/guessed nonce never loaded, only ever ignored ===
    challenge_adv = open_tier3_challenge(
        job_id=JOB_ID, test_id="adv-test", endpoint_host=ENDPOINT_HOST,
        origin_host=ORIGIN_HOST, session_id=SESSION_ID)
    svc3 = H1Tier3NonceEchoService()
    svc3.load_pending_nonce("a-different-genuine-nonce-not-the-challenge-one")
    exec_result_adv = execute_tier3_corroboration(
        {**exec_wi, "test_id": "adv-test"},
        automation_permission=_approved("AUTOMATION_PERMISSION", CANDIDATE_ID),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT", CANDIDATE_ID),
        approved_endpoint=PINNED_ENDPOINT, transport=svc3.as_transport(),
        endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST, session_id=SESSION_ID,
        expected_fingerprint=challenge_adv["expected_fingerprint"], consumed_fingerprints=set(),
    )
    check("11. a route instance loaded with the WRONG nonce (never the actual issued "
          "challenge) still fails verification -- this route cannot itself fabricate "
          "a passing corroboration",
          exec_result_adv["observations"][0]["corroboration_evidence"]["verified"] is False)

    # === Zero network structurally ============================================
    full_source = "".join(inspect.getsource(fn) for fn in (
        H1Tier3NonceEchoService.handle_request, H1Tier3NonceEchoService.load_pending_nonce,
        H1Tier3NonceEchoService.as_transport,
    ))
    check("12. zero real network structurally -- no socket/urllib.request/http.client/"
          "requests reference anywhere in this service's own methods "
          "(urlsplit is a pure string parser, never a network call)",
          not any(term in full_source for term in
                  ("socket.", "urllib.request", "http.client", "requests.", ".connect(")))

    print(f"\n{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
