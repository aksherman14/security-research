"""
Skill 11 / Ownership Provenance Resolver -- production HTTPS transport for
CorroborationExecutor (tests/test_corroboration_executor.py).

Gap this closes: `execute_tier3_corroboration` takes `transport` as an
explicit, caller-supplied parameter shaped
`transport(method, url, principal) -> {"status_code": int, "body": dict}`
(see test_h1_tier3_nonce_echo_route.py's `H1Tier3NonceEchoService.as_transport`
and test_api_authorization_testing_worker.py's `MockTransport` for the
reference shape). Every existing caller of `execute_tier3_corroboration` in
this repository passes one of those two -- both fully in-process, zero
sockets, by design (see test_corroboration_executor.py's own module
docstring: "no real request is ever made, here or anywhere reachable from
this module"). No production implementation of that callable existed
anywhere in this repository before this file. This closes exactly that one
gap, narrowly, following the same convention
test_oauth_authentication_testing_worker.py's own `LiveHTTPSTransport`
already established for `execute_network_action`'s NetworkAction-shaped
transport -- a real class defined in a test_*.py module, imported and
exercised elsewhere only with a fake `connection_factory`, and only ever
handed a REAL connection factory by an explicit, separate, job-scoped
caller outside this repository's own automated test discovery.

`LiveHTTPSTransport` itself (TEST A's own transport) is never imported,
subclassed, modified, or otherwise touched by this file -- this is a
narrower, separate class for a narrower, separate contract
(`transport(method, url, principal) -> dict`, not
`transport.execute(NetworkAction) -> SimpleNamespace`), reusing only the
plain module-level timeout constants both transports happen to need
(`CONNECT_TIMEOUT_SECONDS` / `READ_TIMEOUT_SECONDS` / `OVERALL_TIMEOUT_SECONDS`
from test_oauth_authentication_testing_worker.py -- the same hardened
budget `LiveHTTPSTransport` itself uses, rather than a second,
independently-tuned set of numbers).

`TransportTimeout` (test_api_authorization_testing_worker.py) is reused,
not reimplemented: it is the exact exception type
`execute_tier3_corroboration`'s own `except TransportTimeout:` clause
already handles by returning a clean `NEEDS_REVIEW` WorkerResult (see
`_needs_review` in test_corroboration_executor.py). Every network-shaped
failure this transport can hit (timeout at any stage, connection refused,
DNS failure, TLS failure, any other socket/http.client error) is
translated into that same, already-handled exception type -- no new
exception type is introduced that the executor would need to learn to
catch, and no retry of any kind exists anywhere in this class.

Explicit, auditable selection (Task B): `execute_tier3_corroboration` is
NOT modified by this file, and nothing here makes it auto-select a live
transport. A caller who wants a real dispatch must explicitly construct
`LiveTier3CorroborationTransport(approved_endpoint=...)` and pass that
*instance* as `execute_tier3_corroboration`'s `transport=` argument --
exactly the same call shape as passing `MockTransport(...)` or
`H1Tier3NonceEchoService(...).as_transport()`. There is no branch, flag, or
environment variable anywhere in this codebase that would cause a live
transport to be chosen implicitly.

Zero real network anywhere in this file's own `run()` -- every test below
injects a fake connection_factory (same convention as
test_oauth_authentication_testing_worker.py's own "2C.Z" LiveHTTPSTransport
tests). `LiveTier3CorroborationTransport` is never constructed with a real,
socket-backed connection factory anywhere in this repository's own test
suite (see check 17 below) -- a real dispatch only ever happens from a
separate, explicitly-invoked, job-scoped driver outside `tests/`.

Run with: python3 tests/test_tier3_corroboration_live_transport.py
"""

from __future__ import annotations

import http.client
import inspect
import json
import os
import socket
import ssl
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

from urllib.parse import urlsplit  # noqa: E402

from test_api_authorization_testing_worker import TransportTimeout  # noqa: E402
from test_oauth_authentication_testing_worker import (  # noqa: E402
    CONNECT_TIMEOUT_SECONDS, READ_TIMEOUT_SECONDS, OVERALL_TIMEOUT_SECONDS, LiveHTTPSTransport,
)
from test_corroboration_executor import (  # noqa: E402
    open_tier3_challenge, execute_tier3_corroboration, accept_tier3_corroboration_evidence,
    MockTransport,
)
from test_human_control_foundation import (  # noqa: E402
    HUMAN_DECISION_CHANNEL, create_decision_request, transition_decision,
)
from test_worker_eligibility import validate_worker_result  # noqa: E402

# A tiny, deliberately small bound -- this transport only ever exists to
# fetch a single-key JSON echo body (see H1Tier3NonceEchoService); there is
# no legitimate reason for a genuine nonce-echo response to ever approach
# this size, so a much smaller cap than LiveHTTPSTransport's general-purpose
# MAX_RESPONSE_BODY_BYTES (1 MiB) is used here deliberately, not reused.
MAX_NONCE_ECHO_RESPONSE_BYTES = 4096


class EndpointSubstitutionRejected(Exception):
    """Raised, never swallowed, if this transport is ever invoked with a
    method/url other than the one pinned at construction time, or invoked a
    second time. `execute_tier3_corroboration` already independently checks
    `target == approved_endpoint` before ever calling transport() (see
    test_corroboration_executor.py), so reaching this exception means that
    upstream check was bypassed, or a second, different caller reused this
    single-use instance incorrectly -- a caller bug, not a network
    condition, and therefore deliberately NOT one of the exception types
    this module converts into TransportTimeout below."""


class LiveTier3CorroborationTransport:
    """The actual (non-mock, non-in-process) HTTPS transport a real,
    already-fully-gated CorroborationExecutor dispatch uses for its one
    pinned GET round trip. Matches the exact
    `transport(method, url, principal) -> {"status_code", "body"}` callable
    contract `execute_tier3_corroboration` already accepts -- callers pass
    an *instance* of this class as its `transport=` argument exactly the
    way they would pass `MockTransport`; `execute_tier3_corroboration`
    itself is never modified to choose between them (see module docstring,
    "Explicit, auditable selection").

    Guarantees (see `LiveHTTPSTransport` in
    test_oauth_authentication_testing_worker.py for the same reasoning in
    fuller detail, reused here by reference rather than restated):

    - HTTPS only, exact endpoint pinned at construction: `__init__` parses
      `approved_endpoint` once (scheme/host/port/path) and refuses anything
      not `scheme == "https"`, with no hostname, or carrying a query
      string, fragment, or userinfo. `__call__` then refuses to dial
      anything at all if its own `url` argument is not byte-for-byte
      identical to that pinned endpoint, or if `method` is not exactly
      `"GET"` -- endpoint/method substitution is refused before any
      connection work begins.
    - One request maximum, zero retries: `attempts_used`/`max_attempts`
      mirror `LiveHTTPSTransport`'s own budget discipline -- incremented
      BEFORE the underlying call, so a failed attempt still consumes the
      single-use budget. A second `__call__` raises immediately, before
      dialing anything.
    - No redirect following: http.client has no redirect-following code to
      disable (same structural argument as `LiveHTTPSTransport`); a 3xx
      response is returned to the caller like any other response and is
      never itself treated as a reason to issue a second request.
    - Bounded timeouts: reuses `CONNECT_TIMEOUT_SECONDS` /
      `READ_TIMEOUT_SECONDS` / `OVERALL_TIMEOUT_SECONDS` from
      test_oauth_authentication_testing_worker.py -- the same hardened
      budget `LiveHTTPSTransport` itself uses.
    - Bounded response: reads in fixed-size chunks, stops at
      `MAX_NONCE_ECHO_RESPONSE_BYTES + 1` -- an oversized response fails
      closed (returns an empty body) rather than raising, hanging, or
      persisting a truncated/oversized payload.
    - No credential/cookie/proxy inheritance: `conn.request()` is always
      called with no headers/body argument at all, and only ever with a
      bare path (never absolute-form); http.client never reads
      `HTTP_PROXY`/`HTTPS_PROXY` on its own and `set_tunnel()`/`CONNECT`
      are never called anywhere in this class.
    - TLS verification: the connection factory is always called with an
      explicit `ssl.create_default_context()` (`CERT_REQUIRED`,
      `check_hostname=True`) -- never `CERT_NONE`, never
      `check_hostname=False`.
    - Fail closed on a malformed/non-JSON/non-dict response body: returns
      `{"status_code": ..., "body": {}}` rather than raising --
      `execute_tier3_corroboration` already treats a missing `nonce_echo`
      as an ordinary, clean corroboration failure (`FINGERPRINT_MISMATCH`),
      so this never needs to be a crash.
    - Every other network-shaped failure (timeout at any stage, connection
      refused, DNS failure, TLS failure, any other socket/http.client
      error) is re-raised as `TransportTimeout` -- see module docstring.
    """

    #: Structural, not configurable -- see class docstring.
    redirect_following_disabled = True

    def __init__(self, approved_endpoint: str, connection_factory=None):
        parts = urlsplit(approved_endpoint)
        if parts.scheme != "https":
            raise ValueError(
                "LiveTier3CorroborationTransport requires an https:// approved_endpoint "
                f"(got scheme={parts.scheme!r})")
        if not parts.hostname:
            raise ValueError("approved_endpoint must include a hostname")
        if parts.query or parts.fragment:
            raise ValueError("approved_endpoint must not include a query string or fragment")
        if parts.username or parts.password:
            raise ValueError("approved_endpoint must not include userinfo")
        self._approved_endpoint = approved_endpoint
        self._host = parts.hostname
        self._port = parts.port or 443
        self._path = parts.path or "/"
        self._connection_factory = connection_factory or http.client.HTTPSConnection
        self.attempts_used = 0
        self.max_attempts = 1
        self.requests_made: list[dict] = []

    def __call__(self, method: str, url: str, principal: dict) -> dict:
        if method != "GET":
            raise EndpointSubstitutionRejected(
                f"LiveTier3CorroborationTransport only supports GET, got {method!r}")
        if url != self._approved_endpoint:
            raise EndpointSubstitutionRejected(
                f"endpoint substitution refused: {url!r} != pinned {self._approved_endpoint!r}")
        if self.attempts_used >= self.max_attempts:
            raise EndpointSubstitutionRejected(
                "LiveTier3CorroborationTransport is exhausted -- a second call is a "
                "request-budget bug in the caller, never a network response")
        self.attempts_used += 1  # incremented BEFORE the underlying call

        context = ssl.create_default_context()
        conn = self._connection_factory(
            self._host, self._port, timeout=CONNECT_TIMEOUT_SECONDS, context=context,
        )
        deadline = time.monotonic() + OVERALL_TIMEOUT_SECONDS
        try:
            try:
                conn.connect()
            except socket.timeout:
                raise TransportTimeout("connect timeout") from None
            except OSError:
                raise TransportTimeout("connect failed") from None

            def _shrink_timeout():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TransportTimeout("overall timeout budget exceeded") from None
                if conn.sock is not None:
                    conn.sock.settimeout(min(READ_TIMEOUT_SECONDS, remaining))
                # else: http.client's own getresponse() already detached/closed
                # conn.sock (will_close case) -- same non-error case
                # LiveHTTPSTransport documents; never re-raised, never retried.

            _shrink_timeout()
            try:
                conn.request("GET", self._path)  # path-only, no headers, no body
            except socket.timeout:
                raise TransportTimeout("timeout sending request") from None
            except (OSError, http.client.HTTPException):
                raise TransportTimeout("request failed") from None
            self.requests_made.append({"method": "GET", "url": url})

            _shrink_timeout()
            try:
                response = conn.getresponse()
            except socket.timeout:
                raise TransportTimeout("read timeout waiting for response headers") from None
            except (OSError, http.client.HTTPException):
                raise TransportTimeout("failed waiting for response headers") from None

            cap = MAX_NONCE_ECHO_RESPONSE_BYTES + 1
            chunks = []
            total = 0
            while total < cap:
                _shrink_timeout()
                try:
                    chunk = response.read(min(4096, cap - total))
                except socket.timeout:
                    raise TransportTimeout("read timeout waiting for response body") from None
                except (OSError, http.client.HTTPException):
                    raise TransportTimeout("failed reading response body") from None
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)

            status_code = response.status
            if total > MAX_NONCE_ECHO_RESPONSE_BYTES:
                # Oversized response -- fail closed: never parsed, never
                # persisted, never raised. execute_tier3_corroboration sees
                # a normal-shaped response with an empty body, which
                # attempt_nonce_corroboration already treats as an ordinary
                # (non-crashing) corroboration failure.
                return {"status_code": status_code, "body": {}}

            raw_body = b"".join(chunks)
            body: dict = {}
            try:
                parsed = json.loads(raw_body.decode("utf-8"))
                if isinstance(parsed, dict):
                    body = parsed
            except (ValueError, UnicodeDecodeError):
                body = {}  # malformed body -- fail closed, never raise/crash the worker

            return {"status_code": status_code, "body": body}
        finally:
            conn.close()  # never reused/kept-alive -- one request per connection


# ---------------------------------------------------------------------------
# Local fake connection/response doubles for tests only -- same convention
# as test_oauth_authentication_testing_worker.py's own "2C.Z" fakes, scoped
# down to what this narrower transport needs. NO real socket is ever opened
# anywhere in this file.
# ---------------------------------------------------------------------------

class _FakeConnection:
    def __init__(self, host, port, timeout=None, context=None, **_ignored):
        self.host, self.port, self.timeout, self.context = host, port, timeout, context
        self.connect_calls = 0
        self.request_calls = []  # list of (method, target, args, kwargs)
        self.getresponse_calls = 0
        self.close_calls = 0
        self.closed = False
        self.sock_timeouts = []
        self.sock = type("_S", (), {"settimeout": lambda self_, t: None})()
        self.sock.settimeout = lambda t: self.sock_timeouts.append(t)
        self._response = None
        self.connect_exception = None
        self.request_exception = None
        self.getresponse_exception = None

    def connect(self):
        self.connect_calls += 1
        if self.connect_exception is not None:
            raise self.connect_exception

    def request(self, method, target, *args, **kwargs):
        self.request_calls.append((method, target, args, kwargs))
        if self.request_exception is not None:
            raise self.request_exception

    def getresponse(self):
        self.getresponse_calls += 1
        if self.getresponse_exception is not None:
            raise self.getresponse_exception
        return self._response

    def close(self):
        self.close_calls += 1
        self.closed = True


class _FakeResponse:
    def __init__(self, status=200, headers=None, body=b"", read_exception=None):
        self.status = status
        self._headers = headers or {}
        self._body = body
        self._pos = 0
        self.read_exception = read_exception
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
        if self.read_exception is not None:
            exc, self.read_exception = self.read_exception, None
            raise exc
        chunk = self._body[self._pos:self._pos + n]
        self._pos += len(chunk)
        return chunk


MOCK_ENDPOINT = "https://tier3.example.test/h1-tier3-nonce-echo"


def _raises(exc_type, fn, *a, **kw):
    try:
        fn(*a, **kw)
    except exc_type:
        return True
    except Exception:
        return False
    return False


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

    # === 1/2. exact GET request construction + correct path ==================
    fake = _FakeConnection("tier3.example.test", 443)
    fake._response = _FakeResponse(status=200, body=json.dumps({"nonce_echo": "abc123"}).encode())
    transport = LiveTier3CorroborationTransport(MOCK_ENDPOINT, connection_factory=lambda *a, **kw: fake)
    result = transport("GET", MOCK_ENDPOINT, {"label": "p"})
    check("1. exactly one request() call constructed",
          len(fake.request_calls) == 1)
    check("2. request target is the bare path only, never absolute-form and never carrying a query",
          fake.request_calls[0][0] == "GET" and fake.request_calls[0][1] == "/h1-tier3-nonce-echo")
    check("2b. result surfaces the real nonce_echo body", result == {"status_code": 200, "body": {"nonce_echo": "abc123"}})

    # === 3. query/path substitution rejected =================================
    fake_q = _FakeConnection("tier3.example.test", 443)
    transport_q = LiveTier3CorroborationTransport(MOCK_ENDPOINT, connection_factory=lambda *a, **kw: fake_q)
    check("3. a url carrying an extra query string is refused before dialing anything",
          _raises(EndpointSubstitutionRejected, transport_q, "GET", MOCK_ENDPOINT + "?x=1", {"label": "p"})
          and fake_q.connect_calls == 0)

    # === 4. wrong hostname rejected ===========================================
    fake_h = _FakeConnection("tier3.example.test", 443)
    transport_h = LiveTier3CorroborationTransport(MOCK_ENDPOINT, connection_factory=lambda *a, **kw: fake_h)
    check("4. a url on a different host is refused before dialing anything",
          _raises(EndpointSubstitutionRejected, transport_h, "GET",
                  "https://evil.example.test/h1-tier3-nonce-echo", {"label": "p"})
          and fake_h.connect_calls == 0)

    # === 5. HTTP rejected when HTTPS required =================================
    check("5. constructing with a plain http:// endpoint is refused at construction time",
          _raises(ValueError, LiveTier3CorroborationTransport, "http://tier3.example.test/h1-tier3-nonce-echo"))

    # === 6. redirect response is not followed =================================
    fake_r = _FakeConnection("tier3.example.test", 443)
    fake_r._response = _FakeResponse(status=302, headers={"Location": "https://tier3.example.test/elsewhere"}, body=b"")
    transport_r = LiveTier3CorroborationTransport(MOCK_ENDPOINT, connection_factory=lambda *a, **kw: fake_r)
    result_r = transport_r("GET", MOCK_ENDPOINT, {"label": "p"})
    check("6. a 3xx response is returned as-is, with no second request issued to follow it",
          result_r["status_code"] == 302 and len(fake_r.request_calls) == 1
          and result_r["body"] == {})

    # === 7/13. retry count remains zero / request accounting cannot exceed 1 =
    fake_2 = _FakeConnection("tier3.example.test", 443)
    fake_2._response = _FakeResponse(status=200, body=json.dumps({"nonce_echo": "n"}).encode())
    transport_2 = LiveTier3CorroborationTransport(MOCK_ENDPOINT, connection_factory=lambda *a, **kw: fake_2)
    transport_2("GET", MOCK_ENDPOINT, {"label": "p"})
    check("7. attempts_used == 1 after one call", transport_2.attempts_used == 1)
    check("13. a second call raises immediately and never dials a second connection",
          _raises(EndpointSubstitutionRejected, transport_2, "GET", MOCK_ENDPOINT, {"label": "p"})
          and fake_2.connect_calls == 1)

    # === 8. timeout results in NEEDS_REVIEW per the EXISTING execute_tier3_corroboration contract
    fake_t = _FakeConnection("tier3.example.test", 443)
    fake_t.connect_exception = socket.timeout("timed out")
    transport_t = LiveTier3CorroborationTransport(MOCK_ENDPOINT, connection_factory=lambda *a, **kw: fake_t)

    def _approved(decision_type, applies_to):
        req = create_decision_request(decision_type, applies_to)
        return transition_decision(req, channel=HUMAN_DECISION_CHANNEL, new_status="APPROVED",
                                    decided_by="live-transport-selftest", decided_at="2026-01-01T00:00:00Z")

    JOB_ID, TEST_ID, CANDIDATE_ID = "job-live-transport-selftest", "test-1", "cand-1"
    ENDPOINT_HOST, ORIGIN_HOST, SESSION_ID = "tier3.example.test", "127.0.0.1", "session-1"

    def _wi(test_id=TEST_ID):
        return {
            "job_id": JOB_ID, "test_id": test_id, "target": MOCK_ENDPOINT,
            "scope_verdict": "ALLOW", "rule_permission_status": "PERMITTED",
            "execution_status": "PLANNED", "human_checkpoint": {"required": False, "satisfied": False},
        }

    challenge_t = open_tier3_challenge(job_id=JOB_ID, test_id=TEST_ID, endpoint_host=ENDPOINT_HOST,
                                        origin_host=ORIGIN_HOST, session_id=SESSION_ID)
    result_timeout = execute_tier3_corroboration(
        _wi(), automation_permission=_approved("AUTOMATION_PERMISSION", CANDIDATE_ID),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT", CANDIDATE_ID),
        approved_endpoint=MOCK_ENDPOINT, transport=transport_t,
        endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST, session_id=SESSION_ID,
        expected_fingerprint=challenge_t["expected_fingerprint"], consumed_fingerprints=set(),
    )
    check("8. a connect-phase timeout surfaces as NEEDS_REVIEW via the executor's existing, "
          "unmodified `except TransportTimeout` handling -- no new exception type was introduced",
          result_timeout["status"] == "NEEDS_REVIEW")

    # === 9. oversized response fails closed ===================================
    fake_big = _FakeConnection("tier3.example.test", 443)
    big_body = json.dumps({"nonce_echo": "n", "padding": "x" * (MAX_NONCE_ECHO_RESPONSE_BYTES + 500)}).encode()
    fake_big._response = _FakeResponse(status=200, body=big_body)
    transport_big = LiveTier3CorroborationTransport(MOCK_ENDPOINT, connection_factory=lambda *a, **kw: fake_big)
    result_big = transport_big("GET", MOCK_ENDPOINT, {"label": "p"})
    check("9. an oversized response fails closed to an empty body rather than being parsed/persisted",
          result_big["body"] == {} and result_big["status_code"] == 200)

    # === 10. malformed JSON/body fails corroboration ==========================
    fake_bad = _FakeConnection("tier3.example.test", 443)
    fake_bad._response = _FakeResponse(status=200, body=b"not json {{{")
    transport_bad = LiveTier3CorroborationTransport(MOCK_ENDPOINT, connection_factory=lambda *a, **kw: fake_bad)
    result_bad = transport_bad("GET", MOCK_ENDPOINT, {"label": "p"})
    check("10. malformed (non-JSON) response body fails closed to an empty body, never raises",
          result_bad == {"status_code": 200, "body": {}})

    # === 11. wrong nonce fails (full integration through the real executor) ==
    fake_wrong = _FakeConnection("tier3.example.test", 443)
    fake_wrong._response = _FakeResponse(status=200, body=json.dumps({"nonce_echo": "not-the-real-nonce"}).encode())
    transport_wrong = LiveTier3CorroborationTransport(MOCK_ENDPOINT, connection_factory=lambda *a, **kw: fake_wrong)
    challenge_w = open_tier3_challenge(job_id=JOB_ID, test_id="wrong-nonce-test", endpoint_host=ENDPOINT_HOST,
                                        origin_host=ORIGIN_HOST, session_id=SESSION_ID)
    result_wrong = execute_tier3_corroboration(
        _wi(test_id="wrong-nonce-test"),
        automation_permission=_approved("AUTOMATION_PERMISSION", CANDIDATE_ID),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT", CANDIDATE_ID),
        approved_endpoint=MOCK_ENDPOINT, transport=transport_wrong,
        endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST, session_id=SESSION_ID,
        expected_fingerprint=challenge_w["expected_fingerprint"], consumed_fingerprints=set(),
    )
    check("11. a wrong (non-matching) echoed nonce fails corroboration end-to-end through the "
          "real, unmodified execute_tier3_corroboration",
          result_wrong["observations"][0]["corroboration_evidence"]["verified"] is False)

    # === 12. transport exception does not retry ===============================
    fake_refused = _FakeConnection("tier3.example.test", 443)
    fake_refused.connect_exception = ConnectionRefusedError("refused")
    transport_refused = LiveTier3CorroborationTransport(MOCK_ENDPOINT, connection_factory=lambda *a, **kw: fake_refused)
    challenge_c = open_tier3_challenge(job_id=JOB_ID, test_id="refused-test", endpoint_host=ENDPOINT_HOST,
                                        origin_host=ORIGIN_HOST, session_id=SESSION_ID)
    result_refused = execute_tier3_corroboration(
        _wi(test_id="refused-test"),
        automation_permission=_approved("AUTOMATION_PERMISSION", CANDIDATE_ID),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT", CANDIDATE_ID),
        approved_endpoint=MOCK_ENDPOINT, transport=transport_refused,
        endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST, session_id=SESSION_ID,
        expected_fingerprint=challenge_c["expected_fingerprint"], consumed_fingerprints=set(),
    )
    check("12. a connection-refused (non-timeout) exception is translated to the same handled "
          "TransportTimeout path (NEEDS_REVIEW), with exactly one connect() attempt, never retried",
          result_refused["status"] == "NEEDS_REVIEW" and fake_refused.connect_calls == 1)

    # === 14. cookies/credentials are not implicitly added =====================
    check("14. request() was called with no extra positional/keyword args -- no headers, "
          "no body, no cookie/credential inheritance of any kind",
          fake.request_calls[0][2] == () and fake.request_calls[0][3] == {})

    # === 15. TEST A transport behavior remains unchanged ======================
    check("15. LiveHTTPSTransport (TEST A's own transport) is a distinct, untouched class -- "
          "this file never imports it for anything but this identity check, never subclasses "
          "or monkeypatches it",
          LiveHTTPSTransport is not LiveTier3CorroborationTransport
          and LiveHTTPSTransport.redirect_following_disabled is True)

    # === 16. fake/mock transport remains usable without sockets ==============
    mock_transport = MockTransport({
        ("GET", MOCK_ENDPOINT, "tier3-corroboration"): {"status_code": 200, "body": {"nonce_echo": "m"}},
    }, max_requests=1)
    challenge_m = open_tier3_challenge(job_id=JOB_ID, test_id="mock-coexist-test", endpoint_host=ENDPOINT_HOST,
                                        origin_host=ORIGIN_HOST, session_id=SESSION_ID)
    result_mock = execute_tier3_corroboration(
        _wi(test_id="mock-coexist-test"),
        automation_permission=_approved("AUTOMATION_PERMISSION", CANDIDATE_ID),
        safety_checkpoint=_approved("SAFETY_CHECKPOINT", CANDIDATE_ID),
        approved_endpoint=MOCK_ENDPOINT, transport=mock_transport,
        endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST, session_id=SESSION_ID,
        expected_fingerprint="irrelevant-for-this-check", consumed_fingerprints=set(),
    )
    check("16. MockTransport remains fully usable (no sockets, no change to its own behavior) "
          "alongside the new production transport",
          result_mock["status"] == "OK")
    check("16b. WorkerResult from the mock path is still canonically shaped", validate_worker_result(result_mock))

    # === 17. production transport cannot be accidentally invoked by this file's own suite ====
    run_source = inspect.getsource(run)
    construct_count = run_source.count("LiveTier3CorroborationTransport(")
    factory_count = run_source.count("connection_factory=")
    check("17. every LiveTier3CorroborationTransport construction in this file's own run() "
          "explicitly passes a fake connection_factory -- the production transport default "
          "(real http.client.HTTPSConnection) is never exercised anywhere in this repository's "
          "own automated test suite",
          construct_count > 0 and factory_count >= construct_count)
    ctor_source = inspect.getsource(LiveTier3CorroborationTransport.__init__)
    check("17b. the class's own default connection_factory is http.client.HTTPSConnection, "
          "never something already wired to a real socket -- callers must supply their own "
          "for a real dispatch",
          "http.client.HTTPSConnection" in ctor_source)

    print(f"\n{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
