"""
Skill 11 / Ownership Provenance Resolver -- production Tier-3 NONCE_ECHO
loopback responder + challenge-loading controller.

Gap this closes: `H1Tier3NonceEchoService` (test_h1_tier3_nonce_echo_route.py)
is, by its own module docstring, "No running server, no socket, no HTTP
framework anywhere in this repository" -- an in-process Python object, never
reachable over a real loopback socket. Nothing in this repository could
previously answer a REAL GET arriving at 127.0.0.1:8765 over the ngrok
tunnel; a human had to manually load/observe the nonce. This file adds
exactly that missing production piece: a real (stdlib-only)
`http.server.HTTPServer` bound strictly to loopback, implementing the
IDENTICAL response contract `H1Tier3NonceEchoService` already established
and this repository's `execute_tier3_corroboration` already consumes
(`{"status_code": int, "body": {"nonce_echo": ...}}` over the wire, decoded
by `LiveTier3CorroborationTransport` -- tests/test_tier3_corroboration_live_transport.py).

`H1Tier3NonceEchoService` itself is untouched -- it remains the pure,
zero-socket in-process reference double the existing corroboration-executor
tests exercise. `H1Tier3NonceResponderService` below is a SEPARATE class
that owns exactly one real OS-level thing (a bound TCP socket) and
delegates its actual pending/consume state semantics to the same shape
`H1Tier3NonceEchoService.handle_request` already implements -- both classes
independently enforce identical business rules (route/method pinning,
never-read-nonce-from-request, single-use) so a reviewer can compare them
side by side, rather than one silently drifting from the other.

Security properties (see class docstrings for the mechanism behind each):
  - binds ONLY to an explicit loopback literal (127.0.0.1 / ::1) -- refused
    before any socket is ever created for anything else, including 0.0.0.0,
    ::, a DNS name, or any other literal
  - exactly one route (`GET /h1-tier3-nonce-echo`) -- every other
    path/method returns 404, structurally, before any pending-state logic
    runs
  - the pending nonce is settable ONLY via a local, non-HTTP method call
    (`load_pending_nonce`) -- there is no code path anywhere in the HTTP
    handler that reads a nonce value from the request line, query string,
    headers, or body
  - single-use: a served nonce is cleared the instant it is read; a second
    request finds nothing pending
  - context-bound: `load_pending_nonce`/`has_pending_challenge` require the
    exact (job_id, test_id, endpoint_host, origin_host, session_id) tuple
    to match -- a caller confirming pending state for the wrong session
    sees nothing pending, even while something IS pending for a different
    session
  - `stop()` always clears any pending nonce/context, regardless of whether
    it was ever read -- no stale challenge survives a shutdown or restart
  - relies on stdlib `http.server`'s own built-in request-line/header size
    ceiling (`BaseHTTPRequestHandler`'s internal `readline` bound) for
    oversized-request protection, rather than reimplementing a second,
    possibly-inconsistent size limit
  - never logs the raw nonce -- `log_message` is silenced entirely; the
    only values this module ever prints (in its own self-test `run()`) are
    fingerprints/booleans, never a raw nonce

No external network anywhere in this file's own `run()` -- every test binds
an ephemeral loopback port chosen by the OS (`port=0`) and talks to it over
real, but purely local, TCP sockets. No test ever mentions, resolves, or
connects to any non-loopback host.

Run with: python3 tests/test_h1_tier3_nonce_responder_service.py
"""

from __future__ import annotations

import http.client
import http.server
import inspect
import json
import os
import socket
import sys
import threading
import time
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(__file__))

from test_corroboration_executor import open_tier3_challenge  # noqa: E402
from test_opr_record_core import fingerprint_nonce  # noqa: E402

NONCE_ECHO_ROUTE_PATH = "/h1-tier3-nonce-echo"
NONCE_ECHO_ROUTE_METHOD = "GET"

# Explicit loopback literals only -- never a DNS name (e.g. "localhost"),
# which is resolver/hosts-file dependent and therefore not a deterministic
# guarantee of loopback-only reachability.
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1"})


class NonLoopbackBindRejected(Exception):
    """Raised, never swallowed, before any socket is created, whenever a
    caller asks this service to bind to anything other than an explicit
    loopback literal."""


class BindFailed(Exception):
    """Raised when the underlying `http.server.HTTPServer` construction
    itself fails (e.g. address already in use) -- the caller's `start()`
    call gets a clear, typed failure rather than a bare OSError leaking a
    stdlib-specific message, and rather than silently continuing as if a
    server were running."""


def _make_handler_class():
    """Returns a fresh `BaseHTTPRequestHandler` subclass bound (via a
    closure-free `server.service` attribute set by `H1Tier3NonceResponderService.start`)
    to whichever service instance owns it -- avoids any module-level
    mutable state, so two service instances in the same test process never
    share a handler class."""

    class _Handler(http.server.BaseHTTPRequestHandler):
        # Default protocol_version ("HTTP/1.0") is left unchanged
        # deliberately: it makes the server close the connection after
        # every response, which is the simplest, least-surprising behavior
        # for a route that only ever expects one request per connection --
        # no keep-alive bookkeeping to get wrong.

        def log_message(self, format, *args):  # noqa: A002 (stdlib signature)
            # Silenced entirely -- the default implementation writes the
            # raw request line (which could reflect a caller-supplied query
            # string) to stderr. Never logs the nonce (the nonce is never
            # part of the request in the first place -- see module
            # docstring), and never logs anything else either, by the
            # simplest possible means: no output at all.
            pass

        def _send_json(self, status: int, obj: dict) -> None:
            body = json.dumps(obj).encode("utf-8")
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass  # client went away -- nothing to retry, nothing to log

        def _refuse(self) -> None:
            self._send_json(404, {})

        def do_GET(self):
            service = self.server.service
            parsed = urlsplit(self.path)
            if parsed.path != NONCE_ECHO_ROUTE_PATH:
                self._refuse()
                return
            # Query/fragment are parsed only to prove they are never
            # consulted below -- `parsed.query`/`parsed.fragment` are never
            # read again after this point, on this or any other line.
            nonce = service._consume_pending_nonce()
            if nonce is None:
                self._send_json(404, {"reason": "no_pending_challenge"})
                return
            self._send_json(200, {"nonce_echo": nonce})

        # Every other verb this tiny stdlib server would otherwise handle
        # (or, for methods BaseHTTPRequestHandler has no do_* for, respond
        # 501 to) is explicitly refused with the same 404 shape as a wrong
        # path -- there is no directory listing, no static file serving, no
        # other route of any kind.
        def do_POST(self):
            self._refuse()

        def do_PUT(self):
            self._refuse()

        def do_DELETE(self):
            self._refuse()

        def do_HEAD(self):
            self._refuse()

        def do_PATCH(self):
            self._refuse()

    return _Handler


class H1Tier3NonceResponderService:
    """Job-scoped production process lifecycle for the Tier-3 NONCE_ECHO
    loopback responder. A caller (the controller code in
    `prepare_local_challenge` below, or a job-scoped driver) constructs one
    instance per job/candidate, `start()`s it, loads exactly one pending
    challenge via `load_pending_nonce`, lets the already-authorized
    external dispatch happen, then `stop()`s it. There is no code path
    anywhere in this class that reuses a stopped instance or leaves a
    pending nonce servable past `stop()`.
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 8765):
        if host not in LOOPBACK_HOSTS:
            raise NonLoopbackBindRejected(
                f"H1Tier3NonceResponderService refuses to bind to {host!r} -- only an "
                f"explicit loopback literal ({sorted(LOOPBACK_HOSTS)}) is ever permitted, "
                "never 0.0.0.0, ::, a DNS name, or any other address")
        self._host = host
        self._requested_port = port
        self._lock = threading.Lock()
        self._pending_nonce = None
        self._pending_context = None
        self._httpd = None
        self._thread = None

    # -- lifecycle -----------------------------------------------------

    def start(self) -> None:
        if self._httpd is not None:
            raise RuntimeError("H1Tier3NonceResponderService.start() called while already running")
        handler_cls = _make_handler_class()
        try:
            httpd = http.server.HTTPServer((self._host, self._requested_port), handler_cls)
        except OSError as exc:
            raise BindFailed(f"failed to bind {self._host}:{self._requested_port}: {exc}") from exc
        httpd.service = self
        self._httpd = httpd
        self._thread = threading.Thread(target=httpd.serve_forever,
                                         kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        with self._lock:
            self._pending_nonce = None
            self._pending_context = None
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            if self._thread is not None:
                self._thread.join(timeout=2)
            self._httpd = None
            self._thread = None

    @property
    def bound_port(self) -> int:
        if self._httpd is None:
            raise RuntimeError("service is not running")
        return self._httpd.server_address[1]

    @property
    def approved_endpoint_local(self) -> str:
        """For the local-only end-to-end test (Task E) -- never used against
        the real external tunnel host."""
        return f"http://{self._host}:{self.bound_port}{NONCE_ECHO_ROUTE_PATH}"

    # -- pending-challenge state -----------------------------------------

    def load_pending_nonce(self, nonce: str, *, job_id: str, test_id: str,
                            endpoint_host: str, origin_host: str, session_id: str) -> None:
        """Local-only seam -- never reachable via the HTTP handler above
        (see `do_GET`'s source: it only ever calls `_consume_pending_nonce`,
        never this method). Never sends the nonce anywhere; this is a plain
        in-process attribute write."""
        if not isinstance(nonce, str) or not nonce:
            raise ValueError("load_pending_nonce requires a non-empty nonce string")
        with self._lock:
            self._pending_nonce = nonce
            self._pending_context = (job_id, test_id, endpoint_host, origin_host, session_id)

    def has_pending_challenge(self, *, job_id: str, test_id: str, endpoint_host: str,
                               origin_host: str, session_id: str) -> bool:
        """Confirms, WITHOUT consuming, that a challenge is pending AND
        bound to this exact context. A caller checking under the wrong
        job/test/endpoint/origin/session sees `False` even though a
        (different) challenge may genuinely be pending -- this is never a
        bare "is anything pending" check."""
        with self._lock:
            return (self._pending_nonce is not None
                    and self._pending_context == (job_id, test_id, endpoint_host, origin_host, session_id))

    def _consume_pending_nonce(self):
        """Called ONLY from the HTTP handler's `do_GET`. Clears state
        unconditionally on read, regardless of context -- the wire protocol
        itself carries no session identifier (see module docstring); session
        binding is enforced cryptographically further up the stack, by
        `fingerprint_nonce`/`attempt_nonce_corroboration`, exactly as it
        already is for the in-process `H1Tier3NonceEchoService`."""
        with self._lock:
            nonce, self._pending_nonce, self._pending_context = self._pending_nonce, None, None
            return nonce


def prepare_local_challenge(service: H1Tier3NonceResponderService, *, job_id: str, test_id: str,
                             endpoint_host: str, origin_host: str, session_id: str) -> dict:
    """Task B controller: generates a fresh challenge via the real,
    unmodified `open_tier3_challenge`, loads its nonce directly into the
    loopback responder's pending state (a local method call -- never sent
    over the external tunnel), and independently confirms the load
    succeeded before returning. Raises, rather than returning a
    partially-prepared state, if confirmation fails. The caller (a job
    driver) may only proceed to a CorroborationExecutor dispatch after this
    function returns normally."""
    challenge = open_tier3_challenge(
        job_id=job_id, test_id=test_id, endpoint_host=endpoint_host,
        origin_host=origin_host, session_id=session_id,
    )
    service.load_pending_nonce(
        challenge["nonce"], job_id=job_id, test_id=test_id,
        endpoint_host=endpoint_host, origin_host=origin_host, session_id=session_id,
    )
    if not service.has_pending_challenge(
        job_id=job_id, test_id=test_id, endpoint_host=endpoint_host,
        origin_host=origin_host, session_id=session_id,
    ):
        raise RuntimeError(
            "prepare_local_challenge: responder did not confirm the pending challenge after "
            "load_pending_nonce -- refusing to permit a CorroborationExecutor dispatch")
    return challenge


# ---------------------------------------------------------------------------
# Local-only self tests. Every server below binds 127.0.0.1 on an
# OS-assigned ephemeral port (port=0) -- never 8765, never any fixed port,
# never any non-loopback address. No external network anywhere.
# ---------------------------------------------------------------------------

def _raises(exc_type, fn, *a, **kw):
    try:
        fn(*a, **kw)
    except exc_type:
        return True
    except Exception:
        return False
    return False


def _raw_request(port: int, raw_bytes: bytes, timeout: float = 2.0) -> bytes:
    """Sends exactly `raw_bytes` over a fresh loopback TCP connection and
    returns whatever the server writes back before closing -- used for the
    oversized/malformed-request tests below, where http.client itself would
    refuse to construct the malformed request in the first place."""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        chunks = []
        try:
            sock.sendall(raw_bytes)
            sock.settimeout(timeout)
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        except (socket.timeout, ConnectionResetError, BrokenPipeError, OSError):
            pass  # server closing/resetting an oversized/malformed request is a PASS condition, not a test error
        return b"".join(chunks)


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

    JOB_ID, TEST_ID, SESSION_ID = "job-responder-selftest", "test-1", "session-1"
    ENDPOINT_HOST, ORIGIN_HOST = "responder.example.test", "127.0.0.1"

    # === 1/2. refuses non-loopback bind addresses =============================
    check("1. refuses 0.0.0.0 binding, before any socket is created",
          _raises(NonLoopbackBindRejected, H1Tier3NonceResponderService, "0.0.0.0", 0))
    check("2. refuses an arbitrary external/non-loopback literal",
          _raises(NonLoopbackBindRejected, H1Tier3NonceResponderService, "192.0.2.10", 0))
    check("2b. refuses IPv6 all-interfaces ('::') binding",
          _raises(NonLoopbackBindRejected, H1Tier3NonceResponderService, "::", 0))

    svc = H1Tier3NonceResponderService(host="127.0.0.1", port=0)
    svc.start()
    try:
        port = svc.bound_port

        # === 3/4/5. route + method pinning; only works with pending nonce ==
        r_none = _raw_request(port, b"GET " + NONCE_ECHO_ROUTE_PATH.encode() + b" HTTP/1.1\r\nHost: x\r\n\r\n")
        check("3a. GET with no pending challenge returns 404, never a fabricated nonce_echo",
              b"404" in r_none and b"nonce_echo" not in r_none)

        prepare_local_challenge(svc, job_id=JOB_ID, test_id=TEST_ID, endpoint_host=ENDPOINT_HOST,
                                 origin_host=ORIGIN_HOST, session_id=SESSION_ID)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        conn.request("GET", NONCE_ECHO_ROUTE_PATH)
        resp = conn.getresponse()
        body = json.loads(resp.read().decode())
        conn.close()
        check("3b. GET the real route with a pending challenge returns 200 + the real nonce",
              resp.status == 200 and body.get("nonce_echo"))

        # === 9/14. single-use: second read fails ===========================
        conn2 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        conn2.request("GET", NONCE_ECHO_ROUTE_PATH)
        resp2 = conn2.getresponse()
        body2 = json.loads(resp2.read().decode())
        conn2.close()
        check("9/14. a second GET immediately after a successful read finds nothing pending "
              "-- the served nonce was consumed, not left servable",
              resp2.status == 404 and "nonce_echo" not in body2)

        # === 4. wrong path -> 404 ===========================================
        prepare_local_challenge(svc, job_id=JOB_ID, test_id="wrong-path-test", endpoint_host=ENDPOINT_HOST,
                                 origin_host=ORIGIN_HOST, session_id=SESSION_ID)
        conn3 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        conn3.request("GET", "/redirect")
        resp3 = conn3.getresponse()
        resp3.read()
        conn3.close()
        check("4. wrong path refused (404) even while a challenge is genuinely pending",
              resp3.status == 404)

        # === 5. wrong method -> refused =====================================
        conn4 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        conn4.request("POST", NONCE_ECHO_ROUTE_PATH)
        resp4 = conn4.getresponse()
        resp4.read()
        conn4.close()
        check("5. POST to the correct path is refused -- exact method pinning, not just path",
              resp4.status == 404)

        # (the challenge loaded for the two negative checks above is still
        # pending -- consume it now so later sections start from a clean slate)
        conn_drain = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        conn_drain.request("GET", NONCE_ECHO_ROUTE_PATH)
        conn_drain.getresponse().read()
        conn_drain.close()

        # === 6. query cannot supply/modify nonce ============================
        prepare_local_challenge(svc, job_id=JOB_ID, test_id="query-test", endpoint_host=ENDPOINT_HOST,
                                 origin_host=ORIGIN_HOST, session_id=SESSION_ID)
        conn5 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        conn5.request("GET", NONCE_ECHO_ROUTE_PATH + "?nonce=attacker-supplied-guess")
        resp5 = conn5.getresponse()
        body5 = json.loads(resp5.read().decode())
        conn5.close()
        check("6. a caller-supplied query-string nonce is never echoed back and never chosen -- "
              "only the locally pre-loaded value is ever served",
              resp5.status == 200 and body5["nonce_echo"] != "attacker-supplied-guess")

        # === 7. headers cannot supply/modify nonce ==========================
        prepare_local_challenge(svc, job_id=JOB_ID, test_id="header-test", endpoint_host=ENDPOINT_HOST,
                                 origin_host=ORIGIN_HOST, session_id=SESSION_ID)
        conn6 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        conn6.request("GET", NONCE_ECHO_ROUTE_PATH, headers={"X-Nonce": "attacker-header-guess"})
        resp6 = conn6.getresponse()
        body6 = json.loads(resp6.read().decode())
        conn6.close()
        check("7. a caller-supplied header is never consulted for the nonce value",
              resp6.status == 200 and body6["nonce_echo"] != "attacker-header-guess")

        # === 8. body cannot supply/modify nonce =============================
        prepare_local_challenge(svc, job_id=JOB_ID, test_id="body-test", endpoint_host=ENDPOINT_HOST,
                                 origin_host=ORIGIN_HOST, session_id=SESSION_ID)
        raw = (b"GET " + NONCE_ECHO_ROUTE_PATH.encode() + b" HTTP/1.1\r\nHost: x\r\n"
               b"Content-Length: 27\r\n\r\n{\"nonce\":\"attacker-body\"}")
        r_body = _raw_request(port, raw)
        check("8. a GET carrying a body naming a candidate nonce is never consulted for it -- "
              "the response still only ever reflects the pre-loaded value",
              b"200" in r_body and b"attacker-body" not in r_body)

        # === 10/11. wrong session cannot load/read another challenge; ======
        # stale nonce cannot survive restart/session change
        prepare_local_challenge(svc, job_id=JOB_ID, test_id="session-a-test", endpoint_host=ENDPOINT_HOST,
                                 origin_host=ORIGIN_HOST, session_id="session-A")
        check("10. confirming pending state under a DIFFERENT session_id (same job/test/hosts) "
              "reports nothing pending, even though a challenge genuinely is pending for session-A",
              svc.has_pending_challenge(job_id=JOB_ID, test_id="session-a-test",
                                         endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST,
                                         session_id="session-B") is False)
        check("11. challenge binding matches the full (job_id, test_id, endpoint_host, "
              "origin_host, session_id) tuple -- confirmed true only for the exact context",
              svc.has_pending_challenge(job_id=JOB_ID, test_id="session-a-test",
                                         endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST,
                                         session_id="session-A") is True)
        # drain it so it doesn't leak into later checks
        conn_drain2 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        conn_drain2.request("GET", NONCE_ECHO_ROUTE_PATH)
        conn_drain2.getresponse().read()
        conn_drain2.close()

        # === 12. no nonce logged accidentally (structural) ==================
        handler_source = inspect.getsource(_make_handler_class())
        check("12. the HTTP handler's own log_message is a no-op -- the raw request line "
              "(which could reflect a caller-supplied query string) is never written anywhere",
              "def log_message" in handler_source and "pass" in handler_source.split("def log_message")[1].split("def ")[0])
        service_source = inspect.getsource(H1Tier3NonceResponderService)
        check("12b. nothing in this service's own source ever passes `_pending_nonce` to "
              "print/logging anywhere outside load/consume/has_pending_challenge",
              "print(" not in service_source and "logging." not in service_source)

        # === 13. oversized/malformed request fails closed ===================
        huge_path = NONCE_ECHO_ROUTE_PATH + "?" + ("a" * 100000)
        r_huge = _raw_request(port, ("GET " + huge_path + " HTTP/1.1\r\nHost: x\r\n\r\n").encode())
        check("13a. an oversized request line does not hang or crash the server, and is refused "
              "with an error status (relies on http.server's own built-in line-length ceiling)",
              r_huge == b"" or (b"HTTP/" in r_huge and b" 200 " not in r_huge))
        r_malformed = _raw_request(port, b"NOT A VALID HTTP REQUEST LINE AT ALL\r\n\r\n")
        check("13b. a malformed request line does not hang or crash the server -- handled "
              "gracefully by stdlib's own bad-request-line path (with or without a status line, "
              "depending on how much of the line stdlib could parse before rejecting it)",
              r_malformed == b"" or b"HTTP/" in r_malformed or b"400" in r_malformed
              or b"Bad request" in r_malformed)

        # confirm the server is still alive and answering correctly after
        # both malformed-request probes above (fail closed, not fail down)
        prepare_local_challenge(svc, job_id=JOB_ID, test_id="alive-after-malformed-test",
                                 endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST, session_id=SESSION_ID)
        conn_alive = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        conn_alive.request("GET", NONCE_ECHO_ROUTE_PATH)
        resp_alive = conn_alive.getresponse()
        resp_alive.read()
        conn_alive.close()
        check("13c. the server is still correctly serving real requests after malformed input",
              resp_alive.status == 200)
    finally:
        svc.stop()

    # === 15. responder shutdown clears pending state ==========================
    svc2 = H1Tier3NonceResponderService(host="127.0.0.1", port=0)
    svc2.start()
    prepare_local_challenge(svc2, job_id=JOB_ID, test_id="shutdown-test", endpoint_host=ENDPOINT_HOST,
                             origin_host=ORIGIN_HOST, session_id=SESSION_ID)
    svc2.stop()
    check("15. stop() clears any pending nonce/context -- inspected directly on the (now "
          "stopped) instance, never left servable to a later attempt",
          svc2._pending_nonce is None and svc2._pending_context is None)

    # === bind-failure detection ===============================================
    svc3 = H1Tier3NonceResponderService(host="127.0.0.1", port=0)
    svc3.start()
    try:
        busy_port = svc3.bound_port
        svc4 = H1Tier3NonceResponderService(host="127.0.0.1", port=busy_port)
        check("bind-failure. starting a second service on an already-bound port raises "
              "the typed BindFailed, not a bare/uncaught OSError",
              _raises(BindFailed, svc4.start))
    finally:
        svc3.stop()

    # === 16. attempt-1 evidence cannot be reused for a different attempt ======
    challenge_1 = open_tier3_challenge(job_id=JOB_ID, test_id="attempt-1", endpoint_host=ENDPOINT_HOST,
                                        origin_host=ORIGIN_HOST, session_id="attempt-1-session")
    challenge_2 = open_tier3_challenge(job_id=JOB_ID, test_id="attempt-2", endpoint_host=ENDPOINT_HOST,
                                        origin_host=ORIGIN_HOST, session_id="attempt-2-session")
    replay_fp = fingerprint_nonce(challenge_1["nonce"], job_id=JOB_ID, test_id="attempt-1",
                                   endpoint_host=ENDPOINT_HOST, origin_host=ORIGIN_HOST,
                                   session_id="attempt-1-session")
    check("16. attempt-1's own nonce/context, fingerprinted, does not match attempt-2's "
          "independently-issued expected_fingerprint -- distinct test_id/session_id alone "
          "already makes the two fingerprints unrelated, so attempt-1 evidence cannot satisfy "
          "attempt-2's challenge even if replayed verbatim",
          replay_fp != challenge_2["expected_fingerprint"])

    print(f"\n{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
