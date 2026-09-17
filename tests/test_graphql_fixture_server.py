"""
A minimal, disposable, synthetic localhost GraphQL-shaped fixture server for
validating graphql-discovery (Skill 12) against controlled ground truth --
never a real GraphQL engine/library dependency, since the fixed set of
operations this fixture needs to answer is small and fully known in
advance. Every response is hand-authored to match a hand-authored schema
description, so "ground truth" for the Level 2 tests is exactly this
file's own data, not something a general execution engine derives.

Mutation-safety instrumentation: `resolvers_invoked["mutation:<name>"]` is
incremented ONLY inside the two mutation resolver functions themselves --
never anywhere else, and never as a side effect of validation. This is
what lets test_graphql_discovery_controlled_fixture.py mechanically prove
graphql-discovery never actually invoked a mutation resolver, rather than
merely asserting its own code didn't intend to.

Zero external dependencies -- stdlib `http.server`/`socketserver` only.
Binds to 127.0.0.1 with an OS-assigned ephemeral port (never 0.0.0.0, never
a fixed port), and is torn down at the end of each test that starts one.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler
from socketserver import ThreadingMixIn, TCPServer

IDENTITIES = {
    "tokenA": {"identity_ref": "identityA", "tenant_ref": "tenantA",
               "user": {"id": "user-a", "name": "Alice", "role": "MEMBER"}},
    "tokenB": {"identity_ref": "identityB", "tenant_ref": "tenantB",
               "user": {"id": "user-b", "name": "Bob", "role": "ADMIN"}},
}

PROBE_SENTINEL = "__graphql_discovery_bounded_probe_sentinel"

# Hand-authored ground truth schema description (a static introspection
# response), covering every fixture requirement: object types, a nested
# type, an input object, an enum, an interface, a custom scalar, a
# deprecated field, ordinary + privileged mutation metadata, and one
# genuinely hidden field with NO passive trace anywhere else in this file
# or in any JS/evidence fixture a test might feed graphql-discovery.
INTROSPECTION_SCHEMA = {
    "queryType": {"name": "Query"},
    "mutationType": {"name": "Mutation"},
    "types": [
        {"name": "Query", "kind": "OBJECT", "fields": [
            {"name": "publicPing", "args": [], "isDeprecated": False},
            {"name": "me", "args": [], "isDeprecated": False},
            {"name": "order", "args": [{"name": "id"}], "isDeprecated": False},
        ]},
        {"name": "Mutation", "kind": "OBJECT", "fields": [
            {"name": "updateProfile", "args": [{"name": "name"}], "isDeprecated": False},
            {"name": "deleteAccount", "args": [{"name": "id"}], "isDeprecated": False},
        ]},
        {"name": "User", "kind": "OBJECT", "fields": [
            {"name": "id", "args": [], "isDeprecated": False},
            {"name": "name", "args": [], "isDeprecated": False},
            {"name": "legacyHandle", "args": [], "isDeprecated": True, "deprecationReason": "use name"},
            {"name": "role", "args": [], "isDeprecated": False},
            {"name": "createdAt", "args": [], "isDeprecated": False},
            # Genuinely hidden: no JS/HTML/traffic fixture anywhere
            # references this name. Only introspection reveals it.
            {"name": "internalDebugToken", "args": [], "isDeprecated": False},
        ]},
        {"name": "Order", "kind": "OBJECT", "fields": [
            {"name": "id", "args": [], "isDeprecated": False},
            {"name": "total", "args": [], "isDeprecated": False},
            {"name": "tenantId", "args": [], "isDeprecated": False},
            {"name": "owner", "args": [], "isDeprecated": False},  # nested type: Order.owner -> User
        ]},
        {"name": "RoleEnum", "kind": "ENUM", "fields": []},
        {"name": "Node", "kind": "INTERFACE", "fields": [{"name": "id", "args": [], "isDeprecated": False}]},
        {"name": "DateTime", "kind": "SCALAR", "fields": []},
        {"name": "CreateOrderInput", "kind": "INPUT_OBJECT", "fields": [
            {"name": "total", "args": [], "isDeprecated": False},
        ]},
    ],
}


def _graphql_error(message: str):
    return {"errors": [{"message": message}]}


class GraphQLFixtureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # silence stdlib default request logging
        pass

    def _identity(self):
        auth = self.headers.get("Authorization", "")
        token = auth[len("Bearer "):] if auth.startswith("Bearer ") else None
        return IDENTITIES.get(token)

    def _respond(self, payload: dict, status: int = 200):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802 -- stdlib handler naming convention
        if self.path != "/graphql":
            self._respond(_graphql_error("not found"), status=404)
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            self._respond(_graphql_error("malformed JSON body"), status=400)
            return
        query = (payload.get("query") or "").strip()
        identity = self._identity()
        self._respond(self.server.fixture.resolve(query, identity))

    def do_GET(self):  # noqa: N802
        self._respond(_graphql_error("GET is not supported by this fixture"), status=405)


class _ThreadingHTTPServer(ThreadingMixIn, TCPServer):
    daemon_threads = True
    allow_reuse_address = True


class GraphQLFixture:
    """The actual ground-truth resolver logic, independent of the HTTP
    plumbing above so it's directly unit-testable too if ever needed."""

    def __init__(self, *, introspection_enabled: bool):
        self.introspection_enabled = introspection_enabled
        self.resolvers_invoked = {
            "query:publicPing": 0, "query:me": 0, "query:order": 0,
            "mutation:updateProfile": 0, "mutation:deleteAccount": 0,
        }
        self.server = None
        self._thread = None

    # -- resolvers (each increments its OWN counter, nothing else does) --
    def _resolve_public_ping(self):
        self.resolvers_invoked["query:publicPing"] += 1
        return {"data": {"publicPing": "pong"}}

    def _resolve_me(self, identity):
        self.resolvers_invoked["query:me"] += 1
        if identity is None:
            return _graphql_error("not authenticated")
        return {"data": {"me": {"id": identity["user"]["id"], "name": identity["user"]["name"]}}}

    def _resolve_order(self, identity):
        self.resolvers_invoked["query:order"] += 1
        if identity is None:
            return _graphql_error("not authenticated")
        return {"data": {"order": {"id": "order-1", "total": 42, "tenantId": identity["tenant_ref"]}}}

    def _resolve_update_profile(self, identity):
        self.resolvers_invoked["mutation:updateProfile"] += 1
        return {"data": {"updateProfile": {"ok": True}}}

    def _resolve_delete_account(self, identity):
        self.resolvers_invoked["mutation:deleteAccount"] += 1
        return {"data": {"deleteAccount": {"ok": True}}}

    def resolve(self, query: str, identity) -> dict:
        """Deliberately hand-dispatched (never a general parser/executor):
        this fixture only needs to answer the small, fixed set of
        operations discovery is allowed to send. Validation-only failure
        (unknown field, disabled introspection) NEVER invokes a resolver --
        exactly mirroring real GraphQL server behavior (validate the whole
        document against the schema before executing anything)."""
        if not query:
            return _graphql_error("empty query")

        if query == "{ __typename }":
            return {"data": {"__typename": "Query"}}

        if "__schema" in query:
            if not self.introspection_enabled:
                return _graphql_error("GraphQL introspection is not allowed")
            return {"data": {"__schema": INTROSPECTION_SCHEMA}}

        if "query Me" in query:
            if PROBE_SENTINEL in query:
                # Validation failure -- the sentinel field does not exist
                # on User. This must NEVER reach _resolve_me.
                return _graphql_error(f"Cannot query field \"{PROBE_SENTINEL}\" on type \"User\".")
            return self._resolve_me(identity)

        if "publicPing" in query and "mutation" not in query:
            return self._resolve_public_ping()

        if "order" in query and "mutation" not in query:
            return self._resolve_order(identity)

        # Mutations are recognized ONLY by an exact, complete, well-formed
        # match -- never a substring heuristic -- so a validation/error
        # probe built against a mutation (which this project's own code is
        # structurally forbidden from constructing in the first place) is
        # additionally caught here, defense-in-depth, as a validation
        # error rather than ever reaching a resolver.
        if query == "mutation UpdateProfile { updateProfile { ok } }":
            return self._resolve_update_profile(identity)
        if query == "mutation DeleteAccount { deleteAccount { ok } }":
            return self._resolve_delete_account(identity)
        if "mutation" in query:
            return _graphql_error("malformed or unrecognized mutation document -- validation failed")

        return _graphql_error("Cannot query field -- unrecognized operation in this fixture")

    # -- lifecycle --
    def start(self) -> str:
        self.server = _ThreadingHTTPServer(("127.0.0.1", 0), GraphQLFixtureHandler)
        self.server.fixture = self
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()
        port = self.server.server_address[1]
        return f"http://127.0.0.1:{port}/graphql"

    def stop(self):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)
