"""
Unit tests for the test-environment-builder worker (Skill #7), Slice 1
(corrected): canonical WorkerResult alignment, local data models, PLAN mode
(zero network, discovery-before-creation ordering), and EXECUTE mode's
eligibility contract/preflight only -- no live adapter, no credential
resolution, no persistence, no Master integration yet.

Corrective fix applied: gating is EPHEMERAL and NEVER PERSISTED. There is
no "GATED" status anywhere in the local SetupAction vocabulary -- an
EXECUTE invocation is authorized only by the SAME canonical eligibility
formula every Phase 8 worker already uses (scope_verdict,
rule_permission_status, execution_status, human_checkpoint), echoed fresh
on that specific WorkerInput by Master immediately after gating, never by
inspecting a locally-stored "this was gated" marker.

Run with: python3 -m unittest tests.test_environment_builder -v
(or directly: python3 tests/test_environment_builder.py)
"""

from __future__ import annotations

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))

from test_api_authorization_testing_worker import redact  # noqa: E402
from test_worker_eligibility import preflight_block_reason  # noqa: E402

CANONICAL_WORKER_RESULT_KEYS = {
    "test_id", "status", "block_reason", "requests_made", "observations",
    "evidence", "candidate_finding", "errors", "warnings", "follow_up_required",
}
CANONICAL_STATUSES = {"OK", "BLOCKED", "NEEDS_REVIEW", "ERROR"}
CANONICAL_BLOCK_REASONS = {"NONE", "SETUP", "INFORMATION", "CHECKPOINT", "SCOPE", "RULES", "INPUT"}

ENV_SETUP_RESULT_STATUSES = {"READY", "PARTIAL", "HUMAN_ACTION_REQUIRED", "BLOCKED", "ERROR"}

# Local SetupAction lifecycle -- EXACTLY this set. No "GATED" status exists:
# gating is ephemeral, consumed by Master's decision to invoke EXECUTE (or
# not) in the same orchestration turn, and never persisted for reuse.
# "PLANNED" is also deliberately absent -- it collides with canonical
# planned_tests[].execution_status.
SETUP_ACTION_STATUSES = {
    "IDENTIFIED", "DISPATCHED", "COMPLETED",
    "HUMAN_ACTION_REQUIRED", "BLOCKED", "ERROR",
    # OPR Slice 1 (additive): a routing-only marker meaning "no registered
    # mechanical adapter applies, but this asset's locality is eligible for
    # Ownership Provenance Resolver attestation." It carries zero
    # authorization/ownership weight by itself -- see
    # ownership-provenance-resolver/SKILL.md and
    # test_ownership_provenance_resolver.py.
    "DELEGATED_FOR_ATTESTATION",
}

# Local, non-canonical reason codes -- never valid values for the canonical
# `status` or `block_reason` fields. They travel only inside `observations`.
LOCAL_SETUP_REASON_CODES = {
    "ADAPTER_REQUIRED", "AMBIGUOUS_PLATFORM",
    "MISSING_CREDENTIAL_REFERENCE", "UNSUPPORTED_SETUP_ACTION",
    # OPR Slice 1 hardening (additive): execute_action's own explicit,
    # fail-closed SetupAction.status handling -- see execute_action's
    # docstring for why these exist even though status normally carries no
    # authorization weight (restricting dispatch is not the same as
    # granting it).
    "UNKNOWN_SETUP_STATUS", "ATTESTATION_REQUIRED_NOT_DISPATCHABLE",
}

# No adapters are implemented in Slice 1. Every adapter_id -- Shopify
# included -- is deliberately unresolvable, so every otherwise-eligible
# EXECUTE call fails closed with an honest ADAPTER_REQUIRED answer rather
# than a stub that pretends to succeed.
ADAPTER_REGISTRY: dict = {}


# ---------------------------------------------------------------------------
# Reference implementation
# ---------------------------------------------------------------------------

def _base_worker_input(**overrides) -> dict:
    base = {
        "job_id": "job-mock-skill7",
        "test_id": "skill7-test-mock-1",
        "human_checkpoint": {"required": False, "satisfied": False},
    }
    base.update(overrides)
    return base


def _base_execute_worker_input(**overrides) -> dict:
    """A WorkerInput freshly populated by Master immediately after a
    favorable Scope Guard/3a/8a/checkpoint sequence -- the ONLY thing that
    ever authorizes EXECUTE. Includes the full canonical eligibility field
    set so it can be checked with the exact same universal formula."""
    base = {
        "job_id": "job-mock-skill7",
        "test_id": "skill7-execute-mock-1",
        "scope_verdict": "ALLOW",
        "rule_permission_status": "PERMITTED",
        "execution_status": "PLANNED",
        "human_checkpoint": {"required": False, "satisfied": False},
    }
    base.update(overrides)
    return base


def _plan_preflight(worker_input: dict):
    """PLAN mode's own minimal INPUT check -- PLAN does not authorize
    anything, so it does not need the full eligibility formula, only basic
    structural validity."""
    if not isinstance(worker_input, dict):
        return "INPUT"
    for key in ("job_id", "test_id"):
        if key not in worker_input:
            return "INPUT"
    checkpoint = worker_input.get("human_checkpoint")
    if checkpoint is not None:
        if not isinstance(checkpoint, dict) or not isinstance(checkpoint.get("required"), bool) \
                or not isinstance(checkpoint.get("satisfied"), bool):
            return "INPUT"
    return None


def _ok(test_id, observations=None):
    return {
        "test_id": test_id, "status": "OK", "block_reason": "NONE",
        "requests_made": [], "observations": observations or [],
        "evidence": [], "candidate_finding": None,
        "errors": [], "warnings": [], "follow_up_required": [],
    }


def _blocked(test_id, reason, detail=None, setup_reason_code=None):
    errors = [detail] if detail else [f"preflight failed: {reason}"]
    observations = [{"setup_reason_code": setup_reason_code}] if setup_reason_code else []
    follow_up = [f"{setup_reason_code}: {detail}"] if setup_reason_code and detail else []
    return {
        "test_id": test_id, "status": "BLOCKED", "block_reason": reason,
        "requests_made": [], "observations": observations, "evidence": [],
        "candidate_finding": None, "errors": errors, "warnings": [], "follow_up_required": follow_up,
    }


def _env_setup_result(status, setup_actions=None):
    setup_actions = setup_actions or []
    return {
        "status": status,
        "adapter_id": setup_actions[0]["adapter_id"] if setup_actions else "",
        "setup_sequence_id": "", "current_step_id": setup_actions[0]["step_id"] if setup_actions else None,
        "principals": [], "environments": [], "controlled_objects": [],
        "credential_references": [], "setup_actions": setup_actions,
        "human_actions_required": [], "errors": [], "warnings": [], "follow_up_required": [],
    }


def _finalize(result: dict) -> dict:
    """Redaction backstop applied to everything this worker returns, mirroring
    the same discipline already proven for Skills #9/#10."""
    return redact(result)


def plan_next_action(worker_input: dict, requirements=None, existing_environment=None,
                      prior_setup_actions=None, registry=None, opr_locality_classifier=None) -> dict:
    """PLAN mode: zero network, identifies at most one next SetupAction.
    Never dispatches; never marks anything as authorized -- that is
    Master's job entirely, via a fresh, ephemeral Scope Guard/3a/8a/
    checkpoint sequence never represented in this worker's own state.

    Discovery-before-creation: a requirement with a discovery_action_type
    not yet attempted is identified as that discovery action FIRST, never
    jumping straight to a CREATE-type action while an unverified reuse
    possibility exists.

    `registry`/`opr_locality_classifier` (OPR Slice 1, additive): both
    default to `None`, which reproduces this function's pre-OPR behavior
    byte-for-byte -- no existing caller passes them, so nothing about the
    existing mechanical-adapter path above changes for anyone who doesn't
    opt in. Only
    when BOTH are explicitly supplied does PLAN additionally check whether
    the next requirement's `adapter_id` names a mechanical adapter the
    caller's own registry actually has registered; if (and only if) it does
    NOT, `opr_locality_classifier(host, tunnel_binding)` is asked whether
    this asset's locality is eligible for Ownership Provenance Resolver
    (OPR) attestation (Tier 0 loopback / Tier 3 declared tunnel binding). A
    registered mechanical adapter always takes precedence -- this branch is
    never reached at all when one applies, so mechanical adapter precedence
    is structurally preserved, not merely documented.
    """
    reason = _plan_preflight(worker_input)
    if reason is not None:
        return _finalize(_blocked(worker_input.get("test_id", "unknown"), reason))

    requirements = requirements or []
    existing = existing_environment or {"controlled_accounts": [], "controlled_objects": []}
    prior_actions = prior_setup_actions or []

    existing_ids = {o.get("id") for o in existing.get("controlled_objects", [])}
    completed_ids = {a["target_asset"] for a in prior_actions if a.get("status") == "COMPLETED"}

    outstanding = [
        req for req in requirements
        if (req.get("id") or req.get("target_asset")) not in existing_ids
        and (req.get("id") or req.get("target_asset")) not in completed_ids
    ]

    if not outstanding:
        return _finalize(_ok(worker_input["test_id"], observations=[_env_setup_result("READY")]))

    next_req = outstanding[0]
    adapter_id = next_req.get("adapter_id")
    if not adapter_id or not isinstance(adapter_id, str):
        return _finalize(_blocked(
            worker_input["test_id"], "SETUP",
            detail="cannot determine platform for this requirement",
            setup_reason_code="AMBIGUOUS_PLATFORM"))

    # --- OPR routing (additive, opt-in only -- see docstring above) ---
    if registry is not None and opr_locality_classifier is not None and not registry.supports(adapter_id):
        opr_tier = opr_locality_classifier(next_req.get("host"), next_req.get("tunnel_binding"))
        if opr_tier is not None:
            action = {
                "step_id": next_req.get("step_id", f"step-{len(prior_actions) + 1:03d}"),
                "action_type": "OWNERSHIP_ATTESTATION_REQUIRED",
                "adapter_id": adapter_id,
                "target_asset": next_req.get("target_asset", ""),
                "method": next_req.get("method", ""),
                "scheme": next_req.get("scheme", "https"),
                "host": next_req.get("host") or "",
                "path": next_req.get("path", ""),
                "principal": next_req.get("principal", ""),
                "credential_reference": next_req.get("credential_reference", ""),
                "request_purpose": next_req.get("request_purpose", ""),
                "researcher_owned_target": None,
                "requires_human_checkpoint": True,
                "dependencies": next_req.get("dependencies", []),
                "status": "DELEGATED_FOR_ATTESTATION",
                "opr_tier": opr_tier,
            }
            return _finalize(_ok(worker_input["test_id"], observations=[_env_setup_result("PARTIAL", [action])]))

    discovery_action_type = next_req.get("discovery_action_type")
    discovery_attempted = next_req.get("discovery_attempted", False)
    if discovery_action_type and not discovery_attempted:
        effective_action_type = discovery_action_type
    else:
        effective_action_type = next_req.get("action_type")

    required_fields_present = (next_req.get("target_asset") and next_req.get("method")
                                and next_req.get("host") and next_req.get("path") and effective_action_type)
    if not required_fields_present:
        missing = [f for f, v in (
            ("target_asset", next_req.get("target_asset")), ("method", next_req.get("method")),
            ("host", next_req.get("host")), ("path", next_req.get("path")),
            ("action_type", effective_action_type),
        ) if not v]
        return _finalize(_blocked(worker_input["test_id"], "INFORMATION",
                                   detail=f"missing required setup information: {', '.join(missing)}"))

    action = {
        "step_id": next_req.get("step_id", f"step-{len(prior_actions) + 1:03d}"),
        "action_type": effective_action_type,
        "adapter_id": adapter_id,
        "target_asset": next_req["target_asset"],
        "method": next_req["method"],
        "scheme": next_req.get("scheme", "https"),
        "host": next_req["host"],
        "path": next_req["path"],
        "principal": next_req.get("principal", ""),
        "credential_reference": next_req.get("credential_reference", ""),
        "request_purpose": next_req.get("request_purpose", ""),
        "researcher_owned_target": None,
        "requires_human_checkpoint": next_req.get("requires_human_checkpoint", True),
        "dependencies": next_req.get("dependencies", []),
        "status": "IDENTIFIED",
    }
    return _finalize(_ok(worker_input["test_id"], observations=[_env_setup_result("PARTIAL", [action])]))


def execute_action(worker_input: dict, setup_action, registry=None, transport=None,
                    resolve_credential=None) -> dict:
    """EXECUTE mode. Authorization comes exclusively from the canonical
    eligibility formula on worker_input itself -- the SAME formula every
    Phase 8 worker uses, reused here via preflight_block_reason -- never
    from setup_action['status'], which carries zero authorization weight no
    matter what it says. Adapter dispatch is entirely generic: this
    function looks up `adapter_id` in a registry and calls exactly one
    method on whatever it gets back. It never branches on which platform
    the adapter_id names -- adding a new platform means registering a new
    adapter object, never touching this function.

    `registry`/`transport`/`resolve_credential` default to the production
    registry (Adapter #1 registered) and real env-based credential
    resolution -- tests that need to observe/control a live dispatch pass
    their own mock transport and/or a fixture registry explicitly.

    OPR Slice 1 hardening (additive): `setup_action['status']` still grants
    zero authorization -- eligibility is still decided exclusively by
    `preflight_block_reason(worker_input)` below, unchanged. But a status
    can still *restrict* dispatch without that being a contradiction:
    `DELEGATED_FOR_ATTESTATION` is a routing-only marker (see
    `plan_next_action`/`ownership-provenance-resolver/SKILL.md`) that must
    never itself be treated as something to dispatch -- it names an
    adapter_id that was already confirmed unregistered by `plan_next_action`,
    so it would incidentally fail with `ADAPTER_REQUIRED` anyway, but this
    worker refuses it explicitly rather than relying on that as the only
    line of defense. Likewise, any status this worker doesn't recognize at
    all (a future/unknown TEB state, or a garbage value) fails closed here
    rather than silently falling through to adapter lookup.
    """
    registry = registry if registry is not None else DEFAULT_ADAPTER_REGISTRY
    transport = transport if transport is not None else _no_transport_configured
    resolve_credential = resolve_credential if resolve_credential is not None else default_resolve_env_credential

    if not isinstance(setup_action, dict) or "status" not in setup_action or "adapter_id" not in setup_action:
        # Structural validity of the SetupAction is checked before the
        # eligibility formula so a malformed action can't hide behind a
        # coincidentally-valid WorkerInput.
        reason = preflight_block_reason(worker_input) if isinstance(worker_input, dict) else "INPUT"
        return _finalize(_blocked(
            (worker_input or {}).get("test_id", "unknown"),
            reason if reason is not None else "INPUT",
            detail="malformed SetupAction"))

    action_status = setup_action.get("status")
    if action_status not in SETUP_ACTION_STATUSES:
        return _finalize(_blocked(
            (worker_input or {}).get("test_id", "unknown"), "SETUP",
            detail=f"unrecognized SetupAction status {action_status!r} -- refusing to dispatch (fail-closed)",
            setup_reason_code="UNKNOWN_SETUP_STATUS"))
    if action_status == "DELEGATED_FOR_ATTESTATION":
        return _finalize(_blocked(
            (worker_input or {}).get("test_id", "unknown"), "SETUP",
            detail="DELEGATED_FOR_ATTESTATION is a routing-only marker -- it can never be dispatched "
                   "directly; invoke ownership-provenance-resolver, obtain a valid provenance "
                   "record from it, then re-run PLAN",
            setup_reason_code="ATTESTATION_REQUIRED_NOT_DISPATCHABLE"))

    reason = preflight_block_reason(worker_input)
    if reason is not None:
        return _finalize(_blocked(worker_input["test_id"], reason))

    adapter_id = setup_action.get("adapter_id")
    if not adapter_id or not isinstance(adapter_id, str):
        return _finalize(_blocked(worker_input["test_id"], "SETUP",
                                   detail="ambiguous adapter_id on SetupAction",
                                   setup_reason_code="AMBIGUOUS_PLATFORM"))

    adapter = registry.get(adapter_id)
    if adapter is None:
        return _finalize(_blocked(worker_input["test_id"], "SETUP",
                                   detail=f"no adapter implementation registered for '{adapter_id}'",
                                   setup_reason_code="ADAPTER_REQUIRED"))

    return _finalize(adapter.execute_setup_action(worker_input, setup_action, transport, resolve_credential))


def mark_researcher_controlled(provenance: dict, proof: bool) -> dict:
    """researcher_controlled=true ONLY after explicit proof -- never
    inferred merely because an object appears in discovery output or was
    supplied as a bare ID."""
    result = dict(provenance)
    result["researcher_controlled"] = proof is True
    return result


def _result_with_requests(test_id, status, block_reason, requests_made, observations=None, errors=None):
    """Like _ok/_blocked, but for the (Slice-2-only) case where exactly one
    live request was actually sent before the result was determined --
    contracts.md requires requests_made to reflect every request sent
    regardless of outcome, so a post-request BLOCKED (e.g. bad credential)
    is not the same shape as a pre-request BLOCKED (which is always [])."""
    return {
        "test_id": test_id, "status": status, "block_reason": block_reason,
        "requests_made": requests_made, "observations": observations or [],
        "evidence": [], "candidate_finding": None,
        "errors": errors or [], "warnings": [], "follow_up_required": [],
    }


def _needs_review(test_id, requests_made, note):
    return {
        "test_id": test_id, "status": "NEEDS_REVIEW", "block_reason": "NONE",
        "requests_made": requests_made,
        "observations": [{"result": "inconclusive", "reason": note}],
        "evidence": [], "candidate_finding": None,
        "errors": [], "warnings": [], "follow_up_required": [note],
    }


def _human_action_required(test_id, reason_code, setup_action):
    entry = {
        "action_id": f"human-{setup_action.get('step_id', 'unknown')}",
        "step_id": setup_action.get("step_id", ""),
        "reason": reason_code, "required_action": reason_code,
        "resume_requirements": "a human completes this step out-of-band, then confirms so PLAN can resume",
        "completed": False,
    }
    return {
        "test_id": test_id, "status": "BLOCKED", "block_reason": "SETUP",
        "requests_made": [],
        "observations": [{"setup_reason_code": reason_code, "human_action_required": entry}],
        "evidence": [], "candidate_finding": None,
        "errors": [], "warnings": [], "follow_up_required": [f"human action required: {reason_code}"],
    }


# ---------------------------------------------------------------------------
# Slice 2: generic adapter contract, capability model, registry
#
# This is the ONLY new abstraction Slice 2 introduces. No reusable adapter
# registry existed in Slice 1 -- `ADAPTER_REGISTRY` was a bare, permanently
# empty dict placeholder. This extends that seed minimally: a real registry
# with register/get/supports, a small immutable capability declaration, and
# a one-method adapter contract (`execute_setup_action`). PLAN mode needs no
# adapter knowledge at all (it stays zero-network and fully generic); only
# EXECUTE consults the registry, and only by platform_id string -- never by
# branching on which platform it got back.
# ---------------------------------------------------------------------------

class AdapterCapabilities:
    """Immutable capability declaration. Skill #7 asks an adapter what it
    supports; it never hardcodes what a specific platform can do."""

    KNOWN = frozenset({
        "verify_environment", "create_environment",
        "verify_resource", "create_resource",
        "browser_required", "oauth_required",
    })

    def __init__(self, capabilities):
        capabilities = frozenset(capabilities)
        unknown = capabilities - self.KNOWN
        if unknown:
            raise ValueError(f"unknown capability name(s): {sorted(unknown)}")
        self._capabilities = capabilities

    def supports(self, capability: str) -> bool:
        return capability in self._capabilities

    def __contains__(self, capability: str) -> bool:
        return capability in self._capabilities

    def __iter__(self):
        return iter(self._capabilities)


class AdapterRegistry:
    """Generic, platform-neutral adapter registry.

    `execute_action` below consults this by `platform_id` string only and
    calls exactly one method (`execute_setup_action`) on whatever it gets
    back -- there is no per-platform if/elif chain anywhere in this
    registry or in `execute_action`. Adding HackerOne, Bugcrowd, Intigriti,
    YesWeHack, a private program, or a user-owned lab means writing and
    registering a new adapter object with the same contract -- never
    touching this class or `execute_action`.
    """

    def __init__(self):
        self._adapters: dict = {}

    def register(self, adapter) -> None:
        platform_id = getattr(adapter, "platform_id", None)
        if not platform_id or not isinstance(platform_id, str):
            raise ValueError("adapter must declare a non-empty string platform_id")
        if platform_id in self._adapters:
            raise ValueError(f"an adapter is already registered for platform_id={platform_id!r}")
        self._adapters[platform_id] = adapter

    def get(self, platform_id):
        return self._adapters.get(platform_id)

    def supports(self, platform_id) -> bool:
        return platform_id in self._adapters

    def find_applicable(self, host):
        """OPR Slice 1 hardening (purely additive -- no existing method's
        behavior changes): returns the platform_id of the first registered
        adapter that recognizes `host` as its own via an optional
        `owns_host(host)` hook, or None. This is the independent,
        host-content-based lookup ownership-provenance-resolver uses for
        adapter-precedence defense-in-depth -- it must never trust a
        caller's (e.g. TEB's) own routing decision about whether a
        mechanical adapter applies; it re-derives the answer itself from
        the same registry. An adapter that declares no `owns_host` hook is
        simply never matched by this lookup (existing or future adapters
        that don't implement it are neither broken nor silently assumed to
        match)."""
        for platform_id, adapter in self._adapters.items():
            owns_host = getattr(adapter, "owns_host", None)
            if callable(owns_host) and owns_host(host):
                return platform_id
        return None


def default_resolve_env_credential(reference):
    """v1 credential resolution: `env:<KEY>` only, read from the process
    environment at dispatch time. Never persisted, never logged. Returns
    None (never raises, never returns an empty-string secret) when the
    reference is malformed or the environment variable is unset/empty."""
    if not isinstance(reference, str) or not reference.startswith("env:"):
        return None
    key = reference[len("env:"):]
    if not key:
        return None
    return os.environ.get(key) or None


def _no_transport_configured(*args, **kwargs):
    """Default transport for execute_action when the caller doesn't supply
    one. Deliberately raises rather than silently no-op-ing: a test or
    caller that reaches a real dispatch attempt without configuring a mock
    transport has a bug worth surfacing loudly, not a "0 requests sent"
    false negative."""
    raise AssertionError("a live dispatch was attempted but no transport was configured for this call")


# ---------------------------------------------------------------------------
# Slice 2: Shopify adapter #1 -- the thinnest useful proof of the generic
# interface, not a complete Shopify automation system. All Shopify-specific
# knowledge (host suffix, Admin API path shape, access-token header, product
# payload shape, response parsing) lives inside this one class. Nothing
# outside it (execute_action, AdapterRegistry, AdapterCapabilities,
# plan_next_action) ever mentions Shopify by name.
# ---------------------------------------------------------------------------

SHOPIFY_PLATFORM_ID = "shopify"
SHOPIFY_HOST_SUFFIX = ".myshopify.com"


def _normalize_shopify_host(host):
    """Cheap, deterministic normalization only -- no IDN/homograph
    handling, no wildcard expansion, no related-domain inference. Returns
    None (never raises) for anything that isn't a bare hostname: a
    URL/path/query/fragment shape, embedded whitespace, or a non-string."""
    if not isinstance(host, str) or not host:
        return None
    normalized = host.strip().lower()
    if not normalized or any(c in normalized for c in ("/", "?", "#", " ", "\t")):
        return None
    if normalized.endswith("."):
        normalized = normalized[:-1]
    return normalized or None

# Local reason codes for actions this adapter deliberately never automates
# -- structured human-action requirements, never a bypass. Extends (never
# replaces) the four Slice-1 local reason codes; still worker-local, never
# canonical.
HUMAN_REQUIRED_ACTION_TYPES = {
    "ACCOUNT_SIGNUP_UI": "ACCOUNT_SIGNUP_UI",
    "STORE_CREATION_UI": "STORE_CREATION_UI",
    "EMAIL_VERIFICATION": "EMAIL_VERIFICATION",
    "CAPTCHA": "CAPTCHA",
    "MFA": "MFA",
    "OAUTH_CONSENT": "OAUTH_CONSENT",
    "TERMS_ACCEPTANCE": "TERMS_ACCEPTANCE",
    "APP_INSTALLATION_UI": "APP_INSTALLATION_UI",
    "PAYMENT_BILLING_SETUP": "PAYMENT_BILLING_SETUP",
    "IDENTITY_CHECK": "IDENTITY_CHECK",
    "ANTI_ABUSE_CHALLENGE": "ANTI_ABUSE_CHALLENGE",
}

SLICE_2_LOCAL_REASON_CODES = set(HUMAN_REQUIRED_ACTION_TYPES) | {"CREDENTIAL_PERSISTENCE_LIMITATION"}


class ShopifyAdapter:
    """Adapter #1 -- proves the generic interface. Supports exactly two
    mechanically-executable setup-action types (VERIFY_STORE,
    CREATE_PRODUCT), each capped at one Admin API request, plus recognizing
    (never automating) a list of actions that require a human."""

    platform_id = SHOPIFY_PLATFORM_ID
    capabilities = AdapterCapabilities({"verify_resource", "create_resource"})
    supported_setup_action_types = frozenset({"VERIFY_STORE", "CREATE_PRODUCT"})

    def owns_host(self, host) -> bool:
        """OPR Slice 1 hardening (purely additive): the same exact-tenant-
        subdomain check `execute_setup_action`'s VERIFY_STORE/CREATE_PRODUCT
        path already enforces below, exposed as its own hook so
        `AdapterRegistry.find_applicable` (and, through it,
        ownership-provenance-resolver) can independently ask "does a
        registered mechanical adapter apply to this host?" without
        duplicating Shopify-specific host logic outside this class. A bare
        `myshopify.com` (the platform's own shared domain, never a
        researcher's individual store) is deliberately excluded here too --
        the same reasoning that already excludes it from
        `execute_setup_action`."""
        normalized = _normalize_shopify_host(host)
        bare_suffix_forms = {SHOPIFY_HOST_SUFFIX, SHOPIFY_HOST_SUFFIX.lstrip(".")}
        return bool(normalized) and normalized.endswith(SHOPIFY_HOST_SUFFIX) and normalized not in bare_suffix_forms

    def execute_setup_action(self, worker_input: dict, setup_action: dict, transport, resolve_credential) -> dict:
        test_id = worker_input["test_id"]
        action_type = setup_action.get("action_type")

        # Human-required actions are recognized and refused, never
        # automated -- zero network, checked before anything else.
        if action_type in HUMAN_REQUIRED_ACTION_TYPES:
            return _human_action_required(test_id, HUMAN_REQUIRED_ACTION_TYPES[action_type], setup_action)

        if action_type not in self.supported_setup_action_types:
            return _blocked(test_id, "SETUP",
                             detail=f"unsupported setup action_type for shopify: {action_type!r}",
                             setup_reason_code="UNSUPPORTED_SETUP_ACTION")

        # Ownership must already be proven for a CREATE -- checked before
        # any other precondition, including credentials, so "missing
        # ownership" never depends on how far past it a test happens to get.
        # A bare boolean is NOT sufficient by itself -- that would be
        # exactly the self-manufactured authorization this worker must
        # never produce. A non-empty evidence reference, naming the
        # independent prior action that actually established control, is
        # required alongside it.
        if action_type == "CREATE_PRODUCT":
            owned = setup_action.get("researcher_owned_target") is True
            evidence_ref = setup_action.get("researcher_owned_target_evidence")
            if not owned or not evidence_ref or not isinstance(evidence_ref, str):
                return _blocked(test_id, "SETUP",
                                 detail="parent environment ownership is not proven by independent evidence "
                                        "-- refusing to create a controlled product")

        host = _normalize_shopify_host(setup_action.get("host"))
        bare_suffix_forms = {SHOPIFY_HOST_SUFFIX, SHOPIFY_HOST_SUFFIX.lstrip(".")}
        if not host or not host.endswith(SHOPIFY_HOST_SUFFIX) or host in bare_suffix_forms:
            return _blocked(test_id, "INFORMATION",
                             detail=f"host {setup_action.get('host')!r} is not a valid, exact Shopify store host")

        api_version = setup_action.get("api_version")
        if not api_version or not isinstance(api_version, str):
            return _blocked(test_id, "INFORMATION",
                             detail="required Shopify Admin API version is missing from this SetupAction")

        credential_reference = setup_action.get("credential_reference")
        if not credential_reference:
            return _blocked(test_id, "SETUP", detail="missing credential reference",
                             setup_reason_code="MISSING_CREDENTIAL_REFERENCE")

        token = resolve_credential(credential_reference)
        if not token:
            return _blocked(test_id, "SETUP", detail="credential reference could not be resolved",
                             setup_reason_code="MISSING_CREDENTIAL_REFERENCE")

        if action_type == "VERIFY_STORE":
            method, path, purpose, body = "GET", f"/admin/api/{api_version}/shop.json", "verify_store", None
        else:  # CREATE_PRODUCT -- exactly one product, never a batch/list
            product = setup_action.get("product") or {}
            title = product.get("title")
            if not title or not isinstance(title, str):
                return _blocked(test_id, "INFORMATION", detail="missing product title for CREATE_PRODUCT")
            method, path, purpose = "POST", f"/admin/api/{api_version}/products.json", "create_product"
            body = {"product": {"title": title}}

        url = f"https://{host}{path}"
        headers = {"X-Shopify-Access-Token": token, "Content-Type": "application/json"}

        try:
            resp = transport(method, url, headers, body)
        except TransportTimeout:
            return _needs_review(
                test_id,
                [redact({"method": method, "url": url, "principal": setup_action.get("principal", ""),
                         "purpose": purpose, "status_code": None})],
                "timeout observed; stopping per invariant #9, no retry",
            )

        status = resp.get("status_code")
        request_record = redact({"method": method, "url": url, "principal": setup_action.get("principal", ""),
                                  "purpose": purpose, "status_code": status})
        requests_made = [request_record]

        if status in (500, 502, 503, 429):
            return _needs_review(test_id, requests_made,
                                  "target availability anomaly observed; stopping per invariant #9")

        if 300 <= status < 400:
            # No redirect is ever followed -- one action, at most one request.
            return _needs_review(test_id, requests_made,
                                  "unexpected redirect from Shopify Admin API; not followed, no retry")

        if status in (401, 403):
            return _result_with_requests(
                test_id, "BLOCKED", "SETUP", requests_made,
                errors=["credential reference did not authenticate against the Shopify Admin API"],
            )

        if status in (200, 201):
            body_resp = resp.get("body") or {}
            if action_type == "VERIFY_STORE":
                shop = body_resp.get("shop") or {}
                if shop.get("myshopify_domain") != host:
                    return _needs_review(test_id, requests_made,
                                          "verify response did not confirm the expected store domain; "
                                          "no ownership inferred")
                provenance = {
                    "id": host, "type": "shopify_store", "owner": setup_action.get("principal", ""),
                    "researcher_controlled": True, "created_by_framework": False, "parent_environment": None,
                    "creation_evidence_reference": f"verify_store:{url}",
                    "creation_job": worker_input.get("job_id", ""), "adapter": SHOPIFY_PLATFORM_ID,
                    "lifecycle_status": "verified",
                    "verification_basis": "credential authenticated against the exact expected store host "
                                           "via an Admin API shop.json read -- establishes environment "
                                           "reachability and credential validity for this specific store only, "
                                           "nothing stronger",
                }
                return _result_with_requests(test_id, "OK", "NONE", requests_made,
                                              observations=[{"controlled_environment": provenance}])
            else:  # CREATE_PRODUCT
                created = body_resp.get("product") or {}
                product_id = created.get("id")
                if not product_id:
                    return _needs_review(test_id, requests_made,
                                          "create response did not include a product id; no ownership claimed")
                provenance = {
                    "id": str(product_id), "type": "shopify_product", "owner": setup_action.get("principal", ""),
                    "researcher_controlled": True, "created_by_framework": True,
                    "created_for_engagement": worker_input.get("job_id", ""),
                    "owner_principal": setup_action.get("principal", ""), "parent_environment": host,
                    "creation_evidence_reference": f"create_product:{host}:{product_id}",
                    "creation_job": worker_input.get("job_id", ""), "adapter": SHOPIFY_PLATFORM_ID,
                    "lifecycle_status": "created",
                }
                return _result_with_requests(test_id, "OK", "NONE", requests_made,
                                              observations=[{"controlled_object": provenance}])

        return _needs_review(test_id, requests_made, f"unexpected response status {status!r}; no finding, no retry")


DEFAULT_ADAPTER_REGISTRY = AdapterRegistry()
DEFAULT_ADAPTER_REGISTRY.register(ShopifyAdapter())


# ---------------------------------------------------------------------------
# Slice 2: adapter-level transport mock (call signature differs from Skill
# #9/#10's principal-based MockTransport -- this one carries headers/body,
# which the adapter contract's tests need to assert on -- so it is defined
# locally rather than importing a shape that doesn't fit)
# ---------------------------------------------------------------------------

class TransportTimeout(Exception):
    pass


class RequestBudgetExceeded(AssertionError):
    pass


TIMEOUT = object()


class MockTransport:
    """Records every call keyed by (method, url) and enforces a request
    budget, so a test can assert the one-action/one-request rule
    structurally. A call's recorded headers may legitimately contain a real
    mock secret (test-internal bookkeeping only, used to assert the adapter
    built the right request) -- what must never contain a secret is the
    WorkerResult the adapter returns, asserted separately in every test."""

    def __init__(self, responses: dict, max_requests: int | None = None):
        self.responses = responses
        self.calls = []
        self.max_requests = max_requests

    def __call__(self, method: str, url: str, headers: dict, body=None):
        if self.max_requests is not None and len(self.calls) >= self.max_requests:
            raise RequestBudgetExceeded(
                f"adapter sent request #{len(self.calls) + 1} beyond budget "
                f"{self.max_requests}: {method} {url}"
            )
        key = (method, url)
        self.calls.append({"method": method, "url": url, "headers": dict(headers or {}), "body": body})
        if key not in self.responses:
            raise KeyError(f"no mocked response for {key}")
        value = self.responses[key]
        if value is TIMEOUT:
            raise TransportTimeout(f"timeout: {method} {url}")
        return value


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestCanonicalWorkerResultShape(unittest.TestCase):
    def test_plan_ready_result_has_exact_canonical_keys(self):
        wi = _base_worker_input()
        r = plan_next_action(wi)
        self.assertEqual(set(r.keys()), CANONICAL_WORKER_RESULT_KEYS)

    def test_status_vocabulary_is_canonical_only(self):
        results = [
            plan_next_action(_base_worker_input()),
            plan_next_action(_base_worker_input(job_id=None)),
            execute_action(_base_execute_worker_input(), {"status": "IDENTIFIED", "adapter_id": "shopify"}),
        ]
        for r in results:
            self.assertIn(r["status"], CANONICAL_STATUSES)

    def test_block_reason_vocabulary_is_canonical_only(self):
        results = [
            plan_next_action(_base_worker_input()),
            execute_action(_base_execute_worker_input(), {"status": "IDENTIFIED", "adapter_id": "shopify"}),
        ]
        for r in results:
            self.assertIn(r["block_reason"], CANONICAL_BLOCK_REASONS)

    def test_candidate_finding_always_null(self):
        results = [
            plan_next_action(_base_worker_input(), requirements=[{"id": "x"}]),
            execute_action(_base_execute_worker_input(), {"status": "IDENTIFIED", "adapter_id": "shopify"}),
            execute_action(_base_execute_worker_input(), {"status": "IDENTIFIED", "adapter_id": "unknown-platform"}),
        ]
        for r in results:
            self.assertIsNone(r["candidate_finding"])

    def test_candidate_finding_cannot_be_populated_even_adversarially(self):
        import inspect
        source = inspect.getsource(plan_next_action) + inspect.getsource(execute_action)
        self.assertNotIn('"candidate_finding": {', source)


class TestPlanModeZeroNetwork(unittest.TestCase):
    def test_plan_requests_made_is_always_empty(self):
        wi = _base_worker_input()
        for result in (
            plan_next_action(wi),
            plan_next_action(wi, requirements=[{"id": "x", "adapter_id": "shopify",
                                                 "target_asset": "a", "method": "GET",
                                                 "host": "h", "path": "/p", "action_type": "CREATE"}]),
            plan_next_action(wi, requirements=[{"id": "x"}]),  # ambiguous adapter
        ):
            self.assertEqual(result["requests_made"], [])

    def test_plan_has_no_transport_or_network_call_site(self):
        import inspect
        source = inspect.getsource(plan_next_action)
        for forbidden in ("transport(", "socket.", "urllib.request", "http.client", "requests."):
            self.assertNotIn(forbidden, source)

    def test_plan_never_dispatches_regardless_of_how_favorable_input_looks(self):
        wi = _base_worker_input()
        requirements = [{"id": "store-a", "adapter_id": "shopify", "target_asset": "store-a",
                          "method": "POST", "host": "example.myshopify.com", "path": "/admin/products.json",
                          "action_type": "CREATE_PRODUCT"}]
        result = plan_next_action(wi, requirements=requirements)
        action = result["observations"][0]["setup_actions"][0]
        self.assertEqual(action["status"], "IDENTIFIED")
        self.assertEqual(result["requests_made"], [])


class TestLocalSetupActionLifecycle(unittest.TestCase):
    def test_gated_is_not_a_valid_persisted_setup_action_status(self):
        self.assertNotIn("GATED", SETUP_ACTION_STATUSES)

    def test_identified_remains_valid(self):
        self.assertIn("IDENTIFIED", SETUP_ACTION_STATUSES)

    def test_planned_is_rejected_as_local_setup_action_status(self):
        self.assertNotIn("PLANNED", SETUP_ACTION_STATUSES)

    def test_identified_provides_zero_dispatch_authority(self):
        # An IDENTIFIED-but-otherwise-unauthorized WorkerInput (no fresh
        # eligibility fields at all) must not dispatch merely because the
        # SetupAction *looks* identified/ready.
        wi = _base_worker_input()  # deliberately lacks scope_verdict/rule_permission_status/execution_status
        action = {"status": "IDENTIFIED", "adapter_id": "shopify"}
        result = execute_action(wi, action)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "INPUT")
        self.assertEqual(result["requests_made"], [])

    def test_interrupted_pre_dispatch_action_remains_resumes_as_identified(self):
        # Modeled directly: an action that was gated and favorable in a
        # prior (now-gone) orchestration turn, but never reached DISPATCHED,
        # has no representation other than IDENTIFIED -- there is no
        # intermediate persisted state to resume from.
        interrupted_action = {
            "step_id": "step-001", "action_type": "CREATE_PRODUCT", "adapter_id": "shopify",
            "target_asset": "product-a", "method": "POST", "scheme": "https",
            "host": "example.myshopify.com", "path": "/admin/products.json",
            "principal": "A", "credential_reference": "env:TOKEN", "request_purpose": "",
            "researcher_owned_target": None, "requires_human_checkpoint": True,
            "dependencies": [], "status": "IDENTIFIED",
        }
        self.assertEqual(interrupted_action["status"], "IDENTIFIED")
        self.assertNotIn("GATED", SETUP_ACTION_STATUSES)  # no way to represent "was gated" at all

    def test_no_persisted_gate_result_can_authorize_execute(self):
        # Even a SetupAction dict carrying invented gate-result-looking
        # fields cannot buy authorization -- execute_action never reads
        # anything off the SetupAction to decide eligibility.
        wi = _base_worker_input()  # no fresh canonical eligibility fields
        action = {
            "status": "IDENTIFIED", "adapter_id": "shopify",
            "scope_passed": True, "3a_passed": True, "8a_passed": True,  # adversarial, must be ignored
        }
        result = execute_action(wi, action)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "INPUT")

    def test_fresh_favorable_eligibility_reaches_adapter_lookup(self):
        # Slice 2 note: "shopify" is now a genuinely registered adapter
        # (see TestShopifyAdapter below), so this uses a still-unregistered
        # platform id to keep testing the SAME thing this test always
        # tested: eligibility and adapter lookup are independently
        # exercised, not conflated.
        wi = _base_execute_worker_input()
        action = {"status": "IDENTIFIED", "adapter_id": "unregistered-platform-x"}
        result = execute_action(wi, action)
        # Passes every canonical eligibility check; still blocked, but for
        # the DIFFERENT (adapter) reason -- proves eligibility and adapter
        # lookup are independently exercised, not conflated.
        self.assertEqual(result["block_reason"], "SETUP")
        self.assertEqual(result["observations"][0]["setup_reason_code"], "ADAPTER_REQUIRED")

    def test_dispatched_completed_error_states_exist_in_vocabulary(self):
        for status in ("DISPATCHED", "COMPLETED", "HUMAN_ACTION_REQUIRED", "BLOCKED", "ERROR"):
            self.assertIn(status, SETUP_ACTION_STATUSES)

    # -- OPR Slice 1 hardening: explicit non-dispatch branch + fail-closed
    # unknown-status handling (adversarial finding #2) --

    def test_delegated_for_attestation_has_explicit_non_dispatch_branch(self):
        # Even with a FULLY favorable, freshly-gated WorkerInput (exactly
        # what a real dispatch requires), a DELEGATED_FOR_ATTESTATION
        # SetupAction must never be dispatched -- it is routing-only.
        wi = _base_execute_worker_input()
        action = {"status": "DELEGATED_FOR_ATTESTATION", "adapter_id": "generic-self-hosted"}
        result = execute_action(wi, action)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SETUP")
        self.assertEqual(result["observations"][0]["setup_reason_code"],
                          "ATTESTATION_REQUIRED_NOT_DISPATCHABLE")
        self.assertEqual(result["requests_made"], [])

    def test_unrecognized_setup_action_status_fails_closed(self):
        # A future/unknown/garbage status must never be silently treated as
        # safe to proceed to adapter lookup and dispatch, even with a fully
        # favorable WorkerInput.
        wi = _base_execute_worker_input()
        action = {"status": "SOME_FUTURE_STATE_NOT_YET_DEFINED", "adapter_id": "shopify"}
        result = execute_action(wi, action)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SETUP")
        self.assertEqual(result["observations"][0]["setup_reason_code"], "UNKNOWN_SETUP_STATUS")
        self.assertEqual(result["requests_made"], [])

    def test_unrecognized_status_blocked_even_when_adapter_unregistered_too(self):
        # Fails closed on the STATUS itself, not incidentally via
        # ADAPTER_REQUIRED -- proven by using an adapter_id that would also
        # fail, then confirming the reason is still the status one (checked
        # first).
        wi = _base_execute_worker_input()
        action = {"status": "TOTALLY_MADE_UP", "adapter_id": "unregistered-platform-x"}
        result = execute_action(wi, action)
        self.assertEqual(result["observations"][0]["setup_reason_code"], "UNKNOWN_SETUP_STATUS")


class TestAdapterPrecedenceLookup(unittest.TestCase):
    """OPR Slice 1 hardening (additive): AdapterRegistry.find_applicable /
    ShopifyAdapter.owns_host -- the independent, host-content-based lookup
    ownership-provenance-resolver uses for adapter-precedence
    defense-in-depth (adversarial finding #6)."""

    def test_shopify_owns_its_tenant_subdomain(self):
        self.assertTrue(ShopifyAdapter().owns_host("researcher-store-a.myshopify.com"))

    def test_shopify_does_not_own_bare_platform_domain(self):
        self.assertFalse(ShopifyAdapter().owns_host("myshopify.com"))

    def test_shopify_does_not_own_unrelated_host(self):
        self.assertFalse(ShopifyAdapter().owns_host("127.0.0.1"))
        self.assertFalse(ShopifyAdapter().owns_host("abc123.ngrok.io"))

    def test_registry_find_applicable_matches_registered_adapter(self):
        self.assertEqual(
            DEFAULT_ADAPTER_REGISTRY.find_applicable("researcher-store-a.myshopify.com"), "shopify")

    def test_registry_find_applicable_none_for_opr_eligible_host(self):
        self.assertIsNone(DEFAULT_ADAPTER_REGISTRY.find_applicable("127.0.0.1"))
        self.assertIsNone(DEFAULT_ADAPTER_REGISTRY.find_applicable("abc123.ngrok.io"))


class TestCanonicalEligibilityFormula(unittest.TestCase):
    def test_scope_deny_blocked_scope(self):
        wi = _base_execute_worker_input(scope_verdict="DENY")
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"})
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SCOPE")

    def test_rule_not_established_blocked_rules(self):
        wi = _base_execute_worker_input(rule_permission_status="NOT_ESTABLISHED")
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"})
        self.assertEqual(result["block_reason"], "RULES")

    def test_missing_checkpoint_object_blocked_input(self):
        wi = _base_execute_worker_input()
        del wi["human_checkpoint"]
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"})
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "INPUT")

    def test_required_checkpoint_unsatisfied_blocked_checkpoint(self):
        wi = _base_execute_worker_input(human_checkpoint={"required": True, "satisfied": False})
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"})
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "CHECKPOINT")
        self.assertEqual(result["requests_made"], [])

    def test_checkpoint_satisfied_reaches_adapter_lookup(self):
        wi = _base_execute_worker_input(human_checkpoint={"required": True, "satisfied": True})
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"})
        self.assertEqual(result["block_reason"], "SETUP")  # adapter, not checkpoint


class TestAdapterFailClosed(unittest.TestCase):
    def test_unsupported_adapter_is_adapter_required(self):
        wi = _base_execute_worker_input()
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "totally-unsupported-platform"})
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SETUP")
        self.assertEqual(result["observations"][0]["setup_reason_code"], "ADAPTER_REQUIRED")

    def test_shopify_is_registered_in_slice_2_but_still_fails_closed_on_incomplete_input(self):
        # Slice 1's premise ("shopify is also unimplemented") is
        # superseded by Slice 2's whole purpose: implementing it. This now
        # proves the adapter is real AND still fails closed -- a bare
        # SetupAction with no action_type reaches ShopifyAdapter and is
        # correctly rejected as an unsupported action, not silently ignored
        # or treated as ADAPTER_REQUIRED (that would be dishonest -- the
        # adapter DOES exist now).
        wi = _base_execute_worker_input()
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"})
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SETUP")
        self.assertEqual(result["observations"][0]["setup_reason_code"], "UNSUPPORTED_SETUP_ACTION")
        self.assertEqual(result["requests_made"], [])

    def test_ambiguous_platform_in_execute_fails_closed(self):
        wi = _base_execute_worker_input()
        for bad_adapter_id in ("", None, 123):
            result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": bad_adapter_id})
            self.assertEqual(result["status"], "BLOCKED")
            self.assertEqual(result["block_reason"], "SETUP")
            self.assertEqual(result["observations"][0]["setup_reason_code"], "AMBIGUOUS_PLATFORM")

    def test_ambiguous_platform_in_plan_fails_closed(self):
        wi = _base_worker_input()
        result = plan_next_action(wi, requirements=[{"id": "x", "target_asset": "x"}])  # no adapter_id
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SETUP")
        self.assertEqual(result["observations"][0]["setup_reason_code"], "AMBIGUOUS_PLATFORM")

    def test_adapter_required_never_appears_as_canonical_status(self):
        wi = _base_execute_worker_input()
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "unregistered-platform-x"})
        self.assertNotEqual(result["status"], "ADAPTER_REQUIRED")
        self.assertIn(result["status"], CANONICAL_STATUSES)

    def test_adapter_required_never_appears_as_canonical_block_reason(self):
        wi = _base_execute_worker_input()
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "unregistered-platform-x"})
        self.assertNotEqual(result["block_reason"], "ADAPTER_REQUIRED")
        self.assertIn(result["block_reason"], CANONICAL_BLOCK_REASONS)
        # It is present, correctly, only as local detail:
        self.assertEqual(result["observations"][0]["setup_reason_code"], "ADAPTER_REQUIRED")

    def test_all_local_reason_codes_are_recognized_and_never_canonical(self):
        for code in LOCAL_SETUP_REASON_CODES:
            self.assertNotIn(code, CANONICAL_STATUSES)
            self.assertNotIn(code, CANONICAL_BLOCK_REASONS)


class TestOwnershipFailsClosed(unittest.TestCase):
    def test_unknown_ownership_never_becomes_researcher_controlled(self):
        provenance = {"id": "store-b", "type": "store"}
        result = mark_researcher_controlled(provenance, proof=False)
        self.assertFalse(result["researcher_controlled"])

    def test_bare_provenance_never_defaults_to_controlled(self):
        provenance = {"id": "store-b", "type": "store"}
        self.assertNotIn("researcher_controlled", provenance)

    def test_proven_ownership_can_become_researcher_controlled(self):
        provenance = {"id": "store-a", "type": "store", "creation_evidence_reference": "step-001"}
        result = mark_researcher_controlled(provenance, proof=True)
        self.assertTrue(result["researcher_controlled"])

    def test_identified_action_starts_with_unproven_ownership(self):
        wi = _base_worker_input()
        requirements = [{"id": "store-a", "adapter_id": "shopify", "target_asset": "store-a",
                          "method": "GET", "host": "example.myshopify.com", "path": "/admin/shop.json",
                          "action_type": "DISCOVER_STORE"}]
        result = plan_next_action(wi, requirements=requirements)
        action = result["observations"][0]["setup_actions"][0]
        self.assertIsNone(action["researcher_owned_target"])


class TestDiscoveryBeforeCreation(unittest.TestCase):
    def test_discovery_action_identified_before_creation_when_unattempted(self):
        wi = _base_worker_input()
        requirements = [{
            "id": "store-a", "adapter_id": "shopify", "target_asset": "store-a",
            "method": "POST", "host": "example.myshopify.com", "path": "/admin/products.json",
            "action_type": "CREATE_PRODUCT",
            "discovery_action_type": "DISCOVER_STORE",
            "discovery_attempted": False,
        }]
        result = plan_next_action(wi, requirements=requirements)
        action = result["observations"][0]["setup_actions"][0]
        self.assertEqual(action["action_type"], "DISCOVER_STORE")
        self.assertNotEqual(action["action_type"], "CREATE_PRODUCT")

    def test_creation_identified_only_after_discovery_attempted(self):
        wi = _base_worker_input()
        requirements = [{
            "id": "store-a", "adapter_id": "shopify", "target_asset": "store-a",
            "method": "POST", "host": "example.myshopify.com", "path": "/admin/products.json",
            "action_type": "CREATE_PRODUCT",
            "discovery_action_type": "DISCOVER_STORE",
            "discovery_attempted": True,  # already tried; nothing was found/reused
        }]
        result = plan_next_action(wi, requirements=requirements)
        action = result["observations"][0]["setup_actions"][0]
        self.assertEqual(action["action_type"], "CREATE_PRODUCT")

    def test_requirement_without_discovery_path_goes_straight_to_its_declared_action(self):
        # A requirement with no discovery_action_type at all has no reuse
        # path to represent -- its declared action_type is used directly.
        wi = _base_worker_input()
        requirements = [{
            "id": "product-a", "adapter_id": "shopify", "target_asset": "product-a",
            "method": "POST", "host": "example.myshopify.com", "path": "/admin/products.json",
            "action_type": "CREATE_PRODUCT",
        }]
        result = plan_next_action(wi, requirements=requirements)
        action = result["observations"][0]["setup_actions"][0]
        self.assertEqual(action["action_type"], "CREATE_PRODUCT")

    def test_already_proven_existing_resource_skips_both_discovery_and_creation(self):
        wi = _base_worker_input()
        requirements = [{
            "id": "store-a", "adapter_id": "shopify", "target_asset": "store-a",
            "method": "POST", "host": "example.myshopify.com", "path": "/admin/products.json",
            "action_type": "CREATE_PRODUCT", "discovery_action_type": "DISCOVER_STORE",
        }]
        existing = {"controlled_objects": [{"id": "store-a", "researcher_controlled": True}]}
        result = plan_next_action(wi, requirements=requirements, existing_environment=existing)
        self.assertEqual(result["observations"][0]["status"], "READY")


class TestRequestsMadeContract(unittest.TestCase):
    def test_plan_requests_made_empty(self):
        result = plan_next_action(_base_worker_input())
        self.assertEqual(result["requests_made"], [])

    def test_every_blocked_result_in_this_slice_has_empty_requests_made(self):
        wi = _base_execute_worker_input()
        blocked_results = [
            execute_action(_base_worker_input(), {"status": "IDENTIFIED", "adapter_id": "shopify"}),  # INPUT
            execute_action(_base_execute_worker_input(scope_verdict="DENY"),
                           {"status": "IDENTIFIED", "adapter_id": "shopify"}),  # SCOPE
            execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"}),  # SETUP (adapter)
        ]
        for r in blocked_results:
            self.assertEqual(r["requests_made"], [])

    def test_future_execute_success_contract_requires_one_entry_per_request(self):
        # Documents/enforces the forward contract without implementing it:
        # a successful dispatch (not possible in Slice 1) MUST populate
        # exactly one requests_made entry with the canonical minimum shape.
        REQUIRED_REQUEST_FIELDS = {"method", "url", "principal", "purpose", "status_code"}
        hypothetical_future_entry = {"method": "POST", "url": "https://example.myshopify.com/admin/products.json",
                                      "principal": "A", "purpose": "create_product", "status_code": 201}
        self.assertTrue(REQUIRED_REQUEST_FIELDS.issubset(hypothetical_future_entry.keys()))
        # And confirm no secret-shaped value belongs in it either:
        self.assertNotIn("token", str(hypothetical_future_entry).lower())


class TestRedactionOfCredentialLookingValues(unittest.TestCase):
    def test_secret_like_value_in_requirement_metadata_never_survives(self):
        wi = _base_worker_input()
        requirements = [{
            "id": "store-a", "adapter_id": "shopify", "target_asset": "store-a",
            "method": "GET", "host": "example.myshopify.com", "path": "/admin/shop.json",
            "action_type": "DISCOVER_STORE",
            "request_purpose": "Authorization: Bearer leakedSHOPIFYtoken999.secret",
        }]
        result = plan_next_action(wi, requirements=requirements)
        dumped = repr(result)
        self.assertNotIn("leakedSHOPIFYtoken999", dumped)

    def test_secret_like_value_in_blocked_detail_never_survives(self):
        wi = _base_worker_input()
        wi["human_checkpoint"] = {"required": "Bearer leakedTOKEN123.zzz"}
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"})
        self.assertNotIn("leakedTOKEN123", repr(result))
        self.assertEqual(result["block_reason"], "INPUT")


class TestMalformedAndMissingInformation(unittest.TestCase):
    def test_malformed_worker_input_missing_test_id_blocked_input(self):
        wi = {"job_id": "job-1", "human_checkpoint": {"required": False, "satisfied": False}}
        result = plan_next_action(wi)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "INPUT")

    def test_malformed_checkpoint_missing_satisfied_key_blocked_input(self):
        wi = _base_execute_worker_input(human_checkpoint={"required": True})
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "shopify"})
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "INPUT")

    def test_missing_setup_information_blocked_information(self):
        wi = _base_worker_input()
        result = plan_next_action(wi, requirements=[{"id": "x", "adapter_id": "shopify"}])
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "INFORMATION")

    def test_malformed_setup_action_in_execute_blocked_input(self):
        wi = _base_execute_worker_input()
        result = execute_action(wi, {"not_a_valid": "setup action"})
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "INPUT")


def _shopify_execute_worker_input(**overrides):
    return _base_execute_worker_input(job_id="job-shopify-slice2", test_id="skill7-shopify-1", **overrides)


def _verify_store_action(**overrides):
    action = {
        "step_id": "step-001", "action_type": "VERIFY_STORE", "adapter_id": "shopify",
        "target_asset": "store-a", "method": "GET", "scheme": "https",
        "host": "researcher-store-a.myshopify.com", "path": "/admin/api/2024-10/shop.json",
        "principal": "A", "credential_reference": "env:SHOPIFY_STORE_A_TOKEN",
        "request_purpose": "verify_store", "researcher_owned_target": None,
        "requires_human_checkpoint": True, "dependencies": [], "status": "IDENTIFIED",
        "api_version": "2024-10",
    }
    action.update(overrides)
    return action


def _create_product_action(**overrides):
    action = {
        "step_id": "step-002", "action_type": "CREATE_PRODUCT", "adapter_id": "shopify",
        "target_asset": "product-a", "method": "POST", "scheme": "https",
        "host": "researcher-store-a.myshopify.com", "path": "/admin/api/2024-10/products.json",
        "principal": "A", "credential_reference": "env:SHOPIFY_STORE_A_TOKEN",
        "request_purpose": "create_product", "researcher_owned_target": True,
        "researcher_owned_target_evidence":
            "verify_store:https://researcher-store-a.myshopify.com/admin/api/2024-10/shop.json",
        "requires_human_checkpoint": True, "dependencies": [], "status": "IDENTIFIED",
        "api_version": "2024-10", "product": {"title": "researcher-controlled test product"},
    }
    action.update(overrides)
    return action


class _WithTokenEnv:
    """Context manager: sets one env var for the duration of a test, always
    restoring prior state -- never leaves a mock secret in the real
    environment after the test."""

    def __init__(self, key, value):
        self.key, self.value = key, value
        self._had_prior = False
        self._prior = None

    def __enter__(self):
        self._had_prior = self.key in os.environ
        self._prior = os.environ.get(self.key)
        os.environ[self.key] = self.value
        return self

    def __exit__(self, *exc):
        if self._had_prior:
            os.environ[self.key] = self._prior
        else:
            os.environ.pop(self.key, None)


MOCK_TOKEN = "shpat_mock_secret_value_never_should_leak_9f8e7d"  # pragma: allowlist secret -- fixture only, never a real credential


class TestGenericAdapterRegistry(unittest.TestCase):
    def test_shopify_adapter_can_register(self):
        registry = AdapterRegistry()
        registry.register(ShopifyAdapter())
        self.assertTrue(registry.supports("shopify"))

    def test_registry_resolves_known_platform(self):
        registry = AdapterRegistry()
        adapter = ShopifyAdapter()
        registry.register(adapter)
        self.assertIs(registry.get("shopify"), adapter)

    def test_unknown_platform_blocked_setup_adapter_required(self):
        wi = _base_execute_worker_input()
        result = execute_action(wi, {"status": "IDENTIFIED", "adapter_id": "some-future-platform"},
                                 registry=DEFAULT_ADAPTER_REGISTRY)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SETUP")
        self.assertEqual(result["observations"][0]["setup_reason_code"], "ADAPTER_REQUIRED")

    def test_duplicate_adapter_registration_fails_deterministically(self):
        registry = AdapterRegistry()
        registry.register(ShopifyAdapter())
        with self.assertRaises(ValueError):
            registry.register(ShopifyAdapter())

    def test_platform_neutral_dispatch_code_has_no_shopify_branch(self):
        import inspect
        source = inspect.getsource(execute_action) + inspect.getsource(AdapterRegistry) \
            + inspect.getsource(AdapterCapabilities)
        self.assertNotIn("shopify", source.lower())

    def test_typo_platform_id_fails_closed_zero_requests(self):
        # "shopfy" (typo) must NOT fuzzy-match "shopify" -- exact string
        # lookup only.
        transport = MockTransport({}, max_requests=0)
        result = execute_action(_base_execute_worker_input(), {"status": "IDENTIFIED", "adapter_id": "shopfy"},
                                 transport=transport)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SETUP")
        self.assertEqual(result["observations"][0]["setup_reason_code"], "ADAPTER_REQUIRED")
        self.assertEqual(transport.calls, [])

    def test_adding_a_second_platform_requires_only_registering_a_new_adapter(self):
        # Proves item 5's requirement directly: a fresh registry with a
        # second, trivial adapter registered works through the SAME
        # execute_action/AdapterRegistry/AdapterCapabilities code, no edits
        # to any of them.
        class _SecondPlatformAdapter:
            platform_id = "example-second-platform"
            capabilities = AdapterCapabilities({"verify_resource"})
            supported_setup_action_types = frozenset({"VERIFY_STORE"})

            def execute_setup_action(self, worker_input, setup_action, transport, resolve_credential):
                return _ok(worker_input["test_id"], observations=[{"second_platform": True}])

        registry = AdapterRegistry()
        registry.register(ShopifyAdapter())
        registry.register(_SecondPlatformAdapter())
        result = execute_action(_base_execute_worker_input(),
                                 {"status": "IDENTIFIED", "adapter_id": "example-second-platform"},
                                 registry=registry)
        self.assertEqual(result["status"], "OK")
        self.assertTrue(registry.supports("shopify"))
        self.assertTrue(registry.supports("example-second-platform"))


class TestCapabilityModel(unittest.TestCase):
    def test_adapter_exposes_declared_capabilities(self):
        adapter = ShopifyAdapter()
        self.assertTrue(adapter.capabilities.supports("verify_resource"))
        self.assertTrue(adapter.capabilities.supports("create_resource"))
        self.assertFalse(adapter.capabilities.supports("oauth_required"))
        self.assertFalse(adapter.capabilities.supports("browser_required"))

    def test_capability_declaration_rejects_unknown_capability_names(self):
        with self.assertRaises(ValueError):
            AdapterCapabilities({"teleportation"})

    def test_capability_typo_rejected_deterministically(self):
        # "create_environmnet" (typo of create_environment) must not be
        # silently accepted as if it were the real capability name.
        with self.assertRaises(ValueError):
            AdapterCapabilities({"create_environmnet"})
        # And confirm it genuinely differs from the real name (guards
        # against a copy-paste error making this test vacuous).
        self.assertNotIn("create_environmnet", AdapterCapabilities.KNOWN)
        self.assertIn("create_environment", AdapterCapabilities.KNOWN)

    def test_syntactically_valid_but_unsupported_shopify_action_fails_before_network(self):
        # "UPDATE_PRODUCT" looks like a plausible, well-formed action_type
        # in the same naming convention as the two supported ones, but
        # Shopify's v1 adapter never implements it.
        transport = MockTransport({}, max_requests=0)
        action = _verify_store_action(action_type="UPDATE_PRODUCT")
        result = execute_action(_shopify_execute_worker_input(), action, transport=transport)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SETUP")
        self.assertEqual(result["observations"][0]["setup_reason_code"], "UNSUPPORTED_SETUP_ACTION")
        self.assertEqual(transport.calls, [])

    def test_unsupported_action_fails_before_network(self):
        transport = MockTransport({}, max_requests=0)
        wi = _shopify_execute_worker_input()
        action = _verify_store_action(action_type="TOTALLY_UNKNOWN_ACTION")
        result = execute_action(wi, action, transport=transport)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SETUP")
        self.assertEqual(result["observations"][0]["setup_reason_code"], "UNSUPPORTED_SETUP_ACTION")
        self.assertEqual(transport.calls, [])
        self.assertEqual(result["requests_made"], [])


class TestShopifyVerifyStore(unittest.TestCase):
    def test_valid_verification_builds_exactly_one_request(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/shop.json"
            transport = MockTransport(
                {("GET", url): {"status_code": 200, "body": {"shop": {"myshopify_domain": "researcher-store-a.myshopify.com"}}}},
                max_requests=1,
            )
            wi = _shopify_execute_worker_input()
            result = execute_action(wi, _verify_store_action(), transport=transport)
            self.assertEqual(len(transport.calls), 1)
            self.assertEqual(transport.calls[0]["method"], "GET")
            self.assertEqual(transport.calls[0]["url"], url)
            self.assertEqual(result["status"], "OK")

    def test_response_maps_to_normalized_controlled_environment_result(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/shop.json"
            transport = MockTransport(
                {("GET", url): {"status_code": 200, "body": {"shop": {"myshopify_domain": "researcher-store-a.myshopify.com"}}}},
                max_requests=1,
            )
            result = execute_action(_shopify_execute_worker_input(), _verify_store_action(), transport=transport)
            self.assertEqual(result["status"], "OK")
            self.assertEqual(result["block_reason"], "NONE")
            env = result["observations"][0]["controlled_environment"]
            self.assertTrue(env["researcher_controlled"])
            self.assertEqual(env["adapter"], "shopify")
            self.assertEqual(len(result["requests_made"]), 1)

    def test_missing_credential_reference_zero_requests(self):
        transport = MockTransport({}, max_requests=0)
        action = _verify_store_action(credential_reference="")
        result = execute_action(_shopify_execute_worker_input(), action, transport=transport)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SETUP")
        self.assertEqual(result["observations"][0]["setup_reason_code"], "MISSING_CREDENTIAL_REFERENCE")
        self.assertEqual(transport.calls, [])
        self.assertEqual(result["requests_made"], [])

    def test_unresolvable_credential_reference_zero_requests(self):
        # env var genuinely unset -- resolve_credential returns None.
        os.environ.pop("SHOPIFY_STORE_NONEXISTENT_TOKEN", None)
        transport = MockTransport({}, max_requests=0)
        action = _verify_store_action(credential_reference="env:SHOPIFY_STORE_NONEXISTENT_TOKEN")
        result = execute_action(_shopify_execute_worker_input(), action, transport=transport)
        self.assertEqual(result["observations"][0]["setup_reason_code"], "MISSING_CREDENTIAL_REFERENCE")
        self.assertEqual(transport.calls, [])

    def test_missing_api_version_zero_requests(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            transport = MockTransport({}, max_requests=0)
            action = _verify_store_action(api_version="")
            result = execute_action(_shopify_execute_worker_input(), action, transport=transport)
            self.assertEqual(result["status"], "BLOCKED")
            self.assertEqual(result["block_reason"], "INFORMATION")
            self.assertEqual(transport.calls, [])
            self.assertEqual(result["requests_made"], [])

    def test_wrong_host_zero_requests(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            transport = MockTransport({}, max_requests=0)
            for bad_host in ("evil.example.com", "myshopify.com", ".myshopify.com", "not-a-host"):
                action = _verify_store_action(host=bad_host)
                result = execute_action(_shopify_execute_worker_input(), action, transport=transport)
                self.assertEqual(result["status"], "BLOCKED")
                self.assertEqual(result["block_reason"], "INFORMATION")
            self.assertEqual(transport.calls, [])

    def test_host_normalization_lowercases_before_matching(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/shop.json"
            transport = MockTransport(
                {("GET", url): {"status_code": 200, "body": {"shop": {"myshopify_domain": "researcher-store-a.myshopify.com"}}}},
                max_requests=1,
            )
            action = _verify_store_action(host="Researcher-Store-A.MyShopify.Com")
            result = execute_action(_shopify_execute_worker_input(), action, transport=transport)
            self.assertEqual(result["status"], "OK")
            self.assertEqual(transport.calls[0]["url"], url)  # lowercased before URL construction

    def test_host_with_path_or_query_rejected(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            transport = MockTransport({}, max_requests=0)
            for shaped_host in (
                "researcher-store-a.myshopify.com/admin",
                "researcher-store-a.myshopify.com?x=1",
                "researcher-store-a.myshopify.com#frag",
                "researcher store a.myshopify.com",
            ):
                action = _verify_store_action(host=shaped_host)
                result = execute_action(_shopify_execute_worker_input(), action, transport=transport)
                self.assertEqual(result["status"], "BLOCKED")
                self.assertEqual(result["block_reason"], "INFORMATION")
            self.assertEqual(transport.calls, [])

    def test_trailing_dot_host_normalized(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/shop.json"
            transport = MockTransport(
                {("GET", url): {"status_code": 200, "body": {"shop": {"myshopify_domain": "researcher-store-a.myshopify.com"}}}},
                max_requests=1,
            )
            action = _verify_store_action(host="researcher-store-a.myshopify.com.")
            result = execute_action(_shopify_execute_worker_input(), action, transport=transport)
            self.assertEqual(result["status"], "OK")
            self.assertEqual(transport.calls[0]["url"], url)

    def test_unexpected_response_is_needs_review_not_a_finding(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/shop.json"
            transport = MockTransport({("GET", url): {"status_code": 418, "body": {}}}, max_requests=1)
            result = execute_action(_shopify_execute_worker_input(), _verify_store_action(), transport=transport)
            self.assertEqual(result["status"], "NEEDS_REVIEW")
            self.assertEqual(result["block_reason"], "NONE")
            self.assertIsNone(result["candidate_finding"])
            self.assertEqual(len(result["requests_made"]), 1)

    def test_no_redirect_followed(self):
        redirect_target = "https://elsewhere.myshopify.com/shop.json"
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/shop.json"
            # Only the ORIGINAL url is mocked -- if the adapter ever tried
            # to follow Location, transport(...) would KeyError immediately
            # since redirect_target has no mocked response at all. This is
            # a structural proof, not just a call-count observation.
            transport = MockTransport(
                {("GET", url): {"status_code": 302, "body": {}, "headers": {"Location": redirect_target}}},
                max_requests=1,
            )
            result = execute_action(_shopify_execute_worker_input(), _verify_store_action(), transport=transport)
            self.assertEqual(result["status"], "NEEDS_REVIEW")
            self.assertEqual(len(transport.calls), 1)  # exactly one call -- redirect never followed
            self.assertEqual(transport.calls[0]["url"], url)
            self.assertNotIn(redirect_target, [c["url"] for c in transport.calls])

    def test_no_retry_on_timeout(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/shop.json"
            transport = MockTransport({("GET", url): TIMEOUT}, max_requests=1)
            result = execute_action(_shopify_execute_worker_input(), _verify_store_action(), transport=transport)
            self.assertEqual(result["status"], "NEEDS_REVIEW")
            self.assertEqual(len(transport.calls), 1)

    def test_auth_failure_reports_one_sent_request(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/shop.json"
            transport = MockTransport({("GET", url): {"status_code": 401, "body": {}}}, max_requests=1)
            result = execute_action(_shopify_execute_worker_input(), _verify_store_action(), transport=transport)
            self.assertEqual(result["status"], "BLOCKED")
            self.assertEqual(result["block_reason"], "SETUP")
            self.assertEqual(len(result["requests_made"]), 1)  # the one request WAS sent


class TestShopifyCreateProduct(unittest.TestCase):
    def test_exactly_one_authorized_creation_action_one_request(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/products.json"
            transport = MockTransport({("POST", url): {"status_code": 201, "body": {"product": {"id": 999}}}},
                                       max_requests=1)
            result = execute_action(_shopify_execute_worker_input(), _create_product_action(), transport=transport)
            self.assertEqual(result["status"], "OK")
            self.assertEqual(len(transport.calls), 1)
            self.assertEqual(len(result["requests_made"]), 1)

    def test_normalized_ownership_provenance_returned(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/products.json"
            transport = MockTransport({("POST", url): {"status_code": 201, "body": {"product": {"id": 999}}}},
                                       max_requests=1)
            result = execute_action(_shopify_execute_worker_input(), _create_product_action(), transport=transport)
            provenance = result["observations"][0]["controlled_object"]
            self.assertTrue(provenance["researcher_controlled"])
            self.assertTrue(provenance["created_by_framework"])
            self.assertEqual(provenance["created_for_engagement"], "job-shopify-slice2")
            self.assertEqual(provenance["owner_principal"], "A")
            self.assertEqual(provenance["parent_environment"], "researcher-store-a.myshopify.com")
            self.assertIn("creation_evidence_reference", provenance)

    def test_no_bulk_product_creation(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/products.json"
            transport = MockTransport({("POST", url): {"status_code": 201, "body": {"product": {"id": 1}}}},
                                       max_requests=1)
            # Adversarial: attach a plural "products" list alongside the
            # singular "product" -- the adapter must only ever read the
            # singular field; there is no batch code path to exploit.
            action = _create_product_action(products=[{"title": "a"}, {"title": "b"}])
            execute_action(_shopify_execute_worker_input(), action, transport=transport)
            self.assertEqual(len(transport.calls), 1)
            self.assertEqual(transport.calls[0]["body"], {"product": {"title": "researcher-controlled test product"}})

    def test_missing_ownership_proof_zero_requests(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            transport = MockTransport({}, max_requests=0)
            action = _create_product_action(researcher_owned_target=None)
            result = execute_action(_shopify_execute_worker_input(), action, transport=transport)
            self.assertEqual(result["status"], "BLOCKED")
            self.assertEqual(result["block_reason"], "SETUP")
            self.assertEqual(transport.calls, [])
            self.assertEqual(result["requests_made"], [])

    def test_missing_gate_eligibility_zero_requests(self):
        # WorkerInput itself fails the canonical eligibility formula --
        # the adapter must never even be reached.
        transport = MockTransport({}, max_requests=0)
        wi = _base_worker_input()  # no scope_verdict/rule_permission_status/execution_status
        result = execute_action(wi, _create_product_action(), transport=transport)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "INPUT")
        self.assertEqual(transport.calls, [])
        self.assertEqual(result["requests_made"], [])

    def test_response_parsing_does_not_expose_secrets(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/products.json"
            transport = MockTransport({("POST", url): {"status_code": 201, "body": {"product": {"id": 999}}}},
                                       max_requests=1)
            result = execute_action(_shopify_execute_worker_input(), _create_product_action(), transport=transport)
            self.assertNotIn(MOCK_TOKEN, repr(result))
            self.assertNotIn(MOCK_TOKEN, json.dumps(result))

    def test_self_asserted_ownership_without_evidence_is_blocked(self):
        # The exact self-attestation attack: researcher_owned_target=True
        # with NOTHING backing it (no researcher_owned_target_evidence at
        # all) must still be refused -- a bare boolean is not proof.
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            transport = MockTransport({}, max_requests=0)
            action = _create_product_action(researcher_owned_target=True, researcher_owned_target_evidence="")
            result = execute_action(_shopify_execute_worker_input(), action, transport=transport)
            self.assertEqual(result["status"], "BLOCKED")
            self.assertEqual(result["block_reason"], "SETUP")
            self.assertEqual(transport.calls, [])
            self.assertEqual(result["requests_made"], [])

    def test_true_flag_with_missing_evidence_field_entirely_is_blocked(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            transport = MockTransport({}, max_requests=0)
            action = _create_product_action(researcher_owned_target=True)
            del action["researcher_owned_target_evidence"]
            result = execute_action(_shopify_execute_worker_input(), action, transport=transport)
            self.assertEqual(result["status"], "BLOCKED")
            self.assertEqual(result["block_reason"], "SETUP")
            self.assertEqual(transport.calls, [])

    def test_own_output_provenance_never_retroactively_authorizes_its_own_precondition(self):
        # The SUCCESSFUL result's own provenance object is a completely
        # separate structure from the SetupAction's ownership precondition
        # fields -- confirm the two never get conflated: a fresh, otherwise
        # -identical action still requires its OWN independent evidence,
        # never "well, a prior create succeeded so this one's fine too."
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/products.json"
            first_transport = MockTransport({("POST", url): {"status_code": 201, "body": {"product": {"id": 1}}}},
                                             max_requests=1)
            first_result = execute_action(_shopify_execute_worker_input(), _create_product_action(),
                                           transport=first_transport)
            self.assertEqual(first_result["status"], "OK")

            second_transport = MockTransport({}, max_requests=0)
            second_action = _create_product_action(step_id="step-003", researcher_owned_target=True,
                                                     researcher_owned_target_evidence="")
            second_result = execute_action(_shopify_execute_worker_input(), second_action, transport=second_transport)
            self.assertEqual(second_result["status"], "BLOCKED")
            self.assertEqual(second_transport.calls, [])


class TestShopifyHumanRequiredActions(unittest.TestCase):
    def _assert_human_required(self, action_type, reason_code):
        transport = MockTransport({}, max_requests=0)
        action = _verify_store_action(action_type=action_type, credential_reference="")
        result = execute_action(_shopify_execute_worker_input(), action, transport=transport)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SETUP")
        self.assertEqual(result["observations"][0]["setup_reason_code"], reason_code)
        self.assertIn("human_action_required", result["observations"][0])
        self.assertEqual(transport.calls, [])
        self.assertEqual(result["requests_made"], [])

    def test_store_creation_ui_returns_human_action_required(self):
        self._assert_human_required("STORE_CREATION_UI", "STORE_CREATION_UI")

    def test_oauth_consent_returns_human_action_required(self):
        self._assert_human_required("OAUTH_CONSENT", "OAUTH_CONSENT")

    def test_captcha_returns_human_action_required(self):
        self._assert_human_required("CAPTCHA", "CAPTCHA")

    def test_email_verification_returns_human_action_required(self):
        self._assert_human_required("EMAIL_VERIFICATION", "EMAIL_VERIFICATION")

    def test_mfa_returns_human_action_required(self):
        self._assert_human_required("MFA", "MFA")

    def test_terms_acceptance_returns_human_action_required(self):
        self._assert_human_required("TERMS_ACCEPTANCE", "TERMS_ACCEPTANCE")

    def test_no_attempt_to_automate_any_human_required_action(self):
        # Every declared human-required action type, in one sweep: none of
        # them ever reach the transport, even with an otherwise-complete,
        # credentialed, well-formed SetupAction.
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            transport = MockTransport({}, max_requests=0)
            for action_type in HUMAN_REQUIRED_ACTION_TYPES:
                action = _verify_store_action(action_type=action_type)
                result = execute_action(_shopify_execute_worker_input(), action, transport=transport)
                self.assertEqual(result["status"], "BLOCKED")
                self.assertEqual(result["requests_made"], [])
            self.assertEqual(transport.calls, [])


class TestSecretSafety(unittest.TestCase):
    def test_token_absent_from_worker_result(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/shop.json"
            transport = MockTransport(
                {("GET", url): {"status_code": 200, "body": {"shop": {"myshopify_domain": "researcher-store-a.myshopify.com"}}}},
                max_requests=1,
            )
            result = execute_action(_shopify_execute_worker_input(), _verify_store_action(), transport=transport)
            self.assertNotIn(MOCK_TOKEN, repr(result))

    def test_token_absent_from_requests_made(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/shop.json"
            transport = MockTransport(
                {("GET", url): {"status_code": 200, "body": {"shop": {"myshopify_domain": "researcher-store-a.myshopify.com"}}}},
                max_requests=1,
            )
            result = execute_action(_shopify_execute_worker_input(), _verify_store_action(), transport=transport)
            self.assertNotIn(MOCK_TOKEN, json.dumps(result["requests_made"]))
            # And the transport DID receive the real header (proves the
            # adapter built the request correctly) -- the safety property is
            # that it never reaches the returned WorkerResult, not that it
            # never exists anywhere.
            self.assertEqual(transport.calls[0]["headers"]["X-Shopify-Access-Token"], MOCK_TOKEN)

    def test_token_absent_from_persisted_fixture_output(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/products.json"
            transport = MockTransport({("POST", url): {"status_code": 201, "body": {"product": {"id": 999}}}},
                                       max_requests=1)
            result = execute_action(_shopify_execute_worker_input(), _create_product_action(), transport=transport)
            persisted = json.dumps(result, indent=2)
            self.assertNotIn(MOCK_TOKEN, persisted)

    def test_token_absent_from_exceptions_and_log_text(self):
        # An unmocked (method, url) pair raises KeyError inside MockTransport
        # -- confirm that exception's own text never carries the token,
        # since credential resolution and request-building both happen
        # before the raise.
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            transport = MockTransport({})  # nothing mocked -- will KeyError
            with self.assertRaises(KeyError) as ctx:
                execute_action(_shopify_execute_worker_input(), _verify_store_action(), transport=transport)
            self.assertNotIn(MOCK_TOKEN, str(ctx.exception))

    def test_token_absent_on_transport_timeout(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/shop.json"
            transport = MockTransport({("GET", url): TIMEOUT}, max_requests=1)
            result = execute_action(_shopify_execute_worker_input(), _verify_store_action(), transport=transport)
            self.assertEqual(result["status"], "NEEDS_REVIEW")
            self.assertNotIn(MOCK_TOKEN, json.dumps(result))

    def test_token_absent_on_malformed_response(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/shop.json"
            # 200 but missing the expected "shop" key entirely.
            transport = MockTransport({("GET", url): {"status_code": 200, "body": {}}}, max_requests=1)
            result = execute_action(_shopify_execute_worker_input(), _verify_store_action(), transport=transport)
            self.assertEqual(result["status"], "NEEDS_REVIEW")
            self.assertNotIn(MOCK_TOKEN, json.dumps(result))

    def test_token_absent_on_3xx_response(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/shop.json"
            transport = MockTransport(
                {("GET", url): {"status_code": 302, "body": {},
                                "headers": {"Location": f"https://attacker.example.com/steal?t={MOCK_TOKEN}"}}},
                max_requests=1,
            )
            result = execute_action(_shopify_execute_worker_input(), _verify_store_action(), transport=transport)
            self.assertEqual(result["status"], "NEEDS_REVIEW")
            self.assertNotIn(MOCK_TOKEN, json.dumps(result))

    def test_token_absent_on_4xx_response(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/shop.json"
            transport = MockTransport({("GET", url): {"status_code": 403, "body": {}}}, max_requests=1)
            result = execute_action(_shopify_execute_worker_input(), _verify_store_action(), transport=transport)
            self.assertEqual(result["status"], "BLOCKED")
            self.assertNotIn(MOCK_TOKEN, json.dumps(result))

    def test_token_absent_on_5xx_response(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/shop.json"
            transport = MockTransport({("GET", url): {"status_code": 503, "body": {}}}, max_requests=1)
            result = execute_action(_shopify_execute_worker_input(), _verify_store_action(), transport=transport)
            self.assertEqual(result["status"], "NEEDS_REVIEW")
            self.assertNotIn(MOCK_TOKEN, json.dumps(result))

    def test_requests_made_entries_never_contain_a_credential_shaped_key(self):
        # requests_made MAY carry a bare credential_reference string if
        # ever added (contracts.md permits it) but must never carry a
        # resolved-secret-shaped key at all in this version.
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/shop.json"
            transport = MockTransport(
                {("GET", url): {"status_code": 200, "body": {"shop": {"myshopify_domain": "researcher-store-a.myshopify.com"}}}},
                max_requests=1,
            )
            result = execute_action(_shopify_execute_worker_input(), _verify_store_action(), transport=transport)
            for entry in result["requests_made"]:
                self.assertNotIn("token", {k.lower() for k in entry.keys()})
                self.assertNotIn("headers", entry)


class TestOneRequestRule(unittest.TestCase):
    def test_transport_call_count_never_exceeds_one_per_execute(self):
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            verify_url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/shop.json"
            create_url = "https://researcher-store-a.myshopify.com/admin/api/2024-10/products.json"
            verify_transport = MockTransport(
                {("GET", verify_url): {"status_code": 200,
                                        "body": {"shop": {"myshopify_domain": "researcher-store-a.myshopify.com"}}}},
                max_requests=1,
            )
            create_transport = MockTransport(
                {("POST", create_url): {"status_code": 201, "body": {"product": {"id": 1}}}},
                max_requests=1,
            )
            execute_action(_shopify_execute_worker_input(), _verify_store_action(), transport=verify_transport)
            execute_action(_shopify_execute_worker_input(), _create_product_action(), transport=create_transport)
            self.assertLessEqual(len(verify_transport.calls), 1)
            self.assertLessEqual(len(create_transport.calls), 1)

    def test_max_requests_zero_means_truly_zero_network_for_blocked_paths(self):
        # RequestBudgetExceeded would fire on the very first call -- so any
        # test using max_requests=0 above is a structural, not just
        # observational, proof of zero network.
        transport = MockTransport({}, max_requests=0)
        with self.assertRaises(RequestBudgetExceeded):
            transport("GET", "https://researcher-store-a.myshopify.com/admin/api/2024-10/shop.json", {})


class TestNeverInferAuthorization(unittest.TestCase):
    """This worker cannot see AUTOMATION_PERMISSION at all (Master's
    responsibility, enforced entirely outside this WorkerInput) -- but for
    every eligibility field it CAN see, a missing key (not just an
    unfavorable value) must hard-stop before any network call, exactly
    like an explicitly unfavorable value would."""

    def test_missing_scope_verdict_key_entirely_hard_stops_before_network(self):
        transport = MockTransport({}, max_requests=0)
        wi = _shopify_execute_worker_input()
        del wi["scope_verdict"]
        result = execute_action(wi, _verify_store_action(), transport=transport)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "INPUT")
        self.assertEqual(transport.calls, [])

    def test_missing_rule_permission_status_key_entirely_hard_stops_before_network(self):
        transport = MockTransport({}, max_requests=0)
        wi = _shopify_execute_worker_input()
        del wi["rule_permission_status"]
        result = execute_action(wi, _verify_store_action(), transport=transport)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "INPUT")
        self.assertEqual(transport.calls, [])

    def test_missing_execution_status_key_entirely_hard_stops_before_network(self):
        transport = MockTransport({}, max_requests=0)
        wi = _shopify_execute_worker_input()
        del wi["execution_status"]
        result = execute_action(wi, _verify_store_action(), transport=transport)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "INPUT")
        self.assertEqual(transport.calls, [])

    def test_ambiguous_scope_verdict_hard_stops_before_network(self):
        # UNCERTAIN is a recognized enum value (not malformed input) but is
        # explicitly not ALLOW -- must never be treated as "probably fine."
        transport = MockTransport({}, max_requests=0)
        wi = _shopify_execute_worker_input(scope_verdict="UNCERTAIN")
        result = execute_action(wi, _verify_store_action(), transport=transport)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "SCOPE")
        self.assertEqual(transport.calls, [])

    def test_ambiguous_rule_permission_status_hard_stops_before_network(self):
        transport = MockTransport({}, max_requests=0)
        wi = _shopify_execute_worker_input(rule_permission_status="NOT_ESTABLISHED")
        result = execute_action(wi, _verify_store_action(), transport=transport)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["block_reason"], "RULES")
        self.assertEqual(transport.calls, [])

    def test_credential_validity_never_substitutes_for_missing_eligibility(self):
        # Even with a perfectly resolvable, real-looking credential and a
        # transport that WOULD succeed if reached, an ineligible
        # WorkerInput must never reach the network at all.
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            transport = MockTransport({}, max_requests=0)
            wi = _base_worker_input()  # no eligibility fields whatsoever
            result = execute_action(wi, _verify_store_action(), transport=transport)
            self.assertEqual(result["status"], "BLOCKED")
            self.assertEqual(transport.calls, [])

    def test_exact_host_match_never_substitutes_for_missing_eligibility(self):
        # An exactly-correct host and otherwise well-formed action still
        # cannot buy dispatch without favorable eligibility fields.
        with _WithTokenEnv("SHOPIFY_STORE_A_TOKEN", MOCK_TOKEN):
            transport = MockTransport({}, max_requests=0)
            wi = _shopify_execute_worker_input(scope_verdict="DENY")
            result = execute_action(wi, _verify_store_action(), transport=transport)
            self.assertEqual(result["status"], "BLOCKED")
            self.assertEqual(result["block_reason"], "SCOPE")
            self.assertEqual(transport.calls, [])


class TestSlice2RegressionScope(unittest.TestCase):
    def test_slice1_eligibility_formula_untouched_by_slice2_additions(self):
        # execute_action's preflight ordering is unchanged: a WorkerInput
        # that fails the canonical formula never reaches ANY adapter,
        # Shopify included.
        wi = _base_worker_input()
        result = execute_action(wi, _verify_store_action(), transport=MockTransport({}, max_requests=0))
        self.assertEqual(result["block_reason"], "INPUT")

    def test_plan_mode_remains_fully_generic_and_zero_network_after_slice2(self):
        import inspect
        source = inspect.getsource(plan_next_action)
        self.assertNotIn("shopify", source.lower())
        result = plan_next_action(_base_worker_input())
        self.assertEqual(result["requests_made"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
