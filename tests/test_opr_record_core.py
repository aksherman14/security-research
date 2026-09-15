"""
Shared, dependency-minimal OwnershipProvenanceRecord primitives: locality
classification, canonical hashing, record validation, and nonce-echo
corroboration evidence.

Extracted from test_ownership_provenance_resolver.py (OPR Slice 1) so that
test_safe_harbor_authorization_verifier.py can validate a HUMAN_ATTESTED
record AT ITS OWN BOUNDARY (the "Safe Harbor raw boolean bypass" fix --
see .claude/skills/safe-harbor-authorization-verifier/SKILL.md's condition
4) without creating an import cycle: OPR's own mint functions need
evaluate_authorization (to prove OPR-attested ownership actually flips a
verdict), and evaluate_authorization now needs validate_record (to
independently check a referenced record at its own input boundary,
never trusting a wrapper-derived boolean). Both sides importing this
leaf module instead of each other breaks that cycle.

This module has exactly one internal-project dependency
(test_environment_builder, for DEFAULT_ADAPTER_REGISTRY) and is itself a
leaf with respect to test_safe_harbor_authorization_verifier and
test_ownership_provenance_resolver -- neither of those may ever be
imported from here.

Zero network access anywhere in this module.

Run with: python3 tests/test_opr_record_core.py
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(__file__))

from test_environment_builder import DEFAULT_ADAPTER_REGISTRY  # noqa: E402

# Provenance methods -- exactly two, per ownership-provenance-resolver/SKILL.md
# and safe-harbor-authorization-verifier/SKILL.md's condition 4.
PROVENANCE_METHODS = {"MECHANICALLY_VERIFIED", "HUMAN_ATTESTED"}

# OPR Slice 1 scope: exactly Tier 0 and Tier 3. Tier 1 (RFC1918) and Tier 2
# (public single-asset) are explicitly deferred -- not implemented, not
# reachable from classify_asset_locality below.
ASSET_TIERS = {"TIER_0_LOOPBACK", "TIER_3_TUNNEL"}


def _utcnow():
    return datetime.now(timezone.utc)


def _parse_iso(value):
    return datetime.fromisoformat(value)


# ---------------------------------------------------------------------------
# Locality classification -- OPR-local, zero network, never duplicated by
# Program Rules Parser (which never classifies technical asset locality).
# ---------------------------------------------------------------------------

def _is_loopback_host(normalized_host: str) -> bool:
    """127.0.0.0/8 and ::1 via ipaddress (clean, existing stdlib parsing --
    no bespoke CIDR math), plus the bare hostname alias 'localhost'."""
    if normalized_host == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized_host).is_loopback
    except ValueError:
        return False


def classify_asset_locality(host, tunnel_binding=None):
    """Pure, local, zero-network locality classification for OPR
    eligibility only -- NOT a scope verdict (Scope Guard alone still owns
    ALLOW/DENY/UNCERTAIN). Returns "TIER_0_LOOPBACK", "TIER_3_TUNNEL", or
    None (not OPR-eligible in this slice)."""
    if not isinstance(host, str) or not host.strip():
        return None
    normalized = host.strip().lower()

    if _is_loopback_host(normalized):
        return "TIER_0_LOOPBACK"

    if isinstance(tunnel_binding, dict):
        endpoint_host = tunnel_binding.get("endpoint_host")
        origin_host = tunnel_binding.get("origin_host")
        if (
            isinstance(endpoint_host, str) and endpoint_host.strip().lower() == normalized
            and isinstance(origin_host, str)
            and _is_loopback_host(origin_host.strip().lower())
        ):
            return "TIER_3_TUNNEL"

    return None


# ---------------------------------------------------------------------------
# OwnershipProvenanceRecord: deterministic hash and fail-closed validation.
# ---------------------------------------------------------------------------

_HASH_EXCLUDED_FIELDS = {"record_hash", "record_id", "superseded_by"}


def canonical_hash(record: dict) -> str:
    """Deterministic SHA-256 over every field EXCEPT record_hash/record_id
    (both derived FROM this hash, so including them would be circular) and
    superseded_by (an external event recorded onto an existing, otherwise-
    immutable record after the fact)."""
    projection = {k: v for k, v in record.items() if k not in _HASH_EXCLUDED_FIELDS}
    canonical_json = json.dumps(projection, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def _new_record_id(record_hash: str) -> str:
    return f"opr-{record_hash[:16]}"


def validate_record(record, *, job_id, test_id, asset, now=None, registry=DEFAULT_ADAPTER_REGISTRY):
    """(is_valid: bool, reason_code: str, human_reason: str). Fail-closed:
    every check below independently blocks validity; the first failing
    check's reason is returned (order does not change the boolean outcome,
    only which reason is reported first).

    This is the ONE place a HUMAN_ATTESTED record is ever considered
    valid -- both test_ownership_provenance_resolver.py (OPR's own
    mint/validate tests) and test_safe_harbor_authorization_verifier.py
    (Safe Harbor's condition-4 boundary check) call this exact function;
    neither reimplements it, so there is exactly one fail-closed rule set
    to keep correct.

    `registry` defaults to the production DEFAULT_ADAPTER_REGISTRY and is
    checked on EVERY validation, not just at mint time -- a record minted
    before an adapter existed for its host must still be independently
    rejected on every subsequent use once one is registered."""
    now = now or _utcnow()

    if not isinstance(record, dict):
        return False, "MALFORMED", "record is not a dict"

    if canonical_hash(record) != record.get("record_hash"):
        return False, "TAMPERED", (
            "record_hash does not match a fresh hash over the record's own fields -- "
            "tampering detected")

    if record.get("superseded_by"):
        return False, "SUPERSEDED", f"record has been superseded by {record['superseded_by']!r}"

    expires_at = record.get("expires_at")
    try:
        if not expires_at or _parse_iso(expires_at) <= now:
            return False, "EXPIRED", "record has expired"
    except (TypeError, ValueError):
        return False, "EXPIRED", "record has an unparseable expiry -- treated as expired"

    engagement = record.get("engagement") or {}
    if engagement.get("job_id") != job_id or engagement.get("test_id") != test_id:
        return False, "WRONG_ENGAGEMENT", "record is not bound to this exact engagement"

    if record.get("asset") != asset:
        return False, "ASSET_MISMATCH", (
            "record's exact asset binding does not match the candidate asset -- refusing to "
            "let a record for one destination cover a different one (proxy laundering, or a "
            "tunnel provider's own dashboard/control-plane/other-tenant asset)")

    if registry is not None:
        applicable = registry.find_applicable((record.get("asset") or {}).get("host"))
        if applicable:
            return False, "MECHANICAL_ADAPTER_APPLIES", (
                f"a registered mechanical adapter ({applicable!r}) independently applies to this "
                "host -- OPR/Safe Harbor never trust a stale or incorrect TEB delegation; "
                "mechanical verification always takes precedence, re-checked fresh here regardless "
                "of what routed this record to attestation in the first place")

    if record.get("provenance_method") != "HUMAN_ATTESTED":
        return False, "INVALID_METHOD", "only HUMAN_ATTESTED records are ever validated this way"

    if record.get("third_party") or record.get("shared_asset"):
        return False, "THIRD_PARTY_OR_SHARED", (
            "record covers a third-party or shared asset -- ownership can never be attested "
            "for these regardless of any other field")

    if not record.get("human_attester"):
        return False, "MISSING_ATTESTER", "record has no named human attester"

    tier = record.get("asset_tier")
    if tier not in ASSET_TIERS:
        return False, "UNKNOWN_TIER", f"unrecognized or unsupported asset_tier {tier!r}"

    if tier == "TIER_3_TUNNEL":
        tunnel = record.get("tunnel_binding") or {}
        evidence = record.get("corroboration_evidence") or []
        has_valid = any(
            isinstance(e, dict) and e.get("kind") == "NONCE_ECHO" and e.get("verified") is True
            and e.get("job_id") == job_id and e.get("test_id") == test_id
            and e.get("endpoint_host") == asset.get("host")
            and e.get("origin_host") == tunnel.get("origin_host")
            for e in evidence
        )
        if not has_valid:
            return False, "MISSING_OR_INVALID_CORROBORATION", (
                "Tier 3 record has no valid, matching nonce-echo corroboration evidence")

    return True, "VALID", "record is valid"


# ---------------------------------------------------------------------------
# Nonce-echo corroboration -- local evidence creation/validation only, zero
# network (the actual tunnel/endpoint round trip that would produce
# `candidate_nonce` happens out-of-band -- see CorroborationExecutor in
# test_corroboration_executor.py for the separately-gated, one-request
# executor that performs that round trip and calls attempt_nonce_corroboration
# with the response it received). Only a fingerprint is ever persisted --
# the raw nonce is never stored in any evidence dict.
# ---------------------------------------------------------------------------

def generate_nonce_challenge() -> str:
    return secrets.token_hex(16)


def fingerprint_nonce(nonce, *, job_id, test_id, endpoint_host, origin_host, session_id) -> str:
    material = "|".join([nonce, job_id, test_id, endpoint_host, origin_host, session_id])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def attempt_nonce_corroboration(*, job_id, test_id, endpoint_host, origin_host, session_id,
                                 nonce_fingerprint_expected, candidate_nonce,
                                 consumed_fingerprints) -> dict:
    """Returns a frozen evidence dict -- never mutated again after this
    call returns. `consumed_fingerprints` is a REQUIRED, caller-owned,
    in-memory ledger (a `set`) of fingerprints already consumed in this
    engagement -- nonce proof must be single-use by construction, so
    omitting it (or passing anything other than a real `set`) is refused
    outright rather than silently defaulting to "replay protection off"."""
    if not isinstance(consumed_fingerprints, set):
        raise ValueError(
            "consumed_fingerprints must be an explicit, caller-owned set -- nonce proof must be "
            "single-use; a corroboration attempt with no replay ledger is never permitted")
    endpoint_norm = (endpoint_host or "").strip().lower()
    origin_norm = (origin_host or "").strip().lower()
    computed_fp = fingerprint_nonce(
        candidate_nonce or "", job_id=job_id, test_id=test_id,
        endpoint_host=endpoint_norm, origin_host=origin_norm, session_id=session_id,
    )
    verified = isinstance(nonce_fingerprint_expected, str) and hmac.compare_digest(
        computed_fp, nonce_fingerprint_expected)
    reason = "VERIFIED"
    if not verified:
        reason = "FINGERPRINT_MISMATCH"
    elif computed_fp in consumed_fingerprints:
        verified = False
        reason = "REPLAYED"
    if verified:
        consumed_fingerprints.add(computed_fp)
    return {
        "kind": "NONCE_ECHO", "job_id": job_id, "test_id": test_id,
        "endpoint_host": endpoint_norm, "origin_host": origin_norm, "session_id": session_id,
        "nonce_fingerprint": computed_fp, "verified": verified, "reason": reason,
    }


def run() -> int:
    """This module is a shared library, not an independent test suite --
    its behavior is already exercised end to end by
    test_ownership_provenance_resolver.py and
    test_safe_harbor_authorization_verifier.py, which import it. A bare
    sanity check here just confirms the module imports and its pure
    functions behave as expected in isolation."""
    failures = 0
    total = 0

    def check(name, condition):
        nonlocal total, failures
        total += 1
        status = "PASS" if condition else "FAIL"
        if not condition:
            failures += 1
        print(f"[{status}] {name}")

    check("loopback classification", classify_asset_locality("127.0.0.1") == "TIER_0_LOOPBACK")
    check("non-loopback unclassified", classify_asset_locality("evil.example.com") is None)

    record = {
        "engagement": {"job_id": "j", "test_id": "t"},
        "asset": {"scheme": "http", "host": "127.0.0.1", "port": 80, "path_prefix": "/"},
        "asset_tier": "TIER_0_LOOPBACK", "provenance_method": "HUMAN_ATTESTED",
        "control_basis": "c", "purpose": "p", "corroboration_evidence": [],
        "tunnel_binding": None, "egress_beyond_loopback_excluded": True,
        "human_attester": "a", "third_party": False, "shared_asset": False,
        "issued_at": _utcnow().isoformat(),
        "expires_at": (_utcnow().replace(year=_utcnow().year + 1)).isoformat(),
        "superseded_by": None, "exclusions": [],
    }
    record["record_hash"] = canonical_hash(record)
    record["record_id"] = _new_record_id(record["record_hash"])
    ok, code, _ = validate_record(record, job_id="j", test_id="t", asset=record["asset"])
    check("hash-consistent record validates", ok and code == "VALID")

    nonce = generate_nonce_challenge()
    fp = fingerprint_nonce(nonce, job_id="j", test_id="t", endpoint_host="e", origin_host="o", session_id="s")
    evidence = attempt_nonce_corroboration(
        job_id="j", test_id="t", endpoint_host="e", origin_host="o", session_id="s",
        nonce_fingerprint_expected=fp, candidate_nonce=nonce, consumed_fingerprints=set())
    check("nonce corroboration verifies and never persists the raw nonce",
          evidence["verified"] and nonce not in json.dumps(evidence))

    print(f"\n{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run())
