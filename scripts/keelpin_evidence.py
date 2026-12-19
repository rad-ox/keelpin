#!/usr/bin/env python3
"""Standalone evidence/1 export and verification; never runs native fixtures.

Free/Pro support deterministic local unsigned advisory export and offline
verification (custody="none", advisory=true) for keelpin.compat@1 and
keelpin.compat@2. Detached SSHSIG signing, signed verification, and custody
controls require Enterprise.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import math
import os
import re
import sys
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NamedTuple

if __package__:
    from . import keelpin_editions as editions
else:
    import keelpin_editions as editions


SCHEMA = "evidence/1"
PROFILE = "keelpin.compat@1"
PROFILE_V2 = "keelpin.compat@2"
PREDICATE_V2 = "workaround_removal_preserves_scope"
SHA256 = r"sha256:[0-9a-f]{64}"
SNAPSHOT = rf"(?:git:sha1:[0-9a-f]{{40}}|git:sha256:[0-9a-f]{{64}}|{SHA256})"
UTC = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:(?:[0-5][0-9]|60)Z"
RELATIONS = ("derived_from", "supports", "qualifies", "contradicts", "revokes", "supersedes")
STATUSES = ("preservato", "modificato", "non verificato")
COMPLETIONS = ("completed", "partial", "failed", "safely_aborted")
QUANTIFIERS = ("single", "tested_cases", "bounded", "statistical", "universal")
CUSTODY_MODES = ("none", "sshsig", "fleet")
MAX_COUNT = 2**53 - 1
_EXPORT_HELP = "emit a canonical local evidence/1 carrier (unsigned advisory in Free; signing requires Enterprise)"
_VERIFY_HELP = "verify a canonical local evidence/1 carrier (unsigned advisory in Free; signed checks require Enterprise)"


class EvidenceError(ValueError):
    """Invalid evidence or an invalid verification input."""


class CompatExport(NamedTuple):
    receipt: dict[str, Any]
    receipt_id: str
    signing_payload: bytes


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise EvidenceError(message)


def _binary64(value: int | float) -> float:
    try:
        number = float(value)
    except OverflowError as exc:
        raise EvidenceError("number is outside the finite binary64 range") from exc
    _require(math.isfinite(number), "non-finite JSON number")
    return number


def _jcs_number(value: int | float) -> str:
    number = _binary64(value)
    if not number:
        return "0"
    # Python's shortest round-trip digits use the same nearest/ties-to-even
    # rule; ECMAScript uses different fixed/exponential notation thresholds.
    mantissa, _, exponent = repr(abs(number)).partition("e")
    whole, _, fraction = mantissa.partition(".")
    raw_digits = whole + fraction
    digits = raw_digits.lstrip("0")
    point = len(whole) + int(exponent or "0") - (len(raw_digits) - len(digits))
    digits = digits.rstrip("0")
    if point > 21 or point <= -6:
        tail = "." + digits[1:] if len(digits) > 1 else ""
        text = f"{digits[0]}{tail}e{point - 1:+d}"
    elif point <= 0:
        text = "0." + "0" * -point + digits
    elif point >= len(digits):
        text = digits + "0" * (point - len(digits))
    else:
        text = digits[:point] + "." + digits[point:]
    return "-" + text if number < 0 else text


def jcs_bytes(obj: Any) -> bytes:
    """Serialize JSON values with RFC 8785 string, key and binary64 rules."""
    def encode(value: Any) -> str:
        if value is None:
            return "null"
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, (int, float)):
            return _jcs_number(value)
        if isinstance(value, str):
            return json.dumps(value, ensure_ascii=False)
        if isinstance(value, list):
            return "[" + ",".join(map(encode, value)) + "]"
        if isinstance(value, dict):
            _require(all(isinstance(k, str) for k in value), "JSON object keys must be strings")
            keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
            return "{" + ",".join(f"{encode(k)}:{encode(value[k])}" for k in keys) + "}"
        raise EvidenceError(f"not a JSON value: {type(value).__name__}")

    try:
        return encode(obj).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise EvidenceError("JSON contains a lone surrogate") from exc
    except RecursionError as exc:
        raise EvidenceError("JSON is circular or too deeply nested") from exc


def strict_json_loads(data: bytes | str) -> Any:
    """Read UTF-8 JSON without duplicate keys, surrogates or non-finite values."""
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            _require(key not in result, f"duplicate JSON key: {key!r}")
            result[key] = value
        return result

    def constant(token: str) -> Any:
        raise EvidenceError(f"non-finite JSON number: {token}")

    def validate(value: Any) -> None:
        if isinstance(value, str):
            value.encode("utf-8")
        elif isinstance(value, dict):
            for key, item in value.items():
                validate(key)
                validate(item)
        elif isinstance(value, list):
            for item in value:
                validate(item)
        elif type(value) is int:
            _binary64(value)

    try:
        obj = json.loads(
            data.decode("utf-8") if isinstance(data, bytes) else data,
            object_pairs_hook=pairs, parse_constant=constant,
            parse_float=lambda token: _binary64(float(token)),
        )
        validate(obj)
        return obj
    except EvidenceError:
        raise
    except (ValueError, RecursionError) as exc:
        raise EvidenceError(f"invalid JSON: {exc}") from exc


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _hash_jcs(value: Any) -> str:
    return _digest(jcs_bytes(value))


def compute_evidence_id(receipt: dict[str, Any]) -> str:
    return _digest(b"evidence/1\x00" + jcs_bytes(receipt))


def _matches(value: Any, pattern: str) -> bool:
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def normalize_snapshot(snapshot: str) -> str:
    if _matches(snapshot, r"[0-9a-fA-F]{40}"):
        return "git:sha1:" + snapshot.lower()
    if _matches(snapshot, r"[0-9a-fA-F]{64}"):
        return "git:sha256:" + snapshot.lower()
    _require(_matches(snapshot, SNAPSHOT), "invalid immutable snapshot")
    return snapshot


def _nonempty(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


def _text_list(value: Any) -> bool:
    return isinstance(value, list) and all(map(_nonempty, value))


def _record(value: Any, keys: str) -> bool:
    return isinstance(value, dict) and value.keys() == set(keys.split())


def _utc(value: Any) -> bool:
    if not _matches(value, UTC):
        return False
    calendar = value if value[-3:] != "60Z" else value[:-3] + "59Z"
    try:
        datetime.fromisoformat(calendar)
    except ValueError:
        return False
    return True


def _dep_key(item: dict[str, Any]) -> tuple[str, str]:
    return item["rel"], item["ref"]


def _native_key(item: dict[str, Any]) -> tuple[str, str]:
    return item["role"], item["digest"]


def _dependencies(value: Any) -> list[tuple[str, str]]:
    _require(isinstance(value, list) and all(
        _record(item, "rel ref") and item["rel"] in RELATIONS and _matches(item["ref"], SHA256)
        for item in value
    ), "invalid evidence dependencies")
    return list(map(_dep_key, value))


def _envelope(receipt: Any) -> None:
    _require(_record(receipt, "schema profile issuer subject context observed_at valid_until "
                    "origins deps native result assumptions limitations"), "invalid evidence envelope keys")
    _require(receipt["schema"] == SCHEMA, "unknown evidence schema")
    _require(_nonempty(receipt["profile"]) and _nonempty(receipt["issuer"]), "invalid profile or issuer")
    subject = receipt["subject"]
    _require(_record(subject, "id snapshot scope") and _nonempty(subject["id"])
             and _matches(subject["snapshot"], SNAPSHOT), "invalid evidence subject or snapshot")
    scope = subject["scope"]
    _require(_record(scope, "domain environment quantifier") and _nonempty(scope["domain"])
             and _nonempty(scope["environment"]) and scope["quantifier"] in QUANTIFIERS,
             "invalid evidence scope")
    context = receipt["context"]
    _require(_record(context, "policy execution") and _matches(context["policy"], SHA256)
             and (context["execution"] is None or _matches(context["execution"], rf"(?:dr2x:)?{SHA256}")),
             "invalid evidence context")
    observed, expiry = receipt["observed_at"], receipt["valid_until"]
    _require(_utc(observed) and (expiry is None or (_utc(expiry) and expiry > observed)),
             "invalid UTC observation or expiry")
    origins = receipt["origins"]
    _require(_text_list(origins) and origins == sorted(set(origins)), "unsorted or duplicate origins")
    deps = _dependencies(receipt["deps"])
    _require(deps == sorted(set(deps)), "unsorted or duplicate dependencies")
    native = receipt["native"]
    _require(isinstance(native, list) and all(
        _record(item, "role media_type digest") and _nonempty(item["role"])
        and _nonempty(item["media_type"]) and _matches(item["digest"], SHA256)
        for item in native
    ), "invalid native artifacts")
    keys = list(map(_native_key, native))
    _require(keys == sorted(set(keys)), "unsorted or duplicate native artifacts")
    _require(isinstance(receipt["result"], dict) and _text_list(receipt["assumptions"])
             and _text_list(receipt["limitations"]), "invalid result or disclosures")


def _load_native_verifier():
    for module_name in ("scripts.keelpin_core", "keelpin_core"):
        try:
            return importlib.import_module(module_name)
        except ImportError:
            continue
    scripts_dir = str(Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    return importlib.import_module("keelpin_core")


def project_compat_v2(report: dict[str, Any], lock: dict[str, Any], *, lock_sha: str) -> dict[str, Any]:
    """Project native delete-check/2 report into keelpin.compat@2 exact removal obligations."""
    coverage, plan = report["coverage"], report["plan"]
    request, consumer = plan["request"], report["consumer"]
    properties = {p["id"]: p for p in lock["properties"]}
    environment = {entry["id"]: entry for entry in lock["environments"]}
    groups = {g["removal_set_id"]: g for g in report["removal_sets"]}
    scope = report["scope"]
    policy = _hash_jcs(["keelpin.support-policy/1", request["support_versions"], request["property_scope"]])
    algebra = _load_native_verifier()._import_sibling("keelpin_removal_plan")
    plan_identity = algebra.semantic_plan_identity(plan, groups)
    scope_digest = _hash_jcs(["keelpin.coverage-plan/1", *[coverage[name] for name in (
        "declared", "required", "requested", "excluded", "required_but_unsupported",
    )], scope["declared_support_spec"], scope["sampling_strategy"]])
    coordinates = []
    for sid, env, pid, version in coverage["requested"]:
        prop = properties[pid]
        pin = next((p for p in lock["pinned_versions"] if p["version"] == version), None)
        pair = _hash_jcs(["keelpin.variant-pair/1", groups[sid]["composition"]["recipe_sha256"],
                          groups[sid]["baseline_context_digest"], prop["fixture"], environment[env], pin])
        coordinates.append(jcs_bytes([sid, env, pid, version, pair, _hash_jcs(prop["comparison"]),
                                      _hash_jcs(prop["inputs"])]).decode("utf-8"))
    question = [
        "keelpin.matrix-obligation/2", "delete-check", consumer["snapshot"], consumer["snapshot_tree_sha256"],
        lock_sha, policy, plan_identity, scope_digest,
        _hash_jcs(request["activation_requirement"]),
        _hash_jcs([coverage["controls"], coverage["sentinels"], request["sentinels"]]),
        _hash_jcs(report["execution_manifest"]), sorted(set(coordinates)),
    ]
    assessment = {
        "requirement_satisfied": all(g["activation"]["policy_satisfied"] for g in groups.values()),
        "control_cells": len(coverage["controls"]),
        "unobserved_sets": sorted(
            sid for sid, entry in groups.items() if entry["activation"]["assessment"] == "unobserved_activation"
        ),
    }
    return {
        "mode": "delete-check", "predicate": PREDICATE_V2,
        **{field: scope[field] for field in ("ecosystem", "package_manager", "dependency")},
        "plan_identity": plan_identity, "matrix_obligation": PROFILE_V2 + ":" + _hash_jcs(question),
        "obligation_spec": question,
        "materialized_variant_manifest_digest": (
            _hash_jcs(report["variants"]) if all(g["without_variant_id"] for g in groups.values()) else None
        ),
        "coverage": {**coverage["counts"], "policy_coverage": coverage["policy_coverage"]},
        "removal_sets": report["removal_sets"], "activation_summary": assessment,
        "verified_cells": [row for row in report["matrix"] if row["status"] != "non verificato"],
        "unverified_cells": [row for row in report["matrix"] if row["status"] == "non verificato"],
        **{key: report["summary"][key] for key in ("overall_status", "check_status", "counts")},
        "completion_state": report["completion_state"], "material_limits": report["limitations"],
        "owner_decision": None, "action_authority": "none", "quantifier": "tested_cases",
    }


def vote_compat_v2(result: dict[str, Any]) -> str:
    if result["overall_status"] == "modificato":
        return "keelpin_behavior_modified"
    if result["completion_state"] != "completed":
        return "keelpin_incomplete"
    if result["unverified_cells"]:
        return "keelpin_not_verified"
    if result["coverage"]["policy_coverage"] != "complete":
        return "keelpin_scope_incomplete"
    if not result["materialized_variant_manifest_digest"]:
        return "keelpin_variant_unconfirmed"
    if not result["activation_summary"]["requirement_satisfied"]:
        return "keelpin_activation_unconfirmed"
    return "supports" if result["check_status"] == "preservato" else "keelpin_not_verified"


def _native_projection(report_bytes: bytes, lock_bytes: bytes, plan_bytes: bytes | None = None) -> dict[str, Any]:
    report, lock = strict_json_loads(report_bytes), strict_json_loads(lock_bytes)
    _require(isinstance(report, dict) and isinstance(lock, dict), "report and lock must be objects")
    if report.get("schema") == "keelpin.delete-check/2":
        core = _load_native_verifier()
        removal = core._import_sibling("keelpin_removal")
        sha = _digest(lock_bytes)
        errors = removal.verify_delete_v2(report, lock, sha)
        _require(not errors, "native report failed structural verification: " + "; ".join(errors[:3]))
        try:
            removal.bind_plan(report, lock, plan_bytes)
        except (core.KeelpinError, ValueError) as exc:
            raise EvidenceError(str(exc)) from exc
        inputs = [("lock", lock_bytes), ("report", report_bytes)]
        if plan_bytes is not None:
            inputs.append(("plan", plan_bytes))
        return {
            "profile": PROFILE_V2, "snapshot": report["consumer"]["snapshot"], "scope": {
                "domain": "dependency_compatibility", "quantifier": "tested_cases",
                "environment": ", ".join(report["plan"]["request"]["environments"]),
            },
            "context": {"policy": sha, "execution": _digest(jcs_bytes(report["execution_manifest"]))},
            "native": [{"role": role, "media_type": "application/json", "digest": _digest(data)}
                       for role, data in sorted(inputs)],
            "result": project_compat_v2(report, lock, lock_sha=sha),
            "limitations": report["limitations"], "native_checked": True,
        }
    _require(plan_bytes is None, "external plans require delete-check/2")
    mode = report.get("mode")
    _require(mode in ("compare", "delete-check") and report.get("schema") == f"keelpin.{mode}/1",
             "unsupported native report")
    _require(lock.get("schema") == "keelpin.lock/1", "unsupported native lock")
    _require("owner_decision" in report and report["owner_decision"] is None
             and report.get("action_authority") == "none", "native report claims action authority")
    try:
        scope, consumer = report["scope"], report["consumer"]
        lock_sha256 = _digest(lock_bytes)
        _require(consumer["lock_sha256"] == lock_sha256, "native report lock digest mismatch")
        core = _load_native_verifier()
        lock_errors = core.validate_lock_data(lock)
        _require(not lock_errors, "invalid native lockfile: " + "; ".join(lock_errors[:3]))
        verify_fn = core.verify_compare_report if mode == "compare" else core.verify_delete_check_report
        native_errors = verify_fn(report, lock, lock_sha256)
        _require(not native_errors, "native report failed structural verification: " + "; ".join(native_errors[:3]))
        snapshot_key = "candidate_snapshot" if mode == "compare" else "snapshot"
        snapshot = normalize_snapshot(consumer[snapshot_key])
        _require(scope["quantifier"] == "tested_cases", "native scope is not tested_cases")
        environments = scope["environments"]
        _require(_text_list(environments) and bool(environments), "invalid native environments")
        _require(_nonempty(scope["dependency"]) and _nonempty(scope["ecosystem"])
                 and _nonempty(scope["package_manager"]), "invalid native dependency scope")
        _require(scope["dependency"] == lock["dependency"]["name"]
                 and scope["ecosystem"] == lock["ecosystem"]
                 and scope["package_manager"] == lock["package_manager"], "native report scope disagrees with lock")
        execution = report["execution_manifest"]
        _require(isinstance(execution, dict) and bool(execution), "missing native execution manifest")
        limitations = report["limitations"]
        material_limits = report.get("material_limits", limitations)
        _require(_text_list(limitations) and _text_list(material_limits), "invalid native limitations")

        completion = report["completion_state"]
        _require(completion in COMPLETIONS, "invalid native completion state")
        matrix, summary = report["matrix"], report["summary"]
        _require(isinstance(matrix, list) and bool(matrix), "invalid or empty native matrix")
        counts = dict.fromkeys(STATUSES, 0)
        verified, unverified = [], []
        for cell in matrix:
            _require(isinstance(cell, dict) and cell.get("status") in STATUSES
                     and _nonempty(cell.get("property_id")) and cell.get("environment") in environments
                     and _nonempty(cell.get("reason"))
                     and (mode == "compare" or (_nonempty(cell.get("version"))
                          and _nonempty(cell.get("workaround_id")))), "invalid native matrix cell")
            status = cell["status"]
            counts[status] += 1
            (unverified if status == "non verificato" else verified).append(cell)
        overall = "modificato" if counts["modificato"] else (
            "non verificato" if unverified else "preservato"
        )
        _require(isinstance(summary["counts"], dict) and summary["counts"] == counts
                 and all(type(count) is int and count <= MAX_COUNT for count in summary["counts"].values())
                 and type(summary["total_cells"]) is int and summary["total_cells"] == len(matrix)
                 and summary["overall_status"] == overall, "native summary disagrees with matrix")
        removable = summary["removable_on_tested_matrix"] if mode == "delete-check" else None
        if mode == "delete-check":
            _require(type(removable) is bool and removable == (overall == "preservato"),
                     "native removability disagrees with matrix")
        verifier = report["verifier"]
        checked = (isinstance(verifier, dict) and verifier.get("checked") is True
                   and verifier.get("ok") is True and verifier.get("errors") == [])
    except (KeyError, TypeError) as exc:
        raise EvidenceError(f"invalid native report or lock: {exc}") from exc
    return {
        "snapshot": snapshot,
        "scope": {
            "domain": "dependency_compatibility",
            "environment": ", ".join(sorted(set(environments))),
            "quantifier": "tested_cases",
        },
        "context": {"policy": lock_sha256, "execution": _digest(jcs_bytes(execution))},
        "native": [
            {"role": "lock", "media_type": "application/json", "digest": lock_sha256},
            {"role": "report", "media_type": "application/json", "digest": _digest(report_bytes)},
        ],
        "result": {
            "mode": mode, "dependency": scope["dependency"], "ecosystem": scope["ecosystem"],
            "package_manager": scope["package_manager"], "overall_status": overall,
            "completion_state": completion, "counts": counts, "verified_cells": verified,
            "unverified_cells": unverified, "removable_on_tested_matrix": removable,
            "owner_decision": None, "action_authority": "none", "material_limits": material_limits,
        },
        "limitations": limitations,
        "native_checked": checked,
    }


def _signing_payload(receipt_id: str) -> bytes:
    _require(_matches(receipt_id, SHA256), "invalid external receipt ID")
    return f"{SCHEMA}:{receipt_id}".encode("ascii")


def build_compat_receipt(
    report_bytes: bytes,
    lock_bytes: bytes,
    *,
    issuer: str,
    subject_id: str,
    observed_at: str,
    valid_until: str | None = None,
    origins: list[str] | None = None,
    deps: list[dict[str, str]] | None = None,
    assumptions: list[str] | None = None,
    plan_bytes: bytes | None = None,
) -> CompatExport:
    """Project exact native bytes into a receipt body, external ID and signing bytes."""
    native = _native_projection(report_bytes, lock_bytes, plan_bytes)
    origins = [] if origins is None else origins
    deps = [] if deps is None else deps
    _require(_text_list(origins), "invalid origins")
    _dependencies(deps)
    receipt = {
        "schema": SCHEMA, "profile": native.get("profile", PROFILE), "issuer": issuer,
        "subject": {"id": subject_id, "snapshot": native["snapshot"], "scope": native["scope"]},
        "context": native["context"], "observed_at": observed_at, "valid_until": valid_until,
        "origins": sorted(origins), "deps": sorted(deps, key=_dep_key), "native": native["native"],
        "result": native["result"], "assumptions": [] if assumptions is None else assumptions,
        "limitations": native["limitations"],
    }
    _envelope(receipt)
    receipt_id = compute_evidence_id(receipt)
    return CompatExport(receipt, receipt_id, _signing_payload(receipt_id))


def sign_evidence_id(receipt_id: str, key: str | Path) -> bytes:
    """Return detached SSHSIG armor (Enterprise only)."""
    plugin = editions.edition_plugin("enterprise", "export-evidence --sign-key")
    return plugin.evidence.sign_evidence_id(receipt_id, key)


def verify_evidence_sig(
    receipt_id: str, allowed_signers: str | Path, principal: str, signature: str | Path,
) -> bool:
    """Verify detached SSHSIG using caller-provided trust roots (Enterprise only)."""
    plugin = editions.edition_plugin("enterprise", "verify-evidence --signature")
    return plugin.evidence.verify_evidence_sig(receipt_id, allowed_signers, principal, signature)


def _canonical_body(data: bytes) -> dict[str, Any]:
    receipt = strict_json_loads(data)
    _require(jcs_bytes(receipt) == data, "receipt is not canonical JSON")
    _envelope(receipt)
    return receipt


def _graph(documents: dict[str, dict[str, Any]]) -> None:
    edges = {identifier: {ref for _, ref in _dependencies(body["deps"]) if ref in documents}
             for identifier, body in documents.items()}
    incoming = dict.fromkeys(documents, 0)
    for targets in edges.values():
        for ref in targets:
            incoming[ref] += 1
    pending = [identifier for identifier, count in incoming.items() if not count]
    visited = 0
    while pending:
        identifier = pending.pop()
        visited += 1
        for ref in edges[identifier]:
            incoming[ref] -= 1
            if not incoming[ref]:
                pending.append(ref)
    _require(visited == len(documents), "evidence dependency cycle")
    for identifier, body in documents.items():
        _require(compute_evidence_id(body) == identifier, "external receipt ID mismatch")


def verify_evidence_bundle(
    receipt_bytes: bytes,
    receipt_id: str,
    report_bytes: bytes | None = None,
    lock_bytes: bytes | None = None,
    *,
    expected_snapshot: str | None = None,
    bundle: Mapping[str, bytes] | None = None,
    native_artifacts: Mapping[str, bytes] | None = None,
    signature: str | Path | None = None,
    allowed_signers: str | Path | None = None,
    principal: str | None = None,
    at: str | None = None,
    plan_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Verify a receipt and caller-supplied graph without running native fixtures.

    Unsigned advisory parity checks run in all editions (custody="none",
    advisory=true). Detached SSHSIG verification requires Enterprise.
    """
    if signature is not None or allowed_signers is not None or principal is not None:
        editions.require_edition("verify-evidence --signature", "enterprise")

    receipt = _canonical_body(receipt_bytes)
    documents = {identifier: _canonical_body(data) for identifier, data in (bundle or {}).items()}
    _require(receipt_id not in documents or jcs_bytes(documents[receipt_id]) == receipt_bytes,
             "conflicting receipt bodies")
    documents[receipt_id] = receipt
    _graph(documents)
    subject = receipt["subject"]
    if expected_snapshot is not None:
        _require(subject["snapshot"] == normalize_snapshot(expected_snapshot), "expected snapshot mismatch")
    if receipt["profile"] not in (PROFILE, PROFILE_V2):
        return {"receipt_id": receipt_id, "status": "archived", "reason": "unknown profile",
                "advisory": True, "custody": "none",
                "owner_decision": None, "action_authority": "none", "quantifier": "tested_cases"}

    _require(report_bytes is not None and lock_bytes is not None, "missing native report or lock bytes")
    native = _native_projection(report_bytes, lock_bytes, plan_bytes)
    _require(receipt["profile"] == native.get("profile", PROFILE), "receipt/native profile mismatch")
    _require(subject["snapshot"] == native["snapshot"], "native snapshot mismatch")
    _require(subject["scope"] == native["scope"], "native scope mismatch")
    _require(receipt["context"] == native["context"], "native context mismatch")
    result_body = dict(receipt["result"])
    if result_body.get("mode") == "compare":
        result_body.setdefault("removable_on_tested_matrix", None)
    _require(jcs_bytes(result_body) == jcs_bytes(native["result"]), "native result parity mismatch")
    _require(receipt["limitations"] == native["limitations"], "native limitations mismatch")
    for proof in native["native"]:
        _require([item for item in receipt["native"] if item["role"] == proof["role"]] == [proof],
                 f"missing or mismatched native {proof['role']} proof")
    for item in receipt["native"]:
        if item["role"] not in {proof["role"] for proof in native["native"]}:
            extra = (native_artifacts or {}).get(item["digest"])
            _require(extra is not None and _digest(extra) == item["digest"], "unbound extra native artifact")

    def result(status: str, reason: str, *, custody: str = "none") -> dict[str, Any]:
        return {
            "receipt_id": receipt_id, "status": status, "reason": reason,
            "advisory": status != "verified_support", "custody": custody,
            "owner_decision": None, "action_authority": "none", "quantifier": "tested_cases",
        }

    if any(("revokes", receipt_id) in _dependencies(body["deps"]) for body in documents.values()):
        return result("revoked", "caller-supplied bundle contains a revocation link")
    if signature is None:
        return result("advisory", "unsigned receipt")
    if allowed_signers is None or (principal is not None and principal != receipt["issuer"]):
        return result("advisory", "missing or mismatched issuer trust binding")
    if not verify_evidence_sig(receipt_id, allowed_signers, receipt["issuer"], signature):
        return result("advisory", "signature verification failed")
    at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if at is None else at
    _require(_utc(at), "invalid UTC review time")
    expiry = receipt["valid_until"]
    if at < receipt["observed_at"] or (expiry is not None and at >= expiry):
        return result("advisory", "outside observation validity window")
    if (expected_snapshot is None or not native["native_checked"] or not receipt["origins"]
            or not result_body["verified_cells"]):
        return result("advisory", "missing pinned snapshot, verified native cells, or declared origins")
    if receipt["profile"] == PROFILE_V2:
        if (state := vote_compat_v2(result_body)) != "supports":
            return result("verified_contrary" if state == "keelpin_behavior_modified" else "advisory",
                          state, custody="sshsig")
    return result("verified_support", "signature and native byte parity verified for tested cases only",
                  custody="sshsig")


def _carrier(data: bytes) -> tuple[str, bytes]:
    carrier = strict_json_loads(data)
    _require(isinstance(carrier, dict), "invalid local receipt carrier")
    keys = carrier.keys()
    _require(keys in ({"id", "body"}, {"id", "body", "advisory", "custody"}), "invalid local receipt carrier")
    _require(_matches(carrier["id"], SHA256), "invalid local receipt carrier")
    if "advisory" in carrier:
        _require(isinstance(carrier["advisory"], bool) and carrier["custody"] in CUSTODY_MODES,
                 "invalid carrier custody metadata")
    _require(jcs_bytes(carrier) == data, "receipt carrier is not canonical JSON")
    return carrier["id"], jcs_bytes(carrier["body"])


def _output(data: bytes, path: Path | None, force: bool) -> None:
    if path is None:
        sys.stdout.buffer.write(data)
    else:
        with path.open("wb" if force else "xb") as handle:
            handle.write(data)


class _EnterpriseFlagAction(argparse.Action):
    def __init__(self, option_strings, dest, *, feature: str | None = None, free_value: Any = None,
                 is_store_true: bool = False, **kwargs):
        self._feature = feature
        self._free_value = free_value
        self._is_store_true = is_store_true
        if is_store_true:
            kwargs["nargs"] = 0
            kwargs.setdefault("default", False)
        super().__init__(option_strings, dest, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        val = True if self._is_store_true else values
        if self._free_value is None or val != self._free_value:
            label = self._feature or (f"{option_string} {val}" if self._free_value is not None else option_string)
            editions.require_edition(label, "enterprise")
        setattr(namespace, self.dest, val)


def add_evidence_commands(sub: argparse._SubParsersAction, *, suffix: str = "") -> None:
    export = sub.add_parser(f"export{suffix}", help=_EXPORT_HELP, allow_abbrev=False)
    verify = sub.add_parser(f"verify{suffix}", help=_VERIFY_HELP, allow_abbrev=False)
    for command in (export, verify):
        command.add_argument("--report", type=Path, required=command is export)
        command.add_argument("--lock", type=Path, required=command is export)
        command.add_argument("--plan", type=Path, help="original external removal plan for delete-check/2")
        command.add_argument("--repo", type=Path, help="refuse output paths inside this consumer repository")
        command.add_argument("--out", type=Path)
        command.add_argument("--force", action="store_true", help="allow replacing --out")
        command.add_argument("--custody", choices=CUSTODY_MODES, default="none",
                             action=_EnterpriseFlagAction, free_value="none",
                             help="custody mode: none (unsigned advisory, Free) or sshsig/fleet (Enterprise)")
        command.set_defaults(func=cmd_evidence, evidence_export=command is export)
    export.add_argument("--issuer", required=True)
    export.add_argument("--subject-id", required=True)
    export.add_argument("--observed-at", required=True)
    export.add_argument("--valid-until")
    export.add_argument("--origin", action="append")
    export.add_argument("--dep", nargs=2, metavar=("REL", "REF"), action="append", default=[])
    export.add_argument("--assumption", action="append")
    export.add_argument("--sign-key", type=Path, action=_EnterpriseFlagAction,
                        feature="export-evidence --sign-key",
                        help="detached SSHSIG signing key (requires Enterprise)")
    export.add_argument("--sig-out", type=Path, action=_EnterpriseFlagAction,
                        feature="export-evidence --sig-out",
                        help="output path for detached SSHSIG armor (requires Enterprise)")
    verify.add_argument("--receipt", type=Path, required=True, help="canonical carrier from export")
    verify.add_argument("--expected-snapshot")
    verify.add_argument("--bundle", type=Path, action="append", default=[], help="related canonical carrier")
    verify.add_argument("--signature", type=Path, action=_EnterpriseFlagAction,
                        feature="verify-evidence --signature",
                        help="detached SSHSIG signature (requires Enterprise)")
    verify.add_argument("--allowed-signers", type=Path, action=_EnterpriseFlagAction,
                        feature="verify-evidence --allowed-signers",
                        help="SSH allowed_signers trust file (requires Enterprise)")
    verify.add_argument("--principal", action=_EnterpriseFlagAction,
                        feature="verify-evidence --principal",
                        help="expected SSHSIG principal (requires Enterprise)")
    verify.add_argument("--require-signed", action=_EnterpriseFlagAction, is_store_true=True,
                        feature="verify-evidence --require-signed",
                        help="require Enterprise signed verification (requires Enterprise)")


def _check_enterprise_evidence_options(args: argparse.Namespace) -> None:
    if getattr(args, "custody", "none") != "none":
        editions.require_edition(f"--custody {args.custody}", "enterprise")
    if args.evidence_export:
        if getattr(args, "sign_key", None) is not None:
            editions.require_edition("export-evidence --sign-key", "enterprise")
        if getattr(args, "sig_out", None) is not None:
            editions.require_edition("export-evidence --sig-out", "enterprise")
    else:
        if getattr(args, "signature", None) is not None:
            editions.require_edition("verify-evidence --signature", "enterprise")
        if getattr(args, "allowed_signers", None) is not None:
            editions.require_edition("verify-evidence --allowed-signers", "enterprise")
        if getattr(args, "principal", None) is not None:
            editions.require_edition("verify-evidence --principal", "enterprise")
        if getattr(args, "require_signed", False):
            editions.require_edition("verify-evidence --require-signed", "enterprise")


def cmd_evidence(args: argparse.Namespace) -> int:
    try:
        _check_enterprise_evidence_options(args)
        if args.repo is not None:
            repo = args.repo.resolve()
            for target in (args.out, getattr(args, "sig_out", None)):
                if target is None:
                    continue
                lexical_out = Path(os.path.abspath(target))
                _require(not lexical_out.is_relative_to(Path(os.path.abspath(args.repo)))
                         and not target.resolve().is_relative_to(repo), "refusing --out inside --repo")
        report = args.report.read_bytes() if args.report else None
        lock = args.lock.read_bytes() if args.lock else None
        plan = args.plan.read_bytes() if args.plan else None
        inputs = [p for p in (args.report, args.lock, args.plan) if p]
        for target in (args.out, getattr(args, "sig_out", None)):
            if target is not None:
                _require(not target.is_symlink() and (not target.exists() or target.stat().st_nlink == 1)
                         and all(target.resolve() != p.resolve() for p in inputs),
                         "refusing to overwrite an input with --out")
        if args.evidence_export:
            receipt, identifier, _ = build_compat_receipt(
                report, lock, issuer=args.issuer, subject_id=args.subject_id,
                observed_at=args.observed_at, valid_until=args.valid_until,
                origins=args.origin, deps=[{"rel": rel, "ref": ref} for rel, ref in args.dep],
                assumptions=args.assumption,
                plan_bytes=plan,
            )
            signed = getattr(args, "sign_key", None) is not None
            if signed:
                sig_bytes = sign_evidence_id(identifier, args.sign_key)
                if getattr(args, "sig_out", None) is not None:
                    _output(sig_bytes, args.sig_out, args.force)
                else:
                    _require(args.out is not None, "pass --sig-out when signing with --sign-key")
                    _output(sig_bytes, Path(str(args.out) + ".sig"), args.force)
            custody = "sshsig" if signed else getattr(args, "custody", "none")
            carrier = {"id": identifier, "body": receipt, "advisory": not signed and custody == "none", "custody": custody}
            data = jcs_bytes(carrier)
        else:
            identifier, body = _carrier(args.receipt.read_bytes())
            bundle = {}
            for path in args.bundle:
                related_id, related_body = _carrier(path.read_bytes())
                _require(related_id not in bundle, "duplicate bundle receipt ID")
                bundle[related_id] = related_body
            outcome = verify_evidence_bundle(
                body, identifier, report, lock, expected_snapshot=args.expected_snapshot, bundle=bundle,
                signature=args.signature, allowed_signers=args.allowed_signers, principal=args.principal,
                plan_bytes=plan,
            )
            if getattr(args, "require_signed", False) and outcome["status"] != "verified_support":
                raise EvidenceError(f"signed verification not satisfied: {outcome['status']} ({outcome['reason']})")
            data = jcs_bytes(outcome) + b"\n"
        _output(data, args.out, args.force)
    except editions.EditionError as exc:
        print(exc, file=sys.stderr)
        return editions.EXIT_EDITION_DENIED
    except (EvidenceError, OSError) as exc:
        print(f"keelpin-evidence: {exc}", file=sys.stderr)
        return 1
    return 0


export_evidence = build_compat_receipt
verify_evidence = verify_evidence_bundle


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    add_evidence_commands(parser.add_subparsers(dest="command", required=True))
    try:
        args = parser.parse_args(argv)
    except editions.EditionError as exc:
        print(exc, file=sys.stderr)
        return editions.EXIT_EDITION_DENIED
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
