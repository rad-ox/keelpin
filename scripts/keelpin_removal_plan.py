"""Outcome-independent compilation of exact removal questions on a lock/1."""

from __future__ import annotations

from pathlib import PurePosixPath
import re
from typing import Any

if __package__:
    from . import keelpin_core as core
    from .keelpin_jcs import digest, jcs_bytes
else:
    import keelpin_core as core
    from keelpin_jcs import digest, jcs_bytes


PLAN_SCHEMA = "keelpin.removal-plan/1"
AUTHORITY = {"owner_decision": None, "action_authority": "none", "quantifier": "tested_cases"}
ENV_KEY = re.compile(r"[A-Z_][A-Z0-9_]*", re.ASCII)
ENTRYPOINT = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*", re.ASCII)
REQUIREMENT = "require_witness_on_supported_or_control"
_PLAN_FIELDS = frozenset({"schema", *AUTHORITY, "removal_sets", "selectors", "versions",
                          "environments", "property_scope", "declared_support_spec",
                          "support_versions", "activation_requirement", "control_versions", "sentinels"})


class CompositionError(ValueError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise core.KeelpinError(message)


def portable_path(value: Any) -> bool:
    if not isinstance(value, str) or not value or any(c in value for c in "\\:\0\n\r\t"):
        return False
    path = PurePosixPath(value)
    return (not path.is_absolute() and path.as_posix() == value and bool(path.parts)
            and all(part != ".." and part.casefold() != ".git" for part in path.parts))


def is_digest(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None


def string_set(value: Any, label: str, *, empty: bool = True) -> list[str]:
    require(isinstance(value, list) and all(isinstance(x, str) and x for x in value),
            f"{label} must be a list of nonempty strings")
    require((empty or bool(value)) and len(value) == len(set(value)), f"{label} is empty or contains duplicates")
    return sorted(value)


def _env_ops(raw: Any) -> dict[str, dict[str, str]]:
    require(isinstance(raw, dict), "env_vars operations must be an object")
    ops = {}
    for key, op in raw.items():
        require(isinstance(key, str), "env_vars keys must be strings")
        require(isinstance(op, dict), "invalid env_vars operation")
        kind = op.get("op")
        require((kind in ("keep", "unset") and set(op) == {"op"})
                or (kind == "set" and set(op) == {"op", "value"} and isinstance(op["value"], str)),
                "expected an explicit keep, unset, or string set operation")
        if kind != "keep":
            ops[key] = op
    return ops


def compose_env(*operands: dict) -> dict:
    result = {}
    for ops in operands:
        for key, op in ops.items():
            if op["op"] == "keep":
                continue
            if key in result and result[key] != op:
                raise CompositionError("conflicting_env_assignments")
            result[key] = op
    return result


def effective_env(base: dict, ops: dict) -> dict[str, str]:
    result = dict(base)
    for key, op in ops.items():
        if op["op"] == "unset":
            result.pop(key, None)
        elif op["op"] == "set":
            result[key] = op["value"]
    return result


def _patch(value: Any) -> dict:
    require(isinstance(value, dict) and set(value) == {"path", "sha256"}
            and portable_path(value["path"]) and is_digest(value["sha256"]), "invalid pinned patch recipe")
    return value


def _entrypoints(value: Any) -> dict:
    require(isinstance(value, dict) and set(value) == {"with", "without"}
            and all(isinstance(e, str) and ENTRYPOINT.fullmatch(e) for e in value.values()),
            "expected with/without fixture entrypoints")
    return value


def _selectors(raw: dict, workarounds: dict) -> dict:
    require(isinstance(raw, dict) and raw.keys() <= workarounds.keys(), "unknown workaround selector override")
    result = {}
    for wid, item in workarounds.items():
        s = item["selectors"]
        if wid in raw:
            new = raw[wid]
            require(s["kind"] == "env_vars" and isinstance(new, dict) and set(new) == {"with", "without"},
                    "only with/without env_vars can be overridden in a removal plan")
            s = {"kind": "env_vars", "with": _env_ops(new["with"]), "without": _env_ops(new["without"])}
        elif s["kind"] == "env_vars":
            s = {"kind": "env_vars", **{
                side: {key: {"op": "set", "value": val} for key, val in s[side + "_workaround"].items()}
                for side in ("with", "without")
            }}
        elif s["kind"] == "patch":
            s = {"kind": "patch", "patch": {"path": s["without_patch_path"], "sha256": s["without_patch_sha256"]}}
        else:
            s = {"kind": "entrypoints", "with": s["with_entrypoint"], "without": s["without_entrypoint"]}
        result[wid] = s
    return result


def compile_plan(lock: dict, request: Any) -> tuple[dict, list[dict], dict]:
    require(isinstance(request, dict) and request.keys() <= _PLAN_FIELDS
            and request.get("schema") == PLAN_SCHEMA, "unsupported removal-plan schema or fields")
    require(all(request.get(k, v) == v for k, v in AUTHORITY.items()), "invalid plan authority or quantifier")
    ws = {w["id"]: w for w in lock["workarounds"]}
    props = {p["id"]: p for p in lock["properties"]}
    envs = {e["id"]: e for e in lock["environments"]}
    pins = sorted(p["version"] for p in lock["pinned_versions"])
    support_versions = string_set(request.get("support_versions", pins), "support_versions", empty=False)
    require(set(support_versions) <= set(pins), "support policy requires a version not pinned in lock/1")
    versions = string_set(request.get("versions", support_versions), "versions", empty=False)
    environments = string_set(request.get("environments", sorted(envs)), "environments", empty=False)
    require(all(core.VERSION_RE.fullmatch(v) for v in versions), "versions must be exact pins")
    require(set(environments) <= envs.keys(), "unknown requested environment")
    property_scope = request.get("property_scope", "protected_properties")
    require(property_scope in ("protected_properties", "all_locked_properties"), "unknown property scope")
    support = request.get("declared_support_spec")
    require(support is None or (
        isinstance(support, dict) and set(support) == {"syntax", "expression", "interpretation"}
        and support["syntax"] in ("pep440", "npm_semver", "opaque")
        and isinstance(support["expression"], str) and bool(support["expression"])
        and support["interpretation"] == "declared_only"
    ), "invalid declared support specification")
    requirement = request.get("activation_requirement", "observe")
    require(requirement in ("observe", REQUIREMENT), "unsupported activation requirement")
    controls = string_set(request.get("control_versions", []), "control_versions")
    require(set(controls) <= set(pins), "control versions must be pinned in lock/1")
    sentinels = request.get("sentinels", [])
    require(isinstance(sentinels, list), "sentinels must be a list")
    checks = {}
    for item in sentinels:
        require(isinstance(item, dict) and set(item) == {"property_id", "entrypoint", "expected_with", "expected_without"}
                and item["property_id"] in props and isinstance(item["entrypoint"], str)
                and ENTRYPOINT.fullmatch(item["entrypoint"])
                and item["entrypoint"] != props[item["property_id"]]["fixture"]["entrypoint"]
                and jcs_bytes(item["expected_with"]) != jcs_bytes(item["expected_without"]),
                "sentinel requires a distinct fixture entrypoint and different declared observations")
        require(item["property_id"] not in checks, "duplicate property sentinel")
        checks[item["property_id"]] = item
    declared_selectors = request.get("selectors", {})
    selectors = _selectors(declared_selectors, ws)
    baseline = {
        "selectors": {wid: s["with"] for wid, s in selectors.items() if s["kind"] == "env_vars"},
        "environment_vars": {eid: env.get("env_vars", {}) for eid, env in envs.items()},
        "entrypoints": {wid: s["with"] for wid, s in selectors.items() if s["kind"] == "entrypoints"},
        "fixture_entrypoints": {pid: p["fixture"]["entrypoint"] for pid, p in props.items()},
    }
    baseline_id = digest(["keelpin.baseline/1", baseline])
    groups = request.get("removal_sets")
    require(isinstance(groups, list) and bool(groups), "removal_sets must contain at least one group")
    compiled = []
    seen = set()
    declared, requested, invalid, control_coords = [], [], [], []
    for item in groups:
        require(isinstance(item, dict) and item.keys() <= {"members", "label", "origin", "composition", "without_snapshot"},
                "invalid removal set fields")
        git_ref = item.get("without_snapshot")
        require(git_ref is None or isinstance(git_ref, str) and
                re.fullmatch(r"git:sha1:[0-9a-f]{40}|git:sha256:[0-9a-f]{64}", git_ref), "invalid immutable without snapshot")
        members = string_set(item.get("members"), "removal set members", empty=git_ref is not None)
        require(set(members) <= ws.keys(), "unknown removal set member")
        label = item.get("label", "+".join(members))
        require(isinstance(label, str) and 0 < len(label) <= 120 and label.isprintable(), "invalid removal set label")
        origin = item.get("origin", "requested")
        require(origin in ("single", "requested", "joint_all", "explored", "git_ref")
                and (origin == "git_ref") == bool(git_ref), "invalid removal set origin")
        required_props = sorted(props) if git_ref or property_scope == "all_locked_properties" else sorted({
            pid for wid in members for pid in ws[wid]["protected_properties"]
        })
        composition = item.get("composition", {})
        require(isinstance(composition, dict) and composition.keys() <= {"patches", "property_entrypoints"},
                "invalid explicit composition fields")
        require(not git_ref or not composition, "git-ref variants cannot add selector recipes")
        patches = composition.get("patches")
        require(patches is None or isinstance(patches, list) and bool(patches), "patches must be a nonempty ordered list")
        member_patches = [selectors[wid]["patch"] for wid in members if selectors[wid]["kind"] == "patch"] if not git_ref else []
        patches = [_patch(p) for p in (patches if patches is not None else member_patches)]
        require(len({p["path"] for p in patches}) == len(patches) or "patches" not in composition,
                "explicit patch recipe contains duplicates")
        entries = composition.get("property_entrypoints", {})
        require(isinstance(entries, dict) and entries.keys() <= set(required_props), "unknown property in entrypoint mapping")
        entries = {pid: _entrypoints(pair) for pid, pair in entries.items()}
        recipe = {
            "selectors": {wid: selectors[wid] for wid in members},
            "patches": patches, "patch_order": "explicit" if "patches" in composition else "disjoint",
            "property_entrypoints": entries,
            "without_snapshot": git_ref,
        }
        recipe_id = digest(["keelpin.removal-recipe/1", recipe])
        group_baseline = (digest(["keelpin.group-baseline/1", baseline_id,
                                  {key: pair["with"] for key, pair in entries.items()}]) if entries else baseline_id)
        set_id = digest(["keelpin.removal-set/1", members, recipe_id, group_baseline])
        require(set_id not in seen, "duplicate removal set and recipe")
        seen.add(set_id)
        compiled.append({
            "removal_set_id": set_id, "members": members, "label": label, "origin": origin,
            "composition": composition, "recipe": recipe, "recipe_sha256": recipe_id,
            "baseline_context_digest": group_baseline,
            "properties": required_props, "without_snapshot": git_ref,
        })
        for pid in required_props:
            for eid in sorted(envs):
                if eid in props[pid]["environments"]:
                    declared.extend([set_id, eid, pid, version] for version in pins)
                    if eid in environments:
                        requested.extend([set_id, eid, pid, version] for version in versions)
                        control_coords.extend([set_id, eid, pid, version] for version in controls)
                elif eid in environments and request.get("environments") is not None and set(environments) != envs.keys():
                    invalid.extend([set_id, eid, pid, version] for version in versions)

    compiled.sort(key=lambda g: (g["members"], g["recipe_sha256"]))
    scope = {
        "declared_in_lock": {"versions": pins, "environments": sorted(envs), "properties": sorted(props),
                             "workarounds": sorted(ws)},
        "declared": sorted(declared), "pinned": sorted(declared),
        "required": sorted(c for c in declared if c[-1] in support_versions),
        "requested": sorted(requested + invalid), "required_but_unsupported": sorted(invalid),
        "controls": sorted(control_coords),
        "sentinels": sorted(c for c in requested if c[2] in checks),
        "excluded": sorted([list(c) for c in set(map(tuple, declared)) - set(map(tuple, requested))]),
    }
    body = {
        "schema": PLAN_SCHEMA, **AUTHORITY, "baseline_context_digest": baseline_id,
        "request": {
            "schema": PLAN_SCHEMA, **AUTHORITY, "versions": versions, "environments": environments,
            "support_versions": support_versions,
            "selectors": declared_selectors, "property_scope": property_scope, "declared_support_spec": support,
            "activation_requirement": requirement, "control_versions": controls,
            "sentinels": [checks[key] for key in sorted(checks)],
            "removal_sets": [{key: g[key] for key in ("members", "label", "origin", "composition", "without_snapshot")}
                             for g in compiled],
        },
    }
    return {**body, "digest": digest(body)}, compiled, scope


def semantic_plan_identity(plan: dict, removal_set_ids) -> str:
    request = {key: value for key, value in plan["request"].items() if key != "removal_sets"}
    return digest(["keelpin.plan-identity/1", plan["baseline_context_digest"], sorted(removal_set_ids), request])


def cell_selectors(lock: dict, plan: dict, group: dict, env: str, prop: str) -> dict:
    ws = {w["id"]: w for w in lock["workarounds"]}
    sels = _selectors(plan["request"]["selectors"], ws)
    cfg = next(e for e in lock["environments"] if e["id"] == env)
    fixture = next(p["fixture"] for p in lock["properties"] if p["id"] == prop)
    node = lock["ecosystem"] == "node"
    initial = core._normalize_extra_env(cfg.get("env_vars"), node=node)
    members = set(group["members"]) if not group["without_snapshot"] else set()
    active = {wid: s for wid, s in sels.items() if s["kind"] == "env_vars"}
    for wid, sel in active.items():
        for ops in (sel["with"], sel["without"] if wid in members else {}):
            for key, op in ops.items():
                if (not ENV_KEY.fullmatch(key) or not core._selector_env_allowed(key, node=node)
                        or "\0" in op.get("value", "")):
                    raise CompositionError("selector_environment_rejected")
    with_ops = compose_env(*(s["with"] for s in active.values()))
    without_ops = compose_env(*(s["without" if wid in members else "with"] for wid, s in active.items()))
    eps = [(wid, s) for wid, s in sels.items()
           if s["kind"] == "entrypoints" and prop in ws[wid]["protected_properties"]]
    if prop in group["recipe"]["property_entrypoints"]:
        entries = group["recipe"]["property_entrypoints"][prop]
    elif len(eps) > 1:
        raise CompositionError("workaround_not_isolable")
    elif eps:
        wid, pair = eps[0]
        entries = {"with": pair["with"], "without": pair["without" if wid in members else "with"]}
    else:
        entries = {side: fixture["entrypoint"] for side in ("with", "without")}
    sides = {
        side: {"env": effective_env(initial, ops), "entrypoint": entries[side]}
        for side, ops in (("with", with_ops), ("without", without_ops))
    }
    if sides["with"] == sides["without"] and not group["recipe"]["patches"] and not group["without_snapshot"]:
        raise CompositionError("workaround_not_isolable")
    return sides


def sorted_json(values) -> list:
    return sorted(values, key=jcs_bytes)
