"""Keelpin Markdown report renderers for compare and delete-check."""

from __future__ import annotations

from typing import Any

if __package__:
    from .keelpin_lock import canonical_json
else:
    from keelpin_lock import canonical_json

def _compact_json(value: Any, max_len: int = 80) -> str:
    if value is None:
        return "null"
    txt = canonical_json(value)
    if len(txt) > max_len:
        return txt[: max_len - 3] + "..."
    return txt


def _lock_inputs_map(lock: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(lock, dict):
        return {}
    return {
        p["id"]: p.get("inputs")
        for p in lock.get("properties", [])
        if isinstance(p, dict) and isinstance(p.get("id"), str) and p.get("inputs")
    }


def render_markdown_card(report: dict[str, Any], *, lock: dict[str, Any] | None = None) -> str:
    scope = report["scope"]
    consumer = report["consumer"]
    attribution = report["attribution"]
    summary = report["summary"]
    em = report["execution_manifest"]
    prop_inputs = _lock_inputs_map(lock)
    eco = scope["ecosystem"]
    if eco == "node":
        execution = f"Node `{em['node_version']}` · npm `{em['npm_version']}`"
    elif eco == "cargo":
        execution = f"Cargo `{em['cargo_version']}` · rustc `{em['rustc_version']}`"
    elif eco == "cli":
        execution = f"CLI runtime `{em['runtime_version']}` · manager `{em['package_manager_version']}`"
    else:
        execution = f"Python `{em['python_version']}` · pip `{em['pip_version']}`"

    lines: list[str] = [
        f"# Keelpin Compare — `{scope['dependency']}` `{scope['base_version']}` -> `{scope['candidate_version']}`",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Overall status | **{summary['overall_status']}** (`preservato`: {summary['counts']['preservato']}, `modificato`: {summary['counts']['modificato']}, `non verificato`: {summary['counts']['non verificato']}) |",
        f"| Completion / Authority | `completion_state: {report['completion_state']}` · `owner_decision: null` · `action_authority: none` |",
        f"| Scope | `{scope['quantifier']}` · `{scope['ecosystem']}`/`{scope['package_manager']}` · envs: `{', '.join(scope['environments'])}` |",
        f"| Consumer snapshot | `{consumer['snapshot_kind']}` · base `{consumer['base_snapshot'][:19]}` · candidate `{consumer['candidate_snapshot'][:19]}` |",
        f"| Lockfile | `{consumer['lock_path']}` (`{consumer['lock_source']}` · `{consumer['lock_sha256'][:23]}...`) |",
        f"| Attribution | `clean={str(attribution['clean']).lower()}` · lockfile changes: `{len(attribution['lockfile_changes'])}` · non-dependency changes: `{len(attribution['non_dependency_changes'])}` |",
        f"| Execution | {execution} · `{em['platform']}` · repeats=`{em['repeats']}` · cache=`{str(em['cache_used']).lower()}` |",
        f"| Verifier | `checked={str(report['verifier']['checked']).lower()}` · `ok={str(report['verifier']['ok']).lower()}` |",
        "",
        "## Property Matrix",
        "",
        "| Property | Environment | Status | Change | Reason | Base | Candidate |",
        "|---|---|---|---|---|---|---|",
    ]

    for row in report["matrix"]:
        b_cell = f"`{_compact_json(row['base']['observed'])}`" if row["base"]["observed"] is not None else f"`{row['base']['detail'] or 'n/a'}`"
        c_cell = f"`{_compact_json(row['candidate']['observed'])}`" if row["candidate"]["observed"] is not None else f"`{row['candidate']['detail'] or 'n/a'}`"
        lines.append(
            f"| `{row['property_id']}` | `{row['environment']}` | **{row['status']}** | `{row['change_kind']}` | `{row['reason']}` | {b_cell} | {c_cell} |"
        )

    flagged = [r for r in report["matrix"] if r["status"] != "preservato"]
    if flagged:
        lines.extend(["", "## Findings Requiring Owner Review", ""])
        for row in flagged:
            lines.append(
                f"- **`{row['property_id']}`** (`{row['environment']}`): **{row['status']}** "
                f"(`change_kind: {row['change_kind']}`, `reason: {row['reason']}`)"
            )
            lines.append(
                f"  - Fixture: `{row['fixture']['path']}` (verified=`{str(row['fixture']['verified']).lower()}`)"
            )
            if row["property_id"] in prop_inputs:
                lines.append(f"  - Input: `{_compact_json(prop_inputs[row['property_id']], 160)}`")
            lines.append(
                f"  - Base (`{row['base']['version']}`): executed=`{str(row['base']['executed']).lower()}`, holds=`{canonical_json(row['base']['holds'])}`, observed=`{_compact_json(row['base']['observed'], 160)}`"
            )
            lines.append(
                f"  - Candidate (`{row['candidate']['version']}`): executed=`{str(row['candidate']['executed']).lower()}`, holds=`{canonical_json(row['candidate']['holds'])}`, observed=`{_compact_json(row['candidate']['observed'], 160)}`"
            )

    if attribution["non_dependency_changes"]:
        lines.extend(["", "## Attribution Warning", ""])
        lines.append(
            "Non-dependency files changed between base and candidate snapshots: "
            + ", ".join(f"`{p}`" for p in attribution["non_dependency_changes"])
            + "."
        )

    lines.extend(["", "## Claim Limits", ""])
    for lim in report["limitations"]:
        lines.append(f"- {lim}")

    return "\n".join(lines) + "\n"

def render_delete_check_markdown(report: dict[str, Any], *, lock: dict[str, Any] | None = None) -> str:
    def table(headers: tuple[str, ...], rows: Any) -> list[str]:
        def line(values: Any) -> str:
            cells = (str(v).replace("\\", "\\\\").replace("|", "\\|").replace("\r", "").replace("\n", " ")
                     for v in values)
            return "| " + " | ".join(cells) + " |"
        return [line(headers), line(["---"] * len(headers)), *(line(row) for row in rows)]

    scope, consumer, summary = report["scope"], report["consumer"], report["summary"]
    status, removable = summary["overall_status"], summary["removable_on_tested_matrix"]
    prop_inputs = _lock_inputs_map(lock)
    lines = ["# Keelpin delete-check — conditional certificate", "",
             "`owner_decision: null` · `action_authority: none` · `tested_cases`", "",
             *table(("Dependency", "Snapshot", "Lock SHA-256", "Status", "Individually removable on tested matrix"),
                    [(scope["dependency"], consumer["snapshot"], consumer["lock_sha256"], status, str(removable).lower())]),
             "", "## Per-workaround summary", "",
             *table(("Workaround", "Selector", "Status", "Verified versions", "Failing versions", "Unverified versions"),
                    [(w["workaround_id"], w["selector_kind"], w["status"], ", ".join(w["verified_versions"]),
                      ", ".join(w["failing_versions"]), ", ".join(w["unverified_versions"]))
                     for w in report["workarounds_summary"]]),
             "", "## Full tested matrix", "",
             *table(("Workaround", "Version", "Environment", "Property", "Status", "Change", "Reason", "With", "Without"),
                    [(r["workaround_id"], r["version"], r["environment"], r["property_id"], r["status"], r["change_kind"],
                      r["reason"], _compact_json(r["with_workaround"]["observed"]),
                      _compact_json(r["without_workaround"]["observed"])) for r in report["matrix"]])]
    flagged = [r for r in report["matrix"] if r["status"] != "preservato"]
    if flagged and prop_inputs:
        lines.extend(["", "## Discriminating inputs for non-preserved cells", ""])
        for row in flagged:
            if row["property_id"] in prop_inputs:
                lines.append(
                    f"- `{row['workaround_id']}` / `{row['version']}` / `{row['environment']}` / `{row['property_id']}` "
                    f"(`{row['reason']}`): input=`{_compact_json(prop_inputs[row['property_id']], 160)}` · "
                    f"with=`{_compact_json(row['with_workaround']['observed'], 100)}` vs "
                    f"without=`{_compact_json(row['without_workaround']['observed'], 100)}`"
                )
    lines.extend(["", "## Text-only removal drafts", ""])
    for draft in report["removal_drafts"]:
        lines.extend([f"### {draft['workaround_id']}", "",
                      f"Code reference: {draft['code_ref']}",
                      f"Eligible for owner review: {str(draft['eligible_for_owner_review']).lower()}.",
                      "", draft["summary"], "", *(f"- {step}" for step in draft["suggested_steps"]), ""])
    lines.extend(["## Claim limits", "", *(f"- {limit}" for limit in report["limitations"])])
    return "\n".join(lines) + "\n"
