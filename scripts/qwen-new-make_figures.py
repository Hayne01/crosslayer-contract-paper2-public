from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import importlib.util
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Patch, Rectangle

from crosslayer_contract.events import Trace
from crosslayer_contract.filesystem import LINUX_SYNC_MINIMAL, UNCONSTRAINED
from crosslayer_contract.leveldb_adapter import parse_golden_records

NAVY = "#17324D"
TEAL = "#147D7E"
ORANGE = "#C25A28"
RED = "#B23A48"
GOLD = "#D69E2E"
GRAY = "#657786"
LIGHT = "#F3F6F8"
PALE = "#E4F1F0"
WHITE = "#FFFFFF"

plt.rcParams.update(
    {
        "font.family": "DejaVu Sans",
        "font.size": 8,
        "axes.titlesize": 9,
        "axes.labelsize": 8,
        "pdf.fonttype": 42,
        "ps.fonttype": 42,
        "svg.fonttype": "none",
        "svg.hashsalt": "crosslayer-contract",
    }
)


def save_figure(figure: plt.Figure, output: Path, stem: str) -> None:
    figure.savefig(
        output / f"{stem}.pdf",
        bbox_inches="tight",
        pad_inches=0.02,
        metadata={"CreationDate": None, "ModDate": None},
    )
    figure.savefig(
        output / f"{stem}.svg",
        bbox_inches="tight",
        pad_inches=0.02,
        metadata={"Date": None},
    )
    plt.close(figure)


def draw_box(
    ax: plt.Axes,
    x: float,
    y: float,
    width: float,
    height: float,
    title: str,
    body: tuple[str, ...],
    color: str,
) -> None:
    ax.add_patch(
        FancyBboxPatch(
            (x, y),
            width,
            height,
            boxstyle="round,pad=0.15,rounding_size=0.7",
            linewidth=1.0,
            edgecolor=color,
            facecolor=WHITE,
            zorder=3,
        )
    )
    ax.add_patch(Rectangle((x + 0.15, y + height - 4.3), width - 0.3, 4.15, color=color, zorder=4))
    ax.text(x + width / 2, y + height - 2.2, title, color=WHITE, weight="bold", va="center", ha="center", fontsize=9.2, zorder=5)
    for index, line in enumerate(body):
        ax.text(
            x + width / 2,
            y + height - 7.4 - index * 3.4,
            line,
            color=NAVY,
            va="center",
            ha="center",
            fontsize=8.2,
            zorder=5,
        )


def architecture_figure(output: Path) -> None:
    fig, ax = plt.subplots(figsize=(7.25, 2.75))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 40)
    ax.axis("off")

    stages = (
        ("1  SPECIFY", ("Source-pinned PCL", "trace-event selectors", "file + directory rules"), TEAL),
        ("2  ENUMERATE", ("Durability vectors d", "bounded prefix images", "SHA-256 manifests"), NAVY),
        ("3  CHECK", ("Physical-record replay", "real LevelDB restart", "differential recovery check"), TEAL),
        ("4  CLASSIFY", ("pass / mismatch", "reachability status", "seeded is not natural"), ORANGE),
    )
    for index, (title, body, color) in enumerate(stages):
        draw_box(ax, 1.5 + index * 24.5, 9.0, 23.0, 25.5, title, body, color)

    ax.add_patch(FancyBboxPatch((1.5, 1.0), 96.5, 5.3, boxstyle="round,pad=0.15,rounding_size=0.5", facecolor=LIGHT, edgecolor="#CBD5DC", linewidth=0.8))
    ax.text(3.2, 3.65, "DECLARED WORLD MODEL", color=NAVY, weight="bold", fontsize=8.2, va="center")
    ax.text(29.0, 3.65, "flush-commit NBD  |  linux-sync-minimal closure  |  explicit materialization", color=GRAY, fontsize=8.0, va="center")

    fig.subplots_adjust(left=0.005, right=0.995, top=0.99, bottom=0.01)
    save_figure(fig, output, "qwen-new-architecture")


def load_rows(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _load_verifier():
    path = Path(__file__).with_name("qwen-new-verify_results.py")
    spec = importlib.util.spec_from_file_location("qwen_new_verify_results", path)
    if spec is None or spec.loader is None:
        raise ValueError("cannot load deterministic revalidator")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verified_paired_run(
    run_root: Path,
    run: dict[str, object],
    *,
    worker: Path,
    preload: Path,
    max_cuts: int,
    max_outcomes: int,
) -> Path:
    directory = run_root / str(run["directory"])
    archived = json.loads((directory / "verification.json").read_text(encoding="utf-8"))
    profile_name = str(run["profile"]["name"])
    expected_profile = UNCONSTRAINED if profile_name == "unconstrained" else LINUX_SYNC_MINIMAL
    verification = _load_verifier().verify_run(
        directory,
        expected_profile=expected_profile,
        max_cuts=max_cuts,
        max_outcomes=max_outcomes,
        worker=worker,
        preload=preload,
    )
    if verification.get("status") != "pass" or verification.get("errors"):
        raise ValueError(f"{directory.name}: deterministic revalidation did not pass")
    if verification.get("enumeration_errors") or verification.get("evaluation_errors"):
        raise ValueError(f"{directory.name}: revalidation contains enumeration or evaluation errors")
    if archived != verification:
        raise ValueError(f"{directory.name}: verification receipt does not match fresh recomputation")
    results = directory / str(run["results"])
    if hashlib.sha256(results.read_bytes()).hexdigest() != verification.get("results_sha256"):
        raise ValueError(f"{directory.name}: results changed after deterministic revalidation")
    return directory


def load_paired_summary(
    run_root: Path,
    *,
    worker: Path,
    preload: Path,
    max_cuts: int,
    max_outcomes: int,
) -> dict[str, object]:
    paired_path = run_root / "paired-summary.json"
    if not paired_path.is_file():
        raise ValueError("fresh paired evidence is required; legacy archived filtering is not accepted")
    paired = json.loads(paired_path.read_text(encoding="utf-8"))
    if paired.get("schema") != "crosslayer-fresh-paired-probe-v2":
        raise ValueError("invalid fresh paired probe schema")
    for mode in ("async", "sync"):
        pair = paired["pairs"].get(mode)
        if pair is None:
            raise ValueError(f"missing fresh {mode} pair")
        if not pair["equal_trace"]:
            raise ValueError(f"{mode}: paired profiles do not share an identical trace")
        runs = pair["runs"]
        if runs["unconstrained"]["trace_sha256"] != runs["linux-sync-minimal"]["trace_sha256"]:
            raise ValueError(f"{mode}: paired trace hashes differ")
        if runs["unconstrained"]["crash_cuts"] != runs["linux-sync-minimal"]["crash_cuts"]:
            raise ValueError(f"{mode}: paired crash-cut sets differ")
        population = run_root / f"leveldb-probe-{mode}"
        population_trace = population / "trace.jsonl"
        population_records = population / "populate.stdout.jsonl"
        if hashlib.sha256(population_trace.read_bytes()).hexdigest() != pair["population_trace_sha256"]:
            raise ValueError(f"{mode}: original population trace hash mismatch")
        if hashlib.sha256(population_records.read_bytes()).hexdigest() != pair["population_records_sha256"]:
            raise ValueError(f"{mode}: original golden-record hash mismatch")
        expected_trace = Trace.from_jsonl(population_trace)
        expected_records = parse_golden_records(population_records.read_text(encoding="utf-8"))
        for run in runs.values():
            directory = verified_paired_run(
                run_root,
                run,
                worker=worker,
                preload=preload,
                max_cuts=max_cuts,
                max_outcomes=max_outcomes,
            )
            if hashlib.sha256((directory / "trace.jsonl").read_bytes()).hexdigest() != run["trace_sha256"]:
                raise ValueError(f"{directory.name}: evaluated trace hash mismatch")
            if run["trace_sha256"] != pair["trace_sha256"]:
                raise ValueError(f"{mode}: paired-summary trace hash mismatch")
            if Trace.from_jsonl(directory / "trace.jsonl") != expected_trace:
                raise ValueError(f"{directory.name}: evaluated trace differs from the original fresh population")
            if parse_golden_records((directory / "populate.stdout.jsonl").read_text(encoding="utf-8")) != expected_records:
                raise ValueError(f"{directory.name}: golden records differ from the original fresh population")
    return paired


def outcome_counts(rows: list[dict[str, object]]) -> dict[str, int]:
    counts = Counter(
        {
            "recovered": 0,
            "unrequired": 0,
            "missing": 0,
            "stale": 0,
            "oracle_mismatch": 0,
            "evaluation_error": 0,
        }
    )
    for row in rows:
        classification = row.get("classification")
        if "evaluation_error" in row:
            counts["evaluation_error"] += 1
        elif classification == "pass":
            counts["unrequired" if row.get("recovery_error") else "recovered"] += 1
        elif classification == "true_violation":
            code = row.get("diagnostic_code")
            if code == "missing-current":
                counts["missing"] += 1
            elif code == "missing-current-target":
                counts["stale"] += 1
            else:
                raise ValueError(f"unrecognized true-violation diagnostic: {code!r}")
        elif classification == "oracle_policy_mismatch":
            counts["oracle_mismatch"] += 1
        else:
            raise ValueError(f"unrecognized outcome classification: {classification!r}")
    return dict(counts)


def current_namespace_events(trace_path: Path) -> tuple[str, str, str]:
    events = load_rows(trace_path)
    renames = [
        str(event["event_id"])
        for event in events
        if event.get("type") == "rename"
        and event.get("return_code") == 0
        and event.get("metadata", {}).get("new_path") == "CURRENT"
    ]
    unlinks = [
        str(event["event_id"])
        for event in events
        if event.get("type") == "unlink"
        and event.get("return_code") == 0
        and str(event.get("path", "")).startswith("MANIFEST-")
    ]
    if len(renames) != 2 or len(unlinks) != 1:
        raise ValueError(f"expected two CURRENT renames and one MANIFEST unlink, got {renames}, {unlinks}")
    return renames[0], renames[1], unlinks[0]


def outcomes_figure(
    run_root: Path,
    output: Path,
    *,
    worker: Path,
    preload: Path,
    max_cuts: int,
    max_outcomes: int,
) -> None:
    paired = load_paired_summary(run_root, worker=worker, preload=preload, max_cuts=max_cuts, max_outcomes=max_outcomes)
    rows_by_mode: dict[str, list[dict[str, object]]] = {}
    directories: dict[str, Path] = {}
    for mode in ("async", "sync"):
        directory = verified_paired_run(
            run_root,
            paired["pairs"][mode]["runs"]["linux-sync-minimal"],
            worker=worker,
            preload=preload,
            max_cuts=max_cuts,
            max_outcomes=max_outcomes,
        )
        directories[mode] = directory
        rows_by_mode[mode] = load_rows(directory / "results.jsonl")
    counts = {mode: outcome_counts(rows) for mode, rows in rows_by_mode.items()}
    rename1, rename2, unlink = current_namespace_events(directories["sync"] / "trace.jsonl")
    namespace_ids = (rename1, rename2, unlink)

    violations = [row for row in rows_by_mode["sync"] if row.get("classification") == "true_violation"]
    groups: dict[tuple[bool, ...], list[dict[str, object]]] = defaultdict(list)
    for row in violations:
        outcomes = row["namespace_outcomes"]
        groups[tuple(bool(outcomes.get(event_id, False)) for event_id in namespace_ids)].append(row)
    if len(groups) > 3:
        raise ValueError("the fixed three-row causal table cannot represent more than three namespace slices")

    fig = plt.figure(figsize=(7.25, 3.85))
    ax = fig.add_axes((0.13, 0.58, 0.84, 0.29))
    labels = ["Async put", "Sync put"]
    colors = {
        "recovered": TEAL,
        "unrequired": "#C9D2D9",
        "missing": RED,
        "stale": GOLD,
        "oracle_mismatch": "#76528B",
        "evaluation_error": "#333333",
    }
    titles = {
        "recovered": "legal recovery",
        "unrequired": "expected open error",
        "missing": "CURRENT absent",
        "stale": "CURRENT stale",
        "oracle_mismatch": "oracle mismatch",
        "evaluation_error": "evaluation error",
    }
    y_positions = [1, 0]
    totals = {mode: sum(counts[mode].values()) for mode in ("async", "sync")}
    for label, y, mode in zip(labels, y_positions, ("async", "sync")):
        left = 0
        for category in titles:
            value = counts[mode][category]
            if value:
                ax.barh(y, value, left=left, height=0.48, color=colors[category], edgecolor=WHITE, linewidth=1.0)
                if value >= 10:
                    ax.text(left + value / 2, y, str(value), ha="center", va="center", color=WHITE if category != "unrequired" else NAVY, weight="bold", fontsize=9.0)
                else:
                    ax.text(left + value / 2, y + 0.31, str(value), ha="center", va="bottom", color=NAVY, fontsize=8.5, weight="bold")
            left += value
        ax.text(left + max(2, max(totals.values()) * 0.015), y, f"n={left}", va="center", color=GRAY, fontsize=8.5)
    ax.set_yticks(y_positions, labels, fontsize=9.0)
    upper = max(50, ((max(totals.values()) + 49) // 50) * 50)
    ax.set_xlim(0, upper * 1.12)
    ax.set_xticks(range(0, upper + 1, 50))
    ax.tick_params(axis="x", labelsize=8.0)
    ax.set_xlabel("Freshly materialized images under necessary Linux closure", fontsize=8.5, labelpad=3)
    ax.set_title("(a) Outcome stratification over fresh constrained images", loc="left", color=NAVY, weight="bold", fontsize=9.5, pad=7)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.tick_params(axis="y", length=0)
    ax.grid(axis="x", color="#E7ECEF", linewidth=0.6)
    ax.set_axisbelow(True)
    active_categories = [key for key in titles if any(counts[mode][key] for mode in counts)]
    ax.legend(
        handles=[Patch(facecolor=colors[key], label=titles[key]) for key in active_categories],
        loc="upper left",
        bbox_to_anchor=(0.0, -0.42),
        frameon=False,
        fontsize=7.8,
        ncol=min(4, len(active_categories)),
        columnspacing=1.1,
        handlelength=1.0,
        handletextpad=0.45,
    )

    table = fig.add_axes((0.02, 0.035, 0.96, 0.40))
    table.set_xlim(0, 1)
    table.set_ylim(0, 1)
    table.axis("off")
    table.set_title(f"(b) Namespace slices of {len(violations)} synchronous true violations", loc="left", color=NAVY, weight="bold", fontsize=9.5, pad=7)
    columns = [0.0, 0.17, 0.34, 0.51, 0.78, 1.0]
    headers = [f"{rename1}: rename 1", f"{rename2}: rename 2", f"{unlink}: unlink", "CURRENT after crash", "images"]
    if violations:
        for index, header in enumerate(headers):
            table.add_patch(Rectangle((columns[index], 0.76), columns[index + 1] - columns[index], 0.17, facecolor=NAVY, edgecolor=WHITE, linewidth=0.9))
            table.text((columns[index] + columns[index + 1]) / 2, 0.845, header, ha="center", va="center", color=WHITE, fontsize=8.2, weight="bold")
        ordered = sorted(groups.items(), key=lambda item: (item[0][2], str(item[0][0])))
        for row_index, (key, rows) in enumerate(ordered):
            y = 0.52 - row_index * 0.23
            current = "absent" if all("CURRENT" not in row["manifest"]["files"] for row in rows) else "stale"
            values = ["persisted" if key[0] else "lost", "persisted" if key[1] else "lost", "persisted" if key[2] else "lost", current, str(len(rows))]
            for index, value in enumerate(values):
                face = "#FCECEF" if index == 1 and not key[1] else LIGHT if row_index % 2 == 0 else WHITE
                edge = RED if index == 1 and not key[1] else "#D8E0E5"
                table.add_patch(Rectangle((columns[index], y), columns[index + 1] - columns[index], 0.20, facecolor=face, edgecolor=edge, linewidth=0.8))
                table.text((columns[index] + columns[index + 1]) / 2, y + 0.10, value, ha="center", va="center", color=RED if index == 1 and not key[1] else NAVY, fontsize=8.6, weight="bold" if index in (1, 4) else "normal")
        if all(not key[1] for key in groups):
            note = f"All {len(violations)} mismatches share {rename2} = lost; slices share one CURRENT-replacement sequence."
        else:
            note = "Rows group identical three-event persistence vectors; image counts are not independent defects."
    else:
        table.text(0.5, 0.52, "No true violations in the fresh constrained synchronous run.", ha="center", va="center", color=TEAL, fontsize=9.0, weight="bold")
        note = "An empty violation set is reported explicitly rather than inferred from a filtered archive."
    table.text(0.0, 0.01, note, color=GRAY, fontsize=7.8)

    save_figure(fig, output, "qwen-new-outcomes")

    source_files = [run_root / "paired-summary.json"]
    for mode in directories:
        source_files.extend((run_root / f"leveldb-probe-{mode}" / "trace.jsonl", run_root / f"leveldb-probe-{mode}" / "populate.stdout.jsonl"))
    for directory in directories.values():
        source_files.extend((directory / "results.jsonl", directory / "trace.jsonl", directory / "verification.json"))
    provenance = {
        "source_run": run_root.name,
        "source_sha256": {str(path.relative_to(run_root)): hashlib.sha256(path.read_bytes()).hexdigest() for path in source_files},
        "profiles": {mode: paired["pairs"][mode]["runs"]["linux-sync-minimal"]["profile"] for mode in directories},
        "counts": counts,
        "namespace_events": {"rename1": rename1, "rename2": rename2, "unlink": unlink},
        "causal_slices": [
            {"namespace_outcomes": dict(zip(namespace_ids, key)), "images": len(rows), "current": "absent" if all("CURRENT" not in row["manifest"]["files"] for row in rows) else "stale"}
            for key, rows in sorted(groups.items(), key=lambda item: (item[0][2], str(item[0][0])))
        ],
    }
    (output / "qwen-new-figure-data.json").write_text(json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _scan_records(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _ordered_markers(lines: list[str], markers: tuple[str, ...]) -> bool:
    position = 0
    for line in lines:
        if position < len(markers) and line == markers[position]:
            position += 1
    return position == len(markers)


def physical_evidence(run_root: Path, trials: int) -> dict[str, object]:
    scenarios = (
        ("ext4-default", "ext4", "populate-pause", ""),
        ("ext4-noauto-da-alloc", "ext4", "populate-pause", "noauto_da_alloc,nodelalloc"),
        ("ext4-repair", "ext4", "repair-pause", ""),
        ("xfs-default", "xfs", "populate-pause", ""),
        ("xfs-repair", "xfs", "repair-pause", ""),
        ("f2fs-default", "f2fs", "populate-pause", ""),
        ("f2fs-repair", "f2fs", "repair-pause", ""),
    )
    expected_key = b"key-000000"
    rows: list[dict[str, object]] = []
    evidence_files: list[Path] = []
    environments: list[dict[str, object]] = []
    for slug, filesystem, mode, mount_options in scenarios:
        pattern = "a06-repair-default-*" if slug == "ext4-repair" else f"a06-{slug}-*"
        directories = sorted(path for path in run_root.glob(pattern) if path.is_dir())
        assert len(directories) == trials, (slug, len(directories), trials)
        valid = 0
        sync_ack = 0
        current = 0
        key_both = 0
        flush_counts: list[int] = []
        write_counts: list[int] = []
        committed_bytes: list[int] = []
        for directory in directories:
            summary_path = directory / "summary.json"
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            assert summary["filesystem"] == filesystem
            assert summary["mode"] == mode
            assert summary["mount_options"] == mount_options
            assert summary["crash_ready"] and summary["durable_ack_observed"]
            assert summary["acknowledged_expected_record"]
            assert summary["nbd"]["flush_count"] > 0
            assert summary["nbd"]["uncommitted_write_bytes"] == 0
            assert summary["observed_mount"]["filesystem"] == filesystem
            assert summary["restart_observed_mount"]["filesystem"] == filesystem
            assert len(str(summary["disk_sha256_before_recovery"])) == 64
            environment = summary["environment"]
            assert isinstance(environment, dict)
            environments.append(environment)
            guest_lines = (directory / "guest.log").read_text(encoding="utf-8", errors="replace").splitlines()
            if mode == "repair-pause":
                assert _ordered_markers(guest_lines, ("CURRENT_DELETED", "REPAIR_BEGIN", "REPAIR_RETURNED", "CRASH_READY"))
                expected = (
                    summary["reachability"] == "T1_candidate"
                    and summary["violation_candidate"]
                    and summary["repair_markers_observed"]
                    and summary["current_exists_before_recovery_scan"] is False
                    and summary["restart_current_exists_before_scan"] is False
                    and summary["scan_returncode"] != 0
                    and summary["restart_scan_returncode"] != 0
                    and summary["current_missing_error"]
                    and summary["restart_current_missing_error"]
                )
            else:
                assert "CRASH_READY" in guest_lines
                expected_value = b"durable-before-crash"
                first = _scan_records(directory / "scan.stdout.jsonl")
                second = _scan_records(directory / "restart.stdout.jsonl")
                has_key = lambda records: any(
                    bytes.fromhex(str(record["key_hex"])) == expected_key
                    and bytes.fromhex(str(record["value_hex"])) == expected_value
                    for record in records
                )
                expected = (
                    summary["reachability"] == "control"
                    and summary["control_valid"]
                    and not summary["violation_candidate"]
                    and summary["current_exists_before_recovery_scan"] is True
                    and summary["restart_current_exists_before_scan"] is True
                    and summary["scan_returncode"] == 0
                    and summary["restart_scan_returncode"] == 0
                    and has_key(first)
                    and has_key(second)
                )
            command = json.loads((directory / "qemu-command.json").read_text(encoding="utf-8"))
            append = command[command.index("-append") + 1]
            assert f"crosslayer.fs={filesystem}" in append
            assert f"crosslayer.opts={mount_options}" in append
            assert expected, directory
            valid += 1
            sync_ack += int(summary["durable_ack_observed"])
            current += int(summary["current_exists_before_recovery_scan"])
            key_both += int(summary["recovered_expected_record"] and summary["restart_recovered_expected_record"])
            flush_counts.append(int(summary["nbd"]["flush_count"]))
            write_counts.append(int(summary["nbd"]["write_commands"]))
            committed_bytes.append(int(summary["nbd"]["committed_write_bytes"]))
            evidence_files.extend(path for path in directory.iterdir() if path.is_file())
        rows.append(
            {
                "scenario": slug,
                "filesystem": filesystem,
                "mode": mode,
                "mount_options": mount_options,
                "trials": trials,
                "valid": valid,
                "sync_ack": sync_ack,
                "current": current,
                "key_both": key_both,
                "outcome": "injected repair control" if mode == "repair-pause" else "sync-put control",
                "evidence_class": "seeded_robustness_control" if mode == "repair-pause" else "synchronous_put_control",
                "flush_range": [min(flush_counts), max(flush_counts)],
                "write_range": [min(write_counts), max(write_counts)],
                "committed_bytes_range": [min(committed_bytes), max(committed_bytes)],
            }
        )
    common_keys = ("host_kernel_release", "guest_kernel_release", "qemu_version")
    assert all(
        all(environment[key] == environments[0][key] for key in common_keys)
        for environment in environments
    )
    by_filesystem = {str(environment["filesystem"]): environment for environment in environments}
    hashes = {
        path.relative_to(run_root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(set(evidence_files))
    }
    return {
        "source_run": run_root.name,
        "trials_per_scenario": trials,
        "environment": {key: environments[0][key] for key in common_keys},
        "filesystem_environments": by_filesystem,
        "evaluation_valid": all(row["valid"] == trials for row in rows),
        "evidence_scope": "The repair scenarios explicitly delete and synchronize CURRENT before RepairDB. They are seeded robustness controls, not natural defect-discovery trials; the raw producer classification remains archived in each trial summary.",
        "scenarios": rows,
        "evidence_sha256": hashes,
    }


def profile_figure(output: Path, profile_path: Path, unconstrained_path: Path, constrained_path: Path) -> None:
    profile_data = json.loads(profile_path.read_text(encoding="utf-8"))
    unconstrained = json.loads(unconstrained_path.read_text(encoding="utf-8"))
    constrained = json.loads(constrained_path.read_text(encoding="utf-8"))
    if profile_data.get("schema") != "crosslayer-fresh-profile-ablation-v4":
        raise ValueError("invalid fresh profile ablation schema")
    sync_pair = profile_data["modes"]["sync"]
    for label, data in (("unconstrained", unconstrained), ("linux-sync-minimal", constrained)):
        expected = sync_pair[label if label == "unconstrained" else "linux_sync_minimal"]
        if data.get("schema") != "crosslayer-bound-audit-v2":
            raise ValueError(f"{label}: invalid bound-audit schema")
        if data.get("trace_sha256") != sync_pair["trace_sha256"] or data.get("results_sha256") != expected["results_sha256"]:
            raise ValueError(f"{label}: bound-audit evidence does not match the fresh paired run")
        if data.get("profile_skipped") != 0:
            raise ValueError(f"{label}: post-hoc profile filtering is not accepted")
        if data.get("evaluation_errors") != 0:
            raise ValueError(f"{label}: bound audit contains evaluation errors")
        classified = sum(expected["counts"].get(key, 0) for key in ("pass", "true_violation", "oracle_policy_mismatch"))
        if data.get("outcomes_evaluated") != classified:
            raise ValueError(f"{label}: bound-audit denominator differs from verified classifications")
        accounted = data["outcomes_evaluated"] + data.get("profile_skipped", 0) + data.get("evaluation_errors", 0) + data.get("enumeration_errors", 0)
        if data.get("outcomes_total") != accounted:
            raise ValueError(f"{label}: bound-audit rows are not fully accounted for")

    fig = plt.figure(figsize=(7.25, 3.95))
    ax = fig.add_axes((0.15, 0.59, 0.82, 0.28))
    row_specs = (
        ("Async / U", "async", "unconstrained", 3),
        ("Async / L", "async", "linux_sync_minimal", 2),
        ("Sync / U", "sync", "unconstrained", 1),
        ("Sync / L", "sync", "linux_sync_minimal", 0),
    )
    totals: list[int] = []
    for label, mode, key, y in row_specs:
        counts = profile_data["modes"][mode][key]["counts"]
        passed = counts.get("pass", 0)
        violated = counts.get("true_violation", 0)
        mismatch = counts.get("oracle_policy_mismatch", 0)
        total = passed + violated + mismatch
        totals.append(total)
        ax.barh(y, passed, height=0.56, color=TEAL)
        ax.barh(y, violated, left=passed, height=0.56, color=RED)
        ax.barh(y, mismatch, left=passed + violated, height=0.56, color=GOLD)
        if passed:
            ax.text(passed / 2, y, str(passed), ha="center", va="center", color=WHITE, fontsize=8.8, weight="bold")
        if violated:
            ax.text(passed + violated / 2, y, str(violated), ha="center", va="center", color=WHITE, fontsize=8.8, weight="bold")
        if mismatch:
            ax.text(passed + violated + mismatch / 2, y, str(mismatch), ha="center", va="center", color=WHITE, fontsize=8.8, weight="bold")
        ax.text(total + max(2, max(totals) * 0.015), y, f"n={total}", va="center", fontsize=8.4, color=NAVY)
    ax.set_yticks([3, 2, 1, 0], [item[0] for item in row_specs], fontsize=8.8)
    upper = max(50, ((max(totals) + 49) // 50) * 50)
    ax.set_xlim(0, upper * 1.12)
    ax.set_xticks(range(0, upper + 1, 50))
    ax.tick_params(axis="x", labelsize=8.0)
    ax.set_xlabel("Freshly enumerated images (identical trace and cut set)", fontsize=8.5, labelpad=3)
    ax.set_title("(a) Same-trace necessary-closure ablation", loc="left", color=NAVY, weight="bold", fontsize=9.5, pad=7)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.tick_params(axis="y", length=0)
    ax.grid(axis="x", color="#E7ECEF", linewidth=0.6)
    ax.set_axisbelow(True)
    ax.legend(
        handles=[Patch(facecolor=TEAL, label="policy pass"), Patch(facecolor=RED, label="true violation"), Patch(facecolor=GOLD, label="oracle mismatch")],
        loc="upper left",
        bbox_to_anchor=(0.0, -0.40),
        frameon=False,
        fontsize=7.8,
        ncol=3,
        columnspacing=1.2,
        handlelength=1.0,
        handletextpad=0.45,
    )
    ax.text(1.0, 1.04, "U = unconstrained    L = Linux necessary closure", transform=ax.transAxes, ha="right", va="bottom", fontsize=7.8, color=GRAY)

    table = fig.add_axes((0.02, 0.035, 0.96, 0.40))
    table.set_xlim(0, 1)
    table.set_ylim(-0.10, 1)
    table.axis("off")
    table.set_title("(b) Source-bound PCL results on fresh synchronous images", loc="left", color=NAVY, weight="bold", fontsize=9.5, pad=7)
    columns = [0.0, 0.19, 0.30, 0.41, 0.52, 0.64, 0.75, 0.86, 1.0]
    headers = ["Audit", "U\npass", "U\nviol.", "U\nunmap", "L\npass", "L\nviol.", "L\nunmap", "L total"]
    for index, header in enumerate(headers):
        table.add_patch(Rectangle((columns[index], 0.78), columns[index + 1] - columns[index], 0.17, facecolor=NAVY, edgecolor=WHITE, linewidth=0.9))
        table.text((columns[index] + columns[index + 1]) / 2, 0.865, header, ha="center", va="center", color=WHITE, fontsize=7.9, weight="bold")
    for row_index, audit_id in enumerate(("A03", "A05", "A06", "A06-defense")):
        y = 0.59 - row_index * 0.19
        u = unconstrained["audits"][audit_id]["counts"]
        p = constrained["audits"][audit_id]["counts"]
        values = [audit_id, str(u.get("pass", 0)), str(u.get("violation", 0)), str(u.get("unmapped", 0)), str(p.get("pass", 0)), str(p.get("violation", 0)), str(p.get("unmapped", 0)), str(constrained["outcomes_evaluated"])]
        for index, value in enumerate(values):
            highlighted = (index == 2 and int(value) > 0) or (index == 5 and int(value) > 0)
            face = "#FCECEF" if highlighted else LIGHT if row_index % 2 == 0 else WHITE
            edge = RED if highlighted else "#D8E0E5"
            table.add_patch(Rectangle((columns[index], y), columns[index + 1] - columns[index], 0.16, facecolor=face, edgecolor=edge, linewidth=0.8))
            table.text((columns[index] + columns[index + 1]) / 2, y + 0.08, value, ha="center", va="center", color=RED if highlighted else NAVY, fontsize=7.8 if index == 0 else 8.5, weight="bold" if index == 0 else "normal")
    table.text(0.0, -0.06, f"U: {unconstrained['outcomes_evaluated']} evaluated, {unconstrained['enumeration_errors']} budget omissions.  L: {constrained['outcomes_evaluated']} evaluated.  Unmapped includes missing anchors or barriers.", color=GRAY, fontsize=7.2)

    save_figure(fig, output, "qwen-new-profile")


def physical_figure(data: dict[str, object], output: Path) -> None:
    assert data["evaluation_valid"] is True
    rows = data["scenarios"]
    assert isinstance(rows, list)
    fig = plt.figure(figsize=(7.25, 4.35))

    table = fig.add_axes((0.02, 0.49, 0.96, 0.42))
    table.set_xlim(0, 1)
    table.set_ylim(0, 1)
    table.axis("off")
    table.set_title("(a) True-restart robustness controls", loc="left", color=NAVY, weight="bold", fontsize=9.5, pad=7)
    columns = [0.0, 0.35, 0.48, 0.62, 0.78, 1.0]
    headers = ["Scenario", "Valid", "CURRENT", "Key, both", "Outcome"]
    for index, header in enumerate(headers):
        table.add_patch(Rectangle((columns[index], 0.84), columns[index + 1] - columns[index], 0.13, facecolor=NAVY, edgecolor=WHITE, linewidth=0.9))
        table.text((columns[index] + columns[index + 1]) / 2, 0.905, header, ha="center", va="center", color=WHITE, fontsize=8.3, weight="bold")
    labels = {
        "ext4-default": "ext4 default put",
        "ext4-noauto-da-alloc": "ext4 weakened put",
        "ext4-repair": "ext4 injected repair",
        "xfs-default": "XFS default put",
        "xfs-repair": "XFS injected repair",
        "f2fs-default": "F2FS default put",
        "f2fs-repair": "F2FS injected repair",
    }
    trials = int(data["trials_per_scenario"])
    for row_index, row in enumerate(rows):
        y = 0.705 - row_index * 0.108
        values = [
            labels[str(row["scenario"])],
            f"{row['valid']}/{trials}",
            f"{row['current']}/{trials}",
            f"{row['key_both']}/{trials}",
            str(row["outcome"]),
        ]
        for index, value in enumerate(values):
            repair = row["mode"] == "repair-pause"
            face = "#FCECEF" if repair and index == 4 else PALE if index == 4 else LIGHT if row_index % 2 == 0 else WHITE
            edge = RED if repair and index == 4 else "#D8E0E5"
            table.add_patch(Rectangle((columns[index], y), columns[index + 1] - columns[index], 0.098, facecolor=face, edgecolor=edge, linewidth=0.8))
            table.text((columns[index] + columns[index + 1]) / 2, y + 0.049, value, ha="center", va="center", color=RED if repair and index == 4 else NAVY, fontsize=8.0, weight="bold" if index == 4 else "normal")
    table.text(0.0, 0.005, "Each trial: workload mount, crash, unmount/remount, then two recovery scans.", color=GRAY, fontsize=7.8)

    timeline = fig.add_axes((0.02, 0.035, 0.96, 0.34))
    timeline.set_xlim(0, 1)
    timeline.set_ylim(0, 1)
    timeline.axis("off")
    timeline.set_title("(b) Injected repair crash sequence", loc="left", color=NAVY, weight="bold", fontsize=9.5, pad=7)
    steps = (
        ("1", "Sync put ACK", "fsync db dir"),
        ("2", "Delete CURRENT", "fsync db dir"),
        ("3", "RepairDB returns", "CURRENT absent"),
        ("4", "Crash", "kill QEMU\nno final flush"),
        ("5", "True restart", "remount\nopen fails twice"),
    )
    for index, (number, title, body) in enumerate(steps):
        x = 0.005 + index * 0.199
        color = RED if index >= 2 else TEAL
        timeline.add_patch(FancyBboxPatch((x, 0.18), 0.184, 0.67, boxstyle="round,pad=0.008,rounding_size=0.015", facecolor=WHITE, edgecolor=color, linewidth=1.0))
        timeline.add_patch(Rectangle((x + 0.008, 0.70), 0.168, 0.14, facecolor=color, edgecolor="none"))
        timeline.text(x + 0.092, 0.77, number, ha="center", va="center", color=WHITE, fontsize=9.0, weight="bold")
        timeline.text(x + 0.092, 0.57, title, ha="center", va="center", color=NAVY, fontsize=8.1, weight="bold")
        timeline.text(x + 0.092, 0.34, body, ha="center", va="center", color=GRAY, fontsize=7.8, linespacing=1.35)
    timeline.text(0.005, 0.02, f"Explicit CURRENT deletion: {trials * 3}/{trials * 3} repair controls fail twice; seeded stimulus, not natural discovery.", color=RED, fontsize=8.0, weight="bold")

    save_figure(fig, output, "qwen-new-physical")
    physical_path = output / "qwen-new-physical-data.json"
    physical_path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-root", type=Path, required=True)
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--preload", type=Path, required=True)
    parser.add_argument("--max-cuts", type=int, default=32)
    parser.add_argument("--max-outcomes", type=int, default=2048)
    parser.add_argument("--powercut-root", type=Path)
    parser.add_argument("--profile-data", type=Path)
    parser.add_argument("--bound-unconstrained", type=Path)
    parser.add_argument("--bound-profile", type=Path)
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--output", type=Path, default=Path("paper/figures"))
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    architecture_figure(args.output)
    outcomes_figure(
        args.run_root.resolve(),
        args.output.resolve(),
        worker=args.worker.resolve(),
        preload=args.preload.resolve(),
        max_cuts=args.max_cuts,
        max_outcomes=args.max_outcomes,
    )
    if args.profile_data is not None:
        if args.bound_unconstrained is None or args.bound_profile is None:
            parser.error("--profile-data requires --bound-unconstrained and --bound-profile")
        profile_figure(args.output.resolve(), args.profile_data, args.bound_unconstrained, args.bound_profile)
    if args.powercut_root is not None:
        physical_figure(physical_evidence(args.powercut_root.resolve(), args.trials), args.output.resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
