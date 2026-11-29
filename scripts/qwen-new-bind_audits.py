from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from crosslayer_contract.bindings import bind_audit, load_binding_specs, summarize_instances
from crosslayer_contract.catalog import ALL_AUDITS
from crosslayer_contract.events import DurabilityVector, Trace
from crosslayer_contract.filesystem import LINUX_SYNC_MINIMAL, outcome_satisfies_profile


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def analyze(source_root: Path, specs_path: Path, trace_path: Path, results_path: Path, use_profile: bool) -> dict[str, object]:
    specs = load_binding_specs(specs_path)
    audits = {item.id: item for item in ALL_AUDITS}
    trace = Trace.from_jsonl(trace_path)
    counts = {spec.audit_id: Counter() for spec in specs}
    examples: dict[str, dict[str, dict[str, object]]] = {spec.audit_id: {} for spec in specs}
    evaluated = 0
    profile_skipped = 0
    evaluation_errors = 0
    enumeration_errors = 0
    outcomes_total = 0
    for line_number, line in enumerate(results_path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        outcomes_total += 1
        if "evaluation_error" in row:
            if "index" in row:
                evaluation_errors += 1
            else:
                enumeration_errors += 1
            continue
        if "classification" not in row:
            raise ValueError(f"{results_path}:{line_number}: missing classification")
        prefix = Trace(trace.events[: int(row["cut"])])
        durability = DurabilityVector(
            write_prefixes=row.get("write_prefixes", {}),
            namespace_outcomes=row.get("namespace_outcomes", {}),
            metadata_outcomes=row.get("metadata_outcomes", {}),
        )
        if use_profile and not outcome_satisfies_profile(prefix, durability, LINUX_SYNC_MINIMAL):
            profile_skipped += 1
            continue
        evaluated += 1
        for spec in specs:
            result = summarize_instances(bind_audit(audits[spec.audit_id], spec, prefix, durability, source_root))
            counts[spec.audit_id][str(result["status"])] += 1
            status = str(result["status"])
            if status != "pass" and status not in examples[spec.audit_id]:
                examples[spec.audit_id][status] = {"cut": row["cut"], "classification": row["classification"], **result}
    return {
        "schema": "crosslayer-bound-audit-v2",
        "source_root": str(source_root),
        "bindings_sha256": _sha256(specs_path),
        "trace_sha256": _sha256(trace_path),
        "results_sha256": _sha256(results_path),
        "profile": LINUX_SYNC_MINIMAL.to_dict() if use_profile else None,
        "outcomes_total": outcomes_total,
        "outcomes_evaluated": evaluated,
        "profile_skipped": profile_skipped,
        "evaluation_errors": evaluation_errors,
        "enumeration_errors": enumeration_errors,
        "audits": {
            audit_id: {"counts": dict(sorted(counter.items())), "examples": [examples[audit_id][key] for key in sorted(examples[audit_id])]}
            for audit_id, counter in sorted(counts.items())
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--specs", type=Path, required=True)
    parser.add_argument("--trace", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--profile", choices=("none", "linux-sync-minimal"), default="none")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = analyze(args.source_root, args.specs, args.trace, args.results, args.profile != "none")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
