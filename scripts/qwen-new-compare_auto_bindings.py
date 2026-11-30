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


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare manual and automatic bindings on identical trace outcomes")
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--manual-specs", type=Path, required=True)
    parser.add_argument("--auto-specs", type=Path, required=True)
    parser.add_argument("--trace", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--profile", choices=("none", "linux-sync-minimal"), default="none")
    parser.add_argument("--label", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    automatic = load_binding_specs(args.auto_specs)
    manual = {spec.audit_id: spec for spec in load_binding_specs(args.manual_specs)}
    if {spec.audit_id for spec in automatic} != {"A06", "A06-defense"}:
        parser.error("automatic binding comparison supports exactly A06 and A06-defense")
    audits = {item.id: item for item in ALL_AUDITS}
    trace = Trace.from_jsonl(args.trace)
    counts = {spec.audit_id: Counter() for spec in automatic}
    compared = 0
    skipped = 0
    enumeration_errors = 0
    evaluation_errors = 0
    mismatch = None
    for row_index, line in enumerate(args.results.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        if "evaluation_error" in row:
            if "index" in row:
                evaluation_errors += 1
            else:
                enumeration_errors += 1
            continue
        prefix = Trace(trace.events[: int(row["cut"])])
        durability = DurabilityVector(
            write_prefixes=row.get("write_prefixes", {}),
            namespace_outcomes=row.get("namespace_outcomes", {}),
            metadata_outcomes=row.get("metadata_outcomes", {}),
        )
        if args.profile != "none" and not outcome_satisfies_profile(prefix, durability, LINUX_SYNC_MINIMAL):
            skipped += 1
            continue
        compared += 1
        for spec in automatic:
            audit = audits[spec.audit_id]
            automatic_result = summarize_instances(bind_audit(audit, spec, prefix, durability, args.source_root))
            manual_result = summarize_instances(bind_audit(audit, manual[spec.audit_id], prefix, durability, args.source_root))
            counts[spec.audit_id][str(automatic_result["status"])] += 1
            if automatic_result != manual_result and mismatch is None:
                mismatch = {
                    "results_line": row_index,
                    "cut": row["cut"],
                    "audit_id": spec.audit_id,
                    "manual": manual_result,
                    "automatic": automatic_result,
                }
    report = {
        "schema": "crosslayer-auto-binding-differential-v1",
        "label": args.label,
        "manual_specs_sha256": _sha256(args.manual_specs),
        "auto_specs_sha256": _sha256(args.auto_specs),
        "trace_sha256": _sha256(args.trace),
        "results_sha256": _sha256(args.results),
        "profile": LINUX_SYNC_MINIMAL.to_dict() if args.profile != "none" else None,
        "outcomes_compared": compared,
        "profile_skipped": skipped,
        "enumeration_errors": enumeration_errors,
        "evaluation_errors": evaluation_errors,
        "audits": {audit_id: {"counts": dict(sorted(counter.items()))} for audit_id, counter in sorted(counts.items())},
        "mismatch": mismatch,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if mismatch is not None else 0


if __name__ == "__main__":
    raise SystemExit(main())
