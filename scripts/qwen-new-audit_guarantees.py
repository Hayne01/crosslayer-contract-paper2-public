from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from crosslayer_contract.filesystem import load_guarantee_configuration


def audit(run: Path, config_path: Path) -> dict[str, object]:
    config = load_guarantee_configuration(config_path)
    summary = json.loads((run / "summary.json").read_text(encoding="utf-8"))
    if summary.get("guarantee_config") != config.to_dict():
        raise ValueError("summary guarantee configuration does not match the trusted configuration")
    checked = 0
    target_matches = 0
    target_classifications: Counter[str] = Counter()
    with (run / "results.jsonl").open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            row = json.loads(line)
            if "evaluation_error" in row:
                continue
            if row.get("guarantee_config") != config.to_dict():
                raise ValueError(f"results.jsonl:{line_number}: guarantee configuration mismatch")
            expected = config.assess(row["namespace_outcomes"])
            if row.get("reachability_assessment") != expected:
                raise ValueError(f"results.jsonl:{line_number}: reachability assessment mismatch")
            if expected["filesystems"]["ext4"]["matches_control_target"]:
                target_matches += 1
                target_classifications[str(row.get("classification", "unclassified"))] += 1
            checked += 1
    return {
        "schema": "crosslayer-guarantee-configuration-audit-v1",
        "status": "pass",
        "run": str(run),
        "configuration": config.to_dict(),
        "configuration_source_sha256": hashlib.sha256(config_path.read_bytes()).hexdigest(),
        "checked_outcomes": checked,
        "stale_current_target_matches": target_matches,
        "stale_current_target_classifications": dict(sorted(target_classifications.items())),
        "stale_current_true_violations": target_classifications.get("true_violation", 0),
        "physical_reachability": "not-established",
        "scope": (
            "Configuration identity, bounded-control assessment, and observed target "
            "classification counts only; not a physical reachability proof."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--config", type=Path, default=Path("config/qwen-new-filesystem-guarantees.json"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        report = audit(args.run, args.config)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        parser.exit(1, f"error: {exc}\n")
    if args.output is not None:
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
