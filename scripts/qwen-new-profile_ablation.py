from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from crosslayer_contract.filesystem import LINUX_SYNC_MINIMAL, UNCONSTRAINED


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def analyze(run_root: Path) -> dict[str, object]:
    paired_path = run_root / "paired-summary.json"
    if not paired_path.is_file():
        raise ValueError("fresh paired evidence is required; archived post-hoc filtering is not accepted")
    paired = json.loads(paired_path.read_text(encoding="utf-8"))
    modes: dict[str, object] = {}
    for mode in ("async", "sync"):
        pair = paired["pairs"].get(mode)
        if pair is None:
            continue
        runs = pair["runs"]
        unconstrained = runs["unconstrained"]
        constrained = runs["linux-sync-minimal"]
        if not pair["equal_trace"] or unconstrained["trace_sha256"] != constrained["trace_sha256"]:
            raise ValueError(f"{mode}: paired profiles do not share an identical trace")
        if unconstrained["crash_cuts"] != constrained["crash_cuts"]:
            raise ValueError(f"{mode}: paired profiles do not share an identical cut set")
        modes[mode] = {
            "fresh_population": pair["fresh_population"],
            "equal_trace": pair["equal_trace"],
            "trace_sha256": pair["trace_sha256"],
            "crash_cuts": pair["crash_cuts"],
            "unconstrained": {
                "profile": unconstrained["profile"],
                "counts": unconstrained["counts"],
                "results_sha256": _sha256(run_root / unconstrained["directory"] / unconstrained["results"]),
            },
            "linux_sync_minimal": {
                "profile": constrained["profile"],
                "counts": constrained["counts"],
                "results_sha256": _sha256(run_root / constrained["directory"] / constrained["results"]),
            },
        }
    return {
        "schema": "crosslayer-fresh-profile-ablation-v2",
        "profiles": {"unconstrained": UNCONSTRAINED.to_dict(), "linux_sync_minimal": LINUX_SYNC_MINIMAL.to_dict()},
        "modes": modes,
        "interpretation": (
            "Both profiles are freshly enumerated and evaluated from the same trace and cut set. "
            "The Linux profile applies necessary synchronization closure before enumeration; "
            "counts do not establish physical reachability."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = analyze(args.run_root)
    except ValueError as exc:
        parser.exit(1, f"error: {exc}\n")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
