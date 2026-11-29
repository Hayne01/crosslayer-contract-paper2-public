from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import random
import statistics
from typing import Mapping, Sequence

from crosslayer_contract.enumerate import enumerate_outcomes
from crosslayer_contract.events import DurabilityVector, EventType, Trace
from crosslayer_contract.filesystem import LINUX_SYNC_MINIMAL
from crosslayer_contract.materialize import synced_write_ids


@dataclass(frozen=True)
class Candidate:
    cut: int
    index: int
    write_prefixes: Mapping[str, int]
    namespace_outcomes: Mapping[str, bool]
    metadata_outcomes: Mapping[str, bool]
    risk_score: int
    generic_score: int
    features: Mapping[str, int]

    @property
    def key(self) -> tuple[int, int]:
        return self.cut, self.index


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def risk_features(prefix: Trace, durability: DurabilityVector) -> tuple[int, dict[str, int]]:
    current_seen = False
    replacement_loss = False
    lost_renames = 0
    lost_unlinks = 0
    manifest_unlink_persisted = 0
    for event in prefix.events:
        if event.return_code != 0:
            continue
        if event.type == EventType.RENAME:
            persisted = durability.namespace_persisted(event)
            if event.metadata.get("new_path") == "CURRENT":
                if persisted:
                    current_seen = True
                elif current_seen:
                    replacement_loss = True
            if not persisted:
                lost_renames += 1
        elif event.type == EventType.UNLINK:
            persisted = durability.namespace_persisted(event)
            if not persisted:
                lost_unlinks += 1
            elif str(event.path or "").startswith("MANIFEST-"):
                manifest_unlink_persisted += 1
    partial_writes = sum(
        durability.write_prefixes.get(event.event_id, 0) < len(event.data)
        for event in prefix.writes()
        if event.return_code == 0 and event.event_id not in synced_write_ids(prefix)
    )
    features = {
        "current_replacement_loss": int(replacement_loss),
        "manifest_unlink_persisted": manifest_unlink_persisted,
        "lost_renames": lost_renames,
        "lost_unlinks": lost_unlinks,
        "partial_unsynced_writes": partial_writes,
    }
    score = 40 * features["current_replacement_loss"] + 12 * manifest_unlink_persisted
    score += 4 * lost_renames + 2 * lost_unlinks + partial_writes
    return score, features


def build_pool(trace: Trace, summary: Mapping[str, object], rows: Sequence[Mapping[str, object]]) -> list[Candidate]:
    if summary.get("profile") != LINUX_SYNC_MINIMAL.to_dict():
        raise ValueError("selection baseline requires a linux-sync-minimal run")
    if summary.get("crash_cuts_omitted") != 0:
        raise ValueError("selection baseline requires complete cut coverage")
    by_cut: dict[int, list[Mapping[str, object]]] = defaultdict(list)
    for row in rows:
        if "classification" not in row or "evaluation_error" in row:
            raise ValueError("selection baseline rejects incomplete or failed result rows")
        by_cut[int(row["cut"])].append(row)
    candidates: list[Candidate] = []
    for cut in summary["crash_cuts"]:
        prefix = Trace(trace.events[: int(cut)])
        expected = list(enumerate_outcomes(prefix, int(cut), max_outcomes=int(summary["max_outcomes"]), profile=LINUX_SYNC_MINIMAL))
        archived = by_cut[int(cut)]
        if [item.index for item in expected] != [int(item["index"]) for item in archived]:
            raise ValueError(f"cut {cut}: exhaustive pool indices differ from archived results")
        for outcome, row in zip(expected, archived):
            if (
                dict(outcome.durability.write_prefixes) != row.get("write_prefixes", {})
                or dict(outcome.durability.namespace_outcomes) != row.get("namespace_outcomes", {})
                or dict(outcome.durability.metadata_outcomes) != row.get("metadata_outcomes", {})
            ):
                raise ValueError(f"cut {cut} outcome {outcome.index}: durability vector differs from enumeration")
            score, features = risk_features(prefix, outcome.durability)
            candidates.append(Candidate(
                cut=outcome.cut,
                index=outcome.index,
                write_prefixes=dict(outcome.durability.write_prefixes),
                namespace_outcomes=dict(outcome.durability.namespace_outcomes),
                metadata_outcomes=dict(outcome.durability.metadata_outcomes),
                risk_score=score,
                generic_score=4 * features["lost_renames"] + 2 * features["lost_unlinks"] + features["partial_unsynced_writes"],
                features=features,
            ))
    if len(candidates) != len(rows):
        raise ValueError("archived results contain rows outside the selected crash cuts")
    return candidates


def white_box_select(candidates: Sequence[Candidate], budget: int) -> list[Candidate]:
    if budget < 1 or budget > len(candidates):
        raise ValueError("budget must be within the candidate pool")
    return sorted(candidates, key=lambda item: (-item.risk_score, item.cut, item.index))[:budget]


def random_select(candidates: Sequence[Candidate], budget: int, seed: int) -> list[Candidate]:
    if budget < 1 or budget > len(candidates):
        raise ValueError("budget must be within the candidate pool")
    by_key = {item.key: item for item in candidates}
    return [by_key[key] for key in random.Random(seed).sample(sorted(by_key), budget)]


def generic_select(candidates: Sequence[Candidate], budget: int) -> list[Candidate]:
    if budget < 1 or budget > len(candidates):
        raise ValueError("budget must be within the candidate pool")
    return sorted(candidates, key=lambda item: (-item.generic_score, item.cut, item.index))[:budget]


def namespace_anchor(trace: Trace) -> tuple[str, str, str]:
    renames = [
        event.event_id for event in trace.events
        if event.type == EventType.RENAME and event.return_code == 0 and event.metadata.get("new_path") == "CURRENT"
    ]
    unlinks = [
        event.event_id for event in trace.events
        if event.type == EventType.UNLINK and event.return_code == 0 and str(event.path or "").startswith("MANIFEST-")
    ]
    if len(renames) != 2 or len(unlinks) != 1:
        raise ValueError("the declared anchor requires two CURRENT renames and one MANIFEST unlink")
    return renames[0], renames[1], unlinks[0]


def _selection_digest(candidates: Sequence[Candidate], input_digest: str) -> str:
    payload = {"selector_input_sha256": input_digest, "selection": [[item.cut, item.index, item.risk_score, item.generic_score] for item in candidates]}
    return _sha256(_canonical(payload))


def analyze(
    run: Path,
    *,
    budgets: Sequence[int],
    trials: int,
    seed: int,
    synthetic_positives: int,
) -> dict[str, object]:
    if trials < 1 or synthetic_positives < 1:
        raise ValueError("trials and synthetic-positive count must be positive")
    summary = json.loads((run / "summary.json").read_text(encoding="utf-8"))
    receipt = json.loads((run / "verification.json").read_text(encoding="utf-8"))
    raw = (run / "results.jsonl").read_bytes()
    if receipt.get("status") != "pass" or receipt.get("errors"):
        raise ValueError("selection baseline requires a passing deterministic-revalidation receipt")
    if receipt.get("results_sha256") != _sha256(raw):
        raise ValueError("result-file digest does not match the verification receipt")
    if receipt.get("schema") != "crosslayer-deterministic-revalidation-v3":
        raise ValueError("selection baseline requires a v3 deterministic-revalidation receipt")
    rows = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
    trace = Trace.from_jsonl(run / "trace.jsonl")
    trace_digest = _sha256((run / "trace.jsonl").read_bytes())
    if receipt.get("trace_sha256") != trace_digest:
        raise ValueError("trace-file digest does not match the verification receipt")
    candidates = build_pool(trace, summary, rows)
    labels = {(int(row["cut"]), int(row["index"])): row for row in rows}
    positives = {key for key, row in labels.items() if row["classification"] == "true_violation"}
    rename1, rename2, unlink = namespace_anchor(trace)
    anchor = {
        item.key for item in candidates
        if item.namespace_outcomes.get(rename1) is True
        and item.namespace_outcomes.get(rename2) is False
        and item.namespace_outcomes.get(unlink) is True
    }
    outside = sorted(set(labels) - anchor)
    if synthetic_positives > len(outside):
        raise ValueError("synthetic-positive count exceeds the anchor-external pool")
    selector_input = [
        {
            "cut": item.cut,
            "index": item.index,
            "write_prefixes": dict(item.write_prefixes),
            "namespace_outcomes": dict(item.namespace_outcomes),
            "metadata_outcomes": dict(item.metadata_outcomes),
            "risk_score": item.risk_score,
            "generic_score": item.generic_score,
            "features": dict(item.features),
        }
        for item in candidates
    ]
    input_digest = _sha256(_canonical(selector_input))
    results: dict[str, object] = {}
    for budget in sorted(set(budgets)):
        white = white_box_select(candidates, budget)
        white_keys = {item.key for item in white}
        generic = generic_select(candidates, budget)
        generic_keys = {item.key for item in generic}
        random_hits: list[int] = []
        random_non_violations: list[int] = []
        synthetic_random_hits: list[int] = []
        synthetic_white_hits: list[int] = []
        synthetic_generic_hits: list[int] = []
        for trial in range(trials):
            selected = random_select(candidates, budget, seed + trial)
            keys = {item.key for item in selected}
            random_hits.append(len(keys & positives))
            random_non_violations.append(len(keys - positives))
            synthetic = set(random.Random(seed + 1_000_003 + trial).sample(outside, synthetic_positives))
            synthetic_random_hits.append(len(keys & synthetic))
            synthetic_white_hits.append(len(white_keys & synthetic))
            synthetic_generic_hits.append(len(generic_keys & synthetic))
        results[str(budget)] = {
            "budget": budget,
            "random": {
                "mean_hits": statistics.fmean(random_hits),
                "stdev_hits": statistics.pstdev(random_hits),
                "exact_expected_hits": len(positives) * budget / len(candidates),
                "exact_expected_recall": budget / len(candidates),
                "mean_non_violation_rate": statistics.fmean(value / budget for value in random_non_violations),
                "synthetic_positive_mean_recall": statistics.fmean(value / synthetic_positives for value in synthetic_random_hits),
                "synthetic_positive_stdev_recall": statistics.pstdev(value / synthetic_positives for value in synthetic_random_hits),
                "synthetic_positive_random_reference_recall": budget / len(outside),
                "seed_sequence_sha256": _sha256(_canonical([[seed + trial, budget] for trial in range(trials)])),
            },
            "white_box": {
                "hits": len(white_keys & positives),
                "recall": len(white_keys & positives) / len(positives) if positives else None,
                "precision": len(white_keys & positives) / budget,
                "non_violation_rate": len(white_keys - positives) / budget,
                "anchor_hits": len(white_keys & anchor),
                "anchor_non_violations": len((white_keys & anchor) - positives),
                "anchor_external_hits": len((white_keys & positives) - anchor),
                "synthetic_positive_mean_recall": statistics.fmean(value / synthetic_positives for value in synthetic_white_hits),
                "synthetic_positive_stdev_recall": statistics.pstdev(value / synthetic_positives for value in synthetic_white_hits),
                "synthetic_positive_random_reference_recall": budget / len(outside),
                "selection_sha256": _selection_digest(white, input_digest),
                "selected": [
                    {"cut": item.cut, "index": item.index, "risk_score": item.risk_score, "features": dict(item.features), "classification": labels[item.key]["classification"], "diagnostic_code": labels[item.key].get("diagnostic_code")}
                    for item in white
                ],
            },
            "generic": {
                "hits": len(generic_keys & positives),
                "recall": len(generic_keys & positives) / len(positives) if positives else None,
                "precision": len(generic_keys & positives) / budget,
                "non_violation_rate": len(generic_keys - positives) / budget,
                "anchor_hits": len(generic_keys & anchor),
                "anchor_non_violations": len((generic_keys & anchor) - positives),
                "anchor_external_hits": len((generic_keys & positives) - anchor),
                "synthetic_positive_mean_recall": statistics.fmean(value / synthetic_positives for value in synthetic_generic_hits),
                "synthetic_positive_stdev_recall": statistics.pstdev(value / synthetic_positives for value in synthetic_generic_hits),
                "synthetic_positive_random_reference_recall": budget / len(outside),
                "selection_sha256": _selection_digest(generic, input_digest),
                "selected": [
                    {"cut": item.cut, "index": item.index, "generic_score": item.generic_score, "features": dict(item.features), "classification": labels[item.key]["classification"], "diagnostic_code": labels[item.key].get("diagnostic_code")}
                    for item in generic
                ],
            },
        }
    return {
        "schema": "crosslayer-selection-baseline-v1",
        "run": run.name,
        "trace_sha256": trace_digest,
        "results_sha256": _sha256(raw),
        "verification_sha256": _sha256((run / "verification.json").read_bytes()),
        "pool_size": len(candidates),
        "true_violations": len(positives),
        "anchor": {"rename1": rename1, "rename2": rename2, "unlink": unlink, "keys": [list(key) for key in sorted(anchor)], "size": len(anchor)},
        "positive_anchor_overlap": len(positives & anchor),
        "selector": {
            "white_box": {
                "name": "current-manifest-hazard",
                "formula": "40*current_replacement_loss + 12*manifest_unlink_persisted + 4*lost_renames + 2*lost_unlinks + partial_unsynced_writes",
                "tie_break": "cut,index ascending",
            },
            "generic": {
                "name": "namespace-volatility",
                "formula": "4*lost_renames + 2*lost_unlinks + partial_unsynced_writes",
                "tie_break": "cut,index ascending",
            },
            "input_fields": ["cut", "index", "write_prefixes", "namespace_outcomes", "metadata_outcomes", "risk_score", "generic_score", "features"],
            "forbidden_label_fields": ["classification", "diagnostic_code", "recovery_error", "engine_replay", "manifest", "audit_id"],
            "selector_input_sha256": input_digest,
        },
        "monte_carlo": {"trials": trials, "seed": seed, "synthetic_positives_per_trial": synthetic_positives, "anchor_external_pool_size": len(outside)},
        "budgets": results,
        "limitations": [
            "Selection-only retrospective baseline over an already exhaustively evaluated pool; it does not measure recorder or recovery runtime savings.",
            "Random selection is uniform over candidate outcomes, not over physical crash timings.",
            "Synthetic positives are label mutations outside the anchor, not injected engine/file-system faults; they test label leakage and selector specialization only.",
            "The white-box heuristic uses CURRENT/MANIFEST persistence semantics; the generic selector omits those names. Neither is ALICE or B3.",
            "A non-violation selection is not a detector false alarm: no defect detector is run, and legal expected open errors can share the same diagnostic as violations.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--budgets", type=int, nargs="+", default=[8, 16, 24, 36])
    parser.add_argument("--trials", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=20261129)
    parser.add_argument("--synthetic-positives", type=int, default=6)
    args = parser.parse_args()
    result = analyze(args.run, budgets=args.budgets, trials=args.trials, seed=args.seed, synthetic_positives=args.synthetic_positives)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"schema": result["schema"], "pool_size": result["pool_size"], "true_violations": result["true_violations"], "anchor_size": result["anchor"]["size"], "output": str(args.output)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
