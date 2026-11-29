# CrossLayerCrash artifact

This artifact implements an executable first step toward cross-layer crash-consistency contract checking. It does not yet establish novel storage-engine defects or a complete engine-replay oracle.

## Implemented

- Six-predicate Persistence Contract Language (PCL) and audit-entry schema.
- Twenty candidate LevelDB assumptions, explicitly marked as candidates rather than confirmed defects.
- JSONL persistence-event traces and explicit durability result vectors.
- Bounded crash-cut and unsynchronized-prefix enumeration.
- Crash-image materialization with SHA-256 manifests and path-containment checks.
- A key-level legal-recovery-set oracle and second-restart idempotence check.
- A LevelDB C-API worker and Linux `LD_PRELOAD` syscall recorder.
- End-to-end LevelDB probe that records, truncates, materializes, reopens, and scans crash images.

## Current evidence boundary

The Python core has deterministic unit tests. GitHub Actions runs separate asynchronous and synchronous LevelDB probes. A successful workflow means the harness ran without evaluation or enumeration errors; it does not mean LevelDB is correct or defective. The current oracle is a key-level abstraction and rejects trace-level durability vectors; it is not yet the full engine-replay construction `R(G,d)`.

An ACK records successful return from `put`. It creates a durable requirement only in synchronous mode; an acknowledged asynchronous write remains optional after a crash.

The syscall recorder serializes intercepted persistence operations to make completion order deterministic. This is a modeling choice, not a claim that the original engine had no concurrent background work. Compaction coverage and quiescence require separate validation.

## Reproduce

```sh
python -m pip install -e '.[test]'
python -m pytest -q
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 2
python scripts/run_leveldb_probe.py \
  --worker build/leveldb_worker \
  --preload build/libcrosslayer_syscall.so \
  --output runs/leveldb-probe \
  --count 3 \
  --max-cuts 32 \
  --max-outcomes 64
python scripts/run_leveldb_probe.py \
  --worker build/leveldb_worker \
  --preload build/libcrosslayer_syscall.so \
  --output runs/leveldb-probe-sync \
  --count 3 \
  --sync \
  --max-cuts 32 \
  --max-outcomes 64
```

The output directory must be absent or empty. The probe never silently truncates an oversized outcome space: each rejected cut is recorded as `enumeration_error`. Selected-cut sampling records both selected and omitted cut counts.

## Smoke evidence (2026-11-29)

Commit `e2406f44bd022fdd0afa7c4f7657576477cc389e`, Actions run `46168088803`, LevelDB pin `29465588d3dfdc80fba5e198037582b8fdb5dd60`:

| Mode | Trace events | Cuts | Outcomes | Oracle pass | Abstract mismatch | Open errors before any durable requirement |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| async | 42 | 17 | 162 | 162 | 0 | 69 |
| sync | 45 | 20 | 122 | 104 | 18 | 36 |

Both runs omitted zero cuts and produced zero evaluation or enumeration errors. The open-error column is a subset of outcomes before the first durable requirement, not an additional outcome class. All 18 synchronous mismatches require the materialized namespace outcome `rename(CURRENT)=false`; 12 images have no CURRENT and six retain an older CURRENT. These are T2 oracle results, not T1 defect claims or pass rates.

## Interpretation

- `pass`: recovered KV state is in the enumerated legal set and no seqno/orphan policy check failed.
- `true_violation`: recovered state or seqno check violates the current oracle; this is not automatically a physically reproduced engine defect.
- `oracle_policy_mismatch`: a policy-dependent file-hygiene rule fired.
- `evaluation_error`: the harness could not materialize or evaluate the outcome.
- `enumeration_error`: the bounded outcome space exceeded its declared limit.

Every probe outcome is labeled `evidence_origin=materialized_crash_image` and `reachability=T2`. T1 requires a physically reproduced violation. T2 requires a constructible path under stated conditions. T3 requires violating the assumed file-system contract. Neither the current candidate catalog nor the materialized probe outcomes are T1 evidence.
