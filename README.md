# CrossLayerCrash artifact

Public CI mirror: https://github.com/Hayne01/crosslayer-contract-paper2-public

This artifact implements an executable first step toward cross-layer crash-consistency contract checking. It does not yet establish novel storage-engine defects or a complete engine-replay oracle.

## Implemented

- Six-predicate Persistence Contract Language (PCL) and audit-entry schema.
- Twenty candidate LevelDB assumptions, explicitly marked as candidates rather than confirmed defects.
- JSONL persistence-event traces and explicit durability result vectors.
- Bounded crash-cut and unsynchronized-prefix enumeration.
- Crash-image materialization with SHA-256 manifests and path-containment checks.
- A key-level durable-contract checker and second-restart idempotence check.
- A LevelDB WAL/MANIFEST/CURRENT replay oracle for empty snapshots without SST files.
- A LevelDB C-API worker and Linux `LD_PRELOAD` syscall recorder.
- End-to-end LevelDB probe that records, truncates, materializes, reopens, and scans crash images.
- A QEMU/ext4 power-cut pilot with a volatile NBD device that commits guest writes only on flush or FUA.

## Current evidence boundary

The Python core has deterministic unit tests. GitHub Actions runs separate asynchronous and synchronous LevelDB probes. A successful workflow means the harness ran without evaluation or enumeration errors; it does not mean LevelDB is correct or defective. For the supported empty-snapshot, no-SST subset, the oracle parses CURRENT and MANIFEST, replays physical WAL records with CRC32C and WriteBatch decoding, and requires the worker's recovered state or open error to match replay. A mismatch is an evaluation error, not a defect. SST replay and full engine semantics remain unsupported.

An ACK records successful return from `put`. It creates a durable requirement only in synchronous mode; an acknowledged asynchronous write remains optional after a crash.

The syscall recorder serializes intercepted persistence operations to make completion order deterministic. This is a modeling choice, not a claim that the original engine had no concurrent background work. Compaction coverage and quiescence require separate validation.

The VM pilot is separate from the materialized T2 probe. It provides physical reproduction only under the declared volatile-NBD flush-commit model. It does not model torn sectors, device firmware, or arbitrary device reordering, and a repair-path result must not be described as data loss on the normal synchronous-put path.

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

## VM power-cut pilot

The Linux pilot requires `qemu-system-x86_64`, `busybox`, `cpio`, `mkfs.ext4`, and passwordless `sudo`. It boots a static LevelDB worker in a QEMU guest, mounts the virtual disk as ext4, and kills QEMU after the worker prints `CRASH_READY`. The host NBD server keeps writes volatile until the guest issues flush or FUA; it then writes the full image to the host and calls `fsync`. This is a flush-commit device model, not a hardware power-cut or torn-sector model.

```sh
python scripts/run_nbd_powercut.py \
  --worker build/leveldb_worker_static \
  --output runs/a06-ext4-default \
  --mode populate-pause
python scripts/run_nbd_powercut.py \
  --worker build/leveldb_worker_static \
  --output runs/a06-repair-default \
  --mode repair-pause
```

The recovery scan runs as root because the ext4 mount is root-owned, and it is repeated to check second-restart behavior. A scenario is a control only when a synchronous ACK is observed, both recovery scans succeed, and both recover the expected key. A T1 candidate additionally requires `CURRENT` to be absent before recovery and both scans to return LevelDB's normalized missing-database error with `create_if_missing=false`.

## Smoke evidence (2026-11-29)

Public mirror commit `2447e3dfd14914aeb99402715a3eefe81a9f3622`, Actions run `46223297395`, LevelDB pin `29465588d3dfdc80fba5e198037582b8fdb5dd60`:

| Mode | Trace events | Cuts | Outcomes | Oracle pass | Replay-contract mismatch | Open errors before any durable requirement |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| async | 42 | 17 | 162 | 162 | 0 | 69 |
| sync | 45 | 20 | 122 | 104 | 18 | 36 |

Both runs omitted zero cuts and produced zero evaluation or enumeration errors. The replay oracle matched all 284 recorded worker outcomes, including expected open errors. The open-error column is a subset of outcomes before the first durable requirement, not an additional outcome class. All 18 synchronous mismatches require the materialized namespace outcome `rename(CURRENT)=false`; 12 images have no CURRENT and six retain an older CURRENT. These are T2 oracle results, not T1 defect claims or pass rates.

## Physical VM evidence (2026-11-29)

Public mirror commit `a74d59492a4d53e258ac054a060d271894581238`, Actions run [`46230584397`](https://github.com/Hayne01/crosslayer-contract-paper2-public/actions/runs/46230584397), LevelDB pin `29465588d3dfdc80fba5e198037582b8fdb5dd60`:

| Scenario | Trials | Sync ACK | CURRENT present | Expected key recovered (both scans) | NBD flush/write commands | Committed write bytes | Outcome |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| default ext4, synchronous put | 5 | 5/5 | 5/5 | 5/5 | 15 / 22 | 233,472 | control |
| `noauto_da_alloc,nodelalloc`, synchronous put | 5 | 5/5 | 5/5 | 5/5 | 13 / 18 | 200,704 | control |
| default ext4, injected repair | 5 | 5/5 | 0/5 | 0/5 | 21 / 30 | 348,160 | T1 candidate 5/5 |

Every trial reached `CRASH_READY`, recorded at least one NBD flush, and ended with zero uncommitted NBD write bytes. That counter alone does not prove the final rename durable: a namespace change still held in guest memory may issue no block write. The two put controls recovered `key-000000` with value `durable-before-crash` on both the first and second recovery scans. In every repair trial, the pre-recovery namespace contained `MANIFEST-000001`, an SST, and `lost/`, but no `CURRENT`; both scans returned `does not exist (create_if_missing is false)`.

The recorded environment is kernel `7.0.0-1020-azure`, QEMU `8.2.2`, and `mke2fs 1.47.0`. Artifact `15297094517` has SHA-256 `8f3467a5025f775b4ccce0a7d3c47d9abc5c051fabc04306c74113ff4d28fffb`.

The repair scenario first creates a database with a synchronous put, fsyncs the database directory, durably deletes `CURRENT`, calls `leveldb_repair_db`, and crashes after the repair call returns. `SetCurrentFile` fsyncs its temporary file and renames it to `CURRENT`, but does not fsync the parent directory afterward (`third_party/leveldb/db/filename.cc:123-138`); repair reaches the same helper (`third_party/leveldb/db/repair.cc:397-400`). LevelDB checks for `CURRENT` before recovery and emits the normalized missing-database error when creation is disabled (`third_party/leveldb/db/db_impl.cc:305-315`). This is a physically reproduced A06 candidate under the declared flush-commit NBD model, not evidence that an ordinary synchronous put lost data and not a confirmed upstream defect. `RepairDB` is documented as best-effort; the candidate assumption is narrower: a successful repair return should leave a crash-recoverable namespace.

## Interpretation

- `pass`: worker recovery matches LevelDB replay and satisfies the implemented durable-contract and seqno checks.
- `true_violation`: replay predicts a state or recovery error that violates a durable requirement; this is not automatically a physically reproduced engine defect.
- `oracle_policy_mismatch`: a policy-dependent file-hygiene rule fired.
- `evaluation_error`: the harness could not materialize or evaluate the outcome.
- `enumeration_error`: the bounded outcome space exceeded its declared limit.

Every probe outcome is labeled `evidence_origin=materialized_crash_image` and `reachability=T2`. T1 requires a physically reproduced violation. T2 requires a constructible path under stated conditions. T3 requires violating the assumed file-system contract. Neither the current candidate catalog nor the materialized probe outcomes are T1 evidence.
