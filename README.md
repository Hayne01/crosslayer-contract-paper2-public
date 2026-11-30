# CrossLayerCrash artifact

Public CI mirror: https://github.com/Hayne01/crosslayer-contract-paper2-public

This artifact implements an executable first step toward cross-layer crash-consistency contract checking. It does not yet establish novel storage-engine defects or a complete engine-replay oracle.

## Implemented

- Six-predicate Persistence Contract Language (PCL), executable over explicit observation bindings, and audit-entry schema.
- Twenty candidate LevelDB assumptions, explicitly marked as candidates rather than confirmed defects.
- Hash-pinned, LF-canonicalized and source-range-checked declarative bindings for A03, A05, A06, and the derived A06-defense rule.
- JSONL persistence-event traces and explicit durability result vectors.
- Bounded crash-cut and unsynchronized-prefix enumeration.
- A necessary `linux-sync-minimal` file/directory synchronization profile and an `unconstrained` simulator ablation. The Linux profile is not a portable POSIX guarantee and is not sufficient to prove physical reachability.
- A hash-bound `crosslayer-filesystem-guarantees-v1` configuration with separate ext4/XFS/F2FS evidence statuses, per-outcome assessments, and a standalone auditor that recomputes every Linux-closure row.
- Crash-image materialization with SHA-256 manifests and path-containment checks.
- A fail-closed supported-subset gate that rejects SST/ingest paths, unsupported comparators, and ambiguous WAL-to-golden-record mappings before enumeration.
- A key-level durable-contract checker, versioned recovery-diagnostic whitelist, namespace hashes, and an unconditional second-restart recovery-stability check.
- A LevelDB WAL/MANIFEST/CURRENT replay oracle for empty snapshots without SST files.
- A supplemental strict replay parser for uncompressed and Snappy-compressed ordinary SSTs, with optional `leveldb.BuiltinBloomFilter2` validation; Zstd and other filter policies remain unsupported.
- A LevelDB C-API worker and Linux `LD_PRELOAD` syscall recorder.
- Fresh same-trace constrained/unconstrained probes plus a separate-process deterministic revalidator that re-enumerates, re-renders, replays, recomputes classifications, and reruns the worker to authenticate archived transcripts. The revalidator shares core model components with the producer; it is not an independently implemented oracle.
- End-to-end LevelDB probe that records, truncates, materializes, reopens, and scans crash images.
- A QEMU/ext4/XFS/F2FS power-cut pilot with a volatile NBD device that commits guest writes only on flush or FUA.

## Current evidence boundary

The Python core has deterministic unit tests. GitHub Actions runs fresh asynchronous and synchronous paired probes: each mode is populated once, then the unconstrained and Linux-closure profiles are independently enumerated and evaluated from the same recorded trace and cut set. A successful workflow means the harness ran without evaluation or enumeration errors and the deterministic revalidator passed, including worker-transcript reruns; it does not mean LevelDB is correct or defective. For the supported empty-snapshot, no-SST subset, the oracle parses CURRENT and restricted no-table MANIFEST metadata, replays physical WAL records with CRC32C and WriteBatch decoding, and requires the worker's recovered state or recognized open error to match replay. A worker/replay disagreement is an evaluation error, not a defect. The published exhaustive gate does not admit SSTs; separate supplemental controls validate strict replay of one uncompressed ordinary SST plus WAL tail, one Snappy-compressed SST with a validated BuiltinBloomFilter2 filter, and a complete SST not referenced by CURRENT/MANIFEST. Full engine semantics remain unsupported.

An ACK records successful return from `put`. It creates a durable requirement only in synchronous mode; an acknowledged asynchronous write remains optional after a crash.

The syscall recorder serializes intercepted persistence operations to make completion order deterministic. This is a modeling choice, not a claim that the original engine had no concurrent background work. The exhaustive crash-image probe remains limited to its published empty-snapshot/no-SST subset. Separate genuine-engine controls validate strict replay of an uncompressed SST plus WAL tail after compaction and of a Snappy-compressed SST with a validated BuiltinBloomFilter2 filter. Additional orphan-SST controls test both a materialized unique-key table and a syscall-captured pre-publication namespace; none establishes concurrent-compaction or physical-reachability coverage.

The user-space probe is separate from the physical VM pilot. Its materialized images have unproven reachability. The VM pilot provides physical reproduction only under the declared volatile-NBD flush-commit model. It does not model torn sectors, device firmware, or arbitrary device reordering, and a repair-path result must not be described as data loss on the normal synchronous-put path.

## Reproduce

On a clean checkout, provide the pinned LevelDB source before running the source-bound tests. CMake reuses this checkout for the native build instead of fetching a second copy.

```sh
git clone https://github.com/google/leveldb.git third_party/leveldb
git -C third_party/leveldb checkout --detach 29465588d3dfdc80fba5e198037582b8fdb5dd60
python -m pip install -e '.[test]'
python -m pytest -q
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 2
ctest --test-dir build --output-on-failure
python scripts/qwen-new-real-sst-probe.py \
  --worker build/leveldb_worker \
  --preload build/libcrosslayer_syscall.so \
  --output runs/qwen-new-real-sst
# Linux with libsnappy-dev; fails closed if native Snappy support is absent.
python scripts/qwen-new-real-sst-snappy-probe.py \
  --worker build/leveldb_worker \
  --output runs/qwen-new-real-sst-snappy
python scripts/qwen-new-paired_probe.py \
  --worker build/leveldb_worker \
  --preload build/libcrosslayer_syscall.so \
  --output runs/qwen-new-paired \
  --count 3 \
  --mode both \
  --max-cuts 32 \
  --max-outcomes 2048
python scripts/qwen-new-verify_results.py \
  --run runs/qwen-new-paired/leveldb-probe-async-unconstrained \
  --profile unconstrained --max-cuts 32 --max-outcomes 2048 \
  --worker build/leveldb_worker --preload build/libcrosslayer_syscall.so
python scripts/qwen-new-verify_results.py \
  --run runs/qwen-new-paired/leveldb-probe-async-linux-sync-minimal \
  --profile linux-sync-minimal --max-cuts 32 --max-outcomes 2048 \
  --worker build/leveldb_worker --preload build/libcrosslayer_syscall.so
python scripts/qwen-new-verify_results.py \
  --run runs/qwen-new-paired/leveldb-probe-sync-unconstrained \
  --profile unconstrained --max-cuts 32 --max-outcomes 2048 \
  --worker build/leveldb_worker --preload build/libcrosslayer_syscall.so
python scripts/qwen-new-verify_results.py \
  --run runs/qwen-new-paired/leveldb-probe-sync-linux-sync-minimal \
  --profile linux-sync-minimal --max-cuts 32 --max-outcomes 2048 \
  --worker build/leveldb_worker --preload build/libcrosslayer_syscall.so
python scripts/qwen-new-audit_guarantees.py \
  --run runs/qwen-new-paired/leveldb-probe-async-linux-sync-minimal \
  --config config/qwen-new-filesystem-guarantees.json \
  --output runs/qwen-new-paired/leveldb-probe-async-linux-sync-minimal/qwen-new-guarantee-audit.json
python scripts/qwen-new-audit_guarantees.py \
  --run runs/qwen-new-paired/leveldb-probe-sync-linux-sync-minimal \
  --config config/qwen-new-filesystem-guarantees.json \
  --output runs/qwen-new-paired/leveldb-probe-sync-linux-sync-minimal/qwen-new-guarantee-audit.json
```

The paired output directory must be absent or empty. The probe never silently truncates an oversized outcome space: each rejected cut is recorded as `enumeration_error`, and either probe CLI exits nonzero if any enumeration or evaluation error occurs. Selected-cut sampling records both selected and omitted cut counts. The deterministic revalidator requires trusted profile/budget arguments, fails closed on enumeration errors, checks every selected cut against fresh enumeration, reruns the worker to authenticate raw transcripts, and fails on missing, duplicate, reordered, tampered, misclassified, or unsafe artifacts. It shares enumerator, renderer, replay, and oracle components with the producer, so it is not an independently implemented reference checker.

The genuine SST control uses 128 synchronous puts, compacts them into an uncompressed table, and appends one put, one delete, and one put to the WAL. It requires a multi-block table with restart subsets and shared key prefixes, exact Python/native state agreement, sequence numbers 1 through 131, at least three complete tail batches, and two identical native recovery scans. Its output directory must also be absent or empty. This is a supplemental replay-control result, not a new-defect or power-loss claim, and it does not change the exhaustive probe's supported-subset gate.

The Snappy/Bloom control uses the same logical workload with native Snappy and `leveldb.BuiltinBloomFilter2`. It requires three Snappy data blocks, strict filter membership for all 128 keys, exact Python/native state and sequence agreement, and native instrumentation showing that 127 existing-key and one in-range absent-key point lookup reach the Bloom filter on each restart. The archive includes the executed worker, a hash-manifested source snapshot, the raw DB, transcripts, and before/after protected-namespace manifests. Default LevelDB recovery may rotate protected files; logical-state stability and a supported root-file namespace are required, while the separate raw archive must remain byte-identical.

On Linux, supplying `--preload` adds two orphan-SST controls. The materialized control inserts a genuine 135-byte, one-entry table containing the unique key `orphan-only` beside an unchanged CURRENT/MANIFEST. The syscall-captured control pauses a real LevelDB process after a successful SST `fdatasync` and before the next MANIFEST write, copies the namespace while the recorder holds its operation mutex, and kills the process. An unpaused control then proves that the same SST is referenced by a later MANIFEST write. Both controls require Python replay and two native recovery scans to preserve the baseline logical state. Separate pristine snapshots are retained before recovery because native recovery may reuse or overwrite an unreferenced file number in the working copy.

## Snappy and Bloom SST replay (2026-11-30)

Schema `leveldb-real-sst-snappy-bloom-replay-v1` keeps `published_empty_snapshot_gate_changed=false`. Ubuntu runs [`46430963148`](https://github.com/Hayne01/crosslayer-contract-paper2-public/actions/runs/46430963148) and [`46436571356`](https://github.com/Hayne01/crosslayer-contract-paper2-public/actions/runs/46436571356) reproduce a 1,749-byte active SST with three Snappy data blocks, 128 entries, and SHA-256 `2ea743fadfd62178fee51a3805f2fd7158690d303a5676744cb9a38b4490a3e1`. The 170-byte BuiltinBloomFilter2 filter has `base_lg=11`, six probes, and validated membership for all 128 keys. Python replay and two native scans agree on 128 final keys, sequence numbers 1 through 131, and three complete WAL batches. Each restart performs 127 existing-key and one in-range absent-key point lookup and records 255 native `KeyMayMatch` calls.

The final run is on commit `427c0a011f5ab76933972b101f4e0fd716deb7a9`. Its [`qwen-new-real-sst-snappy-ci-46436571356.zip`](runs/qwen-new-real-sst-snappy-ci-46436571356.zip) is 560,765 bytes with SHA-256 `b0203af6a46b85971a6cf27cddfb1361406ff55b1023ea1260f4dbfe4d64c5ea`; GitHub's artifact digest matches, all 192 ZIP entries pass CRC, and [`qwen-new-real-sst-snappy-ci-46436571356-authentication.json`](runs/qwen-new-real-sst-snappy-ci-46436571356-authentication.json) records independent rehashing of the worker, 157 source files, two gitlinks, six raw DB files, both recovery transcripts, and four namespace manifests. The earlier 15,853-byte artifact has SHA-256 `0c85877b36d0826ecfd43a4c5fd7d4a751856131b063f88f590009be9331059e` and matches the same SST/filter/state/count metrics; it predates the richer source archive.

Native recovery rotates protected namespace files under default `reuse_logs=false`; the probe therefore requires identical logical state and supported root-file namespace objects, not literal namespace equality. The raw archive remains byte-identical. Zstd and other filter policies remain unsupported. This is a supplemental parser/oracle control, not physical reachability, natural defect discovery, or an enlargement of the exhaustive gate.

## SST pre-publication controls (2026-11-30)

Schema `leveldb-real-sst-replay-v3` keeps `published_empty_snapshot_gate_changed=false`. The materialized unique-key table is 135 bytes with SHA-256 `f00b55c5c8906065d088950464bb8fae3077035f2708564021e33a4f96639060`; Python replay and two native recoveries ignore it. Its evidence origin is `materialized_prepublication_namespace`, reachability is `unproven`, and it is not a natural-defect claim.

Two fresh Ubuntu 24.04 captures produced byte-identical protected evidence. The captured SST is `000007.ldb`, 152 bytes, three data entries, one index entry, and SHA-256 `a2003dc377c2fba160aec7fea1e040ff9cd505d8ed7c7b0f17922064d71c6ae4`. Event `e13` is its successful `fdatasync`; the pause receipt is `e18`, with pending `MANIFEST-000006` and no intervening MANIFEST write. CURRENT and the selected old MANIFEST remain unchanged, and the active-table set does not reference the new SST. The capture trace SHA-256 is `fa264dc053643c0720cc87da4df8f302853baea4ec7a569b7c044486d973f726` in both runs. The unpaused control writes the pending MANIFEST at `e19`, before the later intermediate-SST unlink at `e61`, and recovers the final state including `orphan-only`.

The final run summaries are [`runs/qwen-new-real-sst-capture-ubuntu-final-1/summary.json`](runs/qwen-new-real-sst-capture-ubuntu-final-1/summary.json) (SHA-256 `78d212bd44d8b8232579ea0dcad9fbf7bcc13614d4979a544283a4bff2cabe4d`) and [`runs/qwen-new-real-sst-capture-ubuntu-final-2/summary.json`](runs/qwen-new-real-sst-capture-ubuntu-final-2/summary.json) (SHA-256 `7b95f7436ca675e220c1b259b1b61ba7da60feb581c72943b10dc5940d6dd2c8`). All compared SST bytes, logical states, sequence sets, event boundaries, and publication-order checks match; only LevelDB `LOG`/`LOG.old` timestamp hashes differ. The captured evidence origin is `syscall_captured_prepublication_namespace`, reachability is `process-crash-prefix-only`, physical reachability is `not-established`, and no natural defect is claimed.

The combined [`qwen-new-real-sst-capture-ubuntu-final.zip`](https://github.com/Hayne01/crosslayer-contract-paper2-public/releases/download/evidence-2026-11-30-sst-prepublication/qwen-new-real-sst-capture-ubuntu-final.zip) is 588,616 bytes with SHA-256 `e11c24ff7d89cbb1a2affa3bb02e15d51290bcd63379bfcabf3847ea0548f5c2`. Its 221 ZIP entries passed CRC and all 220 manifest-listed file hashes; [`qwen-new-real-sst-capture-archive-verification.json`](https://github.com/Hayne01/crosslayer-contract-paper2-public/releases/download/evidence-2026-11-30-sst-prepublication/qwen-new-real-sst-capture-archive-verification.json) records the archive authentication and the exact four allowed `LOG`/`LOG.old` difference paths.

GitHub Actions run [`46414086290`](https://github.com/Hayne01/crosslayer-contract-paper2-public/actions/runs/46414086290) passed source-binding verification, the full Python suite, native build, CTest, and the real SST pre-publication probe on commit `a8c128988a1446d157d2c600d13531f238b49f8a`. The downloaded [`qwen-new-real-sst-ci-46414086290.zip`](https://github.com/Hayne01/crosslayer-contract-paper2-public/releases/download/evidence-2026-11-30-sst-prepublication/qwen-new-real-sst-ci-46414086290.zip) is 48,944 bytes with SHA-256 `4a3537d2a8f44e650cbb18e2161fc618ec145209a06c236033b2a105bb1ad4cd`; its 104 entries passed CRC, all 23 manifest-listed raw/pristine file checks passed, and the materialized SST, captured SST, and capture-trace hashes match the Ubuntu runs.

## Auditable filesystem guarantee configuration (2026-11-30)

[`config/qwen-new-filesystem-guarantees.json`](config/qwen-new-filesystem-guarantees.json) declares the common necessary Linux operation closure separately from filesystem-specific evidence. ext4 is `bounded-control-only`; XFS and F2FS are `not-established` for the stale-`CURRENT` target. The canonical sorted-compact-JSON digest is `fb9a7ec03021e890151ab3e56e708d3c70d8ebdd7dad3dfabba9614982f4af2a`; the raw configuration SHA-256 is `0e7574b2a4243214185aa2410b9e15e8c09b7c976121584a4a07e71251fc1732`. The producer attaches this identity and a per-filesystem assessment to every Linux-closure row; unconstrained rows do not receive the Linux-specific declaration.

A fresh Ubuntu 24.04 VM run used Python 3.12.3, GCC 13.3.0, CMake 3.28.3, Ninja 1.11.1, kernel `6.17.0-20-generic`, and the pinned LevelDB revision. Its synchronous probe recorded 45 events and 20 cuts and reproduced 72 outcomes: 66 passes, six model-level true violations, and 19 expected open errors. The standalone audit checked all 72 rows. Ten match the structural target `e15=true`, `e32=false`, `e33=true`; four pass because no durable requirement has yet been violated, and six are true violations. Deterministic revalidation checked 72/72 outcomes and authenticated 144 worker reruns with zero omitted cuts, enumeration errors, evaluation errors, or replay errors.

```sh
python scripts/qwen-new-audit_guarantees.py \
  --run runs/qwen-new-paired/leveldb-probe-sync-linux-sync-minimal \
  --config config/qwen-new-filesystem-guarantees.json \
  --output runs/qwen-new-paired/leveldb-probe-sync-linux-sync-minimal/qwen-new-guarantee-audit.json
python scripts/qwen-new-verify_guarantee_archive.py \
  --archive qwen-new-guarantee-sync-linux-vm-20261130.zip \
  --output qwen-new-guarantee-archive-verification.json
```

The archive verifier checks ZIP CRC, every manifest-listed SHA-256, the embedded source-tree hash, trusted configuration identity, binary hashes, raw outcome counts, every row assessment, the 10-versus-6 classification split, and the recorded deterministic-revalidation receipt. Add `--source-root .` to require byte-identical agreement with a local source checkout. It does not reexecute the Linux worker or establish physical reachability. The VM run is user-space crash-image materialization, not a power-loss or natural-defect result.

## Final manuscript and supplemental evidence (2026-11-30)

The current 17-page [`paper/main.pdf`](paper/main.pdf) is 446,428 bytes with `sha256:8ed373764c3f088069d0c3d90d090f9d5edc3f7dfa51a7c63e5318874a507b80`; it was rebuilt with zero LaTeX warnings, no overfull/underfull boxes or visible link borders, and inspected page by page, including the Snappy/Bloom control on page 13 and the orphan-SST controls on pages 13–14. The [evidence-2026-11-30-snappy-bloom release](https://github.com/Hayne01/crosslayer-contract-paper2-public/releases/tag/evidence-2026-11-30-snappy-bloom) contains this PDF, the authenticated 560,765-byte Snappy/Bloom CI artifact, and its independent verification record. The [evidence-2026-11-30-sst-prepublication release](https://github.com/Hayne01/crosslayer-contract-paper2-public/releases/tag/evidence-2026-11-30-sst-prepublication) retains the prior 16-page PDF, the authenticated Ubuntu capture archive, the CI SST artifact, and their verification records. The [evidence-2026-11-30-auto-binding-v2 release](https://github.com/Hayne01/crosslayer-contract-paper2-public/releases/tag/evidence-2026-11-30-auto-binding-v2) retains the earlier PDF together with the fresh exhaustive paired archive, the authenticated Pebble seeded-fault archive, and the cross-platform Pebble VFS archives. The earlier [evidence-2026-11-30 release](https://github.com/Hayne01/crosslayer-contract-paper2-public/releases/tag/evidence-2026-11-30) retains `qwen-new-real-sst-ci-46334153673.zip` (13,449 bytes, `sha256:a2dcfd416a6cf3349831aa1773f413db033f32f7e8b8c77ef97198255720df2c`) and `qwen-new-namespace-46291043965.zip` (577,612 bytes, `sha256:5ecfa7f709c3907d3308cfa060b80330de1b11eda346038833ea10de04a3c691`). [`paper/figures/qwen-new-evidence-provenance.json`](paper/figures/qwen-new-evidence-provenance.json) records source, raw-file, artifact, and manuscript hashes.

## VM power-cut pilot

The Linux pilot requires `qemu-system-x86_64`, `busybox`, `cpio`, `mkfs.ext4`, `mkfs.xfs`, `mkfs.f2fs`, and passwordless `sudo`. It boots a static LevelDB worker in a QEMU guest, mounts the virtual disk as the selected file system, and kills QEMU after the worker prints `CRASH_READY`. The host NBD server keeps writes volatile until the guest issues flush or FUA; it then writes the full image to the host and calls `fsync`. This is a flush-commit device model, not a hardware power-cut or torn-sector model. Pass `--kernel-release` when the guest kernel differs from the host; CI selects a distribution guest kernel with ext4/XFS/F2FS modules and separately verifies that the host can mount all three file systems for recovery.

```sh
python scripts/run_nbd_powercut.py \
  --worker build/leveldb_worker_static \
  --output runs/a06-ext4-default \
  --mode populate-pause
python scripts/run_nbd_powercut.py \
  --worker build/leveldb_worker_static \
  --output runs/a06-repair-default \
  --mode repair-pause
python scripts/run_nbd_powercut.py \
  --worker build/leveldb_worker_static \
  --output runs/a06-xfs-default \
  --filesystem xfs \
  --mode populate-pause
python scripts/run_nbd_powercut.py \
  --worker build/leveldb_worker_static \
  --output runs/a06-f2fs-repair \
  --filesystem f2fs \
  --mode repair-pause
```

Default image sizes are 64 MiB for ext4, 512 MiB for XFS, and 256 MiB for F2FS; `--size-mib` overrides them.

The recovery scan runs as root because the mount is root-owned. The current harness unmounts and remounts the image before the second scan, records both namespaces and actual mount types/options, and verifies the expected key and value. A scenario is a control only in `populate-pause` mode when a matching synchronous ACK is observed, `CURRENT` exists, both scans succeed, and both recover the expected record. A T1 candidate additionally requires `repair-pause` mode, the ordered `CURRENT_DELETED`/`REPAIR_BEGIN`/`REPAIR_RETURNED`/`CRASH_READY` markers, `CURRENT` to be absent before recovery, and both scans to return LevelDB's normalized missing-database error with `create_if_missing=false`.

## Historical smoke evidence (superseded methodology)

Public mirror commit `2447e3dfd14914aeb99402715a3eefe81a9f3622`, Actions run `46223297395`, LevelDB pin `29465588d3dfdc80fba5e198037582b8fdb5dd60`:

| Mode | Trace events | Cuts | Outcomes | Oracle pass | Replay-contract mismatch | Open errors before any durable requirement |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| async | 42 | 17 | 162 | 162 | 0 | 69 |
| sync | 45 | 20 | 122 | 104 | 18 | 36 |

These archived rows predate the diagnostic whitelist, unconditional second restart, namespace hashes, and fresh paired ablation. They are retained only as historical provenance and are not accepted by the current figure generator. In particular, the old practice of re-evaluating archived vectors under `posix-sync-minimal` has been removed: the current method enumerates each profile afresh from the same trace before evaluation. Historical model outcomes have unproven reachability and are not T1 defect claims or pass rates.

## Fresh paired model evidence (2026-11-29)

Public mirror commit `3093d8ad430c48dc7476bca00fa455dfab8bd146`, Actions run [`46263065188`](https://github.com/Hayne01/crosslayer-contract-paper2-public/actions/runs/46263065188), LevelDB pin `29465588d3dfdc80fba5e198037582b8fdb5dd60`:

| Mode / profile | Trace events | Cuts | Outcomes | Policy pass | True violation | Expected open error | Legal recovered state |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| async / unconstrained | 42 | 17 | 4,230 | 4,230 | 0 | 3,823 | 407 |
| async / Linux closure | 42 | 17 | 92 | 92 | 0 | 30 | 62 |
| sync / unconstrained | 45 | 20 | 7,814 | 1,862 | 5,952 | 1,503 | 359 |
| sync / Linux closure | 45 | 20 | 72 | 66 | 6 | 19 | 47 |

All 37 selected cuts were covered with zero omissions, enumeration errors, evaluation errors, or oracle-policy mismatches. The four deterministic-revalidation receipts authenticate 24,416 worker reruns. Artifact `15311098096` contains 70,912,864 bytes and has digest `sha256:707b411d4cb5c1e93ba8a354567235957b1f60b1ab48aeb9f7bb21151be160ad`. The durable [evidence release](https://github.com/Hayne01/crosslayer-contract-paper2-public/releases/tag/evidence-2026-11-29) includes the complete paired archive, [`paper/main.pdf`](paper/main.pdf), and the physical-pilot archive. [`paper/figures/qwen-new-evidence-provenance.json`](paper/figures/qwen-new-evidence-provenance.json) records raw-file and figure hashes.

The six constrained synchronous violations preserve `e15`, lose `e32`, and persist `e33`, leaving `CURRENT` pointed at a deleted MANIFEST. They are model outcomes with unproven physical reachability. The physical repair pilot below removes `CURRENT` explicitly and is a different namespace state; it must not be presented as reproduction of these six images.

## Equal-budget selection study (2026-11-29)

[`scripts/qwen-new-selection_baseline.py`](scripts/qwen-new-selection_baseline.py) re-enumerates the verified 72-outcome Linux-closure synchronous pool and rejects any archived index or durability-vector mismatch. It compares uniform random selection, an anchor-aware persistence-hazard ranking, and a generic ranking that does not use `CURRENT`/`MANIFEST` names. Selector inputs exclude classifications, diagnostics, replay results, manifests, and audit identifiers. The generated [`qwen-new-selection-baseline.json`](paper/figures/qwen-new-selection-baseline.json) records selector inputs, selection hashes, 2,000 seeded random trials per budget, and anchor-external synthetic-label tests.

At budget 16, random selection averages 1.34 of six violations (exact expectation 1.33), the anchor-aware selector finds 6/6 with precision 0.375, and the generic selector finds 1/6. The structural anchor has ten outcomes, four of which are legal; selecting the anchor is therefore not equivalent to finding a defect. Permuting every result label leaves both deterministic selection hashes and synthetic-label recall unchanged. This is a retrospective selection-only comparison, not a runtime, detector-recall, ALICE, or B3 result; synthetic positives are label mutations, not injected faults.

## Historical seeded-fault control (2026-11-29)

[`scripts/qwen-new-pebble_seeded.py`](scripts/qwen-new-pebble_seeded.py) reproduces Pebble issue #1243 / PR #1264 on the fix parent `b85224b9fa3053881a4e12120cb0aa1ed44fda91` and fix commit `58c7aae89a3c4617bce06e567d34eade0a54cd20`. Before injecting the probe, it verifies each Git HEAD and tree ID, requires a clean worktree, and records the `open.go` hash. The probe creates one synchronously acknowledged key/value, reuses the same golden database image for every run, and injects `EIO` after writing only through the OPTIONS `comparer=` field. It records SHA-256 namespace manifests before injection, after injection, and after reopen.

Three authenticated reruns produced the same separation: the pre-fix version published a partial final OPTIONS file and both subsequent opens failed with the same comparer-name mismatch; the fixed version left the same partial bytes only in `temporary.*.dbtmp`, then both reopens succeeded and returned `value`. An uninjected pre-fix control succeeded in all three trials. The probe receives no expected-outcome input and contains no expected-outcome assertions; case labels are attached only by the offline validator. The generated [`qwen-new-pebble-seeded.json`](paper/figures/qwen-new-pebble-seeded.json) records every run, source identity, and validation predicate. The v2 archive is superseded because its archived `pre/open.go` matched the fix commit rather than the fix parent; the authenticated v3 rerun reproduces the reported behavior. The [v3 evidence archive](https://github.com/Hayne01/crosslayer-contract-paper2-public/releases/tag/evidence-2026-11-30-auto-binding-v2) `qwen-new-pebble-seeded-evidence-v3.zip` is 13,204,406 bytes with `sha256:e3fe80d54bc105f885c92af9e19fde217d1216f5f6dfd437f30394dcc88840d0`; it contains complete `git archive` snapshots of both pinned trees, all raw logs, per-trial results, golden and post-injection database images, the probe, the orchestrator, and a SHA-256 manifest. [`scripts/qwen-new-package_pebble_seeded.py`](scripts/qwen-new-package_pebble_seeded.py) rebuilds it from the printed run root and rechecks source identity, ZIP CRCs, and every archived file hash.

This is a deterministic VFS write-error control on a real filesystem, not physical power-loss evidence. It does not show CrossLayerCrash detecting the defect because Pebble binding and oracle support remain future work.

```sh
git clone https://github.com/cockroachdb/pebble.git qwen-new-pebble-pre
git -C qwen-new-pebble-pre checkout b85224b9fa3053881a4e12120cb0aa1ed44fda91
git clone https://github.com/cockroachdb/pebble.git qwen-new-pebble-post
git -C qwen-new-pebble-post checkout 58c7aae89a3c4617bce06e567d34eade0a54cd20
python scripts/qwen-new-pebble_seeded.py \
  --pre-source qwen-new-pebble-pre \
  --post-source qwen-new-pebble-post \
  --go "$(command -v go)" \
  --work-root qwen-new-pebble-work \
  --output paper/figures/qwen-new-pebble-seeded.json \
  --trials 3
```

## Physical VM evidence (2026-11-29)

Public mirror commit `d6ade286da57bc461cd8687a2f888300decf98c5`, Actions run [`46238127559`](https://github.com/Hayne01/crosslayer-contract-paper2-public/actions/runs/46238127559), LevelDB pin `29465588d3dfdc80fba5e198037582b8fdb5dd60`:

| Scenario | Trials | Sync ACK | CURRENT present | Expected key recovered (both true-restart scans) | NBD flush/write commands | Committed write bytes | Outcome |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| default ext4, synchronous put | 5 | 5/5 | 5/5 | 5/5 | 15 / 22 | 233,472 | control |
| `noauto_da_alloc,nodelalloc`, synchronous put | 5 | 5/5 | 5/5 | 5/5 | 13 / 18 | 200,704 | control |
| default ext4, injected repair | 5 | 5/5 | 0/5 | 0/5 | 21 / 30 | 348,160 | T1 candidate 5/5 |
| default XFS, synchronous put | 5 | 5/5 | 5/5 | 5/5 | 15 / 16 | 2,158,592--2,159,104 | control |
| default XFS, injected repair | 5 | 5/5 | 0/5 | 0/5 | 21--23 / 22--23 | 2,182,144--2,183,168 | T1 candidate 5/5 |
| default F2FS, synchronous put | 5 | 5/5 | 5/5 | 5/5 | 9 / 12 | 77,824 | control |
| default F2FS, injected repair | 5 | 5/5 | 0/5 | 0/5 | 15 / 21 | 126,976 | T1 candidate 5/5 |

Every trial reached `CRASH_READY`, recorded at least one NBD flush, and ended with zero FUA commands, zero discard commands, and zero uncommitted NBD write bytes. The four put-control scenarios recovered `key-000000` with value `durable-before-crash` on both LevelDB opens after a real unmount/remount. The weakened ext4 options apply only to the guest workload mount; host recovery mounts use default options. In every repair trial, the pre-scan namespace contained a MANIFEST and SST but no `CURRENT`; both opens returned `does not exist (create_if_missing is false)`.

The recorded environment is guest kernel `7.0.0-1020-azure`, host kernel `7.0.0-1018-aws`, QEMU `8.2.2`, `mke2fs 1.47.0`, `mkfs.xfs 6.6.0`, and `mkfs.f2fs 1.16.0`. Artifact `15301071524` has digest `sha256:7c77ff2d7155b2452ff44e73820830a948a806ebc64142bd36d13a387d702ddc`. The figure generator validates all 35 scenario predicates and records SHA-256 hashes for all 385 uploaded evidence files.

The repair scenario first creates a database with a synchronous put, fsyncs the database directory, durably deletes `CURRENT`, calls `leveldb_repair_db`, and crashes after the repair call returns. `SetCurrentFile` fsyncs its temporary file and renames it to `CURRENT`, but does not fsync the parent directory afterward (`third_party/leveldb/db/filename.cc:123-138`); repair reaches the same helper (`third_party/leveldb/db/repair.cc:397-400`). LevelDB checks for `CURRENT` before recovery and emits the normalized missing-database error when creation is disabled (`third_party/leveldb/db/db_impl.cc:305-315`). This is a physically reproduced A06 candidate under the declared flush-commit NBD model, not evidence that an ordinary synchronous put lost data and not a confirmed upstream defect. `RepairDB` is documented as best-effort; the candidate assumption is narrower: a successful repair return should leave a crash-recoverable namespace.

## Automatic source binding (2026-11-30)

The pinned LevelDB `SetCurrentFile` helper has a deterministic, fail-closed lexical extractor. It regenerates `config/qwen-new-auto-bindings.json` and `paper/figures/qwen-new-auto-binding.json`, records canonical hashes for the helper and all three call-site files, and checks the exact temporary-file sync/rename/cleanup pattern. It rejects backslash-newline splicing, raw strings, qualified or indirect calls, unknown helper calls, missing cleanup, and non-assignment call-site forms. It does not perform C++ preprocessing, type resolution, or prove control-flow equivalence.

```sh
python scripts/qwen-new-extract_bindings.py \
  --source-root . \
  --output config/qwen-new-auto-bindings.json \
  --evidence-output paper/figures/qwen-new-auto-binding.json \
  --check
python scripts/qwen-new-compare_auto_bindings.py \
  --source-root . \
  --manual-specs config/qwen-new-bindings.json \
  --auto-specs config/qwen-new-auto-bindings.json \
  --trace runs/qwen-new-paired-46365921608/runs/qwen-new-paired/leveldb-probe-sync-linux-sync-minimal/trace.jsonl \
  --results runs/qwen-new-paired-46365921608/runs/qwen-new-paired/leveldb-probe-sync-linux-sync-minimal/results.jsonl \
  --profile linux-sync-minimal \
  --label fresh-paired-linux-sync-minimal \
  --output paper/figures/qwen-new-auto-binding-differential.json
```

The fresh differential compares complete per-instance summaries for all 72 Linux-closure outcomes. Both rules agree exactly with the manual bindings: A06 has 8 passes and 64 unmapped evaluations; A06-defense has 62 violations and 10 unmapped evaluations. The 1,729-byte report records zero mismatches, profile skips, enumeration errors, and evaluation errors; its SHA-256 is `47bb882e719457802c90c85725d512e23254d9a6a685660e846f3e248ed9da4a`. The project `build/` and `paper/figures/` copies are byte-identical.

The [fresh exhaustive archive](https://github.com/Hayne01/crosslayer-contract-paper2-public/releases/tag/evidence-2026-11-30-auto-binding-v2) `qwen-new-paired-46365921608.zip` is 70,966,089 bytes with `sha256:b3aca7ddd87d1fe66a63a2cdfb377f142d679bec148202d90f074cee1e406686`. It contains 211,184 files and passed ZIP CRC, raw count/cut-set recomputation, all four deterministic-revalidation receipts, and shared-core deterministic recheck of all 12,208 outcomes. All 24,416 worker-replay receipts are internally consistent; because the worker and preload binaries are absent, this archive alone does not permit an independent binary reexecution. This is binding and model revalidation, not new-defect, physical-reachability, or control-flow-completeness evidence.

## Cross-platform Pebble VFS recovery control (2026-11-30)

[`scripts/qwen-new-pebble_vfs_run.py`](scripts/qwen-new-pebble_vfs_run.py) records a real Pebble workload through a fail-closed `vfs.FS` wrapper, materializes completion-order prefixes, and performs two restart scans per cut. The final Windows and Ubuntu runs use the same pinned source tree `152a65121dc811b5bd9ca8c71128e043c2f4b212`, the same exact `open.go` bytes, the same probe/support code, 52 events, and cuts `0, 16, 17, 27, 28, 37, 38, 52`. Every cut returned `stable_success`; key counts were `0, 0, 0, 0, 0, 128, 128, 128`.

[`scripts/qwen-new-verify_pebble_vfs_archives.py`](scripts/qwen-new-verify_pebble_vfs_archives.py) authenticates both ZIP containers and every manifest-listed file, compares the 1,346 nested source entries after CRLF-to-LF normalization, decodes variable MANIFEST records, and requires exact CURRENT/SST/WAL equality plus identical logical recovery at every cut and restart.

```sh
python scripts/qwen-new-verify_pebble_vfs_archives.py \
  --windows qwen-new-pebble-vfs-windows-4.zip \
  --linux qwen-new-pebble-vfs-linux-3.zip \
  --output paper/figures/qwen-new-pebble-vfs-platform-comparison.json
python -m pytest -q tests/test_qwen_new_verify_pebble_vfs_archives.py
```

The 15,630-byte [`qwen-new-pebble-vfs-platform-comparison.json`](paper/figures/qwen-new-pebble-vfs-platform-comparison.json) records `status: pass` and 13/13 checks. The Windows archive is 15,426,894 bytes with `sha256:4233f2a0fa8628ceb4b047f82b41ccf933779dad383551b41d77a38dcc6562bf`; the Ubuntu archive is 15,201,524 bytes with `sha256:f4413f3a7be49b123d05ebe0b07b9e9ffe09f3e30ebaaae83d2bcd30bb346c66`. Both contain 120 entries and 119 manifest-listed files, with ZIP CRC and per-file SHA-256 passing. The report hash is `4577e57c87e7004eeac67f742be7beda957f26cbe0dc2bb850d48ba146a92389`.

The only source-archive differences are 1,293 CRLF/LF conversions. Runtime metadata differs as expected: Windows uses `table_cache_shards=20` versus Linux `8`, and two MANIFEST event records have different creation times and header CRCs; all other decoded MANIFEST fields match. These differences are reported rather than hidden. This is completion-order prefix materialization and two-restart policy stability on Windows and ext4, not physical crash reachability, natural defect discovery, or CrossLayerCrash detector recall.

## Reproduce figures

```sh
python -m pip install matplotlib
python scripts/qwen-new-profile_ablation.py \
  --run-root runs/qwen-new-paired \
  --worker build/leveldb_worker \
  --preload build/libcrosslayer_syscall.so \
  --max-cuts 32 \
  --max-outcomes 2048 \
  --output paper/figures/qwen-new-profile-data.json
python scripts/qwen-new-bind_audits.py \
  --source-root . \
  --specs config/qwen-new-bindings.json \
  --trace runs/qwen-new-paired/leveldb-probe-sync-unconstrained/trace.jsonl \
  --results runs/qwen-new-paired/leveldb-probe-sync-unconstrained/results.jsonl \
  --profile none \
  --output paper/figures/qwen-new-bound-audits-unconstrained.json
python scripts/qwen-new-bind_audits.py \
  --source-root . \
  --specs config/qwen-new-bindings.json \
  --trace runs/qwen-new-paired/leveldb-probe-sync-linux-sync-minimal/trace.jsonl \
  --results runs/qwen-new-paired/leveldb-probe-sync-linux-sync-minimal/results.jsonl \
  --profile none \
  --output paper/figures/qwen-new-bound-audits-profile.json
python scripts/qwen-new-make_figures.py \
  --run-root runs/qwen-new-paired \
  --worker build/leveldb_worker \
  --preload build/libcrosslayer_syscall.so \
  --max-cuts 32 \
  --max-outcomes 2048 \
  --powercut-root runs/qwen-new-ci-46238127559 \
  --profile-data paper/figures/qwen-new-profile-data.json \
  --bound-unconstrained paper/figures/qwen-new-bound-audits-unconstrained.json \
  --bound-profile paper/figures/qwen-new-bound-audits-profile.json \
  --trials 5
python scripts/qwen-new-selection_baseline.py \
  --run runs/qwen-new-paired/leveldb-probe-sync-linux-sync-minimal \
  --output paper/figures/qwen-new-selection-baseline.json
```

The figure script accepts only fresh paired runs whose four deterministic revalidation reports pass and whose result hashes are unchanged. It recomputes outcome counts and namespace-event labels, validates the source-bound evidence hashes, validates raw physical evidence when supplied, and writes vector PDF/SVG figures plus SHA-256 provenance JSON under `paper/figures/`. The Linux-closure bound audit uses its already freshly enumerated result set with `--profile none`; it does not filter archived vectors again.

## Interpretation

- `pass`: worker recovery matches LevelDB replay and satisfies the implemented durable-contract and seqno checks; failed opens are legal only when the versioned whitelist recognizes the same stable diagnostic on both restarts and the protected namespace is byte-identical across pristine/first/second images. Raw full-namespace hashes are retained, but `LOCK`, `LOG`, and `LOG.old` may be created or appended as regular files.
- `true_violation`: replay predicts a state or recovery error that violates a durable requirement; this is not automatically a physically reproduced engine defect.
- `oracle_policy_mismatch`: a recovery diagnostic is unrecognized, worker/replay diagnostics disagree, or the second restart changes state/namespace without a stable outcome.
- `evaluation_error`: the harness could not materialize or evaluate the outcome, or worker behavior disagreed with physical replay.
- `enumeration_error`: the bounded outcome space exceeded its declared limit.

Every probe outcome is labeled `evidence_origin=materialized_crash_image` and `reachability=unproven`. The revalidator reconstructs the pre-recovery namespace digest from the actual pristine snapshot and deterministically recomputes replay, recovery-stability-v2, classification, per-cut enumeration, and summary counts, then reruns the worker to authenticate archived transcripts. It shares core model components with the producer. T1 requires a physically reproduced violation. T2 requires a constructible path under stated conditions. T3 requires violating the assumed file-system contract. The materialized probe outcomes are not T1 evidence; only the separately validated repair pilot supplies T1 candidate evidence under its declared device model.
