from __future__ import annotations

from dataclasses import dataclass
from collections import Counter

from .pcl import AuditItem, FSCoverage, MappingStatus, Predicate, PredicateKind, Severity


def _p(kind: PredicateKind, *args: str) -> Predicate:
    return Predicate(kind, args)


def _a(
    audit_id: str,
    predicate: Predicate,
    source_location: str,
    trigger: str,
    coverage: FSCoverage,
    severity: Severity,
    mapping: MappingStatus = MappingStatus.COVERED,
    notes: str = "",
) -> AuditItem:
    return AuditItem(
        id=audit_id,
        predicate=predicate,
        source_location=source_location,
        trigger=trigger,
        fs_coverage=coverage,
        severity=severity,
        mapping_status=mapping,
        notes=notes,
    )


CANDIDATE_AUDITS = (
    _a("A01", _p(PredicateKind.PERSISTED_BEFORE, "write(WAL,batch)", "apply(memtable)"), "third_party/leveldb/db/db_impl.cc:1230-1246", "batch becomes visible in memory", FSCoverage.COVERED, Severity.CRITICAL, notes="Pinned LevelDB 29465588; AddRecord precedes InsertInto."),
    _a("A02", _p(PredicateKind.ATOMIC, "WAL record"), "third_party/leveldb/db/log_writer.cc:82-107; db/log_reader.cc:189-254", "crash during record append", FSCoverage.COVERED, Severity.HIGH, notes="Physical records have header/payload and checksum validation; prefix choices must include record boundaries."),
    _a("A03", _p(PredicateKind.SYNCED, "WAL", "ack"), "third_party/leveldb/db/db_impl.cc:1236-1243", "sync=true put ack is returned to the caller", FSCoverage.COVERED, Severity.CRITICAL, notes="An async put ack records successful return, not a durability requirement."),
    _a("A04", _p(PredicateKind.NO_ORPHAN, "*.tmp"), "third_party/leveldb/db/filename.cc:130-137", "recovery scans the data directory", FSCoverage.NOT_COVERED, Severity.MEDIUM, notes="Per-engine policy may explicitly allow ignored temporary files."),
    _a("A05", _p(PredicateKind.PERSISTED_BEFORE, "sync(new MANIFEST)", "rename(CURRENT)"), "third_party/leveldb/db/version_set.cc:820-836", "CURRENT is switched to a new MANIFEST", FSCoverage.CONFIG_DEPENDENT, Severity.CRITICAL),
    _a("A06", _p(PredicateKind.PERSISTED_BEFORE, "rename(CURRENT)", "fsync(dir(CURRENT))"), "third_party/leveldb/db/filename.cc:123-138; db/repair.cc:397-400", "CURRENT directory entry changes", FSCoverage.NOT_COVERED, Severity.CRITICAL, notes="SetCurrentFile fsyncs the temporary file but not the parent directory after rename; RepairDB reaches the same helper. This is a candidate, not a confirmed defect."),
    _a("A07", _p(PredicateKind.ATOMIC, "MANIFEST edit"), "third_party/leveldb/db/version_edit.cc:106", "recovery applies a VersionEdit", FSCoverage.COVERED, Severity.HIGH),
    _a("A08", _p(PredicateKind.PERSISTED_BEFORE, "visible(new version)", "unlink(old WAL)"), "third_party/leveldb/db/db_impl.cc:225-290", "old WAL is removed", FSCoverage.NOT_COVERED, Severity.CRITICAL, notes="The pinned function is RemoveObsoleteFiles."),
    _a("A09", _p(PredicateKind.ATOMIC, "WAL recycle reset"), "not mapped in pinned LevelDB", "a WAL file is reused", FSCoverage.NOT_COVERED, Severity.HIGH, MappingStatus.UNCOVERED, "Reuse must clear or truncate to a safe record boundary."),
    _a("A10", _p(PredicateKind.VISIBLE_AFTER, "sync(WAL prefix)", "seqno_monotonic"), "third_party/leveldb/db/log_reader.cc:56-110", "sync=false writes follow a synced prefix", FSCoverage.NOT_COVERED, Severity.HIGH, MappingStatus.HEURISTIC_WARNING, "Seqno monotonicity is a semantic predicate over replayed records."),
    _a("A11", _p(PredicateKind.PERSISTED_BEFORE, "sync(SST)", "version references SST"), "third_party/leveldb/db/builder.cc:43-55; db/db_impl.cc:505-523", "a VersionEdit references a new SST", FSCoverage.COVERED, Severity.CRITICAL),
    _a("A12", _p(PredicateKind.PERSISTED_BEFORE, "ingest complete", "version switch"), "IngestExternalFile", "an external SST is ingested", FSCoverage.CONFIG_DEPENDENT, Severity.HIGH, notes="Cross-directory ingestion adds parent-directory durability requirements."),
    _a("A13", _p(PredicateKind.ATOMIC, "version switch"), "VersionSet", "a new version becomes current", FSCoverage.NOT_COVERED, Severity.CRITICAL, notes="A version is valid only if every referenced SST exists and is complete."),
    _a("A14", _p(PredicateKind.PERSISTED_BEFORE, "range tombstone persisted", "delete covered SST"), "Compaction cleanup", "covered SST files are deleted", FSCoverage.NOT_COVERED, Severity.CRITICAL),
    _a("A15", _p(PredicateKind.PERSISTED_BEFORE, "compaction output closed", "obsolete cleanup"), "Compaction reference counting", "obsolete files are reclaimed", FSCoverage.NOT_COVERED, Severity.HIGH),
    _a("A16", _p(PredicateKind.VISIBLE_AFTER, "cleanup failure", "self-consistent recovery"), "DeleteObsoleteFiles error handling", "an obsolete-file deletion fails", FSCoverage.NOT_COVERED, Severity.HIGH, MappingStatus.HEURISTIC_WARNING),
    _a("A17", _p(PredicateKind.VISIBLE_AFTER, "parse OPTIONS/CURRENT", "service ready"), "Startup loading", "metadata parsing fails", FSCoverage.COVERED, Severity.MEDIUM, MappingStatus.HEURISTIC_WARNING, "Parse failure must be fatal rather than silently downgraded."),
    _a("A18", _p(PredicateKind.NO_ORPHAN, "dangling MANIFEST"), "Directory scan", "recovery selects a MANIFEST", FSCoverage.NOT_COVERED, Severity.HIGH),
    _a("A19", _p(PredicateKind.ATOMIC, "format version switch"), "Format upgrade", "crash during a major-version migration", FSCoverage.NOT_COVERED, Severity.CRITICAL, notes="Either the old format remains readable or the new format is complete."),
    _a("A20", _p(PredicateKind.PERSISTED_BEFORE, "all CFs durable", "unlink(shared WAL)"), "Multi-CF WAL cleanup", "a WAL shared by column families is removed", FSCoverage.NOT_COVERED, Severity.CRITICAL),
)


A06_DEFENSE = _a(
    "A06-defense",
    _p(PredicateKind.MUST_SYNC, "dir(CURRENT)", "return(SetCurrentFile)"),
    "third_party/leveldb/db/filename.cc:123-138",
    "SetCurrentFile returns after renaming CURRENT",
    FSCoverage.NOT_COVERED,
    Severity.CRITICAL,
    notes="Derived defensive rule: the parent directory must be synchronized before the helper returns.",
)

ALL_AUDITS = CANDIDATE_AUDITS + (A06_DEFENSE,)


@dataclass(frozen=True)
class AuditSummary:
    total: int
    fs_not_covered: int
    config_dependent: int
    static_uncovered: int
    by_severity: dict[str, int]


def summarize_audits(items: tuple[AuditItem, ...] = CANDIDATE_AUDITS) -> AuditSummary:
    severity = Counter(item.severity.value for item in items)
    return AuditSummary(
        total=len(items),
        fs_not_covered=sum(item.fs_coverage == FSCoverage.NOT_COVERED for item in items),
        config_dependent=sum(item.fs_coverage == FSCoverage.CONFIG_DEPENDENT for item in items),
        static_uncovered=sum(item.mapping_status == MappingStatus.UNCOVERED for item in items),
        by_severity=dict(sorted(severity.items())),
    )
