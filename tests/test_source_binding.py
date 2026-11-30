from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

from crosslayer_contract.bindings import load_binding_specs
from crosslayer_contract.source_binding import (
    SourceBindingError,
    extract_set_current_file,
    serialize_binding_document,
    serialize_binding_evidence,
)


ROOT = Path(__file__).resolve().parents[1]
SOURCE = "third_party/leveldb/db/filename.cc"
HELPER = """Status SetCurrentFile(Env* env, const std::string& dbname,
                         uint64_t descriptor_number) {
  std::string manifest = DescriptorFileName(dbname, descriptor_number);
  std::string tmp = TempFileName(dbname, descriptor_number);
  Status s = WriteStringToFileSync(env, manifest + "\\n", tmp);
  if (s.ok()) {
    s = env->RenameFile(tmp, CurrentFileName(dbname));
  }
  if (!s.ok()) {
    env->RemoveFile(tmp);
  }
  return s;
}
"""


def _fixture(root: Path, helper: str = HELPER, caller: str = "Status s = SetCurrentFile(env_, dbname_, 1);\n") -> None:
    directory = root / "third_party/leveldb/db"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "filename.cc").write_text(helper, encoding="utf-8", newline="\n")
    (directory / "db_impl.cc").write_text(caller, encoding="utf-8", newline="\n")


def test_real_source_extraction_matches_manual_specs(tmp_path: Path) -> None:
    document, evidence = extract_set_current_file(ROOT)
    output = tmp_path / "bindings.json"
    output.write_bytes(serialize_binding_document(document))
    generated = load_binding_specs(output)
    manual = tuple(spec for spec in load_binding_specs(ROOT / "config/qwen-new-bindings.json") if spec.audit_id in {"A06", "A06-defense"})
    assert generated == manual
    assert evidence["source"]["sha256"] == "91147684c1a0d19108f39c2d5f1e87bf7d28e3f00bca4151bd6b1e4ab193ebc8"
    assert evidence["operations"] == [
        {"name": "WriteStringToFileSync", "line": 131, "kind": "file_sync", "receiver": None},
        {"name": "RenameFile", "line": 133, "kind": "rename", "receiver": "env"},
        {"name": "RemoveFile", "line": 136, "kind": "remove", "receiver": "env"},
    ]
    assert evidence["call_sites"] == [
        {"path": "third_party/leveldb/db/db_impl.cc", "line": 209},
        {"path": "third_party/leveldb/db/repair.cc", "line": 400},
        {"path": "third_party/leveldb/db/version_set.cc", "line": 836},
    ]
    assert set(evidence["call_site_sources"]) == {site["path"] for site in evidence["call_sites"]}
    assert all(len(digest) == 64 for digest in evidence["call_site_sources"].values())
    assert evidence["leveldb_revision"] == "29465588d3dfdc80fba5e198037582b8fdb5dd60"
    assert evidence["checks"]["single_post_rename_cleanup"] is True
    assert evidence["checks"]["pinned_call_site_form"] is True


def test_serialization_is_deterministic_and_authenticated() -> None:
    document, evidence = extract_set_current_file(ROOT)
    assert serialize_binding_document(document) == serialize_binding_document(document)
    digest = hashlib.sha256(serialize_binding_document(document)).hexdigest()
    encoded = serialize_binding_evidence(evidence, digest)
    assert encoded.endswith(b"\n")
    assert json.loads(encoded)["bindings_sha256"] == digest


def test_crlf_and_comments_or_literals_do_not_change_extraction(tmp_path: Path) -> None:
    decorated = """// Status SetCurrentFile(Env* env) { env->RenameFile(tmp, "CURRENT"); }
const char* decoy = "Status SetCurrentFile(Env* env) { env->SyncDir(); }";
/* env->CreateDir("CURRENT"); */
""" + HELPER
    _fixture(tmp_path, decorated, "// SetCurrentFile(env_, dbname_, 1);\n" + "Status s = SetCurrentFile(env_, dbname_, 1);\n")
    source = tmp_path / SOURCE
    source.write_bytes(decorated.replace("\n", "\r\n").encode("utf-8"))
    document, evidence = extract_set_current_file(tmp_path)
    assert document["bindings"][0]["source"]["start_line"] == 4
    assert evidence["call_sites"] == [{"path": "third_party/leveldb/db/db_impl.cc", "line": 2}]
    assert json.loads(serialize_binding_document(document))["bindings"][0]["source"]["sha256"] == hashlib.sha256(
        decorated.encode("utf-8")
    ).hexdigest()


def test_same_line_operations_are_ordered_by_token_position(tmp_path: Path) -> None:
    helper = HELPER.replace(
        '  Status s = WriteStringToFileSync(env, manifest + "\\n", tmp);\n  if (s.ok()) {\n    s = env->RenameFile(tmp, CurrentFileName(dbname));\n  }',
        '  Status s = WriteStringToFileSync(env, manifest + "\\n", tmp); s = env->RenameFile(tmp, CurrentFileName(dbname));',
    )
    _fixture(tmp_path, helper)
    _, evidence = extract_set_current_file(tmp_path)
    assert [item["kind"] for item in evidence["operations"]][:2] == ["file_sync", "rename"]


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ('  Status s = WriteStringToFileSync(env, manifest + "\\n", tmp);', "  Status s;", "one file sync and one rename"),
        ('  Status s = WriteStringToFileSync(env, manifest + "\\n", tmp);', '  Status s = WriteStringToFileSync(env, manifest + "\\n", tmp); WriteStringToFileSync(env, manifest, tmp);', "one file sync and one rename"),
        ("env->RenameFile(tmp, CurrentFileName(dbname))", 'env->RenameFile(tmp, "CURRENT")', "must move tmp to CurrentFileName"),
        ("env->RenameFile(tmp, CurrentFileName(dbname))", "env->RenameFile(other, CurrentFileName(dbname))", "must move tmp to CurrentFileName"),
        ('WriteStringToFileSync(env, manifest + "\\n", tmp)', 'WriteStringToFileSync(env, manifest + "\\n", other)', "unsupported WriteStringToFileSync arguments"),
        ("env->RemoveFile(tmp);", "env->RemoveFile(other);", "cleanup must remove tmp"),
        ("env->RenameFile(tmp, CurrentFileName(dbname))", "RenameFile(tmp, CurrentFileName(dbname))", "must use env->RenameFile"),
        ("env->RemoveFile(tmp);", "env->SyncDir();", "directory sync mapping"),
        ("env->RemoveFile(tmp);", "env->FlushData(tmp);", "unsupported environment call"),
        ("env->RemoveFile(tmp);", "SyncData(tmp);", "unsupported persistence call"),
        ("env->RemoveFile(tmp);", "env->RemoveFile(tmp); env->RemoveFile(tmp);", "exactly one post-rename RemoveFile"),
        ("  if (!s.ok()) {\n    env->RemoveFile(tmp);\n  }", "", "exactly one post-rename RemoveFile"),
        ("env->RemoveFile(tmp);", "(::remove)(tmp.c_str());", "indirect call"),
        ("env->RemoveFile(tmp);", "::open(tmp.c_str(), O_WRONLY | O_TRUNC);", "qualified call"),
        ("env->RemoveFile(tmp);", "std::filesystem::remove(tmp);", "qualified call"),
        ("env->RemoveFile(tmp);", "fp(tmp);", "unsupported helper call fp"),
        ("env->RemoveFile(tmp);", "(*fp)(tmp);", "indirect call"),
    ],
)
def test_unsupported_helper_changes_fail_closed(tmp_path: Path, old: str, new: str, message: str) -> None:
    _fixture(tmp_path)
    helper = HELPER.replace(old, new)
    (tmp_path / SOURCE).write_text(helper, encoding="utf-8", newline="\n")
    with pytest.raises(SourceBindingError, match=message):
        extract_set_current_file(tmp_path)


def test_rename_before_sync_is_rejected(tmp_path: Path) -> None:
    helper = HELPER.replace(
        '  Status s = WriteStringToFileSync(env, manifest + "\\n", tmp);\n  if (s.ok()) {\n    s = env->RenameFile(tmp, CurrentFileName(dbname));\n  }',
        '  Status s = env->RenameFile(tmp, CurrentFileName(dbname));\n  WriteStringToFileSync(env, manifest + "\\n", tmp);',
    )
    _fixture(tmp_path, helper)
    with pytest.raises(SourceBindingError, match="file sync must precede rename"):
        extract_set_current_file(tmp_path)


def test_missing_or_multiple_definitions_are_rejected(tmp_path: Path) -> None:
    _fixture(tmp_path)
    with pytest.raises(SourceBindingError, match="no SetCurrentFile call sites"):
        extract_set_current_file(tmp_path, ["third_party/leveldb/db/filename.cc"])
    source = tmp_path / SOURCE
    source.write_text(HELPER + HELPER, encoding="utf-8", newline="\n")
    with pytest.raises(SourceBindingError, match="expected one definition"):
        extract_set_current_file(tmp_path)


@pytest.mark.parametrize("prefix", ["R", "u8R", "LR", "UR", "uR"])
def test_raw_string_prefixes_fail_closed(tmp_path: Path, prefix: str) -> None:
    root = tmp_path / "root"
    decoy = f'const char* text = {prefix}"tag(Status SetCurrentFile(Env* env) {{ env->RenameFile(tmp, CurrentFileName(dbname)); }})tag";\n'
    _fixture(root, decoy + HELPER)
    with pytest.raises(SourceBindingError, match="raw string literals"):
        extract_set_current_file(root)


@pytest.mark.parametrize("location", ["helper", "caller"])
def test_backslash_newline_splicing_fails_closed(tmp_path: Path, location: str) -> None:
    helper = HELPER.replace("SetCurrentFile", "SetCurrent\\\nFile", 1) if location == "helper" else HELPER
    caller = "Status s = SetCurrent\\\nFile(env_, dbname_, 1);\n" if location == "caller" else "Status s = SetCurrentFile(env_, dbname_, 1);\n"
    _fixture(tmp_path, helper, caller)
    with pytest.raises(SourceBindingError, match="backslash-newline splicing"):
        extract_set_current_file(tmp_path)


def test_declarations_are_not_call_sites(tmp_path: Path) -> None:
    _fixture(tmp_path, caller="Status SetCurrentFile(Env*, const std::string&, uint64_t);\n")
    with pytest.raises(SourceBindingError, match="no SetCurrentFile call sites"):
        extract_set_current_file(tmp_path)


def test_escaping_source_and_call_site_fail_closed(tmp_path: Path) -> None:
    root = tmp_path / "root"
    _fixture(root)
    outside = tmp_path / "outside.cc"
    outside.write_text("SetCurrentFile(env_, dbname_, 1);\n", encoding="utf-8")
    with pytest.raises(SourceBindingError, match="escapes source root"):
        extract_set_current_file(root, [outside])

    source = root / SOURCE
    source.unlink()
    try:
        source.symlink_to(outside)
    except OSError as exc:
        pytest.skip(f"symlink creation unavailable: {exc}")
    with pytest.raises(SourceBindingError, match="escapes source root"):
        extract_set_current_file(root)


def test_cli_check_rejects_tampered_output(tmp_path: Path) -> None:
    root = tmp_path / "root"
    _fixture(root)
    output = tmp_path / "auto.json"
    evidence = tmp_path / "evidence.json"
    command = [
        sys.executable,
        str(ROOT / "scripts/qwen-new-extract_bindings.py"),
        "--source-root",
        str(root),
        "--output",
        str(output),
        "--evidence-output",
        str(evidence),
    ]
    subprocess.run(command, cwd=ROOT, check=True, capture_output=True, text=True)
    subprocess.run(command + ["--check"], cwd=ROOT, check=True, capture_output=True, text=True)
    evidence.write_bytes(evidence.read_bytes() + b" ")
    failed = subprocess.run(command + ["--check"], cwd=ROOT, capture_output=True, text=True)
    assert failed.returncode == 2
    assert "stale automatic binding outputs" in failed.stderr
