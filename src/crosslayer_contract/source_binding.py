from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any, Iterable


class SourceBindingError(ValueError):
    pass


@dataclass(frozen=True)
class Token:
    text: str
    line: int
    kind: str


@dataclass(frozen=True)
class CallSite:
    path: str
    line: int


@dataclass(frozen=True)
class PersistenceCall:
    name: str
    line: int
    kind: str
    receiver: str | None
    index: int


def _canonical_source(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n")


def _contained_file(path: Path, root: Path) -> tuple[Path, str]:
    if not path.is_file():
        raise SourceBindingError(f"source file does not exist: {path}")
    resolved = path.resolve(strict=True)
    try:
        relative = resolved.relative_to(root).as_posix()
    except ValueError as exc:
        raise SourceBindingError("source file escapes source root") from exc
    if not resolved.is_file():
        raise SourceBindingError(f"source file does not exist: {path}")
    return resolved, relative


def _tokenize(source: str) -> tuple[Token, ...]:
    if "\\\n" in source or "\\\r\n" in source:
        raise SourceBindingError("backslash-newline splicing is outside the conservative tokenizer")
    tokens: list[Token] = []
    index = 0
    line = 1
    while index < len(source):
        char = source[index]
        if char.isspace():
            if char == "\n":
                line += 1
            index += 1
            continue
        if source.startswith("//", index):
            end = source.find("\n", index + 2)
            index = len(source) if end < 0 else end
            continue
        if source.startswith("/*", index):
            end = source.find("*/", index + 2)
            if end < 0:
                raise SourceBindingError("unterminated block comment")
            line += source.count("\n", index, end + 2)
            index = end + 2
            continue
        if char in {'"', "'"}:
            start = index
            start_line = line
            quote = char
            index += 1
            while index < len(source):
                if source[index] == "\\":
                    if source[index + 1 : index + 2] == "\n":
                        line += 1
                    index += 2
                    continue
                if source[index] == quote:
                    index += 1
                    break
                if source[index] == "\n":
                    line += 1
                index += 1
            else:
                raise SourceBindingError(f"unterminated literal at line {start_line}")
            tokens.append(Token(source[start:index], start_line, "literal"))
            continue
        if char.isalpha() or char == "_":
            start = index
            index += 1
            while index < len(source) and (source[index].isalnum() or source[index] == "_"):
                index += 1
            if source[index : index + 1] == '"' and source[start:index] in {"R", "u8R", "LR", "UR", "uR"}:
                raise SourceBindingError("raw string literals are outside the conservative tokenizer")
            tokens.append(Token(source[start:index], line, "identifier"))
            continue
        if char.isdigit():
            start = index
            index += 1
            while index < len(source) and (source[index].isalnum() or source[index] in "._"):
                index += 1
            tokens.append(Token(source[start:index], line, "number"))
            continue
        pair = source[index : index + 2]
        if pair in {"->", "::", "&&", "||", "==", "!=", "<=", ">=", "++", "--", "+=", "-=", "*=", "/="}:
            tokens.append(Token(pair, line, "symbol"))
            index += 2
            continue
        tokens.append(Token(char, line, "symbol"))
        index += 1
    return tuple(tokens)


def _matching(tokens: tuple[Token, ...], start: int) -> int:
    pairs = {"(": ")", "{": "}", "[": "]"}
    opening = tokens[start].text
    if opening not in pairs:
        raise SourceBindingError(f"expected opening delimiter at line {tokens[start].line}")
    stack = [pairs[opening]]
    for index in range(start + 1, len(tokens)):
        text = tokens[index].text
        if text in pairs:
            stack.append(pairs[text])
        elif text in {")", "}", "]"}:
            if text != stack[-1]:
                raise SourceBindingError(f"mismatched delimiter at line {tokens[index].line}")
            stack.pop()
            if not stack:
                return index
    raise SourceBindingError(f"unclosed delimiter at line {tokens[start].line}")


def _function_definition(tokens: tuple[Token, ...], name: str) -> tuple[int, int, int]:
    definitions: list[tuple[int, int, int]] = []
    for index, token in enumerate(tokens[:-1]):
        if token.text != name or tokens[index + 1].text != "(":
            continue
        close = _matching(tokens, index + 1)
        if close + 1 < len(tokens) and tokens[close + 1].text == "{":
            definitions.append((index, close + 1, _matching(tokens, close + 1)))
    if len(definitions) != 1:
        raise SourceBindingError(f"expected one definition for {name}, found {len(definitions)}")
    return definitions[0]


def _call_sites(tokens: tuple[Token, ...], name: str, relative_path: str) -> tuple[CallSite, ...]:
    sites: list[CallSite] = []
    for index, token in enumerate(tokens[:-1]):
        if token.text != name or tokens[index + 1].text != "(":
            continue
        close = _matching(tokens, index + 1)
        if close + 1 < len(tokens) and tokens[close + 1].text == "{":
            continue
        if index == 0 or tokens[index - 1].text != "=" or close + 1 >= len(tokens) or tokens[close + 1].text != ";":
            continue
        sites.append(CallSite(relative_path, token.line))
    return tuple(sites)


def _calls(tokens: tuple[Token, ...]) -> tuple[PersistenceCall, ...]:
    control = {"if", "for", "while", "switch", "catch", "return", "sizeof", "alignof", "assert"}
    calls: list[PersistenceCall] = []
    for index, token in enumerate(tokens):
        if token.text != "(" or index == 0:
            continue
        if tokens[index - 1].text == ")":
            raise SourceBindingError(f"indirect call at line {token.line} is outside the conservative helper pattern")
        name_token = tokens[index - 1]
        if name_token.kind != "identifier" or name_token.text in control:
            continue
        if index >= 2 and tokens[index - 2].text == "::":
            raise SourceBindingError(f"qualified call {name_token.text} at line {token.line} is outside the conservative helper pattern")
        receiver = None
        if index >= 3 and tokens[index - 2].text in {"->", "."} and tokens[index - 3].kind == "identifier":
            receiver = tokens[index - 3].text
        calls.append(PersistenceCall(name_token.text, name_token.line, "other", receiver, index - 1))
    return tuple(calls)


def _classify_calls(calls: Iterable[PersistenceCall]) -> tuple[PersistenceCall, ...]:
    classified: list[PersistenceCall] = []
    persistence_markers = ("write", "rename", "remove", "unlink", "delete", "truncate", "append", "sync", "flush", "create", "link")
    for call in calls:
        name = call.name
        lowered = name.lower()
        if name == "WriteStringToFileSync":
            kind = "file_sync"
        elif name == "RenameFile":
            kind = "rename"
        elif name == "RemoveFile":
            kind = "remove"
        elif lowered in {"syncdir", "fsync", "fdatasync"}:
            kind = "directory_sync"
        elif call.receiver in {"env", "env_"}:
            raise SourceBindingError(f"unsupported environment call {name} at line {call.line}")
        elif name in {"DescriptorFileName", "TempFileName", "CurrentFileName"}:
            kind = "other"
        elif lowered in {"remove_prefix", "starts_with", "tostring", "data", "size", "empty", "ok"}:
            kind = "other"
        elif any(marker in lowered for marker in persistence_markers):
            raise SourceBindingError(f"unsupported persistence call {name} at line {call.line}")
        else:
            raise SourceBindingError(f"unsupported helper call {name} at line {call.line}")
        classified.append(PersistenceCall(name, call.line, kind, call.receiver, call.index))
    return tuple(classified)


def _split_arguments(tokens: tuple[Token, ...], start: int, end: int) -> tuple[tuple[Token, ...], ...]:
    arguments: list[tuple[Token, ...]] = []
    current: list[Token] = []
    depth = 0
    for token in tokens[start + 1 : end]:
        if token.text in {"(", "[", "{"}:
            depth += 1
        elif token.text in {")", "]", "}"}:
            depth -= 1
        if token.text == "," and depth == 0:
            arguments.append(tuple(current))
            current = []
        else:
            current.append(token)
    arguments.append(tuple(current))
    return tuple(arguments)


def _is_current_file_name_call(tokens: tuple[Token, ...]) -> bool:
    return (
        len(tokens) == 4
        and tokens[0].text == "CurrentFileName"
        and tokens[1].text == "("
        and tokens[2].text == "dbname"
        and tokens[3].text == ")"
    )


def _serialize(document: dict[str, Any]) -> bytes:
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def extract_set_current_file(
    source_root: str | Path,
    call_site_paths: Iterable[str | Path] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    root = Path(source_root).resolve()
    relative_source = "third_party/leveldb/db/filename.cc"
    source_path = root / relative_source
    resolved_source, _ = _contained_file(source_path, root)
    source = _canonical_source(resolved_source)
    digest = hashlib.sha256(source).hexdigest()
    tokens = _tokenize(source.decode("utf-8"))
    name_index, body_start, body_end = _function_definition(tokens, "SetCurrentFile")
    body = tokens[body_start + 1 : body_end]
    calls = _classify_calls(_calls(body))
    persistence = [call for call in calls if call.kind != "other"]
    file_syncs = [call for call in persistence if call.kind == "file_sync"]
    renames = [call for call in persistence if call.kind == "rename"]
    removes = [call for call in persistence if call.kind == "remove"]
    directory_syncs = [call for call in persistence if call.kind == "directory_sync"]
    if len(file_syncs) != 1 or len(renames) != 1:
        raise SourceBindingError("SetCurrentFile must contain one file sync and one rename")
    if directory_syncs:
        raise SourceBindingError("directory sync mapping is outside the conservative extractor")
    if len(removes) != 1 or removes[0].index < renames[0].index:
        raise SourceBindingError("SetCurrentFile must contain exactly one post-rename RemoveFile cleanup")
    if file_syncs[0].index >= renames[0].index:
        raise SourceBindingError("SetCurrentFile file sync must precede rename")
    if file_syncs[0].receiver is not None:
        raise SourceBindingError("SetCurrentFile must call WriteStringToFileSync directly")
    sync_open = file_syncs[0].index + 1
    sync_close = _matching(body, sync_open)
    sync_arguments = _split_arguments(body, sync_open, sync_close)
    if len(sync_arguments) != 3 or tuple(token.text for token in sync_arguments[0]) != ("env",) or tuple(token.text for token in sync_arguments[2]) != ("tmp",):
        raise SourceBindingError("unsupported WriteStringToFileSync arguments in SetCurrentFile")
    if renames[0].receiver != "env":
        raise SourceBindingError("SetCurrentFile rename must use env->RenameFile")
    rename = renames[0]
    rename_open = rename.index + 1
    rename_close = _matching(body, rename_open)
    arguments = _split_arguments(body, rename_open, rename_close)
    if len(arguments) != 2 or tuple(token.text for token in arguments[0]) != ("tmp",) or not _is_current_file_name_call(arguments[1]):
        raise SourceBindingError("SetCurrentFile rename must move tmp to CurrentFileName(dbname)")
    for remove in removes:
        if remove.receiver != "env":
            raise SourceBindingError("SetCurrentFile cleanup must use env->RemoveFile")
        remove_open = remove.index + 1
        remove_close = _matching(body, remove_open)
        remove_arguments = _split_arguments(body, remove_open, remove_close)
        if len(remove_arguments) != 1 or tuple(token.text for token in remove_arguments[0]) != ("tmp",):
            raise SourceBindingError("SetCurrentFile cleanup must remove tmp")

    if call_site_paths is None:
        paths = sorted((root / "third_party/leveldb/db").glob("*.cc"))
    else:
        paths = [root / Path(path) for path in call_site_paths]
    sites: list[CallSite] = []
    call_site_sources: dict[str, str] = {}
    for path in paths:
        resolved_path, relative = _contained_file(path, root)
        call_source = _canonical_source(resolved_path)
        call_tokens = _tokenize(call_source.decode("utf-8"))
        file_sites = _call_sites(call_tokens, "SetCurrentFile", relative)
        sites.extend(file_sites)
        if file_sites:
            call_site_sources[relative] = hashlib.sha256(call_source).hexdigest()
    if not sites:
        raise SourceBindingError("no SetCurrentFile call sites found")
    sites = tuple(sorted(set(sites), key=lambda site: (site.path, site.line)))

    start_line = tokens[name_index].line
    end_line = tokens[body_end - 1].line
    source_site = {
        "path": relative_source,
        "start_line": start_line,
        "end_line": end_line,
        "sha256": digest,
        "tokens": [file_syncs[0].name, renames[0].name],
    }
    bindings = [
        {
            "audit_id": "A06",
            "source": source_site,
            "arguments": [
                {
                    "name": "rename(CURRENT)",
                    "selector": {"types": ["rename"], "new_path": "CURRENT", "multiple": True},
                },
                {
                    "name": "fsync(dir(CURRENT))",
                    "selector": {"types": ["fdatasync", "fsync"], "path": ".", "after": "rename(CURRENT)"},
                },
            ],
        },
        {
            "audit_id": "A06-defense",
            "source": source_site,
            "anchor": {"types": ["rename"], "new_path": "CURRENT", "multiple": True},
            "arguments": [
                {
                    "name": "dir(CURRENT)",
                    "resource": True,
                    "selector": {"types": ["open"], "path": ".", "before": "return(SetCurrentFile)", "nearest_before": True},
                },
                {
                    "name": "return(SetCurrentFile)",
                    "selector": {"types": ["open", "ack"], "not_path": ".", "after": "_anchor", "occurrence": 0},
                },
            ],
        },
    ]
    document = {"schema": "crosslayer-bindings-v2", "hash_canonicalization": "utf-8-lf", "bindings": bindings}
    evidence = {
        "schema": "crosslayer-auto-binding-v1",
        "generator": "qwen-new-extract_set_current_file-v2",
        "leveldb_revision": "29465588d3dfdc80fba5e198037582b8fdb5dd60",
        "scope": "Conservative extraction of the pinned LevelDB SetCurrentFile helper pattern; not arbitrary C++ static analysis.",
        "limitations": [
            "C++ preprocessing, macros, type resolution, and control-flow equivalence are not proved.",
            "Backslash-newline splicing, raw strings, qualified calls, indirect calls, and unknown helper calls are rejected.",
            "Only assignment-form SetCurrentFile call sites in the pinned db/*.cc files are accepted.",
            "Trace selectors remain fixed to the pinned helper's runtime convention.",
        ],
        "source": {"path": relative_source, "sha256": digest, "start_line": start_line, "end_line": end_line},
        "helper": "SetCurrentFile",
        "operations": [
            {"name": call.name, "line": call.line, "kind": call.kind, "receiver": call.receiver}
            for call in persistence
        ],
        "call_sites": [{"path": site.path, "line": site.line} for site in sites],
        "call_site_sources": call_site_sources,
        "checks": {
            "single_definition": True,
            "single_file_sync": True,
            "single_current_rename": True,
            "single_post_rename_cleanup": True,
            "file_sync_before_rename": True,
            "no_directory_sync": True,
            "no_line_splicing_or_raw_strings": True,
            "no_qualified_indirect_or_unknown_calls": True,
            "call_sites_found": len(sites),
            "pinned_call_site_form": True,
        },
    }
    return document, evidence


def serialize_binding_document(document: dict[str, Any]) -> bytes:
    return _serialize(document)


def serialize_binding_evidence(evidence: dict[str, Any], bindings_sha256: str) -> bytes:
    enriched = dict(evidence)
    enriched["bindings_sha256"] = bindings_sha256
    return _serialize(enriched)
