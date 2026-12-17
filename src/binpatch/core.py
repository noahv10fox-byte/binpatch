"""Patch planning, manifest handling and atomic file replacement."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__

SCHEMA_VERSION = 1


class BinpatchError(ValueError):
    """Raised when a patch, manifest or file operation is invalid."""


@dataclass(frozen=True)
class Edit:
    """One same-length replacement of bytes at an absolute file offset."""

    offset: int
    old: bytes
    new: bytes


@dataclass(frozen=True)
class Manifest:
    """The information needed to verify and undo a patch."""

    file: str
    mode: str
    size_before: int
    size_after: int
    sha256_before: str
    sha256_after: str
    edits: tuple[Edit, ...]


@dataclass(frozen=True)
class PatchReport:
    """Outcome of an apply or undo operation."""

    status: str
    file: str
    mode: str
    size_before: int
    size_after: int
    sha256_before: str
    sha256_after: str
    edits: tuple[Edit, ...]
    manifest_path: str


def parse_int(text: str, name: str = "value") -> int:
    try:
        return int(text, 0)
    except ValueError as exc:
        raise BinpatchError(f"{name} is not an integer: {text!r}") from exc


def parse_hex_bytes(text: str) -> bytes:
    """Parse byte strings such as ``90 90``, ``0x90,0x91`` or ``\\x90\\x91``."""

    cleaned = text.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in {'"', "'"}:
        cleaned = cleaned[1:-1].strip()
    if not cleaned:
        raise BinpatchError("byte string must not be empty")
    cleaned = re.sub(r"\\[xX]|0[xX]", " ", cleaned)
    for separator in (",", ":", "_"):
        cleaned = cleaned.replace(separator, " ")
    cleaned = "".join(cleaned.split())
    if not cleaned:
        raise BinpatchError("byte string must not be empty")
    if len(cleaned) % 2 != 0:
        raise BinpatchError("byte string must contain an even number of hex digits")
    if not re.fullmatch(r"[0-9a-fA-F]+", cleaned):
        raise BinpatchError("byte string contains non-hex characters")
    return bytes.fromhex(cleaned)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_occurrences(data: bytes, pattern: bytes) -> list[int]:
    """Find all overlapping occurrences of ``pattern``."""

    positions: list[int] = []
    start = 0
    while True:
        found = data.find(pattern, start)
        if found == -1:
            return positions
        positions.append(found)
        start = found + 1


def build_edit(
    data: bytes,
    *,
    offset: int | None = None,
    new_bytes: bytes | None = None,
    pattern: bytes | None = None,
    replacement: bytes | None = None,
    match_index: int | None = None,
) -> Edit:
    """Validate a requested edit and resolve its concrete old and new bytes."""

    offset_mode = offset is not None or new_bytes is not None
    pattern_mode = pattern is not None or replacement is not None
    if offset_mode and pattern_mode:
        raise BinpatchError("use either --offset/--bytes or --pattern/--replace, not both")
    if not offset_mode and not pattern_mode:
        raise BinpatchError("specify --offset with --bytes, or --pattern with --replace")

    if offset_mode:
        if offset is None or new_bytes is None:
            raise BinpatchError("--offset and --bytes must be used together")
        if match_index is not None:
            raise BinpatchError("--match-index is only valid with --pattern")
        if offset < 0:
            raise BinpatchError("offset must not be negative")
        if not new_bytes:
            raise BinpatchError("replacement bytes must not be empty")
        if offset + len(new_bytes) > len(data):
            raise BinpatchError(
                f"offset 0x{offset:x} with {len(new_bytes)} byte(s) exceeds file size {len(data)}"
            )
        old = data[offset : offset + len(new_bytes)]
        if old == new_bytes:
            raise BinpatchError("patch would not change any bytes")
        return Edit(offset=offset, old=old, new=new_bytes)

    if pattern is None or replacement is None:
        raise BinpatchError("--pattern and --replace must be used together")
    if not pattern or not replacement:
        raise BinpatchError("pattern and replacement must not be empty")
    if len(pattern) != len(replacement):
        raise BinpatchError(
            f"pattern ({len(pattern)} bytes) and replacement "
            f"({len(replacement)} bytes) must have the same length"
        )
    positions = find_occurrences(data, pattern)
    if not positions:
        raise BinpatchError("pattern not found in file")
    if match_index is None:
        if len(positions) > 1:
            raise BinpatchError(
                f"pattern matched {len(positions)} times; choose one with "
                f"--match-index 0..{len(positions) - 1}"
            )
        chosen = positions[0]
    else:
        if match_index < 0 or match_index >= len(positions):
            raise BinpatchError(
                f"match index {match_index} is out of range for {len(positions)} match(es)"
            )
        chosen = positions[match_index]
    old = data[chosen : chosen + len(pattern)]
    if old == replacement:
        raise BinpatchError("patch would not change any bytes")
    return Edit(offset=chosen, old=old, new=replacement)


def validate_edit_layout(edits: tuple[Edit, ...] | list[Edit], size: int) -> None:
    """Reject empty, unsorted, overlapping or out-of-range edit lists."""

    if not edits:
        raise BinpatchError("at least one edit is required")
    ordered = sorted(edits, key=lambda edit: (edit.offset, len(edit.old)))
    previous_end = 0
    for edit in ordered:
        if len(edit.old) != len(edit.new):
            raise BinpatchError("edit changes the byte length")
        if not edit.old or not edit.new:
            raise BinpatchError("edit bytes must not be empty")
        if edit.offset < 0 or edit.offset + len(edit.new) > size:
            raise BinpatchError(f"edit at offset 0x{edit.offset:x} falls outside the file")
        if edit.offset < previous_end:
            raise BinpatchError(f"overlapping edits at offset 0x{edit.offset:x}")
        previous_end = edit.offset + len(edit.new)


def apply_edit(data: bytes, edit: Edit) -> bytes:
    """Return a copy of ``data`` with one edit applied."""

    if len(edit.old) != len(edit.new):
        raise BinpatchError("edit changes the byte length")
    if edit.offset < 0 or edit.offset + len(edit.old) > len(data):
        raise BinpatchError("edit falls outside the file")
    if data[edit.offset : edit.offset + len(edit.old)] != edit.old:
        raise BinpatchError(
            f"bytes at offset 0x{edit.offset:x} do not match the expected old bytes"
        )
    patched = bytearray(data)
    patched[edit.offset : edit.offset + len(edit.old)] = edit.new
    return bytes(patched)


def make_manifest(
    file_name: str,
    mode: str,
    before: bytes,
    after: bytes,
    edits: tuple[Edit, ...] | list[Edit],
) -> Manifest:
    if not edits:
        raise BinpatchError("at least one edit is required")
    return Manifest(
        file=file_name,
        mode=mode,
        size_before=len(before),
        size_after=len(after),
        sha256_before=sha256_hex(before),
        sha256_after=sha256_hex(after),
        edits=tuple(edits),
    )


def manifest_to_dict(manifest: Manifest) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "binpatch",
        "tool_version": __version__,
        "file": manifest.file,
        "mode": manifest.mode,
        "size_before": manifest.size_before,
        "size_after": manifest.size_after,
        "sha256_before": manifest.sha256_before,
        "sha256_after": manifest.sha256_after,
        "edits": [
            {
                "offset": edit.offset,
                "old_hex": edit.old.hex(),
                "new_hex": edit.new.hex(),
            }
            for edit in manifest.edits
        ],
    }


def manifest_text(manifest: Manifest) -> str:
    return json.dumps(manifest_to_dict(manifest), indent=2) + "\n"


def _require_str(obj: dict[str, Any], key: str) -> str:
    value = obj.get(key)
    if not isinstance(value, str) or not value:
        raise BinpatchError(f"manifest field {key!r} must be a non-empty string")
    return value


def _require_non_negative_int(obj: dict[str, Any], key: str) -> int:
    value = obj.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise BinpatchError(f"manifest field {key!r} must be a non-negative integer")
    return value


def _require_sha(obj: dict[str, Any], key: str) -> str:
    value = _require_str(obj, key)
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise BinpatchError(f"manifest field {key!r} must be a SHA-256 hex digest")
    return value.lower()


def manifest_from_dict(obj: Any) -> Manifest:
    if not isinstance(obj, dict):
        raise BinpatchError("manifest root must be a JSON object")
    version = _require_non_negative_int(obj, "schema_version")
    if version != SCHEMA_VERSION:
        raise BinpatchError(f"unsupported manifest schema_version: {version}")
    file_name = _require_str(obj, "file")
    mode = _require_str(obj, "mode")
    if mode not in {"offset", "pattern"}:
        raise BinpatchError(f"unsupported manifest mode: {mode!r}")
    size_before = _require_non_negative_int(obj, "size_before")
    size_after = _require_non_negative_int(obj, "size_after")
    sha_before = _require_sha(obj, "sha256_before")
    sha_after = _require_sha(obj, "sha256_after")
    raw_edits = obj.get("edits")
    if not isinstance(raw_edits, list) or not raw_edits:
        raise BinpatchError("manifest field 'edits' must be a non-empty list")
    edits: list[Edit] = []
    for index, raw in enumerate(raw_edits):
        if not isinstance(raw, dict):
            raise BinpatchError(f"manifest edit {index} must be an object")
        offset = _require_non_negative_int(raw, "offset")
        old_text = _require_str(raw, "old_hex")
        new_text = _require_str(raw, "new_hex")
        try:
            old = parse_hex_bytes(old_text)
            new = parse_hex_bytes(new_text)
        except BinpatchError as exc:
            raise BinpatchError(f"manifest edit {index}: {exc}") from exc
        if len(old) != len(new):
            raise BinpatchError(f"manifest edit {index} changes the byte length")
        if old == new:
            raise BinpatchError(f"manifest edit {index} does not change any bytes")
        if size_after != size_before:
            raise BinpatchError("manifest size_before and size_after must match")
        edits.append(Edit(offset=offset, old=old, new=new))
    validate_edit_layout(edits, size_before)
    return Manifest(
        file=file_name,
        mode=mode,
        size_before=size_before,
        size_after=size_after,
        sha256_before=sha_before,
        sha256_after=sha_after,
        edits=tuple(edits),
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise BinpatchError(f"manifest has duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> Any:
    raise BinpatchError(f"manifest contains an invalid JSON constant: {value}")


def load_manifest(path: Path) -> Manifest:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as exc:
        raise BinpatchError(f"manifest {path} is not valid UTF-8") from exc
    except OSError as exc:
        raise BinpatchError(f"cannot read manifest {path}: {exc.strerror or exc}") from exc
    try:
        raw = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise BinpatchError(f"manifest {path} is not valid JSON: {exc.msg}") from exc
    return manifest_from_dict(raw)


def read_binary(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        raise BinpatchError(f"cannot read {path}: {exc.strerror or exc}") from exc


def atomic_write(path: Path, data: bytes, *, mode_from: Path | None = None) -> None:
    """Write bytes through a temporary file in the same directory."""

    if not path.parent.exists():
        raise BinpatchError(f"directory does not exist: {path.parent}")
    temp_name: str | None = None
    try:
        fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if mode_from is not None:
            os.chmod(temp_name, stat.S_IMODE(mode_from.stat().st_mode))
        os.replace(temp_name, path)
        temp_name = None
        with contextlib.suppress(OSError):
            dir_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    except OSError as exc:
        raise BinpatchError(f"cannot write {path}: {exc.strerror or exc}") from exc
    finally:
        if temp_name is not None:
            with contextlib.suppress(OSError):
                os.unlink(temp_name)


def undo_edits(data: bytes, manifest: Manifest) -> bytes:
    """Verify the patched file and restore all edits in reverse order."""

    current_sha = sha256_hex(data)
    if current_sha != manifest.sha256_after:
        raise BinpatchError("file hash does not match manifest sha256_after; refusing to undo")
    if len(data) != manifest.size_after:
        raise BinpatchError("file size does not match manifest size_after")
    restored = bytearray(data)
    for edit in reversed(manifest.edits):
        end = edit.offset + len(edit.new)
        if end > len(restored):
            raise BinpatchError("manifest edit falls outside the file")
        if bytes(restored[edit.offset : end]) != edit.new:
            raise BinpatchError(
                f"bytes at offset 0x{edit.offset:x} do not match the manifest new bytes"
            )
        restored[edit.offset : end] = edit.old
    result = bytes(restored)
    if sha256_hex(result) != manifest.sha256_before:
        raise BinpatchError(
            "restored data hash does not match manifest sha256_before; refusing to write"
        )
    return result
