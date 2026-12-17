"""Command-line interface for binpatch."""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .core import (
    BinpatchError,
    Edit,
    Manifest,
    PatchReport,
    apply_edit,
    atomic_write,
    build_edit,
    load_manifest,
    make_manifest,
    manifest_text,
    parse_hex_bytes,
    read_binary,
    sha256_hex,
    undo_edits,
    validate_edit_layout,
)

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _offset_arg(value: str) -> int:
    try:
        parsed = int(value, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not an integer: {value!r}") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("offset must not be negative")
    return parsed


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="binpatch",
        description="Apply reversible binary patches and verify SHA-256 hashes.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    apply_cmd = subparsers.add_parser(
        "apply",
        help="patch a file by offset or by a unique byte pattern",
    )
    apply_cmd.add_argument("file", help="binary file to patch")
    apply_cmd.add_argument("--offset", type=_offset_arg, help="absolute byte offset")
    apply_cmd.add_argument(
        "--bytes",
        dest="new_bytes",
        help="replacement bytes in hex, e.g. '90 90' or '0x90,0x90'",
    )
    apply_cmd.add_argument(
        "--pattern",
        action="append",
        help="bytes to find in hex; repeat with --replace to apply several edits",
    )
    apply_cmd.add_argument(
        "--replace",
        action="append",
        help="replacement bytes for the matching --pattern",
    )
    apply_cmd.add_argument(
        "--match-index",
        type=int,
        help="0-based occurrence to patch (only with a single --pattern)",
    )
    apply_cmd.add_argument(
        "--manifest",
        help="manifest path (default: <file>.binpatch.json)",
    )
    apply_cmd.add_argument(
        "--expect-sha256",
        help="refuse to patch unless the current file has this SHA-256",
    )
    apply_cmd.add_argument(
        "--dry-run",
        action="store_true",
        help="compute the patch and hashes without writing any file",
    )

    undo_cmd = subparsers.add_parser(
        "undo",
        help="verify the patched hash and restore the original bytes",
    )
    undo_cmd.add_argument("file", help="patched binary file")
    undo_cmd.add_argument(
        "--manifest",
        help="manifest path (default: <file>.binpatch.json)",
    )
    undo_cmd.add_argument(
        "--dry-run",
        action="store_true",
        help="verify the undo and hashes without writing any file",
    )
    return parser


def _default_manifest(file_path: Path) -> Path:
    return Path(str(file_path) + ".binpatch.json")


def _ensure_distinct(target: Path, manifest_path: Path) -> None:
    if target.resolve() == manifest_path.resolve():
        raise BinpatchError("manifest path must differ from the binary path")


def _expected_sha(value: str | None) -> str | None:
    if value is None:
        return None
    if not SHA256_RE.fullmatch(value):
        raise BinpatchError("--expect-sha256 must be a 64-character hex digest")
    return value.lower()


def _print_report(report: PatchReport) -> None:
    print(f"status: {report.status}")
    print(f"file: {report.file}")
    print(f"mode: {report.mode}")
    for edit in report.edits:
        print(f"offset: {edit.offset} (0x{edit.offset:x})")
        print(f"old: {edit.old.hex()}")
        print(f"new: {edit.new.hex()}")
    print(f"size_before: {report.size_before}")
    print(f"size_after: {report.size_after}")
    print(f"sha256_before: {report.sha256_before}")
    print(f"sha256_after: {report.sha256_after}")
    print(f"manifest: {report.manifest_path}")


def _run_apply(args: argparse.Namespace) -> int:
    file_path = Path(args.file)
    manifest_path = Path(args.manifest) if args.manifest else _default_manifest(file_path)
    _ensure_distinct(file_path, manifest_path)
    expected = _expected_sha(args.expect_sha256)
    data = read_binary(file_path)
    before_sha = sha256_hex(data)
    if expected is not None and expected != before_sha:
        raise BinpatchError(f"sha256 mismatch: expected {expected}, got {before_sha}")

    new_bytes = parse_hex_bytes(args.new_bytes) if args.new_bytes is not None else None
    pattern_texts: list[str] = args.pattern or []
    replace_texts: list[str] = args.replace or []
    offset_mode = args.offset is not None or new_bytes is not None
    pattern_mode = bool(pattern_texts or replace_texts)
    edits = []
    if offset_mode and pattern_mode:
        raise BinpatchError("use either --offset/--bytes or --pattern/--replace, not both")
    if not offset_mode and not pattern_mode:
        raise BinpatchError("specify --offset with --bytes, or --pattern with --replace")
    if pattern_mode:
        if len(pattern_texts) != len(replace_texts):
            raise BinpatchError("--pattern and --replace must be used together")
        if args.match_index is not None and len(pattern_texts) != 1:
            raise BinpatchError("--match-index requires exactly one --pattern")
        for pattern_text, replace_text in zip(pattern_texts, replace_texts, strict=True):
            edits.append(
                build_edit(
                    data,
                    pattern=parse_hex_bytes(pattern_text),
                    replacement=parse_hex_bytes(replace_text),
                    match_index=args.match_index,
                )
            )
    else:
        edits.append(
            build_edit(
                data,
                offset=args.offset,
                new_bytes=new_bytes,
                match_index=args.match_index,
            )
        )
    validate_edit_layout(edits, len(data))
    patched = data
    for edit in edits:
        patched = apply_edit(patched, edit)
    after_sha = sha256_hex(patched)
    mode = "pattern" if pattern_mode else "offset"
    manifest = make_manifest(str(file_path), mode, data, patched, edits)

    if args.dry_run:
        status = "dry-run"
        manifest_label = "(not written)"
    else:
        atomic_write(file_path, patched, mode_from=file_path)
        atomic_write(manifest_path, manifest_text(manifest).encode("utf-8"))
        status = "patched"
        manifest_label = str(manifest_path)

    _print_report(
        PatchReport(
            status=status,
            file=str(file_path),
            mode=mode,
            size_before=len(data),
            size_after=len(patched),
            sha256_before=before_sha,
            sha256_after=after_sha,
            edits=tuple(edits),
            manifest_path=manifest_label,
        )
    )
    return 0


def _run_undo(args: argparse.Namespace) -> int:
    file_path = Path(args.file)
    manifest_path = Path(args.manifest) if args.manifest else _default_manifest(file_path)
    _ensure_distinct(file_path, manifest_path)
    manifest: Manifest = load_manifest(manifest_path)
    current = read_binary(file_path)
    current_sha = sha256_hex(current)
    restored = undo_edits(current, manifest)
    restored_sha = sha256_hex(restored)
    if args.dry_run:
        status = "dry-run"
    else:
        atomic_write(file_path, restored, mode_from=file_path)
        status = "undone"
    _print_report(
        PatchReport(
            status=status,
            file=str(file_path),
            mode=manifest.mode,
            size_before=len(current),
            size_after=len(restored),
            sha256_before=current_sha,
            sha256_after=restored_sha,
            edits=tuple(
                Edit(offset=edit.offset, old=edit.new, new=edit.old)
                for edit in reversed(manifest.edits)
            ),
            manifest_path=str(manifest_path),
        )
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "apply":
            return _run_apply(args)
        if args.command == "undo":
            return _run_undo(args)
    except BinpatchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    parser.error("unknown command")  # pragma: no cover - argparse enforces choices
    return 2
