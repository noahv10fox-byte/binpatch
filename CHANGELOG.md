# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-17

### Added

- Added `--match-all` to replace every non-overlapping occurrence of each
  `--pattern`, and `--backup PATH` to keep a copy of the original bytes.
- Added the `verify` subcommand (with `--json`) that reports `original`,
  `patched` or `modified` and exits 1 for modified files.
- New regression tests for match-all, backups, verify states and conflict
  errors.

## [0.2.0] - 2026-12-17

### Added

- Multiple pattern edits per `apply`: repeatable `--pattern`/`--replace` pairs
  in one manifest, applied in order and undone in reverse order; overlapping
  edits are rejected.
- Strict manifest loading: duplicate JSON keys, `NaN`/`Infinity` constants,
  invalid UTF-8 and inconsistent sizes or edit layout are rejected; a UTF-8
  BOM is accepted.
- Quoted byte strings (`"\\x90\\x91"`) and uppercase `\\X` escapes.
- `undo` reports the reverse edit direction (old = patched bytes, new =
  restored bytes).
- Durable writes: file `fsync` before rename and best-effort directory
  `fsync`.

### Tests

- Added tests for multi-edit apply/undo, manifest duplicate keys and BOM,
  invalid constants and encoding, layout validation, edit length checks and
  an 80-case randomized apply/manifest/undo round-trip loop.

## [0.1.0] - 2026-12-16

### Added

- Same-length binary patching by offset or unique pattern, SHA-256 manifests,
  verified undo, dry-run mode, atomic writes, tests, CI, release workflow and
  MIT license.
