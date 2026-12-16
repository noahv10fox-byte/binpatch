# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-16

### Added

- `apply` command for same-length patches by absolute offset or byte pattern.
- Ambiguous pattern protection with `--match-index`, plus equal-length checks
  and no-op rejection.
- SHA-256 verification before patching (optional `--expect-sha256`) and after
  patching.
- JSON manifest with schema version, sizes, hashes and old/new bytes.
- `undo` command that checks the patched hash and original hash before
  restoring the file.
- `--dry-run` for apply and undo, atomic file writes and permission
  preservation.
- Tests, CI, tag-driven release workflow and MIT license.
