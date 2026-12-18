# binpatch

[![CI](https://github.com/noahv10fox-byte/binpatch/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/binpatch/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.3.0_

`binpatch` applies small byte patches to binary files by absolute offset or by
byte pattern. It records the old and new bytes and the SHA-256 hash before and
after the patch in a JSON manifest, and uses that manifest to verify and undo
the change later. It is an offline utility for analysis, firmware/artifact
experiments and authorized testing.

## Installation

```sh
python -m pip install -e .
binpatch --version
```

Development dependencies:

```sh
python -m pip install -e ".[dev]"
```

## Example

Create a 16-byte sample binary, patch two bytes at offset 4 and undo it:

```sh
printf '\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff' > sample.bin
binpatch apply sample.bin --offset 4 --bytes '90 90'
```

```text
status: patched
file: sample.bin
mode: offset
offset: 4 (0x4)
old: 4455
new: 9090
size_before: 16
size_after: 16
sha256_before: a8faed6abbf35c12a4b26e40f6feb19d736d90045c83b9f9a31f638d323e6811
sha256_after: 1e668df8529a2aea59ee8f9a4f18f3c8975220e1702efe3d25bf3c9f3b3a8b15
manifest: sample.bin.binpatch.json
```

```sh
binpatch undo sample.bin
```

```text
status: undone
file: sample.bin
mode: offset
offset: 4 (0x4)
old: 9090
new: 4455
size_before: 16
size_after: 16
sha256_before: 1e668df8529a2aea59ee8f9a4f18f3c8975220e1702efe3d25bf3c9f3b3a8b15
sha256_after: a8faed6abbf35c12a4b26e40f6feb19d736d90045c83b9f9a31f638d323e6811
manifest: sample.bin.binpatch.json
```

Patch by pattern instead:

```sh
binpatch apply sample.bin --pattern 'aabbcc' --replace '010203'
```

If the pattern appears more than once, the command fails unless you select an
occurrence with `--match-index 0` (zero-based). Overlapping pattern matches are
counted separately.

Several pattern edits can be applied in one run: repeat `--pattern` and
`--replace` as pairs. `--match-index` is only accepted when exactly one
`--pattern` is given. Edits must not overlap; they are applied in order and
undone in reverse order.

```console
$ printf 'xxAByyCDyy' > multi.bin
$ binpatch apply multi.bin --pattern 4142 --replace 5152 --pattern 4344 --replace 5354
status: patched
file: multi.bin
mode: pattern
offset: 2 (0x2)
old: 4142
new: 5152
offset: 6 (0x6)
old: 4344
new: 5354
size_before: 10
size_after: 10
sha256_before: 548021c2c9c020ce9890d5a2cb1fb05add6d5c75c0bf765cdccebd5f977a9d7f
sha256_after: e9324fd67153975b866800ddfe6d87d961ccdd3f63e974ed5b243b737ab250a7
manifest: multi.bin.binpatch.json
$ binpatch undo multi.bin
status: undone
file: multi.bin
mode: pattern
offset: 6 (0x6)
old: 5354
new: 4344
offset: 2 (0x2)
old: 5152
new: 4142
...
```

## Commands

### `binpatch apply FILE ...`

Choose one mode:

- `--offset N --bytes HEX`: replace bytes starting at absolute offset `N`.
  The replacement must fit inside the file.
- `--pattern HEX --replace HEX [--match-index N]`: find a same-length byte
  pattern and replace the chosen occurrence. The replacement must have the same
  length as the pattern. `--pattern` and `--replace` are repeatable in pairs
  (one pair per edit); edits that overlap each other are rejected.
- Byte strings accept `90 90`, `0x90,0x91`, `\\x90\\x91` and quoted forms such
  as `"\\x90\\x91"`.

Options:

- `--manifest PATH`: manifest path (default `<file>.binpatch.json`).
- `--expect-sha256 HEX`: refuse to patch unless the current file hash matches.
- `--dry-run`: compute and print the plan without writing the file or manifest.

### `binpatch undo FILE [--manifest PATH] [--dry-run]`

The undo checks that the current file has the `sha256_after` hash stored in the
manifest, verifies that the patched bytes are still present, restores the old
bytes, and checks that the restored file hash equals `sha256_before` before
writing. Any mismatch aborts without modifying the file. The manifest is kept
after undo as an audit record.

## Manifest

The manifest is JSON with `schema_version` set to `1`. It stores the file name,
mode, sizes, both SHA-256 hashes, and an `edits` list with `offset`, `old_hex`
and `new_hex`. Loading a manifest is strict: duplicate JSON keys, `NaN`/
`Infinity` constants, non-UTF-8 input and invalid UTF-8 are rejected, a UTF-8
BOM is accepted, `size_before` and `size_after` must match, and edits must be
same-length, non-empty, inside the file and non-overlapping.

## Verification and batch replace (0.3.0)

```sh
# Replace every non-overlapping occurrence of a pattern
binpatch apply demo.bin --pattern 4141 --replace 4242 --match-all --backup demo.bin.orig

# Check whether a file is in its patched, original or modified state
binpatch verify demo.bin
binpatch verify demo.bin --json
binpatch undo demo.bin
```

`--match-all` applies to each `--pattern` and cannot be combined with
`--match-index`. Matches that overlap an earlier match are skipped.
`--backup PATH` writes the original bytes before the patched file is replaced.
`verify` exits 0 for the original or patched state and 1 for modified bytes or
other errors.

## Limits

- Edits are same-length byte replacements. `binpatch` does not insert, delete
  or resize files, fix ELF/PE checksums or relocate code/data.
- Offset mode requires the absolute file offset; it does not compute virtual
  addresses.
- Pattern mode refuses ambiguous matches unless `--match-index` is supplied.
- The patch is not cryptographically signed. Anyone who can edit the manifest
  can change its recorded hashes. Keep the manifest with the patched file and
  protect it if you need trustworthy provenance.
- Undo depends on the manifest. Without it, `binpatch` cannot reconstruct the
  old bytes reliably.
- Writes use a temporary file, `fsync` the file, atomic rename in the same
  directory and a best-effort directory `fsync`. There is still no transaction
  across the binary and the manifest: if the process stops between the two
  writes, inspect the files before retrying. The manifest is not removed by
  `undo`.
- Use it only on files you own or are authorized to modify, and keep backups.

- - `--match-all` skips overlapping matches; `verify` compares whole-file SHA-256
  hashes, so any unrelated byte change reports `modified`.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
