from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from binpatch.cli import main
from binpatch.core import sha256_hex


def _sample(path: Path) -> bytes:
    data = bytes.fromhex("00112233445566778899aabbccddeeff")
    path.write_bytes(data)
    return data


def test_apply_offset_and_undo_round_trip(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "sample.bin"
    original = _sample(target)
    os.chmod(target, 0o751)
    manifest_path = tmp_path / "sample.bin.binpatch.json"

    code = main(["apply", str(target), "--offset", "4", "--bytes", "90 90"])
    assert code == 0
    out = capsys.readouterr().out
    patched = original[:4] + b"\x90\x90" + original[6:]
    assert target.read_bytes() == patched
    assert f"sha256_before: {sha256_hex(original)}" in out
    assert f"sha256_after: {sha256_hex(patched)}" in out
    assert "status: patched" in out
    assert "mode: offset" in out
    assert "offset: 4 (0x4)" in out
    assert "old: 4455" in out
    assert "new: 9090" in out
    assert f"manifest: {manifest_path}" in out
    assert stat.S_IMODE(target.stat().st_mode) == 0o751
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["schema_version"] == 1
    assert manifest["sha256_before"] == sha256_hex(original)
    assert manifest["sha256_after"] == sha256_hex(patched)
    assert manifest["edits"] == [{"offset": 4, "old_hex": "4455", "new_hex": "9090"}]

    code = main(["undo", str(target)])
    assert code == 0
    out = capsys.readouterr().out
    assert target.read_bytes() == original
    assert "status: undone" in out
    assert f"sha256_before: {sha256_hex(patched)}" in out
    assert f"sha256_after: {sha256_hex(original)}" in out
    assert stat.S_IMODE(target.stat().st_mode) == 0o751


def test_apply_pattern_with_custom_manifest(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "sample.bin"
    original = _sample(target)
    manifest = tmp_path / "custom.json"
    code = main(
        [
            "apply",
            str(target),
            "--pattern",
            "aabbcc",
            "--replace",
            "010203",
            "--manifest",
            str(manifest),
        ]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "mode: pattern" in out
    assert "offset: 10 (0xa)" in out
    assert target.read_bytes()[10:13] == b"\x01\x02\x03"
    assert manifest.exists()

    code = main(["undo", str(target), "--manifest", str(manifest)])
    assert code == 0
    assert target.read_bytes() == original


def test_apply_pattern_multiple_and_match_index(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "multi.bin"
    target.write_bytes(b"xxABxxABxx")
    code = main(["apply", str(target), "--pattern", "4142", "--replace", "4344"])
    assert code == 1
    assert "matched 2 times" in capsys.readouterr().err
    assert target.read_bytes() == b"xxABxxABxx"

    code = main(
        [
            "apply",
            str(target),
            "--pattern",
            "4142",
            "--replace",
            "4344",
            "--match-index",
            "1",
        ]
    )
    assert code == 0
    assert target.read_bytes() == b"xxABxxCDxx"
    assert main(["undo", str(target)]) == 0
    assert target.read_bytes() == b"xxABxxABxx"


def test_dry_run_writes_nothing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "sample.bin"
    original = _sample(target)
    manifest = tmp_path / "sample.bin.binpatch.json"
    assert main(["apply", str(target), "--offset", "0", "--bytes", "ff", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "status: dry-run" in out
    assert "manifest: (not written)" in out
    assert target.read_bytes() == original
    assert not manifest.exists()

    assert main(["apply", str(target), "--offset", "0", "--bytes", "ff"]) == 0
    capsys.readouterr()
    patched = target.read_bytes()
    assert main(["undo", str(target), "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "status: dry-run" in out
    assert target.read_bytes() == patched


def test_expect_sha256(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "sample.bin"
    original = _sample(target)
    code = main(
        [
            "apply",
            str(target),
            "--offset",
            "0",
            "--bytes",
            "ff",
            "--expect-sha256",
            "0" * 64,
        ]
    )
    assert code == 1
    assert "sha256 mismatch" in capsys.readouterr().err
    assert target.read_bytes() == original
    assert not (tmp_path / "sample.bin.binpatch.json").exists()

    code = main(
        [
            "apply",
            str(target),
            "--offset",
            "0",
            "--bytes",
            "ff",
            "--expect-sha256",
            sha256_hex(original),
        ]
    )
    assert code == 0
    assert target.read_bytes()[0] == 0xFF
    capsys.readouterr()
    assert (
        main(["apply", str(target), "--offset", "1", "--bytes", "aa", "--expect-sha256", "xyz"])
        == 1
    )
    assert "64-character" in capsys.readouterr().err


def test_cli_validation_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "sample.bin"
    _sample(target)
    assert main(["apply", str(target)]) == 1
    assert "specify --offset" in capsys.readouterr().err
    assert main(["apply", str(target), "--offset", "100", "--bytes", "00"]) == 1
    assert "exceeds file size" in capsys.readouterr().err
    assert main(["apply", str(target), "--offset", "0", "--bytes", "00"]) == 1
    assert "would not change" in capsys.readouterr().err
    assert main(["apply", str(target), "--pattern", "aabb", "--replace", "aa"]) == 1
    assert "same length" in capsys.readouterr().err
    assert (
        main(
            [
                "apply",
                str(target),
                "--offset",
                "0",
                "--bytes",
                "ff",
                "--manifest",
                str(target),
            ]
        )
        == 1
    )
    assert "must differ" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        main(["apply", str(target), "--offset", "-1", "--bytes", "ff"])
    assert exc.value.code == 2


def test_undo_errors_do_not_modify_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "sample.bin"
    _sample(target)
    manifest = tmp_path / "sample.bin.binpatch.json"
    assert main(["apply", str(target), "--offset", "2", "--bytes", "ffff"]) == 0
    capsys.readouterr()
    patched = target.read_bytes()

    target.write_bytes(patched[:-1] + b"\x00")
    tampered = target.read_bytes()
    assert main(["undo", str(target)]) == 1
    assert "sha256_after" in capsys.readouterr().err
    assert target.read_bytes() == tampered

    target.write_bytes(patched)
    manifest.write_text("{bad", encoding="utf-8")
    assert main(["undo", str(target)]) == 1
    assert "not valid JSON" in capsys.readouterr().err
    assert target.read_bytes() == patched

    manifest.unlink()
    assert main(["undo", str(target)]) == 1
    assert "cannot read manifest" in capsys.readouterr().err
    assert target.read_bytes() == patched


def test_undo_with_wrong_manifest_bytes_refuses(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "sample.bin"
    original = _sample(target)
    manifest_path = tmp_path / "sample.bin.binpatch.json"
    assert main(["apply", str(target), "--offset", "0", "--bytes", "ff"]) == 0
    capsys.readouterr()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["edits"][0]["old_hex"] = "00"
    manifest["edits"][0]["new_hex"] = "dd"
    manifest["sha256_after"] = sha256_hex(bytes([0xEE]) + original[1:])
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    patched = target.read_bytes()
    target.write_bytes(bytes([0xEE]) + original[1:])
    code = main(["undo", str(target)])
    assert code == 1
    assert "new bytes" in capsys.readouterr().err
    assert target.read_bytes() == bytes([0xEE]) + original[1:]
    assert patched[0] == 0xFF


def test_cli_missing_file_and_version(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["apply", str(tmp_path / "missing.bin"), "--offset", "0", "--bytes", "ff"]) == 1
    assert "cannot read" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == "binpatch 0.3.0"
    with pytest.raises(SystemExit) as exc:
        main(["undo"])
    assert exc.value.code == 2


def test_apply_multiple_patterns_and_undo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "multi.bin"
    target.write_bytes(b"xxABxxAByyCDyy")
    manifest_path = tmp_path / "multi.bin.binpatch.json"
    code = main(
        [
            "apply",
            str(target),
            "--pattern",
            "4142",
            "--replace",
            "4344",
            "--pattern",
            "4344",
            "--replace",
            "4546",
            "--pattern",
            "4344",
            "--replace",
            "4748",
            "--match-index",
            "0",
        ]
    )  # --match-index with several patterns is rejected
    assert code == 1
    assert "exactly one --pattern" in capsys.readouterr().err

    code = main(
        [
            "apply",
            str(target),
            "--pattern",
            "4142",
            "--replace",
            "5152",
            "--pattern",
            "4344",
            "--replace",
            "5354",
            "--match-index",
            "1",
        ]
    )  # ambiguous second pattern is rejected too
    assert code == 1
    assert "exactly one --pattern" in capsys.readouterr().err
    assert target.read_bytes() == b"xxABxxAByyCDyy"

    code = main(
        [
            "apply",
            str(target),
            "--pattern",
            "4142",
            "--replace",
            "5152",
            "--pattern",
            "4344",
            "--replace",
            "5354",
        ]
    )
    assert code == 1
    assert "matched 2 times" in capsys.readouterr().err
    assert target.read_bytes() == b"xxABxxAByyCDyy"

    target.write_bytes(b"xxAByyCDyy")
    code = main(
        [
            "apply",
            str(target),
            "--pattern",
            "4142",
            "--replace",
            "5152",
            "--pattern",
            "4344",
            "--replace",
            "5354",
        ]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert target.read_bytes() == b"xxQRyySTyy"
    assert out.count("old: ") == 2
    assert "new: 5152" in out and "new: 5354" in out
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert len(manifest["edits"]) == 2
    assert manifest["mode"] == "pattern"

    assert main(["undo", str(target)]) == 0
    out = capsys.readouterr().out
    assert target.read_bytes() == b"xxAByyCDyy"
    assert out.count("offset: ") == 2
    assert "new: 4142" in out and "new: 4344" in out


def test_apply_multiple_edits_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "multi.bin"
    target.write_bytes(b"xxABAByy")
    assert main(["apply", str(target), "--pattern", "4142"]) == 1
    assert "--pattern and --replace must be used together" in capsys.readouterr().err
    assert (
        main(
            [
                "apply",
                str(target),
                "--pattern",
                "4142",
                "--replace",
                "5152",
                "--pattern",
                "4241",
            ]
        )
        == 1
    )
    assert "--pattern and --replace must be used together" in capsys.readouterr().err
    assert (
        main(
            [
                "apply",
                str(target),
                "--pattern",
                "4142",
                "--replace",
                "5152",
                "--offset",
                "0",
                "--bytes",
                "ff",
            ]
        )
        == 1
    )
    assert "either --offset/--bytes or --pattern/--replace" in capsys.readouterr().err
    overlapping = tmp_path / "overlap.bin"
    overlapping.write_bytes(b"ABCABC")
    # Two distinct single-match patterns whose occurrences overlap each other.
    assert (
        main(
            [
                "apply",
                str(overlapping),
                "--pattern",
                "414243",
                "--replace",
                "515253",
                "--pattern",
                "4243",
                "--replace",
                "6263",
                "--match-index",
                "0",
            ]
        )
        == 1
    )
    assert "exactly one --pattern" in capsys.readouterr().err
    assert overlapping.read_bytes() == b"ABCABC"


def test_apply_dry_run_manifest_duplicate_key_and_bom(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "sample.bin"
    _sample(target)
    assert main(["apply", str(target), "--offset", "0", "--bytes", "ff"]) == 0
    capsys.readouterr()
    manifest = tmp_path / "sample.bin.binpatch.json"
    text = manifest.read_text(encoding="utf-8")
    manifest.write_text(text.replace('"file":', '"file": "dup", "file":', 1), encoding="utf-8")
    patched = target.read_bytes()
    assert main(["undo", str(target)]) == 1
    assert "duplicate JSON key" in capsys.readouterr().err
    assert target.read_bytes() == patched
    manifest.write_bytes(b"\xef\xbb\xbf" + text.encode("utf-8"))
    assert main(["undo", str(target)]) == 0
    assert target.read_bytes()[0] == 0x00
