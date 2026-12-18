"""Tests for 0.3.0 features."""

from __future__ import annotations

import json
from pathlib import Path

from binpatch.cli import main


def test_v030_match_all_backup_and_verify(tmp_path: Path, capsys) -> None:
    target = tmp_path / "sample.bin"
    target.write_bytes(b"AAAA-tail-AAAA")
    backup = tmp_path / "sample.bak"
    assert (
        main(
            [
                "apply",
                str(target),
                "--pattern",
                "4141",
                "--replace",
                "4242",
                "--match-all",
                "--backup",
                str(backup),
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "backup:" in out
    assert target.read_bytes() == b"BBBB-tail-BBBB"
    assert backup.read_bytes() == b"AAAA-tail-AAAA"
    assert main(["verify", str(target), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["state"] == "patched" and report["ok"] is True
    assert main(["undo", str(target)]) == 0
    capsys.readouterr()
    assert main(["verify", str(target)]) == 0
    assert "state: original" in capsys.readouterr().out
    target.write_bytes(b"tampered-bytes")
    assert main(["verify", str(target)]) == 1
    assert "state: modified" in capsys.readouterr().out


def test_v030_match_all_validation_and_backup_errors(tmp_path: Path, capsys) -> None:
    target = tmp_path / "sample.bin"
    target.write_bytes(b"AAAA")
    assert (
        main(
            [
                "apply",
                str(target),
                "--pattern",
                "4141",
                "--replace",
                "4242",
                "--match-all",
                "--match-index",
                "0",
            ]
        )
        == 1
    )
    capsys.readouterr()
    assert (
        main(
            [
                "apply",
                str(target),
                "--pattern",
                "4141",
                "--replace",
                "4242",
                "--match-all",
                "--backup",
                str(target),
            ]
        )
        == 1
    )
    capsys.readouterr()
    assert (
        main(["apply", str(target), "--pattern", "9999", "--replace", "4242", "--match-all"]) == 1
    )
    capsys.readouterr()
    assert (
        main(["apply", str(target), "--pattern", "4141", "--replace", "4242", "--match-all"]) == 0
    )
    capsys.readouterr()
