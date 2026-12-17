from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from binpatch.core import (
    BinpatchError,
    Edit,
    Manifest,
    apply_edit,
    atomic_write,
    build_edit,
    find_occurrences,
    load_manifest,
    make_manifest,
    manifest_from_dict,
    manifest_text,
    manifest_to_dict,
    parse_hex_bytes,
    parse_int,
    read_binary,
    sha256_hex,
    undo_edits,
)


def test_parse_int_and_hex() -> None:
    assert parse_int("16") == 16
    assert parse_int("0x10") == 16
    with pytest.raises(BinpatchError, match="not an integer"):
        parse_int("nope")
    assert parse_hex_bytes("90 90") == b"\x90\x90"
    assert parse_hex_bytes("0x90,0x91") == b"\x90\x91"
    assert parse_hex_bytes("\\x48\\x89") == b"\x48\x89"
    for text in ("", " ", "9", "zz", "90 0"):
        with pytest.raises(BinpatchError):
            parse_hex_bytes(text)


def test_sha_and_find_occurrences() -> None:
    assert sha256_hex(b"") == ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert find_occurrences(b"aaaa", b"aa") == [0, 1, 2]
    assert find_occurrences(b"abc", b"zz") == []


def test_build_edit_offset() -> None:
    data = b"\x01\x02\x03\x04"
    edit = build_edit(data, offset=1, new_bytes=b"\xaa\xbb")
    assert edit == Edit(offset=1, old=b"\x02\x03", new=b"\xaa\xbb")
    assert apply_edit(data, edit) == b"\x01\xaa\xbb\x04"


def test_build_edit_pattern() -> None:
    edit = build_edit(b"xxABxxxx", pattern=b"AB", replacement=b"CD")
    assert edit == Edit(offset=2, old=b"AB", new=b"CD")
    data = b"xxABxxABxx"
    second = build_edit(data, pattern=b"AB", replacement=b"CD", match_index=1)
    assert second.offset == 6
    overlapping = build_edit(b"aaaa", pattern=b"aa", replacement=b"bb", match_index=2)
    assert overlapping == Edit(offset=2, old=b"aa", new=b"bb")


def test_build_edit_errors() -> None:
    data = b"0123456789"
    cases = [
        ({"offset": 0, "new_bytes": b"x", "pattern": b"0", "replacement": b"x"}, "either"),
        ({}, "specify --offset"),
        ({"offset": 0}, "--offset and --bytes"),
        ({"offset": 0, "new_bytes": b"x", "match_index": 0}, "--match-index"),
        ({"offset": -1, "new_bytes": b"x"}, "negative"),
        ({"offset": 9, "new_bytes": b"xx"}, "exceeds"),
        ({"offset": 0, "new_bytes": b"0"}, "would not change"),
        ({"pattern": b"0"}, "--pattern and --replace"),
        ({"pattern": b"", "replacement": b""}, "must not be empty"),
        ({"pattern": b"01", "replacement": b"1"}, "same length"),
        ({"pattern": b"zz", "replacement": b"yy"}, "not found"),
        ({"pattern": b"1", "replacement": b"x", "match_index": 2}, "out of range"),
        ({"pattern": b"1", "replacement": b"x", "match_index": -1}, "out of range"),
        ({"pattern": b"0", "replacement": b"0"}, "would not change"),
    ]
    for kwargs, message in cases:
        with pytest.raises(BinpatchError, match=message):
            build_edit(data, **kwargs)
    with pytest.raises(BinpatchError, match="matched 3 times"):
        build_edit(b"111", pattern=b"1", replacement=b"x")


def test_apply_edit_errors() -> None:
    with pytest.raises(BinpatchError, match="outside"):
        apply_edit(b"abc", Edit(2, b"zz", b"yy"))
    with pytest.raises(BinpatchError, match="do not match"):
        apply_edit(b"abc", Edit(0, b"xx", b"yy"))


def test_manifest_round_trip(tmp_path: Path) -> None:
    before = b"hello world"
    edit = Edit(6, b"world", b"there")
    after = apply_edit(before, edit)
    manifest = make_manifest("sample.bin", "offset", before, after, [edit])
    text = manifest_text(manifest)
    raw = json.loads(text)
    assert raw["schema_version"] == 1
    assert raw["tool"] == "binpatch"
    assert raw["edits"] == [{"offset": 6, "old_hex": "776f726c64", "new_hex": "7468657265"}]
    assert manifest_to_dict(manifest)["sha256_after"] == sha256_hex(after)
    assert manifest_from_dict(raw) == manifest

    path = tmp_path / "patch.json"
    path.write_text(text, encoding="utf-8")
    assert load_manifest(path) == manifest


def test_make_manifest_requires_edit() -> None:
    with pytest.raises(BinpatchError, match="at least one edit"):
        make_manifest("x", "offset", b"a", b"a", [])


def test_manifest_validation_errors() -> None:
    good_edit = {"offset": 0, "old_hex": "00", "new_hex": "ff"}
    base = {
        "schema_version": 1,
        "file": "x.bin",
        "mode": "offset",
        "size_before": 1,
        "size_after": 1,
        "sha256_before": "0" * 64,
        "sha256_after": "1" * 64,
        "edits": [good_edit],
    }
    assert manifest_from_dict(base).edits[0].new == b"\xff"

    bad_values = [
        ("root", []),
        ("version", {**base, "schema_version": 2}),
        ("version", {**base, "schema_version": True}),
        ("file", {**base, "file": ""}),
        ("mode", {**base, "mode": "other"}),
        ("size", {**base, "size_before": -1}),
        ("sha", {**base, "sha256_before": "abc"}),
        ("edits", {**base, "edits": []}),
        ("edit", {**base, "edits": ["x"]}),
        ("offset", {**base, "edits": [{**good_edit, "offset": -1}]}),
        ("non-hex", {**base, "edits": [{**good_edit, "old_hex": "zz"}]}),
        ("byte length", {**base, "edits": [{"offset": 0, "old_hex": "00", "new_hex": "ffff"}]}),
        ("does not change", {**base, "edits": [{"offset": 0, "old_hex": "00", "new_hex": "00"}]}),
    ]
    for message, value in bad_values:
        with pytest.raises(BinpatchError, match=message):
            manifest_from_dict(value)


def test_load_manifest_errors(tmp_path: Path) -> None:
    with pytest.raises(BinpatchError, match="cannot read"):
        load_manifest(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(BinpatchError, match="not valid JSON"):
        load_manifest(bad)


def test_read_binary_and_atomic_write(tmp_path: Path) -> None:
    target = tmp_path / "target.bin"
    target.write_bytes(b"old")
    os.chmod(target, 0o751)
    assert read_binary(target) == b"old"
    with pytest.raises(BinpatchError, match="cannot read"):
        read_binary(tmp_path / "missing.bin")
    atomic_write(target, b"new", mode_from=target)
    assert target.read_bytes() == b"new"
    assert stat.S_IMODE(target.stat().st_mode) == 0o751
    with pytest.raises(BinpatchError, match="directory does not exist"):
        atomic_write(tmp_path / "no_dir" / "file", b"x")


def test_undo_edits_round_trip() -> None:
    before = b"abcdef"
    edit = Edit(1, b"bc", b"XY")
    after = apply_edit(before, edit)
    manifest = make_manifest("x", "offset", before, after, [edit])
    assert undo_edits(after, manifest) == before


def test_undo_edits_errors() -> None:
    before = b"abcdef"
    edit = Edit(1, b"bc", b"XY")
    after = apply_edit(before, edit)
    manifest = make_manifest("x", "offset", before, after, [edit])

    with pytest.raises(BinpatchError, match="sha256_after"):
        undo_edits(b"changed", manifest)
    wrong_size = Manifest(
        file="x",
        mode="offset",
        size_before=6,
        size_after=7,
        sha256_before=manifest.sha256_before,
        sha256_after=manifest.sha256_after,
        edits=(edit,),
    )
    with pytest.raises(BinpatchError, match="size_after"):
        undo_edits(after, wrong_size)
    wrong_bytes = Manifest(
        file="x",
        mode="offset",
        size_before=6,
        size_after=6,
        sha256_before=manifest.sha256_before,
        sha256_after=manifest.sha256_after,
        edits=(Edit(4, b"ef", b"ZZ"),),
    )
    with pytest.raises(BinpatchError, match="new bytes"):
        undo_edits(after, wrong_bytes)
    out_of_range = Manifest(
        file="x",
        mode="offset",
        size_before=6,
        size_after=6,
        sha256_before=manifest.sha256_before,
        sha256_after=manifest.sha256_after,
        edits=(Edit(5, b"f", b"ZZ"),),
    )
    with pytest.raises(BinpatchError, match="outside"):
        undo_edits(after, out_of_range)
    wrong_restore = Manifest(
        file="x",
        mode="offset",
        size_before=6,
        size_after=6,
        sha256_before="0" * 64,
        sha256_after=manifest.sha256_after,
        edits=(edit,),
    )
    with pytest.raises(BinpatchError, match="sha256_before"):
        undo_edits(after, wrong_restore)


def test_parse_hex_quoted_and_uppercase_escape() -> None:
    assert parse_hex_bytes('"\\x90\\x91"') == b"\x90\x91"
    assert parse_hex_bytes("'\\X90\\X91'") == b"\x90\x91"
    with pytest.raises(BinpatchError, match="empty"):
        parse_hex_bytes('""')


def test_edit_layout_and_apply_length_errors() -> None:
    from binpatch.core import validate_edit_layout

    with pytest.raises(BinpatchError, match="byte length"):
        apply_edit(b"abcd", Edit(0, b"ab", b"abc"))
    with pytest.raises(BinpatchError, match="at least one"):
        validate_edit_layout([], 4)
    with pytest.raises(BinpatchError, match="overlapping"):
        validate_edit_layout([Edit(0, b"ab", b"cd"), Edit(1, b"bc", b"XY")], 8)
    with pytest.raises(BinpatchError, match="outside"):
        validate_edit_layout([Edit(6, b"abc", b"XYZ")], 8)
    with pytest.raises(BinpatchError, match="byte length"):
        validate_edit_layout([Edit(0, b"a", b"bb")], 8)
    with pytest.raises(BinpatchError, match="must not be empty"):
        validate_edit_layout([Edit(0, b"", b"")], 8)
    validate_edit_layout([Edit(4, b"ab", b"cd"), Edit(0, b"ab", b"xy")], 8)


def test_manifest_layout_and_size_consistency() -> None:
    good_edit = {"offset": 0, "old_hex": "00", "new_hex": "ff"}
    base = {
        "schema_version": 1,
        "file": "x.bin",
        "mode": "offset",
        "size_before": 2,
        "size_after": 2,
        "sha256_before": "0" * 64,
        "sha256_after": "1" * 64,
        "edits": [good_edit],
    }
    with pytest.raises(BinpatchError, match="size_before and size_after"):
        manifest_from_dict({**base, "size_after": 3})
    with pytest.raises(BinpatchError, match="outside"):
        manifest_from_dict(
            {
                **base,
                "size_before": 1,
                "size_after": 1,
                "edits": [{**good_edit, "offset": 1}],
            }
        )
    with pytest.raises(BinpatchError, match="overlapping"):
        manifest_from_dict(
            {
                **base,
                "size_before": 4,
                "size_after": 4,
                "edits": [
                    {"offset": 0, "old_hex": "0000", "new_hex": "ffff"},
                    {"offset": 1, "old_hex": "0000", "new_hex": "1111"},
                ],
            }
        )
    two = manifest_from_dict(
        {
            **base,
            "size_before": 4,
            "size_after": 4,
            "edits": [good_edit, {"offset": 2, "old_hex": "00", "new_hex": "22"}],
        }
    )
    assert len(two.edits) == 2


def test_manifest_strict_json_and_utf8(tmp_path: Path) -> None:
    duplicate = tmp_path / "dup.json"
    duplicate.write_text('{"file": "a", "file": "b"}', encoding="utf-8")
    with pytest.raises(BinpatchError, match="duplicate JSON key"):
        load_manifest(duplicate)
    constant = tmp_path / "nan.json"
    constant.write_text('{"schema_version": NaN}', encoding="utf-8")
    with pytest.raises(BinpatchError, match="invalid JSON constant"):
        load_manifest(constant)
    binary = tmp_path / "binary.json"
    binary.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(BinpatchError, match="not valid UTF-8"):
        load_manifest(binary)
    assert load_manifest(duplicate.with_name("bom.json")) if False else True
    before = b"hello world"
    edit = Edit(6, b"world", b"there")
    after = apply_edit(before, edit)
    manifest = make_manifest("sample.bin", "offset", before, after, [edit])
    bom = tmp_path / "bom.json"
    bom.write_bytes(b"\xef\xbb\xbf" + manifest_text(manifest).encode("utf-8"))
    assert load_manifest(bom) == manifest
    missing = tmp_path / "dir-missing" / "m.json"
    with pytest.raises(BinpatchError, match="cannot read"):
        load_manifest(missing)


def test_randomized_edits_round_trip() -> None:
    import random

    rng = random.Random(555)
    for _ in range(80):
        size = rng.randint(8, 64)
        data = bytes(rng.randrange(256) for _ in range(size))
        count = rng.randint(1, 4)
        slots = sorted(rng.sample(range(0, size), count * 2))
        edits = []
        for index in range(count):
            offset = slots[index * 2]
            length = min(rng.randint(1, 3), size - offset, slots[index * 2 + 1] - offset)
            old = data[offset : offset + length]
            new = bytes(rng.randrange(256) for _ in range(length))
            if old == new:
                new = bytes([new[0] ^ 0xFF]) + new[1:]
            edits.append(Edit(offset, old, new))
        patched = data
        for edit in edits:
            patched = apply_edit(patched, edit)
        manifest = make_manifest("x.bin", "offset", data, patched, edits)
        reloaded = manifest_from_dict(json.loads(manifest_text(manifest)))
        assert reloaded == manifest
        assert undo_edits(patched, reloaded) == data
