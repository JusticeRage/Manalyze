from __future__ import annotations

import manalyze as m


def check_b64encode(input_str: str, expected: str) -> None:
    value = m.utils.b64encode(input_str.encode("utf-8"))
    assert value == expected


def test_b64encode() -> None:
    check_b64encode("", "")
    check_b64encode("f", "Zg==")
    check_b64encode("fo", "Zm8=")
    check_b64encode("foo", "Zm9v")
    check_b64encode("foob", "Zm9vYg==")
    check_b64encode("fooba", "Zm9vYmE=")
    check_b64encode("foobar", "Zm9vYmFy")
    check_b64encode(
        "The quick brown fox\njumps over the lazy dog",
        "VGhlIHF1aWNrIGJyb3duIGZveApqdW1wcyBvdmVyIHRoZSBsYXp5IGRvZw==",
    )


def test_strided_bytes() -> None:
    assert m.utils.b64encode(memoryview(b"f-o-o-")[::2]) == "Zm9v"
