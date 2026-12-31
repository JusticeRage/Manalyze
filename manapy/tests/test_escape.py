from __future__ import annotations

import manalyze as m


def check_string_escaping(input_str: str | bytes, expected: str) -> None:
    escaped = m.io.escape(input_str)
    assert escaped == expected


def check_string_escaping_json(input_str: str, expected: str) -> None:
    escaped = m.io.escape_json(input_str)
    assert escaped == expected


def test_string_escape() -> None:
    check_string_escaping("", "")
    check_string_escaping("All characters are printable.", "All characters are printable.")
    check_string_escaping('"', '"')
    check_string_escaping("\\", "\\")
    check_string_escaping("\\\\", "\\\\")
    check_string_escaping(b"\xe9", "\\xe9")
    check_string_escaping("\x01", "\\x01")
    check_string_escaping(b"\x80", "\\x80")
    check_string_escaping(b"\xff", "\\xff")
    check_string_escaping("\r\n", "\\x0d\\x0a")


def test_string_escape_json() -> None:
    check_string_escaping_json("", "")
    check_string_escaping_json("All characters are printable.", "All characters are printable.")
    check_string_escaping_json('"', '\\"')
    check_string_escaping_json("\\", "\\\\")
    check_string_escaping_json("\\\\", "\\\\\\\\")
    check_string_escaping_json("\x01", "\\u0001")
    check_string_escaping_json("\b", "\\b")
    check_string_escaping_json("\f", "\\f")
    check_string_escaping_json("\t", "\\t")
    check_string_escaping_json("\v", "\\u000B")
    check_string_escaping_json("\r\n", "\\r\\n")
