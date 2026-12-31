from __future__ import annotations

import manalyze as m


def check_conversion(input_str: str, expected: bytes) -> None:
    result = m.utf8.utf16_to_utf8(input_str)
    assert result == expected


def test_utf16_to_utf8() -> None:
    check_conversion("Simple ascii string", b"Simple ascii string")
    check_conversion("\u00e9", b"\xc3\xa9")
    check_conversion("\u00a9", b"\xc2\xa9")
    check_conversion("\u00a9 Microsoft Corporation. All rights reserved.", b"\xc2\xa9 Microsoft Corporation. All rights reserved.")
    check_conversion("\u016an\u012dc\u014dde\u033d", b"\xc5\xaa\x6e\xc4\xad\x63\xc5\x8d\x64\x65\xcc\xbd")
    check_conversion("\u042e\u043d\u0438\u043a\u043e\u0434", b"\xd0\xae\xd0\xbd\xd0\xb8\xd0\xba\xd0\xbe\xd0\xb4")
    check_conversion("\u10e3\u10dc\u10d8\u10d9\u10dd\u10d3\u10d8", b"\xe1\x83\xa3\xe1\x83\x9c\xe1\x83\x98\xe1\x83\x99\xe1\x83\x9d\xe1\x83\x93\xe1\x83\x98")
    check_conversion("\u6a19\u6e96\u842c\u570b\u78bc", b"\xe6\xa8\x99\xe6\xba\x96\xe8\x90\xac\xe5\x9c\x8b\xe7\xa2\xbc")
