from __future__ import annotations

import manalyze as m


def test_dosdate_to_string() -> None:
    date_1 = m.utils.dosdate_to_string(0)
    date_2 = m.utils.dosdate_to_string(0x40B349E2)
    date_3 = m.utils.dosdate_to_string(1168460802)

    assert date_1 == "1980-Jan-01 00:00:00"
    assert date_2 == "2012-May-19 09:15:04"
    assert date_3 == "2007-Jan-10 20:26:42"


def test_timestamp_to_string() -> None:
    date_1 = m.utils.timestamp_to_string(0)
    date_2 = m.utils.timestamp_to_string(0x40B349E2)
    assert date_1 == "1970-Jan-01 00:00:00"
    assert date_2 == "2004-May-25 13:28:02"


def test_is_actually_posix() -> None:
    assert not m.utils.is_actually_posix(0, 0x530B3DA0)
    assert m.utils.is_actually_posix(0x530B3DA0, 0x530B3DA0)
    assert m.utils.is_actually_posix(0x530B3DA3, 0x530B3DA0)
    assert m.utils.is_actually_posix(0x530B3D90, 0x530B3DA0)
    assert not m.utils.is_actually_posix(0x40B349E2, 0x4FB6E609)
