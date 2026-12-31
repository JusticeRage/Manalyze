from __future__ import annotations

import pytest

import manalyze as m


def test_default_log_level_is_off() -> None:
    assert m.get_log_level() == "off"


def test_set_log_level_supports_string_and_enum() -> None:
    m.set_log_level("warning")
    assert m.get_log_level() == "warning"

    m.set_log_level(m.LogLevel.OFF)
    assert m.get_log_level() == "off"


def test_set_log_level_rejects_invalid_value() -> None:
    with pytest.raises(ValueError):
        m.set_log_level("loud")


def test_default_log_level_suppresses_parser_errors(capfd: pytest.CaptureFixture[str]) -> None:
    pe = m.PE("definitely-missing-file.exe")
    assert not pe.is_valid
    captured = capfd.readouterr()
    assert captured.err == ""
