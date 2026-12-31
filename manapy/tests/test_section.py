from __future__ import annotations

import hashlib

import manalyze as m


def test_section_invalid_args() -> None:
    section = m.Section.from_header()
    raw = section.raw_data()
    assert len(raw) == 0
    assert section.entropy == 0


def test_check_address_inside_section() -> None:
    section = m.Section.from_header(virtual_address=100, size_of_raw_data=40, virtual_size=50, file_size=200)

    assert not m.is_address_in_section(-1, section)
    assert not m.is_address_in_section(99, section)
    assert m.is_address_in_section(100, section)
    assert m.is_address_in_section(125, section)
    assert m.is_address_in_section(149, section)
    assert not m.is_address_in_section(150, section)
    assert not m.is_address_in_section(200, section)

    assert not m.is_address_in_section(-1, section, True)
    assert not m.is_address_in_section(99, section, True)
    assert m.is_address_in_section(100, section, True)
    assert m.is_address_in_section(125, section, True)
    assert m.is_address_in_section(139, section, True)
    assert not m.is_address_in_section(140, section, True)
    assert not m.is_address_in_section(200, section, True)

    section = m.Section.from_header(virtual_address=100, size_of_raw_data=0, virtual_size=0, file_size=200)
    assert not m.is_address_in_section(100, section)
    assert not m.is_address_in_section(100, section, True)


def check_section_hash(data: bytes, md5: str) -> None:
    value = hashlib.md5(data).hexdigest()
    assert value == md5


def check_section_entropy(section: m.Section, entropy: float) -> None:
    section_entropy = section.entropy
    assert entropy - 0.01 < section_entropy < entropy + 0.01


def test_section_get_raw_data() -> None:
    pe = m.PE("testfiles/manatest.exe")
    sections = pe.sections
    assert len(sections) == 6
    check_section_hash(sections[0].raw_data(), "53dae03e5d3f8c7eb2de7d70031b54e7")
    check_section_hash(sections[1].raw_data(), "7fad1397bb3f659039aa3882ccf8c654")
    check_section_hash(sections[2].raw_data(), "550b6d19eefd3a6f89a89a9be78fdbaf")
    check_section_hash(sections[3].raw_data(), "b65f8c4251948181c105796e168065b2")
    check_section_hash(sections[4].raw_data(), "d223c232889289f7388583adeff234e1")
    check_section_hash(sections[5].raw_data(), "3f22bbba6970dcddf452b25b7b38f9ad")


def test_section_entropy() -> None:
    pe = m.PE("testfiles/manatest.exe")
    sections = pe.sections
    assert len(sections) == 6
    check_section_entropy(sections[0], 5.93)
    check_section_entropy(sections[1], 4.96)
    check_section_entropy(sections[2], 0.28)
    check_section_entropy(sections[3], 0.16)
    check_section_entropy(sections[4], 4.70)
    check_section_entropy(sections[5], 5.71)


def test_find_section() -> None:
    pe = m.PE("testfiles/manatest.exe")
    sections = pe.sections
    assert m.find_section(0, sections) is None
    assert m.find_section(4095, sections) is None
    assert m.find_section(0xFFFFFFFF, sections) is None

    sec = m.find_section(4096, sections)
    assert sec is not None
    assert sec.name == ".text"

    sec = m.find_section(16384, sections)
    assert sec is not None
    assert sec.name == ".data"

    assert m.find_section(0, []) is None


def test_get_section_by_address() -> None:
    pe = m.PE("testfiles/manatest.exe")
    sec = pe.get_section_by_rva(0x1000)
    assert sec is not None
    assert sec.name == ".text"

    sec = pe.get_section_by_offset(0x400)
    assert sec is not None
    assert sec.name == ".text"

    assert pe.get_section_by_rva(0) is None
    assert pe.get_section_by_offset(0xFFFFFFFF) is None
