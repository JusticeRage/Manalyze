"""The structure plugin reports layout evidence independently of packer heuristics."""
import struct
from pathlib import Path

import pytest

import manalyze as m
from manalyze import pefile


@pytest.fixture
def image():
    data = bytearray(Path("testfiles/manatest3.exe").read_bytes())
    return data, pefile.PE(data=data, fast_load=True)


def put(data, header, field, value):
    struct.pack_into("<I", data, header.get_field_absolute_offset(field), value)


def finding(data, level=m.ThreatLevel.NO_OPINION):
    result, = m.PE.from_bytes(data).analyze("structure")
    assert result.verdict == level
    return result.information


def test_no_findings_for_normal_layout_or_zero_filled_data(image):
    data, pe = image
    assert pe.analyze("structure") == []
    put(data, pe.sections[2], "SizeOfRawData", 0)
    put(data, pe.OPTIONAL_HEADER, "AddressOfEntryPoint", 0)
    assert m.PE.from_bytes(data).analyze("structure") == []


def test_entry_point_in_zero_fill_requires_both_permissions_to_escalate(image):
    data, pe = image
    section = pe.sections[2]
    put(data, pe.OPTIONAL_HEADER, "AddressOfEntryPoint", section.VirtualAddress + section.SizeOfRawData)
    assert "zero-filled" in finding(data)["Entry point"][0]
    put(data, section, "Characteristics", section.Characteristics | 0x20000000)
    message = finding(data, m.ThreatLevel.SUSPICIOUS)["Entry point"][0]
    assert "0x5200" in message and "writable and executable" in message


def test_entry_point_in_unmapped_gap(image):
    data, pe = image
    put(data, pe.OPTIONAL_HEADER, "AddressOfEntryPoint", 0x2FFF)
    assert "outside all sections" in finding(data)["Entry point"][0]


def test_overlaps_only_escalate_for_conflicting_entry_bytes(image):
    data, pe = image
    first, other = pe.sections[0], pe.sections[5]
    put(data, other, "PointerToRawData", first.PointerToRawData)
    assert "file offset 0x400" in finding(data)["Sections"][0]
    put(data, other, "VirtualAddress", first.VirtualAddress)
    put(data, other, "Misc_VirtualSize", first.Misc_VirtualSize)
    put(data, other, "SizeOfRawData", first.SizeOfRawData)
    assert any("RVA 0x1000" in msg for msg in finding(data)["Sections"])
    put(data, other, "PointerToRawData", first.PointerToRawData + 512)
    report = finding(data, m.ThreatLevel.SUSPICIOUS)
    assert any("conflicting file offsets" in msg for msg in report["Entry point"])


def test_certificate_uses_file_offsets_and_exclusive_bounds(image):
    data, pe = image
    security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    data.extend(struct.pack("<IHH", 8, 0x200, 2))
    put(data, security, "VirtualAddress", len(data) - 8)
    put(data, security, "Size", 8)
    assert m.PE.from_bytes(data).analyze("structure") == []
    put(data, security, "VirtualAddress", pe.sections[-1].PointerToRawData + 1)
    report = finding(data)
    assert "Directories" not in report
    assert any("aligned" in msg for msg in report["Certificates"])
    assert any("overlaps" in msg for msg in report["Certificates"])


def test_image_size_and_directory_end_use_wide_arithmetic(image):
    data, pe = image
    put(data, pe.OPTIONAL_HEADER, "SizeOfImage", 0xA001)
    put(data, pe.OPTIONAL_HEADER.DATA_DIRECTORY[12], "Size", 0xFFFFFFFF)
    report = finding(data)
    assert any("SizeOfImage" in msg for msg in report["Headers"])
    assert any("beyond SizeOfImage" in msg for msg in report["Sections"])
    assert any("Directory #12" in msg for msg in report["Directories"])


def test_partial_analysis_includes_affected_directory_and_location(image):
    data, pe = image
    debug = pe.OPTIONAL_HEADER.DATA_DIRECTORY[6]
    struct.pack_into("<I", data, pe.get_offset_from_rva(debug.VirtualAddress) + 24, 0xFFFFFFFF)
    message, = finding(data)["Incomplete analysis"]
    assert f"RVA {debug.VirtualAddress:#x}" in message
    assert "debug" in message and "partially parsed" in message


def test_directory_coverage_does_not_bridge_gaps(image):
    data, pe = image
    iat = pe.OPTIONAL_HEADER.DATA_DIRECTORY[12]
    put(data, iat, "VirtualAddress", pe.sections[0].VirtualAddress + pe.sections[0].Misc_VirtualSize - 4)
    put(data, iat, "Size", 8)
    assert "unmapped" in finding(data)["Directories"][0]


def test_security_table_past_eof(image):
    data, pe = image
    security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    put(data, security, "VirtualAddress", len(data))
    put(data, security, "Size", 0xFFFFFFFF)
    assert "beyond EOF" in finding(data)["Certificates"][0]


def test_header_padding_is_distinct_from_the_section_table(image):
    data, pe = image
    section = pe.sections[-3]
    table_end = pe.sections[-1].get_file_offset() + pe.sections[-1].sizeof()
    put(data, pe.OPTIONAL_HEADER, "SizeOfHeaders", 0x1000)
    put(data, section, "PointerToRawData", table_end)
    messages = finding(data)["Sections"]
    assert any("header padding at file offset 0x400" in msg for msg in messages)
    assert any(f"header padding at file offset {table_end:#x}" in msg for msg in messages)
    assert not any("header structures" in msg for msg in messages)

    put(data, pe.OPTIONAL_HEADER, "SizeOfHeaders", 0x200)
    put(data, section, "PointerToRawData", table_end - 1)
    report = finding(data)
    assert any("section table" in msg for msg in report["Headers"])
    assert any(f"header structures at file offset {table_end-1:#x}" in msg for msg in report["Sections"])


def test_virtual_ranges_ignore_file_alignment_padding(image):
    data, pe = image
    left, right = pe.sections[4:6]
    boundary = left.VirtualAddress + left.Misc_VirtualSize
    put(data, right, "VirtualAddress", boundary)
    last = pe.sections[-1]
    put(data, pe.OPTIONAL_HEADER, "SizeOfImage", last.VirtualAddress + last.Misc_VirtualSize)
    result = finding(data)
    assert any("Misaligned SizeOfImage" in msg for msg in result["Headers"])
    assert not any("overlaps" in msg or "beyond SizeOfImage" in msg for msg in result["Sections"])

    put(data, right, "VirtualAddress", boundary - 1)
    assert any("overlaps" in msg for msg in finding(data)["Sections"])


def test_missing_virtual_size_falls_back_to_raw_length(image):
    data, pe = image
    put(data, pe.sections[0], "Misc_VirtualSize", 0)
    assert m.PE.from_bytes(data).analyze("structure") == []


def test_entry_point_in_raw_padding_has_a_distinct_location(image):
    data, pe = image
    first = pe.sections[0]
    delta = first.Misc_VirtualSize + 4
    address = first.VirtualAddress + delta
    put(data, pe.OPTIONAL_HEADER, "AddressOfEntryPoint", address)
    message, = finding(data)["Entry point"]
    assert "beyond VirtualSize" in message and f"file offset {first.PointerToRawData + delta:#x}" in message

    # An adjacent section owns the RVA despite the first section's raw padding.
    other = pe.sections[5]
    put(data, other, "VirtualAddress", address)
    put(data, other, "Characteristics", first.Characteristics)
    assert "Entry point" not in finding(data)


def test_virtual_only_directory_report_does_not_invent_an_offset(image):
    data, pe = image
    section = pe.sections[2]
    tail = section.VirtualAddress + section.SizeOfRawData
    put(data, pe.OPTIONAL_HEADER.DATA_DIRECTORY[6], "VirtualAddress", tail)
    message, = finding(data)["Incomplete analysis"]
    assert "virtual-only" in message and "file offset" not in message


def test_debug_diagnostics_distinguish_unknown_signature_and_budget(image):
    data, pe = image
    codeview, feature = pe.native.debug_info[:2]
    offset = codeview["pointer_to_raw_data"]
    data[offset:offset+4] = b"????"
    parsed = m.PE.from_bytes(data)
    state = parsed.directory_info[6]
    assert state["declared_slots"] == state["records"] == len(pe.native.debug_info)
    assert state["problem_offset"] == offset and state["problem_rva"] is None
    assert state["reason"] == "unrecognized CodeView signature"
    assert not state["limit_reached"]
    struct.pack_into("<I", data, feature["offset"] + 16, 4194305)
    limited = m.PE.from_bytes(data).directory_info[6]
    assert limited["limit_reached"] and limited["reason"] == state["reason"]
    message, = finding(data)["Incomplete analysis"]
    assert f"file offset {offset:#x}" in message
    assert "parser limit reached" in message and state["reason"] in message


def test_resource_leaf_at_wrong_depth_has_precise_file_offset(image):
    data, pe = image
    start = pe.native.directory_info[2]["offset"]
    struct.pack_into("<I", data, start + 20, 0)
    state = m.PE.from_bytes(data).directory_info[2]
    assert state["reason"] == "resource leaf at type level"
    assert state["problem_offset"] == start + 20
    assert state["declared_slots"] is None


def test_full_warning_log_does_not_hide_invalid_runtime_functions(image):
    data, pe = image
    # Put 110 short CodeView entries in .text to exhaust the per-file log.
    text = pe.sections[0]
    debug = pe.OPTIONAL_HEADER.DATA_DIRECTORY[6]
    put(data, debug, "VirtualAddress", text.VirtualAddress)
    put(data, debug, "Size", 110 * 28)
    start = text.PointerToRawData
    data[start:start+110*28] = struct.pack("<IIHHIIII", 0, 0, 0, 0, 2, 1, 0, 0) * 110
    functions = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    put(data, functions, "Size", 12)
    pos = pe.get_offset_from_rva(functions.VirtualAddress)
    struct.pack_into("<III", data, pos, 200, 100, 0)
    parsed = m.PE.from_bytes(data)
    assert len(parsed.warnings) == 100
    state = parsed.directory_info[3]
    assert state["status"] == "invalid" and state["records"] == 0
    assert state["problem_offset"] == pos and state["declared_slots"] == 1
    assert "invalid x64 runtime function range" in state["reason"]
