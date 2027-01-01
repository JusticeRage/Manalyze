from __future__ import annotations

from pathlib import Path

import manalyze as m


def check_section(
    section: m.Section,
    name: str,
    virtual_size: int,
    virtual_address: int,
    size_raw_data: int,
    pointer_raw_data: int,
    pointer_reloc: int,
    pointer_line: int,
    number_reloc: int,
    number_line: int,
    characteristics: int,
) -> None:
    assert section.name == name
    assert section.virtual_size == virtual_size
    assert section.virtual_address == virtual_address
    assert section.size_of_raw_data == size_raw_data
    assert section.pointer_to_raw_data == pointer_raw_data
    assert section.pointer_to_relocations == pointer_reloc
    assert section.pointer_to_line_numbers == pointer_line
    assert section.number_of_relocations == number_reloc
    assert section.number_of_line_numbers == number_line
    assert section.characteristics == characteristics


def check_debug_directory_entry(
    entry: dict[str, object],
    expected_type: str,
    size: int,
    address_raw_data: int,
    pointer_raw_data: int,
) -> None:
    assert m.nt.translate_to_flag(entry["type"], m.nt.DEBUG_TYPES) == expected_type
    assert entry["sizeof_data"] == size
    assert entry["address_of_raw_data"] == address_raw_data
    assert entry["pointer_to_raw_data"] == pointer_raw_data
    assert entry["characteristics"] == 0
    assert entry["major_version"] == 0
    assert entry["minor_version"] == 0
    assert entry["time_date_stamp"] == 0x569A5CDB


def test_parse_testfile() -> None:
    pe = m.PE("testfiles/manatest.exe")
    assert pe.filesize == 16360
    assert pe.is_valid
    assert pe.path == "testfiles/manatest.exe"

    pe2 = m.PE("testfiles/manatest2.exe")
    assert pe2.filesize == 72704
    assert pe2.is_valid
    assert pe2.path == "testfiles/manatest2.exe"


def test_get_raw_bytes() -> None:
    pe = m.PE("testfiles/manatest.exe")
    raw = pe.raw_bytes()
    assert len(raw) == 16360
    assert raw[0] == ord("M")
    assert raw[1] == ord("Z")
    assert raw[16359] == 0x00
    assert raw[16358] == 0x00
    assert raw[16357] == 0x00
    assert raw[16356] == 0x00
    assert raw[16355] == 0x0B
    assert raw[16354] == 0x7C

    raw = pe.raw_bytes(0x80)
    assert len(raw) == 0x80
    snippet = raw[0x4E:0x75].decode("ascii")
    assert snippet == "This program cannot be run in DOS mode."


def test_parse_dos_header() -> None:
    pe = m.PE("testfiles/manatest.exe")
    dos = pe.dos_header
    assert dos is not None
    assert dos["e_magic"] == b"MZ"
    assert dos["e_cblp"] == 0x90
    assert dos["e_cp"] == 3
    assert dos["e_crlc"] == 0
    assert dos["e_cparhdr"] == 4
    assert dos["e_minalloc"] == 0
    assert dos["e_maxalloc"] == 0xFFFF
    assert dos["e_ss"] == 0
    assert dos["e_sp"] == 0xB8
    assert dos["e_csum"] == 0
    assert dos["e_ip"] == 0
    assert dos["e_cs"] == 0
    assert dos["e_lfarlc"] == 0x40
    assert dos["e_ovno"] == 0
    assert list(dos["e_res"]) == [0, 0, 0, 0]
    assert dos["e_oemid"] == 0
    assert dos["e_oeminfo"] == 0
    assert list(dos["e_res2"]) == [0] * 10
    assert dos["e_lfanew"] == 0xF0


def test_parse_pe_header() -> None:
    pe = m.PE("testfiles/manatest.exe")
    peh = pe.pe_header
    assert peh is not None
    assert peh["signature"] == b"PE\x00\x00"
    assert m.nt.translate_to_flag(peh["machine"], m.nt.MACHINE_TYPES) == "IMAGE_FILE_MACHINE_I386"
    assert peh["number_of_sections"] == 6
    assert peh["time_date_stamp"] == 0x569A5CDB
    assert peh["pointer_to_symbol_table"] == 0
    assert peh["number_of_symbols"] == 0
    assert m.nt.translate_to_flags(peh["characteristics"], m.nt.PE_CHARACTERISTICS) == [
        "IMAGE_FILE_32BIT_MACHINE",
        "IMAGE_FILE_EXECUTABLE_IMAGE",
    ]


def test_parse_opt_header() -> None:
    pe = m.PE("testfiles/manatest.exe")
    opt = pe.optional_header
    assert opt is not None
    assert opt["magic"] == 0x10B
    assert m.nt.translate_to_flag(opt["magic"], m.nt.IMAGE_OPTIONAL_HEADER_MAGIC) == "PE32"
    assert opt["major_linker_version"] == 14
    assert opt["minor_linker_version"] == 0
    assert opt["size_of_code"] == 0x1200
    assert opt["size_of_initialized_data"] == 0x1A00
    assert opt["size_of_uninitialized_data"] == 0
    assert opt["address_of_entry_point"] == 0x1617
    assert opt["base_of_code"] == 0x1000
    assert opt["base_of_data"] == 0x3000
    assert opt["image_base"] == 0x00400000
    assert opt["section_alignment"] == 0x1000
    assert opt["file_alignment"] == 0x200
    assert opt["major_os_version"] == 6
    assert opt["minor_os_version"] == 0
    assert opt["major_image_version"] == 0
    assert opt["minor_image_version"] == 0
    assert opt["major_subsystem_version"] == 6
    assert opt["minor_subsystem_version"] == 0
    assert opt["win32_version_value"] == 0
    assert opt["size_of_image"] == 0x8000
    assert opt["size_of_headers"] == 0x400
    assert opt["checksum"] == 0x965E
    assert m.nt.translate_to_flag(opt["subsystem"], m.nt.SUBSYSTEMS) == "IMAGE_SUBSYSTEM_WINDOWS_CUI"
    assert m.nt.translate_to_flags(opt["dll_characteristics"], m.nt.DLL_CHARACTERISTICS) == [
        "IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE",
        "IMAGE_DLLCHARACTERISTICS_NX_COMPAT",
        "IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE",
    ]
    assert opt["sizeof_stack_reserve"] == 0x100000
    assert opt["sizeof_stack_commit"] == 0x1000
    assert opt["sizeof_heap_reserve"] == 0x100000
    assert opt["sizeof_heap_commit"] == 0x1000
    assert opt["loader_flags"] == 0
    assert opt["number_of_rva_and_sizes"] == 0x10

    dirs = opt["directories"]
    assert dirs[0]["virtual_address"] == 0x0 and dirs[0]["size"] == 0
    assert dirs[1]["virtual_address"] == 0x366C and dirs[1]["size"] == 0xB4
    assert dirs[2]["virtual_address"] == 0x6000 and dirs[2]["size"] == 0x1E0
    assert dirs[3]["virtual_address"] == 0x0 and dirs[3]["size"] == 0
    assert dirs[4]["virtual_address"] == 0x2E00 and dirs[4]["size"] == 0x11E8
    assert dirs[5]["virtual_address"] == 0x7000 and dirs[5]["size"] == 0x1AC
    assert dirs[6]["virtual_address"] == 0x31A0 and dirs[6]["size"] == 0x70
    assert dirs[7]["virtual_address"] == 0x0 and dirs[7]["size"] == 0
    assert dirs[8]["virtual_address"] == 0x0 and dirs[8]["size"] == 0
    assert dirs[9]["virtual_address"] == 0x0 and dirs[9]["size"] == 0
    assert dirs[10]["virtual_address"] == 0x3210 and dirs[10]["size"] == 0x40
    assert dirs[11]["virtual_address"] == 0x0 and dirs[11]["size"] == 0
    assert dirs[12]["virtual_address"] == 0x3000 and dirs[12]["size"] == 0x100
    assert dirs[13]["virtual_address"] == 0x0 and dirs[13]["size"] == 0
    assert dirs[14]["virtual_address"] == 0x0 and dirs[14]["size"] == 0


def test_parse_sections() -> None:
    pe = m.PE("testfiles/manatest.exe")
    sections = pe.sections
    assert len(sections) == 6
    check_section(sections[0], ".text", 0x104B, 0x1000, 0x1200, 0x400, 0, 0, 0, 0, 0x60000020)
    check_section(sections[1], ".rdata", 0xF62, 0x3000, 0x1000, 0x1600, 0, 0, 0, 0, 0x40000040)
    check_section(sections[2], ".data", 0x384, 0x4000, 0x200, 0x2600, 0, 0, 0, 0, 0xC0000040)
    check_section(sections[3], ".gfids", 0x20, 0x5000, 0x200, 0x2800, 0, 0, 0, 0, 0x40000040)
    check_section(sections[4], ".rsrc", 0x1E0, 0x6000, 0x200, 0x2A00, 0, 0, 0, 0, 0x40000040)
    check_section(sections[5], ".reloc", 0x1AC, 0x7000, 0x200, 0x2C00, 0, 0, 0, 0, 0x42000040)


def test_offset_to_rva() -> None:
    pe = m.PE("testfiles/manatest.exe")
    assert pe.offset_to_rva(0x400) == 0x1000
    assert pe.offset_to_rva(0x1600) == 0x3000
    assert pe.offset_to_rva(0x2600) == 0x4000
    assert pe.offset_to_rva(0x2800) == 0x5000
    assert pe.offset_to_rva(0x2A00) == 0x6000
    assert pe.offset_to_rva(0x2C00) == 0x7000


def test_read_data_by_rva_and_offset() -> None:
    pe = m.PE("testfiles/manatest.exe")
    raw = pe.get_bytes_at_offset(0, 2)
    assert raw == b"MZ"

    data = pe.get_data(0x4E, 0x27)
    assert data == b"This program cannot be run in DOS mode."


def test_parse_exports() -> None:
    pe = m.PE("testfiles/manatest2.exe")
    exports = pe.exports
    assert len(exports) == 1
    exported = exports[0]
    assert exported.address == 0x1000
    assert exported.forward_name == ""
    assert exported.name == "exported"
    assert exported.ordinal == 1


def test_parse_debug_info() -> None:
    pe = m.PE("testfiles/manatest.exe")
    debug = pe.debug_info
    assert len(debug) == 4
    for entry in debug:
        assert entry is not None

    check_debug_directory_entry(debug[0], "IMAGE_DEBUG_TYPE_CODEVIEW", 71, 0x3280, 0x1880)
    check_debug_directory_entry(debug[1], "IMAGE_DEBUG_TYPE_VC_FEATURE", 20, 0x32C8, 0x18C8)
    check_debug_directory_entry(debug[2], "IMAGE_DEBUG_TYPE_POGO", 632, 0x32DC, 0x18DC)
    check_debug_directory_entry(debug[3], "IMAGE_DEBUG_TYPE_ILTCG", 0, 0, 0)


def test_parse_config() -> None:
    pe = m.PE("testfiles/manatest.exe")
    cfg = pe.load_config
    assert cfg is not None
    assert cfg["size"] == 0x5C
    assert cfg["time_date_stamp"] == 0
    assert cfg["major_version"] == 0
    assert cfg["minor_version"] == 0
    assert cfg["global_flags_clear"] == 0
    assert cfg["global_flags_set"] == 0
    assert cfg["critical_section_default_timeout"] == 0
    assert cfg["decommit_free_block_threshold"] == 0
    assert cfg["decommit_total_free_threshold"] == 0
    assert cfg["lock_prefix_table"] == 0
    assert cfg["maximum_allocation_size"] == 0
    assert cfg["virtual_memory_threshold"] == 0
    assert cfg["process_affinity_mask"] == 0
    assert cfg["process_heap_flags"] == 0
    assert cfg["csd_version"] == 0
    assert cfg["reserved1"] == 0
    assert cfg["edit_list"] == 0
    assert cfg["security_cookie"] == 0x404004
    # The PE32 legacy directory advertises only the first 64 bytes.
    assert cfg["parsed_size"] == 0x5C
    assert cfg["se_handler_table"] == 0x403270
    assert cfg["se_handler_count"] == 4

    # A full-size directory exposes the additional fields.
    data = bytearray(Path("testfiles/manatest.exe").read_bytes())
    data[0x1BC:0x1C0] = (0x5C).to_bytes(4, "little")
    full = m.PE.from_bytes(data)
    assert full.load_config["se_handler_table"] == 0x403270
    assert full.load_config["se_handler_count"] == 4


def test_detect_architecture() -> None:
    pe86 = m.PE("testfiles/manatest.exe")
    assert pe86.architecture == m.PEArchitecture.X86
    pe64 = m.PE("testfiles/manatest3.exe")
    assert pe64.architecture == m.PEArchitecture.X64


def test_parse_tls() -> None:
    pe = m.PE("testfiles/manatest3.exe")
    tls = pe.tls
    assert tls is not None
    assert tls["start_address_of_raw_data"] == 0x140007000
    assert tls["end_address_of_raw_data"] == 0x140007001
    assert tls["address_of_index"] == 0x140005098
    assert tls["address_of_callbacks"] == 0x140003228
    assert tls["size_of_zero_fill"] == 0
    assert (
        m.nt.translate_to_flag(tls["characteristics"], m.nt.SECTION_CHARACTERISTICS)
        == "IMAGE_SCN_ALIGN_1BYTES"
    )
    assert len(tls["callbacks"]) == 1
    assert tls["callbacks"][0] == 0x140001070

    control = m.PE("testfiles/manatest.exe")
    assert control.tls is None


def test_parse_delayed_imports() -> None:
    pe = m.PE("testfiles/manatest3.exe")
    dldt = pe.delay_load_table
    assert dldt is not None
    assert dldt["attributes"] == 1
    assert dldt["name_str"] == "ADVAPI32.dll"
    assert dldt["module_handle"] == 0x5050
    assert dldt["delay_import_address_table"] == 0x5038
    assert dldt["delay_import_name_table"] == 0x3AB0
    assert dldt["bound_delay_import_table"] == 0x3AD8
    assert dldt["unload_delay_import_table"] == 0
    assert dldt["time_stamp"] == 0

    delay_loaded_imports = pe.find_imports("CryptAcquireContextW")
    assert delay_loaded_imports == ["CryptAcquireContextW"]

    lib = None
    for entry in pe.imports:
        if entry.name == "ADVAPI32.dll":
            lib = entry
            break
    assert lib is not None
    assert lib.type == m.ImportLoadType.DELAY_LOADED
    assert lib.image_import_descriptor is None
    assert len(lib.imports) == 1


def test_parse_overlay() -> None:
    pe = m.PE("testfiles/manatest3.exe")
    overlay = pe.overlay_bytes()
    assert overlay is not None
    assert overlay.decode("ascii") == "Overlay Bytes :)"

    overlay = pe.overlay_bytes(8)
    assert overlay is not None
    assert overlay.decode("ascii") == "Overlay "

    assert pe.overlay_bytes(0) is None


def test_rich_build_name() -> None:
    assert m.nt.COMP_ID_PRODID["VS2005 build 50727"] == 50727
    assert m.nt.COMP_ID_PRODID["VS2012 build 50727"] == 50727
    assert m.nt.rich_build_name(0x06E, 50727) == "VS2005 build 50727"
    assert m.nt.rich_build_name(0x0CC, 50727) == "VS2012 build 50727"
    assert " / " in m.nt.rich_build_name(0x105, 29913)


def test_parse_rich_header() -> None:
    pe = m.PE("testfiles/manatest.exe")
    rich = pe.rich_header
    assert rich is not None
    assert rich["xor_key"] == 0x374BADDD
    assert rich["file_offset"] == 0x80
    assert len(rich["values"]) == 11

    assert rich["values"][0] == (0, 0, 0)
    assert rich["values"][1] == (0x0093, 0x7809, 0x0A)
    assert rich["values"][2] == (0x0103, 0x5B6E, 1)
    assert rich["values"][3] == (0x0105, 0x5B6E, 17)
    assert rich["values"][10] == (0x0102, 0x5BD2, 1)


def test_parse_from_bytes() -> None:
    data = Path("testfiles/manatest.exe").read_bytes()
    pe = m.PE.from_bytes(data)
    assert pe.is_valid
    assert pe.filesize == 16360


def test_bytes_constructors_snapshot_strided_input() -> None:
    data = Path("testfiles/manatest.exe").read_bytes()
    source = bytearray(len(data) * 2)
    source[::2] = data
    for factory in (m.PE, m.PE.from_bytes, m.PE.create_from_bytes):
        pe = factory(memoryview(source)[::2], "snapshot.exe")
        assert pe.is_valid and pe.raw_bytes() == data
    source[0] = 0
    assert pe.raw_bytes() == data
    mutable = bytearray(data)
    snapshot = m.PE.from_bytes(mutable)
    mutable.clear()
    assert snapshot.raw_bytes() == data
