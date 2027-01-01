"""Read-only directory views and native parser diagnostics."""
import struct
from pathlib import Path

import pytest

import manalyze as m
from manalyze import pefile


X64 = "testfiles/manatest3.exe"


def image():
    data = bytearray(Path(X64).read_bytes())
    return data, pefile.PE(data=data, fast_load=True)


def directory(pe, index):
    desc = pe.OPTIONAL_HEADER.DATA_DIRECTORY[index]
    return desc.VirtualAddress, desc.Size


def test_runtime_functions():
    pe = pefile.PE(X64, fast_load=True)
    records = pe.native.exceptions
    assert len(records) == 40
    assert [code[1] for code in records[0]["unwind_info"]["codes"]] == [2, 0, 0, 0]
    functions = pe.parse_exceptions_directory(*directory(pe, 3))
    assert not hasattr(pe, "DIRECTORY_ENTRY_EXCEPTION")
    assert functions[0].struct.BeginAddress == records[0]["begin_address"]
    first = functions[0].unwindinfo
    assert (first.Version, first.CountOfCodes, first.SizeOfProlog) == (1, 4, 27)
    assert [code.struct.UnwindOp for code in first.UnwindCodes] == [2, 0, 0, 0]
    assert first.UnwindCodes[0].struct.AllocSizeInQwordsMinus8 == 5
    pe.parse_data_directories(3)
    assert len(pe.DIRECTORY_ENTRY_EXCEPTION) == len(records)


def test_shared_and_chained_unwind():
    data, pe = image()
    start = pe.get_offset_from_rva(directory(pe, 3)[0])
    target = pe.native.exceptions[2]
    # Put a chained record in unused bytes at the end of .rdata.
    section = pe.sections[1]
    offset = section.PointerToRawData + section.SizeOfRawData - 32
    rva = pe.get_rva_from_offset(offset)
    struct.pack_into("<4BIII", data, offset, 1 | (4 << 3), 0, 0, 0,
                     target["begin_address"], target["end_address"], target["unwind_data"])
    for pos in (start + 8, start + 20):
        struct.pack_into("<I", data, pos, rva)
    functions = pefile.PE(data=data).DIRECTORY_ENTRY_EXCEPTION
    info = functions[0].unwindinfo
    assert info is functions[1].unwindinfo
    assert info.UNW_FLAG_CHAININFO
    assert info.get_chained_function_entry() is functions[2]


def test_warnings_are_local_and_silent(capfd):
    data, pe = image()
    offset = pe.get_offset_from_rva(directory(pe, 3)[0])
    struct.pack_into("<I", data, offset + 8, 0xfffffff0)
    bad = pefile.PE(data=data)
    assert bad.DIRECTORY_ENTRY_EXCEPTION[0].unwindinfo is None
    assert bad.get_warnings() == bad.native.warnings
    assert any("unwind" in line for line in bad.get_warnings())
    assert not pe.get_warnings()
    assert not capfd.readouterr().err
    bad.show_warnings()
    assert "> Invalid x64 unwind" in capfd.readouterr().out
    assert "Parsing Warnings" in bad.dump_dict()


def bound_image():
    data, pe = image()
    offset = pe.sections[-1].get_file_offset() + 40
    names = b"example.dll\0second.dll\0"
    struct.pack_into("<II", data, pe.OPTIONAL_HEADER.DATA_DIRECTORY[11].get_file_offset(),
                     offset, 24 + len(names))
    struct.pack_into("<IHHIHHQ", data, offset, 123, 24, 1, 456, 36, 0, 0)
    data[offset+24:offset+24+len(names)] = names
    return data


def test_bound_imports():
    data = bound_image()
    pe = pefile.PE(data=data)
    native = pe.native.bound_imports[0]
    assert native["name"] == b"example.dll"
    assert native["forwarders"][0]["timestamp"] == 456
    item = pe.parse_directory_bound_imports(*directory(pe, 11))[0]
    assert item.struct.NumberOfModuleForwarderRefs == 1
    assert item.entries[0].name == b"second.dll"
    assert item.entries[0].struct.Reserved == 0
    assert pe.DIRECTORY_ENTRY_BOUND_IMPORT[0].name == item.name
    struct.pack_into("<H", data, native["offset"] + 6, 65535)
    invalid = pefile.PE(data=data)
    assert not invalid.native.bound_imports
    assert any("bound import" in msg for msg in invalid.get_warnings())


def dynamic_image(version=1, symbol=3, payload=None):
    data, pe = image()
    # Both the expanded config and the table fit into unused .rdata padding.
    section = pe.sections[1]
    pos = section.PointerToRawData + section.SizeOfRawData - 400
    table = pos + 256
    data[pos:table] = bytes(256)
    struct.pack_into("<II", data, pe.OPTIONAL_HEADER.DATA_DIRECTORY[10].get_file_offset(),
                     pe.get_rva_from_offset(pos), 232)
    struct.pack_into("<I", data, pos, 232)
    struct.pack_into("<IH", data, pos + 224, table - section.PointerToRawData, 2)
    if payload is None:
        payload = struct.pack("<III", 0x1000, 12, 0x123 | (1 << 12) | (25 << 13))
    record = (struct.pack("<QI", symbol, len(payload)) if version == 1 else
              struct.pack("<IIQII", 24, len(payload), symbol, 1, 0))
    blob = struct.pack("<II", version, len(record)+len(payload)) + record + payload
    data[table:table+len(blob)] = blob
    return data, table


@pytest.mark.parametrize("version", [1, 2])
def test_dynamic_relocations(version):
    data, table = dynamic_image(version)
    pe = pefile.PE(data=data)
    assert pe.has_dynamic_relocs()
    assert pe.native.dynamic_relocations[0]["version"] == version
    assert pe.native.dynamic_relocations[0]["blocks"][0][3] == [(0x123, 1, 25)]
    cfg = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    result = pe.parse_dynamic_relocations(cfg.DynamicValueRelocTableOffset, cfg.DynamicValueRelocTableSection)
    assert result[0].symbol == 3
    entry = result[0].relocations[0].entries[0]
    assert entry.rva == 0x1123
    assert entry.struct.IndirectCall == 1 and entry.struct.IATIndex == 25
    struct.pack_into("<I", data, table+4, 0xffffffff)
    bad = pefile.PE(data=data)
    assert not bad.has_dynamic_relocs()
    assert any("dynamic relocation" in line for line in bad.get_warnings())


def test_overrides():
    payload = struct.pack("<IIIIIIIIHHI", 20, 0x1000, 0, 4, 0, 0x2000, 1, 8, 1, 2, 3)
    data, _ = dynamic_image(symbol=7, payload=payload)
    pe = pefile.PE(data=data)
    entry = pe.DIRECTORY_ENTRY_LOAD_CONFIG.dynamic_relocations[0]
    assert pe.native.dynamic_relocations[0]["overrides"][0][3] == [0x2000]
    assert entry.func_relocs[0].override_rvas == [0x2000]
    assert entry.bdd_relocs[0].struct.Value == 3


def test_direct_methods_and_output(capsys):
    pe = pefile.PE(X64, fast_load=True)
    assert pe.parse_sections(pe.sections[0].get_file_offset()) == pe.sections[-1].get_file_offset() + 40
    assert pe.parse_directory_tls(*directory(pe, 9)).struct.StartAddressOfRawData
    assert pe.parse_directory_load_config(*directory(pe, 10)).struct.Size
    assert pe.parse_delay_import_directory(*directory(pe, 13))[0].imports[0].bound
    assert pe.parse_import_directory(*directory(pe, 1), dllnames_only=True)[0].imports == []
    lib = pe.parse_import_directory(*directory(pe, 1))[0]
    entries = pe.parse_imports(lib.struct.OriginalFirstThunk, lib.struct.FirstThunk, lib.struct.ForwarderChain)
    assert entries[0].name == lib.imports[0].name
    assert pe.get_import_table(lib.struct.OriginalFirstThunk)[0].AddressOfData == entries[0].hint_name_table_rva
    pe.full_load()
    assert pe.DIRECTORY_ENTRY_DEBUG[2].entry.entries[0].Name.startswith(b".text")
    report = pe.dump_dict()
    assert report["Imported symbols"][0][1]["Name"] == lib.imports[0].name
    assert "IMAGE_SECTION_HEADER" in pe.dump_info()
    pe.print_info()
    assert "----------DOS_HEADER----------" in capsys.readouterr().out


@pytest.mark.parametrize("name", ["manatest.exe", "manatest2.exe", "manatest3.exe"])
def test_reference_views(name):
    reference = pytest.importorskip("pefile")
    path = "testfiles/" + name
    with pefile.PE(path) as pe, reference.PE(path) as ref:
        actual, expected = pe.dump_dict(), ref.dump_dict()
        for key in ("DOS_HEADER", "NT_HEADERS", "FILE_HEADER", "OPTIONAL_HEADER", "Flags",
                    "DllCharacteristics", "Directories", "Imported symbols", "Delay Imported symbols",
                    "Exported symbols", "TLS", "LOAD_CONFIG", "Debug information", "Base relocations"):
            assert actual.get(key) == expected.get(key), key
        for view in (pe, ref):
            assert view.adjust_PointerToRawData(0x456) == 0x400
            assert view.adjust_SectionAlignment(0x1234, 4096, 512) == 4096
            assert view.normalize_import_va(view.OPTIONAL_HEADER.ImageBase + 1) == 1
            assert view.get_data_from_dword(0x01020304) == b"\x04\x03\x02\x01"
        assert pe.dword_align(13, 3) == ref.dword_align(13, 3)
        a = pe.parse_debug_directory(*directory(pe, 6))[0].entry
        b = ref.DIRECTORY_ENTRY_DEBUG[0].entry
        assert (a.Signature_String, a.Age, a.PdbFileName) == (b.Signature_String, b.Age, b.PdbFileName)
        if hasattr(ref, "DIRECTORY_ENTRY_EXCEPTION"):
            assert len(pe.DIRECTORY_ENTRY_EXCEPTION) == len(ref.DIRECTORY_ENTRY_EXCEPTION)
            for x, y in zip(pe.DIRECTORY_ENTRY_EXCEPTION, ref.DIRECTORY_ENTRY_EXCEPTION):
                assert x.struct.dump_dict() == y.struct.dump_dict()
                assert x.unwindinfo.dump_dict() == y.unwindinfo.dump_dict()
                assert [z.struct.UnwindOp for z in x.unwindinfo.UnwindCodes] == [
                    z.struct.UnwindOp for z in y.unwindinfo.UnwindCodes]
        if hasattr(ref, "FileInfo"):
            assert pe.FileInfo[0][0].StringTable[0].entries_offsets == ref.FileInfo[0][0].StringTable[0].entries_offsets
            assert pe.FileInfo[0][1].Var[0].entry == ref.FileInfo[0][1].Var[0].entry


def test_pe32_load_configuration_order():
    pe = pefile.PE("testfiles/manatest.exe")
    data = bytearray(Path("testfiles/manatest.exe").read_bytes())
    pos = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct.get_file_offset()
    struct.pack_into("<II", data, pos + 44, 0x10, 0x04)
    parsed = pefile.PE(data=data)
    config = parsed.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert parsed.native.load_config["process_heap_flags"] == config.ProcessHeapFlags == 0x10
    assert parsed.native.load_config["process_affinity_mask"] == config.ProcessAffinityMask == 0x04


def test_native_dynamic_table_location():
    data, table = dynamic_image()
    pe = pefile.PE(data=data)
    cfg = pe.native.load_config
    assert cfg["dynamic_value_reloc_table_section"] == 2
    assert cfg["dynamic_value_reloc_table_offset"] == table - pe.sections[1].PointerToRawData
    config_offset = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct.get_file_offset()
    struct.pack_into("<IH", data, config_offset+224, 0, 0)
    struct.pack_into("<Q", data, config_offset+192, pe.OPTIONAL_HEADER.ImageBase + pe.get_rva_from_offset(table))
    assert pefile.PE(data=data).has_dynamic_relocs()


def test_reference_generated_views():
    reference = pytest.importorskip("pefile")
    data = bytes(bound_image())
    with pefile.PE(data=data) as pe, reference.PE(data=data) as ref:
        assert pe.dump_dict()["Bound imports"] == ref.dump_dict()["Bound imports"]
        assert pe.DIRECTORY_ENTRY_BOUND_IMPORT[0].entries[0].name == ref.DIRECTORY_ENTRY_BOUND_IMPORT[0].entries[0].name
    data = bytes(dynamic_image()[0])
    with pefile.PE(data=data) as pe, reference.PE(data=data) as ref:
        actual = pe.DIRECTORY_ENTRY_LOAD_CONFIG.dynamic_relocations[0]
        expected = ref.DIRECTORY_ENTRY_LOAD_CONFIG.dynamic_relocations[0]
        assert actual.struct.dump_dict() == expected.struct.dump_dict()
        assert actual.relocations[0].entries[0].struct.dump_dict() == expected.relocations[0].entries[0].struct.dump_dict()


def test_section_helpers_and_filtered_load():
    pe = pefile.PE(X64, fast_load=True)
    sec = pe.sections[0]
    assert sec.contains(sec.get_VirtualAddress_adj())
    assert sec.contains_offset(sec.get_PointerToRawData_adj())
    assert sec.entropy_H(sec.get_data()) == pytest.approx(sec.get_entropy())
    pe.parse_data_directories(1, import_dllnames_only=True)
    assert not pe.DIRECTORY_ENTRY_IMPORT[0].imports
    pe.full_load()
    assert pe.DIRECTORY_ENTRY_IMPORT[0].imports
    assert pe.DIRECTORY_ENTRY_EXCEPTION[0].unwindinfo.UnwindCodes[0].get_alloc_size() == 48


def test_non_utf8_codeview_path():
    data, pe = image()
    offset = pe.native.debug_info[0]["pointer_to_raw_data"]
    data[offset + 24] = 0xff
    parsed = pefile.PE(data=data)
    assert parsed.native.debug_info[0]["filename"].startswith("\ufffd")
    assert parsed.DIRECTORY_ENTRY_DEBUG[0].entry.PdbFileName.startswith(b"\xff")


def test_read_only_signatures():
    import inspect

    reference = pytest.importorskip("pefile")
    for cls in ("PE", "SectionStructure", "Structure"):
        actual = getattr(pefile, cls)
        expected = getattr(reference, cls)
        for name in dir(expected):
            if name.startswith(("_", "set_")) or name in {"write", "relocate_image", "merge_modified_section_data"}:
                continue
            method = getattr(expected, name)
            if callable(method):
                assert inspect.signature(getattr(actual, name)) == inspect.signature(method), name


def test_named_ordinal_retains_ordinal_metadata():
    data = bytearray(Path("testfiles/manatest.exe").read_bytes())
    original = pefile.PE(data=data)
    library = original.DIRECTORY_ENTRY_IMPORT[0]
    offset = original.get_offset_from_rva(library.struct.Name)
    data[offset:offset+11] = b"WS2_32.dll\0"
    struct.pack_into("<I", data, library.imports[0].thunk_offset, 0x80000001)
    parsed = pefile.PE(data=data)
    entry = parsed.DIRECTORY_ENTRY_IMPORT[0].imports[0]
    assert entry.import_by_ordinal and entry.ordinal == 1
    assert entry.name == b"accept"
    assert entry.hint_name_table_rva is None and entry.name_offset is None
    assert parsed.dump_dict()["Imported symbols"][0][1]["Ordinal"] == 1


def test_multiple_delay_descriptors():
    data, pe = image()
    directory_entry = pe.OPTIONAL_HEADER.DATA_DIRECTORY[13]
    start = pe.get_offset_from_rva(directory_entry.VirtualAddress)
    section = pe.sections[1]
    pos = section.PointerToRawData + section.SizeOfRawData - 128
    struct.pack_into("<II", data, directory_entry.get_file_offset(), pe.get_rva_from_offset(pos), 96)
    data[pos:pos+96] = data[start:start+32] * 2 + bytes(32)
    struct.pack_into("<I", data, pos+36, pe.get_rva_from_offset(pos+96))
    data[pos+96:pos+107] = b"second.dll\0"
    parsed = pefile.PE(data=data)
    assert parsed.native.delay_load_tables[1]["name_str"] == "second.dll"
    assert parsed.native.delay_load_tables[1]["offset"] == pos + 32
    first, second = parsed.DIRECTORY_ENTRY_DELAY_IMPORT
    assert first.dll != second.dll == b"second.dll"
    assert [i.name for i in first.imports] == [i.name for i in second.imports]


def test_invalid_export_address_table():
    data = bytearray(Path("testfiles/manatest2.exe").read_bytes())
    desc = pefile.PE(data=data).DIRECTORY_ENTRY_EXPORT.struct
    struct.pack_into("<I", data, desc.get_field_absolute_offset("Characteristics"), 1)
    assert m.PE.from_bytes(data).directory_info[0]["reason"] == "reserved export characteristics are nonzero"
    struct.pack_into("<I", data, desc.get_field_absolute_offset("NumberOfFunctions"), 0xffffffff)
    parsed = pefile.PE(data=data)
    assert parsed.native.directory_info[0]["reason"] == "export address table exceeds file-backed data"
    assert not parsed.native.has_export_directory
    assert not hasattr(parsed, "DIRECTORY_ENTRY_EXPORT")
    assert any("export address table extent" in warning for warning in parsed.get_warnings())


def test_export_name_order_holes_and_aliases():
    data = bytearray(Path("testfiles/manatest2.exe").read_bytes())
    pe = pefile.PE(data=data)
    desc = pe.DIRECTORY_ENTRY_EXPORT.struct
    section = pe.sections[-1]
    offset = section.PointerToRawData + section.SizeOfRawData - 128
    rva = pe.get_rva_from_offset(offset)
    struct.pack_into("<5I", data, desc.get_field_absolute_offset("NumberOfFunctions"),
                     4, 3, rva, rva+16, rva+28)
    struct.pack_into("<4I3I3H", data, offset, 4096, 0, 4100, 4104,
                     rva+40, rva+42, rva+44, 2, 0, 2)
    data[offset+40:offset+46] = b"a\0b\0c\0"
    parsed = pefile.PE(data=data)
    assert [(s.name, s.ordinal) for s in parsed.native.exports] == [("a", 3), ("b", 1), ("c", 3), ("", 4)]
    assert parsed.native.exports[2].ordinal_offset == offset + 32
    assert parsed.native.exports[0].address_offset == parsed.native.exports[2].address_offset == offset + 8
    assert [(s.name, s.ordinal) for s in parsed.DIRECTORY_ENTRY_EXPORT.symbols] == [
        (b"a", 3), (b"b", 1), (b"c", 3), (None, 4)]
    data[offset+40] = 0
    empty = pefile.PE(data=data).DIRECTORY_ENTRY_EXPORT.symbols
    assert empty[0].name == b"" and empty[0].name_offset == offset + 40
    assert empty[-1].name is None and empty[-1].name_offset is None
    data[offset+40] = ord("a")
    reference = pytest.importorskip("pefile")
    assert parsed.get_exphash() == reference.PE(data=bytes(data)).get_exphash()


def test_null_callback_array_preserves_tls_header():
    data, pe = image()
    pos = pe.get_offset_from_rva(directory(pe, 9)[0])
    struct.pack_into("<Q", data, pos + 24, 0)
    parsed = pefile.PE(data=data)
    assert parsed.native.tls["address_of_callbacks"] == 0
    assert parsed.native.tls["callbacks"] == []
    assert parsed.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks == 0
    assert parsed.DIRECTORY_ENTRY_TLS.struct.StartAddressOfRawData


def test_native_debug_payloads():
    data, pe = image()
    feature = pe.native.debug_info[1]
    assert len(feature["vc_feature"]) == 5
    assert pe.native.debug_info[2]["contributions"]
    struct.pack_into("<II", data, feature["offset"] + 12, 20, 4)
    struct.pack_into("<I", data, feature["pointer_to_raw_data"], 0x1234)
    parsed = pefile.PE(data=data)
    assert parsed.native.debug_info[1]["ex_dll_characteristics"] == 0x1234
    assert parsed.DIRECTORY_ENTRY_DEBUG[1].entry.ExDllCharacteristics == 0x1234


def test_unknown_codeview_payload_preserves_debug_header():
    data, pe = image()
    pos = pe.native.debug_info[0]["pointer_to_raw_data"]
    data[pos:pos+4] = b"????"
    parsed = pefile.PE(data=data)
    assert parsed.native.debug_info[0]["type"] == 2
    assert not parsed.native.debug_info[0]["payload_decoded"]
    assert "signature" not in parsed.native.debug_info[0]
    assert parsed.DIRECTORY_ENTRY_DEBUG[0].struct.Type == 2
    assert parsed.DIRECTORY_ENTRY_DEBUG[0].entry is None
    assert parsed.DIRECTORY_ENTRY_DEBUG[1].struct.Type == 12


def test_mapped_image_uses_adjusted_virtual_address():
    data, pe = image()
    last = pe.sections[-1]
    struct.pack_into("<I", data, last.get_field_absolute_offset("VirtualAddress"), last.VirtualAddress + 128)
    parsed = pefile.PE(data=data, fast_load=True)
    mapped = parsed.get_memory_mapped_image()
    assert mapped == parsed.native.get_memory_mapped_image()
    assert len(parsed.get_memory_mapped_image(128)) == 128
    assert len(mapped) == last.VirtualAddress + last.SizeOfRawData
    assert mapped[last.VirtualAddress:] == last.get_data()


def test_version_info_length_and_embedded_nul():
    data = bytearray(Path("testfiles/manatest2.exe").read_bytes())
    original = pefile.PE(data=data)
    root = original.VS_VERSIONINFO[0].get_file_offset()
    table = original.FileInfo[0][0].StringTable[0]
    value = table.entries_offsets[b"CompanyName"][1]
    struct.pack_into("<H", data, root, 0)
    struct.pack_into("<H", data, value + 4, 0)
    parsed = pefile.PE(data=data)
    native = parsed.native.parse_version_info(root, original.VS_VERSIONINFO[0].Length)
    assert native["header"]["length"] == 0
    assert native["children"][0]["children"][0]["children"][0]["value_offset"] == value
    assert native["string_table"][0] == ("CompanyName", "ma")
    assert parsed.VS_VERSIONINFO[0].Length == 0
    assert parsed.FileInfo[0][0].StringTable[0].entries[b"CompanyName"] == table.entries[b"CompanyName"][:2]
    assert any("version root" in w for w in parsed.get_warnings())
    struct.pack_into("<H", data, root, 1)
    broken = pefile.PE(data=data)
    assert broken.DIRECTORY_ENTRY_RESOURCE.entries
    assert not hasattr(broken, "FileInfo")
    assert any("Invalid version" in w for w in broken.get_warnings())


def test_empty_import_library_does_not_hide_following_imports():
    data, pe = image()
    original = pe.parse_import_directory(*directory(pe, 1))
    first = original[0].struct
    struct.pack_into("<Q", data, pe.get_offset_from_rva(first.OriginalFirstThunk), 0)
    struct.pack_into("<Q", data, pe.get_offset_from_rva(first.FirstThunk), 0)
    parsed = pefile.PE(data=data)
    assert [lib.dll for lib in parsed.DIRECTORY_ENTRY_IMPORT] == [lib.dll for lib in original[1:]]
    assert parsed.parse_import_directory(*directory(pe, 1), dllnames_only=True)[0].dll == original[0].dll


def test_oversized_resource_count():
    data, pe = image()
    offset = pe.get_offset_from_rva(directory(pe, 2)[0])
    struct.pack_into("<HH", data, offset + 12, 65535, 65535)
    parsed = pefile.PE(data=data)
    assert parsed.native.resources_partial
    assert parsed.native.resource_tree is None
    assert not hasattr(parsed, "DIRECTORY_ENTRY_RESOURCE")
    assert any("entries exceed" in w for w in parsed.get_warnings())


def test_dos_reserved_bytes_are_printable_like_pefile():
    data, pe = image()
    pos = pe.DOS_HEADER.get_field_absolute_offset("e_res2")
    data[pos:pos+3] = b"\x09\x0a\x01"
    parsed = pefile.PE(data=data)
    assert parsed.DOS_HEADER.dump_dict()["e_res2"]["Value"].startswith("\t\n\\x01")


def test_runtime_function_ranges_skip_padding_and_continue():
    data, pe = image()
    pos = pe.get_offset_from_rva(directory(pe, 3)[0])
    records = pe.native.exceptions
    struct.pack_into("<III", data, pos, 0, 0, 0)
    struct.pack_into("<II", data, pos + 12, 0x2000, 0x1000)
    struct.pack_into("<I", data, pos + 28, pe.OPTIONAL_HEADER.SizeOfImage + 1)
    parsed = pefile.PE(data=data)
    assert len(parsed.native.exceptions) == len(records) - 3
    assert parsed.DIRECTORY_ENTRY_EXCEPTION[0].struct.get_file_offset() == pos + 36
    assert sum("invalid x64 runtime function ranges" in w for w in parsed.get_warnings()) == 1


def test_native_offsets_and_relocation_ranges():
    pe = pefile.PE(X64)
    for index, offset in ((1, pe.native.imports[0].image_import_descriptor.offset),
                          (9, pe.native.tls["offset"]), (10, pe.native.load_config["offset"])):
        assert offset == pe.get_offset_from_rva(directory(pe, index)[0])
    rva, size = directory(pe, 5)
    native = pe.native.relocations[0]
    block = pe.DIRECTORY_ENTRY_BASERELOC[0]
    assert block.struct.get_file_offset() == native["offset"] == pe.get_offset_from_rva(rva)
    assert [entry.struct.Data for entry in block.entries] == native["types_offsets"]
    words = pe.parse_relocations(rva + 8, native["page_rva"], native["block_size"] - 8)
    assert [entry.rva for entry in words] == [entry.rva for entry in block.entries]
    assert pe.parse_image_base_relocation_list(rva, size - 1) is not None
    assert any("Incomplete relocation" in w for w in pe.get_warnings())


def test_mapped_section_layouts_and_zero_offset():
    data, pe = image()
    last = pe.sections[-1]
    struct.pack_into("<I", data, last.get_field_absolute_offset("VirtualAddress"), last.VirtualAddress + 128)
    pe = pefile.PE(data=data, fast_load=True)
    layout = pe.native.section_layouts[-1]
    assert layout["offset"] == last.get_file_offset()
    assert layout["rva"] == last.VirtualAddress
    assert pe.native.mapped_rva(layout["raw"]) == layout["rva"]
    assert pe.get_offset_from_rva(layout["rva"]) == layout["raw"]
    assert pe.native.mapped_offset(0) == pe.native.mapped_rva(0) == 0
    assert pe.native.mapped_offset(0xffffffff) is None


def test_directory_status_and_structured_diagnostics():
    data, pe = image()
    debug_rva, _ = directory(pe, 6)
    source = pe.get_offset_from_rva(debug_rva)
    assert pe.native.directory_info[6]["status"] == "parsed"
    assert pe.native.directory_info[6]["entry_offset"] == pe.OPTIONAL_HEADER.DATA_DIRECTORY[6].get_file_offset()
    assert pe.native.directory_info[6]["offset"] == source
    assert pe.native.directory_info[6]["records"] == len(pe.native.debug_info)
    assert pe.native.directory_info[15]["status"] == "absent"
    struct.pack_into("<I", data, source + 24, 0xffffffff)
    native = m.PE.from_bytes(data)
    assert native.directory_info[6]["status"] == "partial"
    assert [d["message"] for d in native.diagnostics] == native.warnings
    error = next(d for d in native.diagnostics if d["directory"] == 6)
    assert error["offset"] == source
    assert error["code"] == "debug" and error["severity"] == "error"
    assert not pe.native.diagnostics
    struct.pack_into("<I", data, pe.OPTIONAL_HEADER.DATA_DIRECTORY[6].get_file_offset() + 4, 1)
    assert m.PE.from_bytes(data).directory_info[6]["status"] == "invalid"


def arm64_image():
    data, pe = image()
    struct.pack_into("<H", data, pe.FILE_HEADER.get_field_absolute_offset("Machine"), 0xaa64)
    rva = directory(pe, 3)[0]
    pos = pe.get_offset_from_rva(rva)
    struct.pack_into("<I", data, pe.OPTIONAL_HEADER.DATA_DIRECTORY[3].get_file_offset() + 4, 32)
    packed = (6 << 23) | (3 << 21) | (1 << 20) | (2 << 16) | (1 << 13) | (8 << 2)
    struct.pack_into("<8I", data, pos, 0x1000, packed | 1, 0x1020, packed | 2,
                     0x1040, rva + 32, 0x1060, rva + 32)
    # Extended header, one epilog scope, two code words and a handler RVA.
    struct.pack_into("<III8sI", data, pos + 32, (1 << 20) | 8, (2 << 16) | 1,
                     (2 << 22) | 5, bytes.fromhex("c0af 42 24 e4 e3e3e3"), 0x1100)
    return data, pos


def test_arm64_exception_views():
    data, pos = arm64_image()
    pe = pefile.PE(data=data)
    records = pe.native.exceptions
    assert pe.native.directory_info[3]["status"] == "parsed"
    assert records[2]["unwind_info"] is records[3]["unwind_info"]
    assert records[2]["unwind_info"]["offset"] == pos + 32
    assert pe.native.architecture == m.PEArchitecture.ARM64
    first, fragment, full, shared = pe.DIRECTORY_ENTRY_EXCEPTION
    assert first.struct.sizeof() == 8
    assert first.struct.UnwindData == records[0]["unwind_data"]
    assert first.EndAddress == 0x1020 and first.unwindinfo.FrameSize == 96
    assert fragment.unwindinfo.Flag == 2 and fragment.unwindinfo.FileOffset == pos + 12
    assert fragment.unwindinfo.FloatRegisters == fragment.unwindinfo.IntegerRegisters == 2
    assert fragment.unwindinfo.H and fragment.unwindinfo.CR == 3
    info = full.unwindinfo
    assert shared.unwindinfo is info and info.ExceptionHandler == 0x1100
    assert info.Epilogs == [(20, 2)] and info.EpilogIndex is None
    assert [code.Operation for code in info.UnwindCodes] == ["alloc_m", "save_fplr", "save_r19r20_x", "end"]
    assert info.UnwindCodes[0].Allocation == 2800
    assert info.UnwindCodes[0].Bytes == bytes.fromhex("c0af")
    summary = pe.report(dump="summary")["Summary"]
    assert summary["Architecture"] == "IMAGE_FILE_MACHINE_ARM64"
    assert summary["ARM64 unwind records"] == "2 full, 1 packed, 1 packed fragments"


@pytest.mark.parametrize("index,word", [
    (32, (1 << 18) | 8),  # reserved version
    (36, 0xffffff),  # truncated extended data
    (40, (1 << 22) | 5),  # epilog points inside alloc_m
    (48, 0xe0e3e3e3),  # missing terminator, truncated alloc_l
])
def test_bad_arm64_xdata_keeps_packed_entries(index, word):
    data, pos = arm64_image()
    struct.pack_into("<I", data, pos + index, word)
    native = m.PE.from_bytes(data)
    assert len(native.exceptions) == 2
    assert native.directory_info[3]["status"] == "partial"
    assert any(d["directory"] == 3 and "ARM64" in d["message"] for d in native.diagnostics)


def test_arm64_single_epilog_and_instruction_boundaries():
    data, pos = arm64_image()
    # Chained sequence followed by an epilog sharing the parent's suffix.
    header = 8 | (1 << 21) | (6 << 22) | (3 << 27)
    code = bytes.fromhex("e5 fc e0000100 e208 e1 e4 0000")
    struct.pack_into("<I12s", data, pos + 32, header, code)
    info = pefile.PE(data=data).DIRECTORY_ENTRY_EXCEPTION[2].unwindinfo
    assert info.EpilogIndex == 6 and not info.Epilogs
    assert [op.Operation for op in info.UnwindCodes] == [
        "end_c", "pac_sign_lr", "alloc_l", "add_fp", "set_fp", "end"
    ]
    assert info.UnwindCodes[2].Allocation == 4096


def test_legacy_vc_feature_has_four_counters():
    data, pe = image()
    debug = pe.native.debug_info[1]
    offset = debug["pointer_to_raw_data"]
    struct.pack_into("<I", data, debug["offset"] + 16, 16)
    struct.pack_into("<5I", data, offset, 1, 27, 24, 2, 0xDEADBEEF)
    parsed = pefile.PE(data=data)
    assert parsed.native.directory_info[6]["status"] == "parsed"
    assert parsed.native.debug_info[1]["vc_feature"] == (1, 27, 24, 2)
    entry = parsed.DIRECTORY_ENTRY_DEBUG[1].entry
    assert (entry.PreVC11, entry.C_Cpp, entry.GS, entry.SDL) == (1, 27, 24, 2)
    assert entry.sizeof() == 16 and not hasattr(entry, "GuardN")
    assert entry.get_field_absolute_offset("SDL") == offset + 12


@pytest.mark.parametrize("size", [15, 17, 18, 19])
def test_truncated_vc_feature_is_not_a_legacy_record(size):
    data, pe = image()
    struct.pack_into("<I", data, pe.native.debug_info[1]["offset"] + 16, size)
    parsed = m.PE.from_bytes(data)
    assert parsed.directory_info[6]["status"] == "partial"
    assert "vc_feature" not in parsed.debug_info[1]


def test_virtual_tail_cannot_alias_following_file_bytes():
    data, pe = image()
    section = pe.sections[2]
    tail = section.VirtualAddress + section.SizeOfRawData
    following = section.PointerToRawData + section.SizeOfRawData
    assert following == pe.sections[3].PointerToRawData
    assert pe.native.rva_to_offset(tail - 1) == following - 1
    assert pe.native.get_data(tail - 1, 8) == data[following-1:following]
    assert pe.native.rva_to_offset(tail) == 0
    assert pe.native.get_data(tail, 4) is None
    assert pe.native.get_bytes_at_offset(following, 4) == data[following:following+4]
    # The next section on disk has its own, different RVA.
    assert pe.native.rva_to_offset(pe.sections[3].VirtualAddress) == following


@pytest.mark.parametrize("index,size", [(0, 40), (2, 16), (5, 12), (6, 28), (9, 40), (10, 64)])
def test_virtual_only_directory_has_no_source_offset(index, size):
    data, pe = image()
    section = pe.sections[2]
    tail = section.VirtualAddress + section.SizeOfRawData
    struct.pack_into("<II", data, pe.OPTIONAL_HEADER.DATA_DIRECTORY[index].get_file_offset(), tail, size)
    if index == 5:
        # Valid-looking relocation bytes belong to the next section on disk.
        struct.pack_into("<IIHH", data, pe.sections[3].PointerToRawData, 0x1000, 12, 0x3008, 0)
    parsed = pefile.PE(data=data)
    status = parsed.native.directory_info[index]
    assert status["offset"] is None and status["status"] == "invalid"
    assert status["records"] == 0
    assert not hasattr(parsed, pefile.DIRECTORY_ENTRY[index][len("IMAGE_"):])


def test_directory_root_cannot_straddle_a_virtual_tail():
    data, pe = image()
    section = pe.sections[2]
    tail = section.VirtualAddress + section.SizeOfRawData
    struct.pack_into("<II", data, pe.OPTIONAL_HEADER.DATA_DIRECTORY[6].get_file_offset(), tail - 27, 28)
    parsed = m.PE.from_bytes(data)
    assert parsed.directory_info[6]["status"] == "invalid"
    assert not parsed.debug_info


def test_resource_in_zero_fill_is_not_a_direct_offset():
    data, pe = image()
    section = pe.sections[0]
    tail = section.VirtualAddress + section.SizeOfRawData
    assert tail + 16 < len(data)
    struct.pack_into("<I", data, section.get_field_absolute_offset("Misc_VirtualSize"), section.SizeOfRawData + 16)
    root = pefile.PE(data=data).DIRECTORY_ENTRY_RESOURCE
    leaf = root.entries[0].directory.entries[0].directory.entries[0].data.struct
    struct.pack_into("<II", data, leaf.get_file_offset(), tail, 16)
    native = m.PE.from_bytes(data)
    assert not native.resources and native.resources_partial
    assert any("file-backed" in message for message in native.warnings)


def test_zero_size_pe32_config_retains_only_the_complete_legacy_prefix():
    data = bytearray(Path("testfiles/manatest.exe").read_bytes())
    original = pefile.PE(data=data)
    slot = original.OPTIONAL_HEADER.DATA_DIRECTORY[10].get_file_offset()
    pos = original.DIRECTORY_ENTRY_LOAD_CONFIG.struct.get_file_offset()
    struct.pack_into("<I", data, slot + 4, 64)
    struct.pack_into("<I", data, pos, 0)
    struct.pack_into("<II", data, pos + 60, 0x401000, 0x402000)
    parsed = pefile.PE(data=data)
    assert parsed.native.directory_info[10]["status"] == "partial"
    cfg = parsed.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert cfg.Size == 0 and cfg.SecurityCookie == 0x401000
    assert not hasattr(cfg, "SEHandlerTable")
    struct.pack_into("<I", data, slot + 4, 60)
    assert m.PE.from_bytes(data).load_config is None


def test_malformed_relocation_identifies_block_size_field():
    data, pe = image()
    pos = pe.native.directory_info[5]["offset"]
    struct.pack_into("<I", data, pos + 4, 9)
    state = m.PE.from_bytes(data).directory_info[5]
    assert state["status"] == "invalid"
    assert state["problem_offset"] == pos + 4
    assert state["reason"] == "invalid relocation block size"


def test_invalid_tls_pointer_identifies_field_and_keeps_header():
    data, pe = image()
    field = pe.native.directory_info[9]["offset"] + 24
    struct.pack_into("<Q", data, field, 1)
    state = m.PE.from_bytes(data).directory_info[9]
    assert state["status"] == "partial" and state["records"] == 1
    assert state["problem_offset"] == field
    assert state["reason"] == "invalid TLS callback pointer"


def test_short_certificate_tail_is_reported_as_file_offset():
    data, pe = image()
    start = len(data)
    struct.pack_into("<II", data, pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].get_file_offset(), start, 19)
    data.extend(struct.pack("<IHH8s3s", 16, 0x200, 2, b"example!", b"end"))
    state = m.PE.from_bytes(data).directory_info[4]
    assert state["status"] == "partial" and state["records"] == 1
    assert state["problem_offset"] == start + 16 and state["problem_rva"] is None
    assert state["reason"] == "incomplete certificate header"


def test_bad_export_ordinal_preserves_unnamed_exports():
    data = bytearray(Path("testfiles/manatest2.exe").read_bytes())
    pe = pefile.PE(data=data)
    pos = pe.get_offset_from_rva(pe.DIRECTORY_ENTRY_EXPORT.struct.AddressOfNameOrdinals)
    struct.pack_into("<H", data, pos, 65535)
    parsed = m.PE.from_bytes(data)
    state = parsed.directory_info[0]
    assert state["status"] == "partial" and parsed.exports
    assert state["reason"] == "export ordinal outside address table"
    assert state["problem_offset"] == pos


def test_short_bound_import_has_a_reason():
    data, pe = image()
    section = pe.sections[0]
    struct.pack_into("<II", data, pe.OPTIONAL_HEADER.DATA_DIRECTORY[11].get_file_offset(),
                     section.VirtualAddress, 7)
    state = m.PE.from_bytes(data).directory_info[11]
    assert state["status"] == "invalid" and state["problem_offset"] == section.PointerToRawData
    assert state["reason"] == "incomplete bound import descriptor"
