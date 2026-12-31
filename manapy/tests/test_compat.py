from pathlib import Path

import pytest

from manalyze import pefile


def test_read_only_api():
    path = Path("testfiles/manatest.exe")
    with pefile.PE(data=path.read_bytes(), fast_load=True) as pe:
        assert pe.OPTIONAL_HEADER.ImageBase == 0x400000
        assert pe.FILE_HEADER.Machine == pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_I386"]
        assert pe.sections[0].Name == b".text\0\0\0"
        assert not hasattr(pe, "DIRECTORY_ENTRY_IMPORT")
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        assert pe.DIRECTORY_ENTRY_IMPORT[0].dll == b"KERNEL32.dll"
        assert pe.DIRECTORY_ENTRY_IMPORT[0].imports[0].name == b"WriteProcessMemory"
        assert not hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG")
        pe.full_load()
        assert pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct.SEHandlerTable == 0x403270
        assert pe.get_word_from_offset(0) == 0x5A4D
        assert pe.get_dword_from_offset(len(path.read_bytes())) is None
        assert not hasattr(pe, "write")
        with pytest.raises(AttributeError):
            pe.OPTIONAL_HEADER.ImageBase = 1
        with pytest.raises(pefile.PEFormatError):
            pe.get_data(0xFFFFFFFF, 4)
    with pytest.raises(pefile.PEFormatError):
        pefile.PE(data=b"invalid")


@pytest.mark.parametrize("filename", ["manatest.exe", "manatest2.exe", "manatest3.exe"])
def test_reference(filename):
    reference = pytest.importorskip("pefile")
    path = "testfiles/" + filename
    with pefile.PE(path) as pe, reference.PE(path) as ref:
        for name in ("DOS_HEADER", "FILE_HEADER", "OPTIONAL_HEADER"):
            actual, expected = getattr(pe, name), getattr(ref, name)
            assert actual.sizeof() == expected.sizeof()
            assert actual.get_file_offset() == expected.get_file_offset()
            for field, in expected.__keys__:
                assert getattr(actual, field) == getattr(expected, field), field
                assert actual.get_field_absolute_offset(field) == expected.get_field_absolute_offset(field)
        assert len(pe.sections) == len(ref.sections)
        for actual, expected in zip(pe.sections, ref.sections):
            assert actual.Name == expected.Name
            assert actual.get_data() == expected.get_data()
            assert actual.get_entropy() == pytest.approx(expected.get_entropy(), abs=1e-5)
            assert actual.get_hash_sha256() == expected.get_hash_sha256()
            assert actual.get_file_offset() == expected.get_file_offset()
        for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
            def imports(image):
                return [(lib.dll, i.name, i.ordinal, i.hint, i.address)
                        for lib in getattr(image, attr, []) for i in lib.imports]
            assert imports(pe) == imports(ref)
        rva = ref.OPTIONAL_HEADER.AddressOfEntryPoint
        offset = ref.get_offset_from_rva(rva)
        assert pe.get_offset_from_rva(rva) == offset
        assert pe.get_rva_from_offset(offset) == rva
        assert pe.get_data(rva) == ref.get_data(rva)
        assert pe.get_data() == ref.get_data()
        assert pe.get_qword_at_rva(rva) == ref.get_qword_at_rva(rva)
        assert pe.get_dword_from_offset(offset) == ref.get_dword_from_offset(offset)
        assert pe.get_string_at_rva(rva) == ref.get_string_at_rva(rva)
        assert pe.parse_rich_header() == ref.parse_rich_header()
        assert pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct.SEHandlerTable == ref.DIRECTORY_ENTRY_LOAD_CONFIG.struct.SEHandlerTable
        for method in ("get_imphash", "get_exphash", "get_rich_header_hash", "get_overlay",
                       "get_resources_strings",
                       "get_overlay_data_start_offset", "generate_checksum", "verify_checksum",
                       "get_memory_mapped_image", "is_exe", "is_dll", "is_driver"):
            assert getattr(pe, method)() == getattr(ref, method)(), method


def _resources(pe):
    for kind in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        for name in kind.directory.entries:
            for leaf in name.directory.entries:
                info = leaf.data.struct
                yield (kind.id, str(kind.name), name.id, leaf.id, leaf.data.lang, leaf.data.sublang,
                       info.OffsetToData, info.Size, pe.get_data(info.OffsetToData, info.Size))


def test_directory_views():
    reference = pytest.importorskip("pefile")
    for filename in ("manatest.exe", "manatest2.exe", "manatest3.exe"):
        path = "testfiles/" + filename
        with pefile.PE(path) as pe, reference.PE(path) as ref:
            assert list(_resources(pe)) == list(_resources(ref))
            assert pe.get_dword_at_rva(0xFFFFFFFF) is None
            assert pe.get_string_u_at_rva(0, 4) == ref.get_string_u_at_rva(0, 4)
            assert pe.has_relocs() == ref.has_relocs()
            assert [d.struct.Type for d in pe.DIRECTORY_ENTRY_DEBUG] == [
                d.struct.Type for d in ref.DIRECTORY_ENTRY_DEBUG]
            if hasattr(ref, "DIRECTORY_ENTRY_EXPORT"):
                assert pe.DIRECTORY_ENTRY_EXPORT.symbols[0].name == ref.DIRECTORY_ENTRY_EXPORT.symbols[0].name
                assert pe.FileInfo[0][0].StringTable[0].entries == ref.FileInfo[0][0].StringTable[0].entries
                assert pe.VS_FIXEDFILEINFO[0].FileVersionMS == ref.VS_FIXEDFILEINFO[0].FileVersionMS
            if hasattr(ref, "DIRECTORY_ENTRY_TLS"):
                assert pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks == ref.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks
