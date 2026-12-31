from __future__ import annotations

import hashlib
from pathlib import Path

import manalyze as m


def test_parse_resources() -> None:
    pe = m.PE("testfiles/manatest.exe")
    resources = pe.resources
    assert len(resources) == 1
    res = resources[0]
    assert res.type == "RT_MANIFEST"
    assert res.id == 1
    assert res.name == "1"
    assert res.size == 381
    assert res.codepage == 0
    assert res.offset == 0x2A60
    assert res.language == "English - United States"
    manifest = res.raw_data().decode("utf-8")
    expected = (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>\r\n"
        "<assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>\r\n"
        "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">\r\n"
        "    <security>\r\n"
        "      <requestedPrivileges>\r\n"
        "        <requestedExecutionLevel level='asInvoker' uiAccess='false' />\r\n"
        "      </requestedPrivileges>\r\n"
        "    </security>\r\n"
        "  </trustInfo>\r\n"
        "</assembly>\r\n"
    )
    assert manifest == expected


def test_interpret_manifest() -> None:
    pe = m.PE("testfiles/manatest.exe")
    res = pe.resources[0]
    assert res.type == "RT_MANIFEST"
    manifest = res.interpret_manifest()
    assert manifest is not None
    expected = (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>\r\n"
        "<assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>\r\n"
        "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">\r\n"
        "    <security>\r\n"
        "      <requestedPrivileges>\r\n"
        "        <requestedExecutionLevel level='asInvoker' uiAccess='false' />\r\n"
        "      </requestedPrivileges>\r\n"
        "    </security>\r\n"
        "  </trustInfo>\r\n"
        "</assembly>\r\n"
    )
    assert manifest == expected


def test_extract_manifest() -> None:
    pe = m.PE("testfiles/manatest.exe")
    for res in pe.resources:
        if res.type == "RT_MANIFEST":
            assert res.extract("manifest.xml")
            break

    value = hashlib.sha256(Path("manifest.xml").read_bytes()).hexdigest()
    Path("manifest.xml").unlink()
    assert value == "4bb79dcea0a901f7d9eac5aa05728ae92acb42e0cb22e5dd14134f4421a3d8df"


def check_resource(
    res: m.Resource,
    resource_id: int,
    resource_type: str,
    language: str,
    size: int,
    entropy: float,
) -> None:
    assert res.id == resource_id
    assert res.type == resource_type
    assert res.codepage == 0
    assert res.language == language
    assert res.size == size
    res_entropy = res.entropy
    assert entropy - 0.01 < res_entropy < entropy + 0.01


def test_parse_resources_2() -> None:
    pe = m.PE("testfiles/manatest2.exe")
    resources = pe.resources
    assert len(resources) == 14
    check_resource(resources[0], 102, "RC_DATA", "French - France", 16360, 6.18)
    check_resource(resources[1], 1, "RT_ICON", "English - United States", 0xB13, 7.44)
    check_resource(resources[2], 2, "RT_ICON", "English - United States", 0xEA8, 2.14)
    check_resource(resources[3], 3, "RT_ICON", "English - United States", 0x8A8, 1.94)
    check_resource(resources[4], 4, "RT_ICON", "English - United States", 0x568, 1.24)
    check_resource(resources[5], 5, "RT_ICON", "English - United States", 0xC4A, 7.48)
    check_resource(resources[6], 6, "RT_ICON", "English - United States", 0x4228, 2.58)
    check_resource(resources[7], 7, "RT_ICON", "English - United States", 0x25A8, 2.68)
    check_resource(resources[8], 8, "RT_ICON", "English - United States", 0x10A8, 2.69)
    check_resource(resources[9], 9, "RT_ICON", "English - United States", 0x468, 2.87)
    check_resource(resources[10], 7, "RT_STRING", "German - Germany", 0x76, 4.34)
    check_resource(resources[11], 101, "RT_GROUP_ICON", "English - United States", 0x84, 3.00)
    check_resource(resources[12], 1, "RT_VERSION", "English - United States", 0x2D4, 3.31)
    check_resource(resources[13], 1, "RT_MANIFEST", "English - United States", 0x17D, 4.91)


def test_interpret_stringtable() -> None:
    pe = m.PE("testfiles/manatest2.exe")
    resources = pe.resources
    string_table = resources[10].interpret_string_table()
    assert string_table is not None
    assert len(string_table) == 16
    for idx in range(7):
        assert string_table[idx] == ""
    assert string_table[7] == "Test 1"
    assert string_table[8] == "Test 2"

    expected_bytes = bytes(
        [
            0xE6,
            0x97,
            0xA0,
            0xE6,
            0xB3,
            0x95,
            0xE5,
            0xAF,
            0xB9,
            0x20,
            0x25,
            0x31,
            0x20,
            0xE8,
            0xBF,
            0x9B,
            0xE8,
            0xA1,
            0x8C,
            0xE5,
            0x86,
            0x99,
            0xE6,
            0x93,
            0x8D,
            0xE4,
            0xBD,
            0x9C,
            0xEF,
            0xBC,
            0x8C,
            0xE5,
            0x9B,
            0xA0,
            0xE4,
            0xB8,
            0xBA,
            0xE5,
            0xAE,
            0x83,
            0xE6,
            0x98,
            0xAF,
            0xE5,
            0x8F,
            0xAA,
            0xE8,
            0xAF,
            0xBB,
            0xE6,
            0x96,
            0x87,
            0xE4,
            0xBB,
            0xB6,
            0xE6,
            0x88,
            0x96,
            0xE5,
            0xB7,
            0xB2,
            0xE7,
            0xBB,
            0x8F,
            0xE8,
            0xA2,
            0xAB,
            0xE5,
            0x85,
            0xB6,
            0xE4,
            0xBB,
            0x96,
            0xE4,
            0xBA,
            0xBA,
            0xE6,
            0x89,
            0x93,
            0xE5,
            0xBC,
            0x80,
            0xE3,
            0x80,
            0x82,
        ]
    )
    found_bytes = string_table[9].encode("utf-8")
    assert found_bytes == expected_bytes

    for idx in range(10, 16):
        assert string_table[idx] == ""


def test_interpret_versioninfo() -> None:
    pe = m.PE("testfiles/manatest2.exe")
    resources = pe.resources
    vi = resources[12].interpret_version_info()
    assert vi is not None
    assert vi["header"]["key"] == "VS_VERSION_INFO"
    assert vi["value"]["signature"] == 0xFEEF04BD
    assert vi["value"]["file_flags"] == 0
    assert m.nt.translate_to_flag(vi["value"]["file_type"], m.nt.FIXEDFILEINFO_FILETYPE) == "VFT_APP"
    file_os = m.nt.translate_to_flags(vi["value"]["file_os"], m.nt.FIXEDFILEINFO_FILEOS)
    assert file_os == [
        "VOS_DOS_WINDOWS32",
        "VOS_NT",
        "VOS_NT_WINDOWS32",
        "VOS_WINCE",
        "VOS__WINDOWS32",
    ]

    string_table = vi["string_table"]
    assert string_table[0] == ("CompanyName", "manalyzer.org")
    assert string_table[1] == ("FileDescription", "Manalyze test file.")
    assert string_table[2] == ("FileVersion", "1.0.0.0")
    assert string_table[3] == ("InternalName", "manatest2.exe")
    assert string_table[4] == ("LegalCopyright", "Copyright (C) 2016")
    assert string_table[5] == ("OriginalFilename", "manatest2.exe")
    assert string_table[6] == ("ProductName", "manatest2.exe")
    assert string_table[7] == ("ProductVersion", "1.0.0.0")


def test_interpret_icon() -> None:
    pe = m.PE("testfiles/manatest2.exe")
    for res in pe.resources:
        if res.type == "RT_GROUP_ICON":
            assert res.icon_extract("testfiles/icon.ico", pe.resources)
            break

    value = hashlib.sha1(Path("testfiles/icon.ico").read_bytes()).hexdigest()
    assert Path("testfiles/icon.ico").exists()
    Path("testfiles/icon.ico").unlink()
    assert value == "ef6952d242906001e0d3269e5df0d8e22f3c56d1"
