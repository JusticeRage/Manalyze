"""Entry-point signatures must agree for file and byte scans."""
import os
from pathlib import Path
import struct
import subprocess
import sys

import pytest

import manalyze as m
from manalyze import pefile


def test_yara_entry_point(tmp_path):
    rules = tmp_path / "yara_rules"
    rules.mkdir()
    (rules / "peid.yara").write_text("""
import "manape"
rule entry {
    meta:
        packer_name = "entry probe"
    strings:
        $marker = "entry-probe"
        $header = "MZ"
    condition:
        $marker at manape.ep or $header at manape.ep
}
""")
    (rules / "protectors.yara").write_text("rule empty { condition: false }")
    # Exercise file and byte scans in a fresh process with a writable cache.
    subprocess.run([sys.executable, "-c", """
from pathlib import Path
import struct
import sys
import manalyze as m
from manalyze import pefile

data = bytearray(Path("testfiles/manatest3.exe").read_bytes())
pe = pefile.PE(data=data, fast_load=True)
header = pe.OPTIONAL_HEADER
rva = header.AddressOfEntryPoint
offset = pe.get_offset_from_rva(rva)
assert offset != rva
data[offset:offset + 11] = b"entry-probe"
for address, expected in [(rva, True), (rva + 1, False), (0, False), (0x2FFF, False)]:
    struct.pack_into("<I", data, header.get_field_absolute_offset("AddressOfEntryPoint"), address)
    path = Path(sys.argv[1]) / f"{address}.exe"
    path.write_bytes(data)
    for image in (m.PE(str(path)), m.PE.from_bytes(data)):
        assert bool(image.analyze("peid")) == expected, address
""", str(tmp_path)], check=True, env=dict(os.environ, MANALYZE_DATA_DIR=str(tmp_path),
                                         MANALYZE_CACHE_DIR=str(tmp_path / "cache")))


@pytest.mark.parametrize("stub", [
    "83ec045053e801000000cc5889c3402d112233442d556677880599aabbcc803bcc7501c60300",
    "83ec045053e801000000cc588bd840",
    "4883ec085053e801000000cc584889c348ffc0482d11223344482d55667788480599aabbcc803bcc7501c60300",
])
def test_oreans_signature_only_at_entry_point(tmp_path, stub):
    data = bytearray(Path("testfiles/manatest3.exe").read_bytes())
    pe = pefile.PE(data=data, fast_load=True)
    offset = pe.get_offset_from_rva(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    marker = bytes.fromhex(stub)
    for shift in (0, 1):
        data[offset:offset + len(marker) + 1] = marker + b"\0" if not shift else b"\0" + marker
        path = tmp_path / f"loader-{shift}.exe"
        path.write_bytes(data)
        results = m.PE.from_bytes(data).analyze("peid")
        assert m.PE(str(path)).analyze("peid") == results
        assert any("Oreans Themida / WinLicense 2.x" in r.information.values() for r in results) == (shift == 0)


def test_oreans_layout_requires_corroborating_evidence():
    data = bytearray(Path("testfiles/manatest3.exe").read_bytes())
    pe = pefile.PE(data=data)
    sections = pe.sections
    for index, name in [(0, b"   \0    "), (1, b".rsrc   "), (2, b".idata  "),
                        (-2, b"abcdefgh"), (-1, b"ijklmnop")]:
        offset = sections[index].get_file_offset()
        data[offset:offset + 8] = name
    start = sections[0].PointerToRawData
    size = sections[0].SizeOfRawData
    data[start:start + size] = bytes(range(256)) * (size // 256)
    field = pe.OPTIONAL_HEADER.get_field_absolute_offset("AddressOfEntryPoint")
    struct.pack_into("<I", data, field, sections[-1].VirtualAddress)

    def has_hint():
        result, = m.PE.from_bytes(data).analyze("packer")
        return any("Possible Themida" in value for value in result.information.values())

    assert not has_hint()
    # Keep one descriptor and one 64-bit thunk.
    descriptor = pe.get_offset_from_rva(pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress)
    thunk = pe.get_offset_from_rva(pe.DIRECTORY_ENTRY_IMPORT[0].struct.OriginalFirstThunk)
    data[descriptor + 20:descriptor + 40] = bytes(20)
    data[thunk + 8:thunk + 16] = bytes(8)
    assert has_hint()
    struct.pack_into("<I", data, field, sections[-1].VirtualAddress + 1)
    assert not has_hint()


@pytest.mark.parametrize("name", [b".themida", b".winlice", b"WinLicen"])
def test_oreans_section_name(name):
    data = bytearray(Path("testfiles/manatest3.exe").read_bytes())
    offset = pefile.PE(data=data, fast_load=True).sections[-1].get_file_offset()
    data[offset:offset + 8] = name
    result, = m.PE.from_bytes(data).analyze("packer")
    assert "Themida / WinLicense" in result.summary


@pytest.mark.parametrize("name", [b".themida", b".winlice"])
def test_oreans_3_section_signatures(tmp_path, name):
    data = bytearray(Path("testfiles/manatest3.exe").read_bytes())
    pe = pefile.PE(data=data, fast_load=True)

    def rename(index, value):
        offset = pe.sections[index].get_file_offset()
        data[offset:offset + 8] = value

    def matches():
        results = m.PE.from_bytes(data).analyze("peid")
        return any("Oreans Themida / WinLicense 3.x" in r.information.values() for r in results)

    rename(0, b".boot\0\0\0")
    data.extend(name)
    assert not matches()  # Overlay strings are not section headers.
    rename(-1, name)
    assert matches()
    path = tmp_path / "named.exe"
    path.write_bytes(data)
    assert m.PE(str(path)).analyze("peid") == m.PE.from_bytes(data).analyze("peid")

    rename(0, b".text\0\0\0")
    rename(1, b".boot\0\0\0")
    assert not matches()  # Entry point outside .boot.
    rename(1, b" " * 8)
    assert not matches()
    rename(2, b" " * 8)
    assert matches()  # Layout without .boot.
    stub = bytes.fromhex("83ec045053e801000000cc588bd840")
    offset = pe.get_offset_from_rva(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    data[offset:offset + len(stub)] = stub
    assert not matches()  # Prefer the specific 2.x loader.


def test_yara_cache_separates_same_named_rules(tmp_path):
    env = dict(os.environ, MANALYZE_CACHE_DIR=str(tmp_path / "shared"))
    for name in ("first", "second", "first"):
        rules = tmp_path / name / "yara_rules"
        rules.mkdir(parents=True, exist_ok=True)
        path = rules / "compilers.yara"
        if not path.exists():
            path.write_text(f'''
rule compiler {{
    meta:
        description = "{name}"
    strings:
        $mz = "MZ"
    condition:
        $mz at 0
}}
''')
            os.utime(path, (1_600_000_000, 1_600_000_000))
        env["MANALYZE_DATA_DIR"] = str(rules.parent)
        subprocess.run([sys.executable, "-c", """
import sys
import manalyze as m
result, = m.PE("testfiles/manatest3.exe").analyze("compilers")
assert sys.argv[1] in result.information.values(), result
""", name], check=True, env=env)
