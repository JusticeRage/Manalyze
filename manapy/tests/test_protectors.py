"""Entry-point signatures must agree for file and byte scans."""
import os
from pathlib import Path
import subprocess
import sys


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
    # Data paths and compiled rule caches are process-wide.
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
""", str(tmp_path)], check=True, env=dict(os.environ, MANALYZE_DATA_DIR=str(tmp_path)))
