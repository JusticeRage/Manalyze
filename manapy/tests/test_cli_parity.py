"""Cross-check installed bindings with a separately built CLI on repository fixtures."""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

import manalyze as m


def compare(actual, expected):
    if isinstance(expected, dict):
        assert actual.keys() == expected.keys()
        for key in expected:
            compare(actual[key], expected[key])
    elif isinstance(expected, list):
        assert len(actual) == len(expected)
        for left, right in zip(actual, expected):
            compare(left, right)
    elif isinstance(expected, float):
        assert actual == pytest.approx(expected, abs=1e-6, rel=1e-5)
    else:
        assert actual == expected


@pytest.mark.skipif(not os.getenv("MANALYZE_TEST_CLI"), reason="Set MANALYZE_TEST_CLI to compare reports")
@pytest.mark.parametrize("filename", ["manatest.exe", "manatest2.exe", "manatest3.exe"])
def test_cli_report(repo_root, filename):
    cli = repo_root / os.environ["MANALYZE_TEST_CLI"]
    path = Path("testfiles") / filename
    plugins = "imports,mitigation,compilers,packer,strings,findcrypt,overlay,resources,cryptoaddress,peid,structure"
    # Windows signature verification requires a file on disk.
    if sys.platform != "win32":
        plugins += ",authenticode"
    assert set(plugins.split(",")) <= m.available_plugins().keys()
    output = subprocess.check_output([str(cli), "-o", "json", "-p", plugins, "--hashes", "-d", "all", str(path)])
    expected, = json.loads(output).values()
    actual = m.PE.from_bytes(path.read_bytes()).report(plugins=plugins, hashes=True, dump="all")
    compare(actual, expected)


@pytest.mark.skipif(not os.getenv("MANALYZE_TEST_CLI"), reason="Set MANALYZE_TEST_CLI to compare reports")
def test_structure_finding_matches_cli(repo_root, tmp_path):
    import struct
    from manalyze import pefile

    cli = repo_root / os.environ["MANALYZE_TEST_CLI"]
    data = bytearray(Path("testfiles/manatest3.exe").read_bytes())
    header = pefile.PE(data=data, fast_load=True).OPTIONAL_HEADER
    struct.pack_into("<I", data, header.get_field_absolute_offset("AddressOfEntryPoint"), 0x2FFF)
    path = tmp_path / "gap.exe"
    path.write_bytes(data)
    output = subprocess.check_output([str(cli), "-o", "json", "-p", "structure", str(path)])
    expected, = json.loads(output).values()
    actual = m.PE.from_bytes(data).report(plugins="structure")
    assert actual["Plugins"]["structure"]["plugin_output"]["Entry point"]
    compare(actual, expected)


@pytest.mark.skipif(not os.getenv("MANALYZE_TEST_CLI"), reason="Set MANALYZE_TEST_CLI to compare reports")
def test_directory_issue_matches_cli(repo_root, tmp_path):
    cli = repo_root / os.environ["MANALYZE_TEST_CLI"]
    data = bytearray(Path("testfiles/manatest3.exe").read_bytes())
    offset = m.PE.from_bytes(data).debug_info[0]["pointer_to_raw_data"]
    data[offset:offset+4] = b"????"
    path = tmp_path / "unknown-codeview.exe"
    path.write_bytes(data)
    expected, = json.loads(subprocess.check_output([str(cli), "-o", "json", "-p", "structure", str(path)])).values()
    actual = m.PE.from_bytes(data).report(plugins="structure")
    message, = actual["Plugins"]["structure"]["plugin_output"]["Incomplete analysis"]
    assert "unrecognized CodeView signature" in message and "declared slots" in message
    compare(actual, expected)
