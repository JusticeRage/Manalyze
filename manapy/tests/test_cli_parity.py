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
    plugins = "imports,mitigation,compilers,packer,strings,findcrypt,overlay,resources,cryptoaddress,peid"
    # Windows signature verification requires a file on disk.
    if sys.platform != "win32":
        plugins += ",authenticode"
    assert set(plugins.split(",")) <= m.available_plugins().keys()
    output = subprocess.check_output([str(cli), "-o", "json", "-p", plugins, "--hashes", "-d", "all", str(path)])
    expected, = json.loads(output).values()
    actual = m.PE.from_bytes(path.read_bytes()).report(plugins=plugins, hashes=True, dump="all")
    compare(actual, expected)
