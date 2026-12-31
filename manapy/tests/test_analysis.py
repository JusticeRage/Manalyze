import hashlib
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

import manalyze as m
from manalyze import pefile


@pytest.fixture(autouse=True)
def native_only(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Native analysis must not launch a CLI or stage a PE")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(tempfile, "TemporaryDirectory", forbidden)
    monkeypatch.setenv("PATH", "")


def test_analysis():
    assert {"imports", "mitigation", "compilers", "packer"} <= m.available_plugins().keys()
    pe = m.PE("testfiles/manatest.exe")
    results = pe.analyze(["imports", "mitigation"])
    by_name = {r.plugin: r for r in results}
    assert by_name["imports"].verdict == m.ThreatLevel.MALICIOUS
    assert "WriteProcessMemory" in by_name["imports"].information["Code injection capabilities"]
    assert by_name["mitigation"].summary
    assert pe.report(hashes=True)["Hashes"]["Imports Hash"] == m.hash.hash_imports(pe)
    assert pe.report(plugins="imports")["Plugins"]["imports"]["plugin_output"] == by_name["imports"].information


def test_analysis_in_memory():
    data = Path("testfiles/manatest.exe").read_bytes()
    with pefile.PE(data=data) as pe:
        assert pe.analyze(plugins="imports")[0].plugin == "imports"
        assert "Summary" in pe.report(output="raw")
        assert pe.report(output="raw").startswith("* Manalyze ")
        with pytest.raises(m.AnalysisError):
            pe.analyze("nonexistent")
        with pytest.raises(m.AnalysisError):
            pe.report(dump="nonexistent")
        with pytest.raises(ValueError):
            pe.analyze([])


def test_memory_display_name_is_not_a_source():
    data = Path("testfiles/manatest.exe").read_bytes()
    memory = m.PE.from_bytes(data, name_hint="testfiles/manatest3.exe")
    file = m.PE("testfiles/manatest.exe")
    assert memory.report(hashes=True)["Hashes"]["SHA256"] == hashlib.sha256(data).hexdigest()
    plugins = ["compilers", "strings", "packer", "imports", "mitigation", "resources"]
    if sys.platform != "win32" and "authenticode" in m.available_plugins():
        plugins.append("authenticode")
    assert memory.analyze(plugins) == file.analyze(plugins)


def test_packaged_compiler_rules():
    pe = m.PE.from_bytes(Path("testfiles/manatest3.exe").read_bytes())
    assert pe.analyze("compilers")[0].plugin == "compilers"


@pytest.mark.parametrize("option", ["executable", "timeout"])
def test_analysis_rejects_process_options(option):
    pe = m.PE("testfiles/manatest.exe")
    for call, args in [(m.available_plugins, ()), (pe.analyze, ("imports",)), (pe.report, ())]:
        with pytest.raises(TypeError, match=option):
            call(*args, **{option: None})


def test_config_per_call(tmp_path):
    pe = m.PE("testfiles/manatest.exe")
    (tmp_path / "manalyze.conf").write_text("packer.min_imports = 10000\n")
    assert pe.analyze("packer", config_dir=tmp_path)
    assert not pe.analyze("packer", config_dir=tmp_path.parent)


def test_report_and_extraction(tmp_path):
    pe = m.PE("testfiles/manatest.exe")
    report = pe.report(dump=["summary", "rich"], extract=tmp_path)
    assert "Summary" in report and "RICH Header" in report
    assert next(tmp_path.glob("*.xml")).read_bytes() == pe.resources[0].raw_data()
    assert next(tmp_path.glob("*.p7b")).stat().st_size > 0


def test_repeated_analysis_from_threads():
    pe = m.PE.from_bytes(Path("testfiles/manatest.exe").read_bytes())
    with ThreadPoolExecutor(max_workers=3) as pool:
        reports = list(pool.map(lambda _: pe.report(plugins="imports", hashes=True), range(6)))
    assert all(report == reports[0] for report in reports)


def test_plugin_options(tmp_path):
    pe = m.PE("testfiles/manatest.exe")
    options = {"packer": {"min_imports": 10000}}
    assert not pe.analyze("packer")
    assert pe.analyze("packer", config=options)
    assert not pe.analyze("packer")
    (tmp_path / "manalyze.conf").write_text("packer.min_imports = 0\n")
    assert "packer" in pe.report(plugins="packer", config_dir=tmp_path, config=options)["Plugins"]
    assert not pe.analyze("packer", config_dir=tmp_path)
    with pytest.raises(ValueError):
        pe.analyze("packer", config={"missing": {}})
    with pytest.raises(TypeError):
        pe.analyze("packer", config={"packer": {"min_imports": None}})
