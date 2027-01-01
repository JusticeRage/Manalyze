"""Regression tooling uses local test fixtures and synthetic snapshot metadata."""
import copy
import hashlib
import json
from pathlib import Path
import signal
import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux corpus workers")


@pytest.fixture
def tool(repo_root, monkeypatch):
    monkeypatch.syspath_prepend(str(repo_root / "manapy/tools"))
    import corpus_regression
    return corpus_regression


def test_snapshot_diff(tool):
    row = {"status": "parsed", "goodware": True, "directories": [["invalid", 0], ["parsed", 4]],
           "findings": {"structure": ["NO_OPINION", "old"]}, "cpu_us": 20, "rss_kib": 100}
    before = {"format": 1, "label": "old", "plugins": ["structure"],
              "rows": {"a": row, "b": {"goodware": False, "status": "timeout"}}}
    after = copy.deepcopy(before)
    after["rows"]["a"].update(directories=[["partial", 1], ["parsed", 1]], cpu_us=35,
                              findings={"structure": ["SUSPICIOUS", "new"]})
    after["rows"]["b"]["status"] = "signal 11"
    result = tool.compare(before, after)
    assert result["directory_changes"][0] == {"invalid -> partial": 1, "gained": 1}
    assert result["directory_changes"][1] == {"lost": 3}
    assert result["performance"]["median_cpu_us"] == [20, 35]
    assert result["before"]["goodware_verdicts"]["structure"] == {"NO_OPINION": 1}
    assert result["after"]["verdicts"]["structure"] == {"SUSPICIOUS": 1}
    assert result["goodware_alert_changes"] == {"new": 1}
    assert result["status_changes"] == {"timeout -> signal 11": 1}
    assert result["plugin_changes"]["structure"] == {"NO_OPINION -> SUSPICIOUS": 1}
    after["rows"]["a"]["goodware"] = False
    with pytest.raises(ValueError):
        tool.compare(before, after)


def test_offline_snapshot(repo_root, tmp_path):
    directory = tmp_path / "inputs"
    directory.mkdir()
    data = Path("testfiles/manatest3.exe").read_bytes()
    (directory / "private-name.exe").write_bytes(data)
    (directory / "other").write_bytes(b"other")
    labels = tmp_path / "controls.json"
    digest = hashlib.sha256(data).hexdigest()
    labels.write_text(json.dumps([{"sha256": digest}]))
    cmd = [sys.executable, str(repo_root / "manapy/tools/corpus_regression.py"), "snapshot",
           str(directory), "--label", "test", "--goodware", str(labels)]
    output = subprocess.check_output(cmd, text=True)
    assert digest not in output and "private-name" not in output
    rows = json.loads(output)["rows"].values()
    assert sorted(row["status"] for row in rows) == ["non-MZ", "parsed"]
    assert sum(row["goodware"] for row in rows) == 1
    assert subprocess.run(cmd + ["--plugins", "structure,imports"], capture_output=True).returncode == 0
    for name in ("all", "virustotal"):
        assert subprocess.run(cmd + ["--plugins", name], capture_output=True).returncode == 2


def test_worker_failures_and_large_result(tool):
    tasks = [(Path("testfiles/manatest3.exe"), None)]

    def run(callback):
        (_, result), = tool.run(tasks, 1, 10, 4096, callback)
        return result

    assert run(lambda _: signal.raise_signal(signal.SIGALRM)) == {"status": "timeout"}
    assert run(lambda _: signal.raise_signal(signal.SIGKILL)) == {"status": f"signal {signal.SIGKILL.value}"}
    assert run(lambda _: {"size": "x"*100000}) == {"size": "x"*100000}


def test_pefile_comparison_still_uses_workers(repo_root, tmp_path):
    pytest.importorskip("pefile")
    (tmp_path / "input").write_bytes(Path("testfiles/manatest3.exe").read_bytes())
    output = subprocess.check_output([sys.executable, str(repo_root / "manapy/tools/compare_pefile.py"),
                                      str(tmp_path)])
    assert json.loads(output)["status"] == {"parsed": 1}
