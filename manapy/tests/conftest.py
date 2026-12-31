from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def chdir_test_dir(repo_root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    test_dir = repo_root / "test"
    monkeypatch.chdir(test_dir)


@pytest.fixture
def setup_files() -> None:
    fox_path = Path("fox")
    empty_path = Path("empty")

    fox_path.write_text("The quick brown fox jumps over the lazy dog", encoding="utf-8")
    empty_path.write_text("", encoding="utf-8")
    try:
        yield
    finally:
        if fox_path.exists():
            fox_path.unlink()
        if empty_path.exists():
            empty_path.unlink()
