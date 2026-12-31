"""Access Manalyze's native plugins and formatters in process."""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Union

from . import _manalyze as _core


Selection = Union[str, Iterable[str]]
Config = Mapping[str, Mapping[str, Union[str, int, float]]]
Directory = Union[str, Path]


class ThreatLevel(IntEnum):
    SAFE = 0
    NO_OPINION = 1
    SUSPICIOUS = 2
    MALICIOUS = 3


@dataclass(frozen=True)
class PluginResult:
    plugin: str
    verdict: ThreatLevel
    summary: str
    information: Any


class AnalysisError(RuntimeError):
    """The native engine could not perform the requested analysis."""


def _initialize() -> None:
    _core._initialize_analysis(str(Path(_core.__file__).resolve().parent))


def available_plugins() -> Dict[str, str]:
    """Return IDs and descriptions from the native plugin registry."""
    _initialize()
    return _core._available_plugins()


def _selection(values: Selection) -> List[str]:
    if isinstance(values, str):
        values = values.split(",")
    names = list(values)
    if not names or any(not re.fullmatch(r"[\w][\w.-]*", name) for name in names):
        raise ValueError("Expected one or more names")
    return names


def _options(config: Optional[Config]) -> Dict[str, Dict[str, str]]:
    if config is None:
        return {}
    if not isinstance(config, Mapping):
        raise TypeError("config must map plugin names to option dictionaries")
    known = _core._available_plugins()
    result: Dict[str, Dict[str, str]] = {}
    for plugin, settings in config.items():
        if plugin not in known:
            raise ValueError(f"Unknown plugin in config: {plugin}")
        if not isinstance(settings, Mapping):
            raise TypeError(f"Expected a mapping of options for {plugin}")
        result[plugin] = {}
        for key, value in settings.items():
            if not isinstance(key, str) or not key or not isinstance(value, (str, int, float)):
                raise TypeError("Expected nonempty option names and scalar values")
            result[plugin][key] = str(value).lower() if isinstance(value, bool) else str(value)
    return result


def _config(pe: _core.PE, config_dir: Optional[Directory]) -> str:
    if not pe.is_valid:
        raise ValueError("Cannot analyze an invalid PE")
    if config_dir is None:
        return ""
    directory = Path(config_dir).resolve()
    if not directory.is_dir():
        raise ValueError("config_dir must be a directory")
    return str(directory)


def report(pe: _core.PE, *, plugins: Optional[Selection] = None, dump: Optional[Selection] = None,
           hashes: bool = False, extract: Optional[Directory] = None, output: str = "json",
           config_dir: Optional[Directory] = None, config: Optional[Config] = None) -> Union[str, Dict[str, Any]]:
    """Return one file's report as a dictionary or raw text. No plugins by default."""
    if output not in ("raw", "json"):
        raise ValueError("output must be 'raw' or 'json'")
    selected = [] if plugins is None else _selection(plugins)
    categories = [] if dump is None else _selection(dump)
    directory = _config(pe, config_dir)
    destination = "" if extract is None else str(Path(extract).resolve())
    _initialize()
    overrides = _options(config)
    try:
        return _core._report(pe, selected, categories, hashes, destination, output == "raw", directory, overrides)
    except (ValueError, RuntimeError) as exc:
        raise AnalysisError(str(exc)) from exc


def analyze(pe: _core.PE, plugins: Selection, *, config_dir: Optional[Directory] = None,
            config: Optional[Config] = None) -> List[PluginResult]:
    """Run selected plugins on this PE and return those with findings."""
    if plugins is None:
        raise ValueError("Select the plugins to run")
    selected = _selection(plugins)
    directory = _config(pe, config_dir)
    _initialize()
    overrides = _options(config)
    try:
        results = _core._analyze(pe, selected, directory, overrides)
    except (ValueError, RuntimeError) as exc:
        raise AnalysisError(str(exc)) from exc
    return [
        PluginResult(name, ThreatLevel(item["level"]), item.get("summary", ""), item["plugin_output"])
        for name, item in results.items()
    ]
