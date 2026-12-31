from __future__ import annotations

from typing import Any, Iterable, Iterator

from . import _manalyze as _core

PE = _core.PE
PEArchitecture = _core.PEArchitecture
Section = _core.Section
Resource = _core.Resource
ImportedLibrary = _core.ImportedLibrary
ImportEntry = _core.ImportEntry
ExportedFunction = _core.ExportedFunction
ImageImportDescriptor = _core.ImageImportDescriptor
ImportLoadType = _core.ImportLoadType
LogLevel = getattr(_core, "LogLevel", None)
set_log_level = getattr(_core, "set_log_level", None)
get_log_level = getattr(_core, "get_log_level", None)
is_address_in_section = getattr(_core, "is_address_in_section", None)
find_section = getattr(_core, "find_section", None)

hash = getattr(_core, "hash", None)
io = getattr(_core, "io", None)
nt = getattr(_core, "nt", None)
ssdeep = getattr(_core, "ssdeep", None)
utf8 = getattr(_core, "utf8", None)
utils = getattr(_core, "utils", None)

__all__ = [
    "PE",
    "PEArchitecture",
    "Section",
    "Resource",
    "ImportedLibrary",
    "ImportEntry",
    "ExportedFunction",
    "ImageImportDescriptor",
    "ImportLoadType",
]

if hash is not None:
    __all__.append("hash")
if io is not None:
    __all__.append("io")
if nt is not None:
    __all__.append("nt")
if ssdeep is not None:
    __all__.append("ssdeep")
if utf8 is not None:
    __all__.append("utf8")
if utils is not None:
    __all__.append("utils")
if LogLevel is not None:
    __all__.append("LogLevel")
if set_log_level is not None:
    __all__.append("set_log_level")
if get_log_level is not None:
    __all__.append("get_log_level")
if is_address_in_section is not None:
    __all__.append("is_address_in_section")
if find_section is not None:
    __all__.append("find_section")


class HeaderView:
    __slots__ = ("_data",)

    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data

    def to_dict(self) -> dict[str, Any]:
        return self._data

    def __getitem__(self, key: str) -> Any:
        return _wrap_value(self._data[key])

    def __getattr__(self, key: str) -> Any:
        try:
            return _wrap_value(self._data[key])
        except KeyError as exc:
            raise AttributeError(key) from exc

    def get(self, key: str, default: Any = None) -> Any:
        if key in self._data:
            return _wrap_value(self._data[key])
        return default

    def keys(self) -> Iterable[str]:
        return self._data.keys()

    def items(self) -> Iterable[tuple[str, Any]]:
        return ((key, _wrap_value(value)) for key, value in self._data.items())

    def values(self) -> Iterable[Any]:
        return (_wrap_value(value) for value in self._data.values())

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def __contains__(self, key: object) -> bool:
        return key in self._data

    def __repr__(self) -> str:
        return f"HeaderView({self._data!r})"


def _wrap_value(value: Any) -> Any:
    if isinstance(value, dict):
        return HeaderView(value)
    if isinstance(value, list) and value and all(isinstance(v, dict) for v in value):
        return [HeaderView(v) for v in value]
    return value


def _wrap_header(data: dict[str, Any] | None) -> HeaderView | None:
    if data is None:
        return None
    return HeaderView(data)


_PE_dos_header = PE.dos_header
_PE_pe_header = PE.pe_header
_PE_optional_header = PE.optional_header


def _get_dos_header(self) -> HeaderView | None:
    return _wrap_header(_PE_dos_header.__get__(self, PE))


def _get_pe_header(self) -> HeaderView | None:
    return _wrap_header(_PE_pe_header.__get__(self, PE))


def _get_optional_header(self) -> HeaderView | None:
    return _wrap_header(_PE_optional_header.__get__(self, PE))


def _get_dos_header_dict(self) -> dict[str, Any] | None:
    return _PE_dos_header.__get__(self, PE)


def _get_pe_header_dict(self) -> dict[str, Any] | None:
    return _PE_pe_header.__get__(self, PE)


def _get_optional_header_dict(self) -> dict[str, Any] | None:
    return _PE_optional_header.__get__(self, PE)


PE.dos_header = property(_get_dos_header)  # type: ignore[assignment]
PE.pe_header = property(_get_pe_header)  # type: ignore[assignment]
PE.optional_header = property(_get_optional_header)  # type: ignore[assignment]
PE.dos_header_dict = property(_get_dos_header_dict)  # type: ignore[attr-defined]
PE.pe_header_dict = property(_get_pe_header_dict)  # type: ignore[attr-defined]
PE.optional_header_dict = property(_get_optional_header_dict)  # type: ignore[attr-defined]


from .analysis import AnalysisError, PluginResult, ThreatLevel, analyze, available_plugins, report

PE.analyze = analyze
PE.report = report
__all__ += ["AnalysisError", "PluginResult", "ThreatLevel", "available_plugins", "analyze", "report"]
