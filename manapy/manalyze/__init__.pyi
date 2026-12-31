from typing import Any, Iterable, Iterator
from ._manalyze import (
    PE as PE,
    PEArchitecture as PEArchitecture,
    Section as Section,
    Resource as Resource,
    ImportedLibrary as ImportedLibrary,
    ImportEntry as ImportEntry,
    ExportedFunction as ExportedFunction,
    ImageImportDescriptor as ImageImportDescriptor,
    ImportLoadType as ImportLoadType,
    LogLevel as LogLevel,
    set_log_level as set_log_level,
    get_log_level as get_log_level,
    is_address_in_section as is_address_in_section,
    find_section as find_section,
    hash as hash,
    io as io,
    nt as nt,
    ssdeep as ssdeep,
    utf8 as utf8,
    utils as utils,
)
from .analysis import (
    AnalysisError as AnalysisError,
    PluginResult as PluginResult,
    ThreatLevel as ThreatLevel,
    analyze as analyze,
    available_plugins as available_plugins,
    report as report,
)

class HeaderView:
    def __init__(self, data: dict[str, Any]) -> None: ...
    def to_dict(self) -> dict[str, Any]: ...
    def __getitem__(self, key: str) -> Any: ...
    def __getattr__(self, key: str) -> Any: ...
    def get(self, key: str, default: Any = None) -> Any: ...
    def keys(self) -> Iterable[str]: ...
    def items(self) -> Iterable[tuple[str, Any]]: ...
    def values(self) -> Iterable[Any]: ...
    def __iter__(self) -> Iterator[str]: ...
    def __len__(self) -> int: ...
    def __contains__(self, key: object) -> bool: ...
    def __repr__(self) -> str: ...
