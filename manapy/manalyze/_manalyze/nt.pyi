from __future__ import annotations
import collections.abc
import typing
def rich_build_name(product: int, build: int) -> str: ...
def translate_to_flag(arg0: int, arg1: collections.abc.Mapping[str, int]) -> typing.Any: ...
def translate_to_flags(arg0: int, arg1: collections.abc.Mapping[str, int]) -> list[str]: ...
BASE_RELOCATION_TYPES: dict[str, int]
CODEPAGES: dict[str, int]
COMP_ID_PRODID: dict[str, int]
COMP_ID_TYPE: dict[int, str]
DEBUG_TYPES: dict[str, int]
DLL_CHARACTERISTICS: dict[str, int]
FIXEDFILEINFO_FILEFLAGS: dict[str, int]
FIXEDFILEINFO_FILEOS: dict[str, int]
FIXEDFILEINFO_FILESUBTYPE_DRV: dict[str, int]
FIXEDFILEINFO_FILESUBTYPE_FONT: dict[str, int]
FIXEDFILEINFO_FILETYPE: dict[str, int]
GLOBAL_FLAGS: dict[str, int]
GUARD_FLAGS: dict[str, int]
HEAP_FLAGS: dict[str, int]
IMAGE_OPTIONAL_HEADER_MAGIC: dict[str, int]
LANG_IDS: dict[str, int]
MACHINE_TYPES: dict[str, int]
ORDINAL_MAP: dict[str, dict[int, str]]
PE_CHARACTERISTICS: dict[str, int]
RESOURCE_TYPES: dict[str, int]
SECTION_CHARACTERISTICS: dict[str, int]
SUBSYSTEMS: dict[str, int]
WIN_CERTIFICATE_REVISIONS: dict[str, int]
WIN_CERTIFICATE_TYPES: dict[str, int]
