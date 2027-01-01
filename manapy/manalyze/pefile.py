"""Read-only pefile interface backed by ManaPE. No dependency on pefile."""
from __future__ import annotations

import hashlib
import math
from collections import Counter
import struct
import string
import time
import uuid
from pathlib import Path
from types import MappingProxyType
from typing import Any, Iterable, TYPE_CHECKING

from . import ImportLoadType, PE as NativePE, nt

if TYPE_CHECKING:
    from .analysis import PluginResult, Selection

IMAGE_DOS_SIGNATURE = 0x5A4D
IMAGE_NT_SIGNATURE = 0x4550
IMAGE_NUMBEROF_DIRECTORY_ENTRIES = 16
MAX_SYMBOL_EXPORT_COUNT = 8192
fast_load = False
OPTIONAL_HEADER_MAGIC_PE = 0x10B
OPTIONAL_HEADER_MAGIC_PE_PLUS = 0x20B


class PEFormatError(Exception):
    pass


def power_of_two(val: int) -> bool:
    return val > 0 and val & (val - 1) == 0


def count_zeroes(data: bytes | bytearray) -> int:
    return data.count(0)


def retrieve_flags(flag_dict, flag_filter):
    return [(key, value) for key, value in flag_dict.items()
            if isinstance(key, type(flag_filter)) and key.startswith(flag_filter)]


def two_way_dict(pairs):
    return _lookup(dict(pairs))


def _lookup(table):
    result = dict(table)
    result.update((v, k) for k, v in table.items())
    return result


MACHINE_TYPE = _lookup(nt.MACHINE_TYPES)
IMAGE_CHARACTERISTICS = _lookup(nt.PE_CHARACTERISTICS)
SECTION_CHARACTERISTICS = _lookup(nt.SECTION_CHARACTERISTICS)
DLL_CHARACTERISTICS = _lookup(nt.DLL_CHARACTERISTICS)
SUBSYSTEM_TYPE = _lookup(nt.SUBSYSTEMS)
DEBUG_TYPE = _lookup(nt.DEBUG_TYPES)
RELOCATION_TYPE = _lookup(nt.BASE_RELOCATION_TYPES)
RESOURCE_TYPE = _lookup(nt.RESOURCE_TYPES)
DIRECTORY_ENTRY = _lookup({
    "IMAGE_DIRECTORY_ENTRY_" + name: i for i, name in enumerate(
        "EXPORT IMPORT RESOURCE EXCEPTION SECURITY BASERELOC DEBUG COPYRIGHT GLOBALPTR "
        "TLS LOAD_CONFIG BOUND_IMPORT IAT DELAY_IMPORT COM_DESCRIPTOR RESERVED".split()
    )
})


def _flags(view, table):
    return [key for key, mask in sorted(table.items(), key=lambda pair: pair[1])
            if mask and getattr(view, key, False)]


def _resource_dump(directory, depth=0):
    rows = [directory.struct.dump_dict()]
    for entry in directory.entries:
        row = entry.struct.dump_dict()
        rows.append(row)
        if hasattr(entry, "directory"):
            if entry.id is not None:
                row["Id"] = (entry.id, RESOURCE_TYPE.get(entry.id)) if depth == 0 else entry.id
            rows.append(_resource_dump(entry.directory, depth+1))
        else:
            row.update(entry.data.struct.dump_dict(), LANG=entry.data.lang, SUBLANG=entry.data.sublang)
    return rows


def _dump_lines(value, encoding):
    if isinstance(value, list):
        for entry in value:
            yield from _dump_lines(entry, encoding)
    elif isinstance(value, dict):
        if "Structure" in value:
            yield f"[{value['Structure']}]"
        for field, info in value.items():
            if field == "Structure":
                continue
            if isinstance(info, dict) and "FileOffset" in info:
                raw = info["Value"]
                label = f"0x{raw:X}" if isinstance(raw, int) else raw
                yield f"{info['FileOffset']:<#10x} {info['Offset']:<#5x} {field + ':':<30} {label}"
            else:
                if isinstance(info, bytes):
                    info = info.decode(encoding, "backslashreplace")
                if isinstance(field, bytes):
                    field = field.decode(encoding, "backslashreplace")
                yield f"{field}: {info}"
    else:
        yield str(value)


def _dump_value(key, value):
    if isinstance(value, bytes):
        return "".join(chr(c) if chr(c) in string.printable else f"\\x{c:02x}" for c in value)
    if key in ("TimeDateStamp", "dwTimeStamp"):
        try:
            stamp = time.asctime(time.gmtime(value)) + " UTC"
        except (OverflowError, OSError, ValueError):
            stamp = "INVALID TIME"
        return f"0x{value:<8X} [{stamp}]"
    return value


class _View:
    """Expose fields without suggesting that assignments change the binary."""
    def __init__(self, **fields):
        vars(self).update(fields)

    def __setattr__(self, name, value):
        raise AttributeError(f"{name} is read-only")

    def __delattr__(self, name):
        raise AttributeError(f"{name} is read-only")


class Structure(_View):
    def __init__(self, name, offset, layout, data, *, flags=None):
        # Layouts describe fixed fields only. ManaPE locates the structures and
        # walks variable-length directories. Keep exact byte offsets and padding.
        fields = {}
        offsets = {}
        pos = offset
        for spec in layout.split():
            fmt, names = spec.split(":")
            fmt = "<" + fmt
            try:
                value, = struct.unpack_from(fmt, data, pos)
            except struct.error as exc:
                raise PEFormatError(f"Truncated {name} at {pos}") from exc
            for field in names.split("|"):
                fields[field] = value
                offsets[field] = pos - offset
            pos += struct.calcsize(fmt)
        if flags:
            field, table = flags
            for label, mask in table.items():
                fields[label] = bool(fields[field] & mask)
        super().__init__(name=name, _offset=offset, _offsets=MappingProxyType(offsets),
                         _size=pos - offset, **fields)

    @classmethod
    def _record(cls, name, offset, size, fields):
        """Describe overlapping fields such as flags and bit-packed relocation entries."""
        obj = cls.__new__(cls)
        offsets = {key: pos for key, (pos, _) in fields.items()}
        _View.__init__(obj, name=name, _offset=offset, _size=size, _offsets=MappingProxyType(offsets),
                       **{key: value for key, (_, value) in fields.items()})
        return obj

    def sizeof(self):
        # type: () -> int
        return self._size

    def get_file_offset(self):
        # type: () -> int
        return self._offset

    def get_field_relative_offset(self, field_name):
        return self._offsets[field_name]

    def get_field_absolute_offset(self, field_name):
        return self._offset + self._offsets[field_name]

    def all_zeroes(self):
        for name in self._offsets:
            value = getattr(self, name)
            if isinstance(value, bytes):
                value = any(value)
            if value:
                return False
        return True

    def dump(self, indentation=0):
        return [" " * indentation + line for line in _dump_lines(self.dump_dict(), "ascii")]

    def dump_dict(self):
        return {"Structure": self.name, **{
            k: {"FileOffset": self._offset + off, "Offset": off, "Value": _dump_value(k, getattr(self, k))}
            for k, off in self._offsets.items()
        }}


_UNWIND_OPS = ("PUSH_NONVOL", "ALLOC_LARGE", "ALLOC_SMALL", "SET_FPREG", "SAVE_NONVOL",
               "SAVE_NONVOL_FAR", "EPILOG", "SPARE", "SAVE_XMM128", "SAVE_XMM128_FAR", "PUSH_MACHFRAME")


class _UnwindCode(_View):
    def is_valid(self):
        return self.struct.UnwindOp != 6 or self.get_offset() > 0

    def length_in_code_structures(self, unw_code, unw_info):
        return self.struct.sizeof() // 2


class _Allocation(_UnwindCode):
    def get_alloc_size(self):
        if self.struct.UnwindOp == 2:
            return 8*(self.struct.AllocSizeInQwordsMinus8 + 1)
        if self.struct.OpInfo == 0:
            return 8*self.struct.AllocSizeInQwords
        return self.struct.AllocSize


class _OffsetCode(_UnwindCode):
    def get_offset(self):
        if self.struct.UnwindOp == 6:
            return self.struct.OffsetLow | (getattr(self.struct, "OffsetHigh", 0) << 8)
        if self.struct.UnwindOp == 4:
            return self.struct.OffsetInQwords * 8
        if self.struct.UnwindOp == 8:
            return self.struct.OffsetIn2Qwords * 16
        return self.struct.Offset


class UnwindInfo(Structure):
    def get_chained_function_entry(self):
        return getattr(self, "_chained_entry", None)


_DOS = """
H:e_magic H:e_cblp H:e_cp H:e_crlc H:e_cparhdr H:e_minalloc H:e_maxalloc
H:e_ss H:e_sp H:e_csum H:e_ip H:e_cs H:e_lfarlc H:e_ovno 8s:e_res
H:e_oemid H:e_oeminfo 20s:e_res2 I:e_lfanew
"""
_FILE = """
H:Machine H:NumberOfSections I:TimeDateStamp I:PointerToSymbolTable
I:NumberOfSymbols H:SizeOfOptionalHeader H:Characteristics
"""
_OPTIONAL = """
H:Magic B:MajorLinkerVersion B:MinorLinkerVersion I:SizeOfCode
I:SizeOfInitializedData I:SizeOfUninitializedData I:AddressOfEntryPoint
I:BaseOfCode {base} {ptr}:ImageBase I:SectionAlignment I:FileAlignment
H:MajorOperatingSystemVersion H:MinorOperatingSystemVersion H:MajorImageVersion
H:MinorImageVersion H:MajorSubsystemVersion H:MinorSubsystemVersion I:Reserved1
I:SizeOfImage I:SizeOfHeaders I:CheckSum H:Subsystem H:DllCharacteristics
{ptr}:SizeOfStackReserve {ptr}:SizeOfStackCommit {ptr}:SizeOfHeapReserve
{ptr}:SizeOfHeapCommit I:LoaderFlags I:NumberOfRvaAndSizes
"""
_SECTION = """
8s:Name I:Misc|Misc_PhysicalAddress|Misc_VirtualSize I:VirtualAddress
I:SizeOfRawData I:PointerToRawData I:PointerToRelocations I:PointerToLinenumbers
H:NumberOfRelocations H:NumberOfLinenumbers I:Characteristics
"""


class SectionStructure(Structure):
    Name: bytes
    VirtualAddress: int
    Misc_VirtualSize: int
    SizeOfRawData: int
    PointerToRawData: int
    Characteristics: int
    PointerToRawData_adj: int
    VirtualAddress_adj: int
    next_section_virtual_address: int | None

    def __init__(self, native, offset, data, pe, layout=None):
        super().__init__("IMAGE_SECTION_HEADER", offset, _SECTION, data,
                         flags=("Characteristics", nt.SECTION_CHARACTERISTICS))
        if layout is None:
            layout = next(s for s in pe.native.section_layouts if s["offset"] == offset)
        vars(self).update(_native=native, _data=data, PointerToRawData_adj=layout["raw"],
                          VirtualAddress_adj=layout["rva"], _mapped_size=layout["mapped_size"],
                          next_section_virtual_address=None)

    def get_PointerToRawData_adj(self):
        return self.PointerToRawData_adj

    def get_VirtualAddress_adj(self):
        return self.VirtualAddress_adj

    def contains_offset(self, offset):
        # type: (int) -> bool
        return 0 <= offset - self.PointerToRawData_adj < self.SizeOfRawData

    def contains_rva(self, rva):
        # type: (int) -> bool
        return 0 <= rva - self.VirtualAddress_adj < self._mapped_size

    contains = contains_rva

    def get_offset_from_rva(self, rva):
        # type: (int) -> int
        return self.PointerToRawData_adj + rva - self.VirtualAddress_adj

    def get_rva_from_offset(self, offset):
        # type: (int) -> int
        return self.VirtualAddress_adj + offset - self.PointerToRawData_adj

    def get_data(self, start=None, length=None, ignore_padding=False):
        # type: (int | None, int | None, bool) -> bytes
        first = self.PointerToRawData_adj if start is None else self.get_offset_from_rva(start)
        size = min(self.Misc_VirtualSize, self.SizeOfRawData) if ignore_padding else self.SizeOfRawData
        end = self.PointerToRawData_adj + size
        if length is not None:
            end = min(end, first + length)
        return self._data[first:end] if first >= self.PointerToRawData_adj else b""

    def entropy_H(self, data):
        if not data:
            return 0.0
        frequencies = (count / len(data) for count in Counter(data).values())
        return -sum(p * math.log2(p) for p in frequencies)

    def get_entropy(self):
        # type: () -> float
        return self._native.entropy

    def get_hash_md5(self):
        # type: () -> str
        return hashlib.md5(self.get_data()).hexdigest()

    def get_hash_sha1(self):
        # type: () -> str
        return hashlib.sha1(self.get_data()).hexdigest()

    def get_hash_sha256(self):
        # type: () -> str
        return hashlib.sha256(self.get_data()).hexdigest()

    def get_hash_sha512(self):
        # type: () -> str
        return hashlib.sha512(self.get_data()).hexdigest()


class PE:
    """Read-only compatibility view. fast_load defers Python directory views only."""

    def __init__(self, name: str | Path | None = None, data: bytes | bytearray | memoryview | None = None,
                 fast_load: bool | None = None, max_symbol_exports: int = MAX_SYMBOL_EXPORT_COUNT,
                 max_repeated_symbol: int = 120) -> None:
        self.max_symbol_exports = max_symbol_exports
        self.max_repeated_symbol = max_repeated_symbol
        if fast_load is None:
            fast_load = globals()["fast_load"]
        if (name is None) == (data is None):
            raise ValueError("Provide either name or data")
        if data is None:
            self._data = Path(name).read_bytes()
        else:
            self._data = data if type(data) is bytes else bytes(memoryview(data))
        self.native = NativePE.from_bytes(self._data, str(name) if name is not None else "<memory>")
        if not self.native.is_valid:
            raise PEFormatError("Invalid PE")
        self.PE_TYPE = self.native.optional_header.magic
        self._wide = self.PE_TYPE == OPTIONAL_HEADER_MAGIC_PE_PLUS
        self.DOS_HEADER = Structure("IMAGE_DOS_HEADER", 0, _DOS, self._data)
        start = self.native.dos_header.e_lfanew
        self.NT_HEADERS = Structure("IMAGE_NT_HEADERS", start, "I:Signature", self._data)
        self.FILE_HEADER = Structure("IMAGE_FILE_HEADER", start + 4, _FILE, self._data,
                                     flags=("Characteristics", nt.PE_CHARACTERISTICS))
        opt = start + 24
        layout = _OPTIONAL.format(base="" if self._wide else "I:BaseOfData",
                                  ptr="Q" if self._wide else "I")
        self.OPTIONAL_HEADER = Structure("IMAGE_OPTIONAL_HEADER64" if self._wide else "IMAGE_OPTIONAL_HEADER", opt, layout, self._data,
                                         flags=("DllCharacteristics", nt.DLL_CHARACTERISTICS))
        dirs = opt + self.OPTIONAL_HEADER.sizeof()
        table = opt + self.FILE_HEADER.SizeOfOptionalHeader
        count = min(self.OPTIONAL_HEADER.NumberOfRvaAndSizes, 16, (table - dirs) // 8)
        vars(self.OPTIONAL_HEADER)["DATA_DIRECTORY"] = [
            Structure(DIRECTORY_ENTRY[i], dirs + 8*i, "I:VirtualAddress I:Size", self._data)
            for i in range(count)
        ]
        self._warnings = self.native.warnings
        sections = self.native.sections
        self.sections = [SectionStructure(sections[item["index"]], item["offset"], self._data, self, item)
                         for item in self.native.section_layouts]
        for previous, following in zip(self.sections, self.sections[1:]):
            vars(previous)["next_section_virtual_address"] = following.VirtualAddress
        self.header = self._data[:min((s.PointerToRawData for s in self.sections
                                      if s.PointerToRawData), default=self.OPTIONAL_HEADER.SizeOfHeaders)]
        self._parsed = set()
        self._versions = set()
        if not fast_load:
            self.full_load()

    def __enter__(self) -> PE:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def close(self):
        # type: () -> None
        self.native = None
        self._data = b""
        self.header = b""
        self.sections = []

    def analyze(self, plugins: Selection, **kwargs: Any) -> list[PluginResult]:
        return self.native.analyze(plugins, **kwargs)

    def report(self, **kwargs: Any) -> str | dict[str, Any]:
        return self.native.report(**kwargs)

    def dump_dict(self):
        result = {}
        if self._warnings:
            result["Parsing Warnings"] = self.get_warnings()
        for field in ("DOS_HEADER", "NT_HEADERS", "FILE_HEADER", "OPTIONAL_HEADER"):
            result[field] = getattr(self, field).dump_dict()
        result["Flags"] = _flags(self.FILE_HEADER, nt.PE_CHARACTERISTICS)
        result["DllCharacteristics"] = _flags(self.OPTIONAL_HEADER, nt.DLL_CHARACTERISTICS)
        sections = []
        for section in self.sections:
            data = section.dump_dict()
            data["Flags"] = _flags(section, nt.SECTION_CHARACTERISTICS)
            data["Entropy"] = section.get_entropy()
            for algo in ("md5", "sha1", "sha256", "sha512"):
                data[algo.upper()] = getattr(section, "get_hash_" + algo)()
            sections.append(data)
        result["PE Sections"] = sections
        result["Directories"] = [d.dump_dict() for d in self.OPTIONAL_HEADER.DATA_DIRECTORY]
        if hasattr(self, "VS_VERSIONINFO"):
            versions = []
            for i, root in enumerate(self.VS_VERSIONINFO):
                rows = [root.dump_dict()]
                if i < len(getattr(self, "VS_FIXEDFILEINFO", [])):
                    rows.append(self.VS_FIXEDFILEINFO[i].dump_dict())
                if i < len(getattr(self, "FileInfo", [])):
                    for group in self.FileInfo[i]:
                        entries = [group.dump_dict()]
                        entries.extend(table.entries.copy() for table in getattr(group, "StringTable", []))
                        entries.extend(var.entry.copy() for var in getattr(group, "Var", []))
                        rows.append(entries)
                versions.append(rows)
            result["Version Information"] = versions
        if hasattr(self, "DIRECTORY_ENTRY_EXPORT"):
            exports = self.DIRECTORY_ENTRY_EXPORT
            symbols = [exports.struct.dump_dict()]
            for item in exports.symbols:
                symbol = {"Ordinal": item.ordinal, "RVA": item.address, "Name": item.name}
                if item.forwarder:
                    symbol["Forwarder"] = item.forwarder
                symbols.append(symbol)
            result["Exported symbols"] = symbols
        for key, label in (("IMPORT", "Imported symbols"), ("DELAY_IMPORT", "Delay Imported symbols")):
            modules = getattr(self, "DIRECTORY_ENTRY_" + key, None)
            if modules is None:
                continue
            result[label] = []
            for module in modules:
                rows = [module.struct.dump_dict()]
                for item in module.imports:
                    row = {"DLL": module.dll}
                    if item.import_by_ordinal:
                        row["Ordinal"] = item.ordinal
                    else:
                        row.update(Name=item.name, Hint=item.hint)
                    if item.bound:
                        row["Bound"] = item.bound
                    rows.append(row)
                result[label].append(rows)
        if hasattr(self, "DIRECTORY_ENTRY_BOUND_IMPORT"):
            result["Bound imports"] = [dict(item.struct.dump_dict(), DLL=item.name)
                                       for item in self.DIRECTORY_ENTRY_BOUND_IMPORT]
        if hasattr(self, "DIRECTORY_ENTRY_RESOURCE"):
            result["Resource directory"] = _resource_dump(self.DIRECTORY_ENTRY_RESOURCE)
        for key in ("TLS", "LOAD_CONFIG"):
            directory = getattr(self, "DIRECTORY_ENTRY_" + key, None)
            if directory:
                result[key] = directory.struct.dump_dict()
        if hasattr(self, "DIRECTORY_ENTRY_DEBUG"):
            result["Debug information"] = [
                dict(item.struct.dump_dict(), Type=DEBUG_TYPE.get(item.struct.Type, item.struct.Type))
                for item in self.DIRECTORY_ENTRY_DEBUG]
        if hasattr(self, "DIRECTORY_ENTRY_BASERELOC"):
            blocks = []
            for block in self.DIRECTORY_ENTRY_BASERELOC:
                rows = [block.struct.dump_dict()]
                for entry in block.entries:
                    label = RELOCATION_TYPE.get(entry.type, str(entry.type))
                    rows.append({"RVA": entry.rva, "Type": label.replace("IMAGE_REL_BASED_", "")})
                blocks.append(rows)
            result["Base relocations"] = blocks
        return result

    def dump_info(self, dump=None, encoding="ascii"):
        lines = []
        for label, value in self.dump_dict().items():
            rows = list(_dump_lines(value, encoding))
            if dump is not None:
                dump.add_header(label)
                dump.add_lines(rows)
                dump.add_newline()
            else:
                lines.extend([f"----------{label}----------", "", *rows, ""])
        return dump.get_text() if dump is not None else "\n".join(lines)

    def print_info(self, encoding="utf-8"):
        print(self.dump_info(encoding=encoding))

    def get_warnings(self):
        # type: () -> list[str]
        return list(self._warnings)

    def show_warnings(self):
        for message in self._warnings:
            print(">", message)

    def _warn(self, message):
        if len(self._warnings) < 100 and message not in self._warnings:
            self._warnings.append(message)

    def adjust_PointerToRawData(self, val):
        alignment = self.OPTIONAL_HEADER.FileAlignment
        if alignment >= 512 and alignment & (alignment - 1):
            self._warn(f"FileAlignment {alignment:#x} is not a power of two")
        return NativePE.align_down(val, 512)

    def adjust_SectionAlignment(self, val, section_alignment, file_alignment):
        if section_alignment < 4096 and section_alignment != file_alignment:
            self._warn("SectionAlignment below a page should equal FileAlignment")
        return NativePE.aligned_rva(val, section_alignment, file_alignment)

    def dword_align(self, offset, base):
        return ((offset + base + 3) & 0xfffffffc) - (base & 0xfffffffc)

    def normalize_import_va(self, va):
        rva = va - self.OPTIONAL_HEADER.ImageBase
        return rva if 0 <= rva < self.OPTIONAL_HEADER.SizeOfImage else va

    def get_data_from_word(self, word):
        return struct.pack("<H", word)

    def get_data_from_dword(self, dword):
        return struct.pack("<I", dword & 0xffffffff)

    def get_data_from_qword(self, word):
        return struct.pack("<Q", word)

    def get_section_by_rva(self, rva):
        # type: (int) -> SectionStructure | None
        return next((s for s in self.sections if s.contains_rva(rva)), None)

    def get_section_by_offset(self, offset):
        # type: (int) -> SectionStructure | None
        return next((s for s in self.sections if s.contains_offset(offset)), None)

    def get_offset_from_rva(self, rva):
        # type: (int) -> int
        offset = self.native.mapped_offset(rva) if 0 <= rva < 1 << 64 else None
        if offset is None:
            raise PEFormatError(f"Unmapped RVA {rva:#x}")
        return offset

    get_physical_by_rva = get_offset_from_rva

    def get_rva_from_offset(self, offset):
        # type: (int) -> int | None
        return self.native.mapped_rva(offset) if 0 <= offset < 1 << 64 else None

    def get_data(self, rva=0, length=None):
        # type: (int, int | None) -> bytes
        section = self.get_section_by_rva(rva)
        if section:
            return section.get_data(rva, length)
        offset = self.get_offset_from_rva(rva)
        source = self.header if offset < len(self.header) else self._data
        return source[offset:None if length is None else offset + length]

    def get_bytes_from_data(self, offset, data):
        return bytes(data[offset:])

    def get_string_from_data(self, offset, data):
        return self.get_bytes_from_data(offset, data).split(b"\0", 1)[0]

    def get_string_at_rva(self, rva, max_length=1048576):
        if rva is None:
            return None
        return self.get_data(rva, max_length).split(b"\0", 1)[0]

    def get_string_u_at_rva(self, rva, max_length=65536, encoding=None):
        data = self.get_data(rva, 2 * max_length)
        end = next((i for i in range(0, len(data)-1, 2) if data[i:i+2] == b"\0\0"), len(data))
        return data[:end].decode("utf-16-le", errors="replace").encode(encoding or "utf-8")

    @staticmethod
    def _number(data, offset, size):
        if 0 <= offset <= len(data) - size:
            return int.from_bytes(data[offset:offset+size], "little")
        return None

    def get_word_from_offset(self, offset):
        # type: (int) -> int | None
        return self._number(self._data, offset, 2)

    def get_dword_from_offset(self, offset):
        # type: (int) -> int | None
        return self._number(self._data, offset, 4)

    def get_qword_from_offset(self, offset):
        # type: (int) -> int | None
        return self._number(self._data, offset, 8)

    def get_word_from_data(self, data, offset):
        return self._number(data, offset * 2, 2)

    def get_dword_from_data(self, data, offset):
        return self._number(data, offset * 4, 4)

    def get_qword_from_data(self, data, offset):
        return self._number(data, offset * 8, 8)

    def _number_at_rva(self, rva, size):
        try:
            return self._number(self.get_data(rva, size), 0, size)
        except PEFormatError:
            return None

    def get_word_at_rva(self, rva):
        # type: (int) -> int | None
        return self._number_at_rva(rva, 2)

    def get_dword_at_rva(self, rva):
        # type: (int) -> int | None
        return self._number_at_rva(rva, 4)

    def get_qword_at_rva(self, rva):
        # type: (int) -> int | None
        return self._number_at_rva(rva, 8)

    def full_load(self):
        # type: () -> None
        rich = self.parse_rich_header()
        self.RICH_HEADER = _View(**rich) if rich else None
        self.parse_data_directories()

    def parse_data_directories(self, directories=None, forwarded_exports_only=False, import_dllnames_only=False):
        # type: (int | Iterable[int] | None, bool, bool) -> None
        loaders = {
            0: lambda: self._exports(forwarded_exports_only),
            1: lambda: self._imports(import_dllnames_only),
            2: self._resources,
            3: self._exceptions,
            5: self._relocations,
            6: self._debug,
            9: self._tls,
            10: self._load_config,
            11: self._bound_imports,
            13: self._delay_imports,
        }
        selected = loaders if directories is None else directories
        if isinstance(selected, int):
            selected = [selected]
        for index in selected:
            if index not in loaders or index in self._parsed:
                continue
            if index >= len(self.OPTIONAL_HEADER.DATA_DIRECTORY):
                continue
            directory = self.OPTIONAL_HEADER.DATA_DIRECTORY[index]
            if directory.VirtualAddress:
                try:
                    value = loaders[index]()
                except PEFormatError as exc:
                    self._warn(f"{DIRECTORY_ENTRY[index]}: {exc}")
                    continue
                if value:
                    setattr(self, DIRECTORY_ENTRY[index][len("IMAGE_"):], value)
            if (index == 0 and forwarded_exports_only) or (index == 1 and import_dllnames_only):
                continue
            self._parsed.add(index)

    def _directory_offset(self, index):
        return self.get_offset_from_rva(self.OPTIONAL_HEADER.DATA_DIRECTORY[index].VirtualAddress)

    @staticmethod
    def _library(dll, desc, entries):
        # A resolved name supplements the ordinal. The thunk still imports by ordinal.
        mapping = nt.ORDINAL_MAP.get(dll.lower().decode("ascii", "replace"))
        if mapping is not None:
            for entry in entries:
                if entry.import_by_ordinal:
                    symbol = mapping.get(entry.ordinal, f"ord{entry.ordinal}")
                    vars(entry)["name"] = symbol.encode()
        return _View(dll=dll, struct=desc, imports=entries)

    def _import_entries(self, lib, first):
        width = 8 if self._wide else 4
        entries = []
        for i, entry in enumerate(lib.imports):
            ordinal = entry.address_of_data & 0xFFFF if not entry.name else None
            raw = self._thunk(entry.thunk_offset)
            vars(raw).update(AddressOfData=entry.address_of_data)
            iat = self._thunk(entry.iat_offset) if entry.bound_address else None
            name_rva = entry.address_of_data if ordinal is None else None
            entries.append(_View(
                struct_table=raw, struct_iat=iat, bound=entry.bound_address or None,
                thunk_rva=entry.thunk_rva, thunk_offset=entry.thunk_offset,
                ordinal_offset=entry.thunk_offset, name_offset=self.get_offset_from_rva(name_rva) + 2 if name_rva else None,
                name=entry.name.encode() if entry.name else None,
                ordinal=ordinal, import_by_ordinal=ordinal is not None,
                hint=None if ordinal is not None else entry.hint,
                address=self.OPTIONAL_HEADER.ImageBase + first + width*i,
                hint_name_table_rva=name_rva,
            ))
        return entries

    def _imports(self, dllnames_only=False):
        libraries = []
        layout = "I:OriginalFirstThunk|Characteristics I:TimeDateStamp I:ForwarderChain I:Name I:FirstThunk"
        for lib in self.native.imports:
            if lib.type == ImportLoadType.DELAY_LOADED:
                continue
            desc = Structure("IMAGE_IMPORT_DESCRIPTOR", lib.image_import_descriptor.offset, layout, self._data)
            entries = [] if dllnames_only else self._import_entries(lib, desc.FirstThunk)
            if dllnames_only or entries:
                libraries.append(self._library(lib.name.encode(), desc, entries))
        return libraries

    def _delay_imports(self):
        libraries = []
        delayed = (lib for lib in self.native.imports if lib.type == ImportLoadType.DELAY_LOADED)
        for lib, item in zip(delayed, self.native.delay_load_tables):
            desc = Structure._record("IMAGE_DELAY_IMPORT_DESCRIPTOR", item["offset"], 32, {
                "grAttrs": (0, item["attributes"]), "szName": (4, item["name"]),
                "phmod": (8, item["module_handle"]), "pIAT": (12, item["delay_import_address_table"]),
                "pINT": (16, item["delay_import_name_table"]), "pBoundIAT": (20, item["bound_delay_import_table"]),
                "pUnloadIAT": (24, item["unload_delay_import_table"]), "dwTimeStamp": (28, item["time_stamp"])})
            entries = self._import_entries(lib, desc.pIAT)
            if entries:
                libraries.append(self._library(lib.name.encode(), desc, entries))
        return libraries

    def _exports(self, forwarded_only=False):
        if not self.native.has_export_directory:
            return None
        desc = Structure("IMAGE_EXPORT_DIRECTORY", self.native.export_directory_offset,
                         "I:Characteristics I:TimeDateStamp H:MajorVersion H:MinorVersion I:Name "
                         "I:Base I:NumberOfFunctions I:NumberOfNames I:AddressOfFunctions "
                         "I:AddressOfNames I:AddressOfNameOrdinals", self._data)
        if desc.all_zeroes():
            return None
        # Limit the compatibility view only. ManaPE retains all recovered
        # records and orders named aliases before ordinal-only entries.
        symbols = []
        counts = Counter()
        named = True
        stopped = False
        for item in self.native.exports:
            if forwarded_only and not item.forwarder_bytes:
                continue
            if named and not item.name_offset:
                named = False
                counts.clear()
                stopped = False
            if stopped:
                continue
            key = (item.name_bytes, item.address) if named else item.address
            counts[key] += 1
            if len(counts) > self.max_symbol_exports or counts[key] > (10 if named else self.max_repeated_symbol):
                self._warn("Export view limit reached for " + ("named symbols" if named else "ordinal entries"))
                stopped = True
                continue
            symbols.append(_View(name=item.name_bytes if item.name_offset else None, address=item.address, ordinal=item.ordinal,
                                 ordinal_offset=item.ordinal_offset or None, name_offset=item.name_offset or None,
                                 address_offset=item.address_offset, forwarder=item.forwarder_bytes or None,
                                 forwarder_offset=item.forwarder_offset or None))
        return _View(struct=desc, name=self.native.export_module_name or None, symbols=symbols)

    def parse_sections(self, offset):
        expected = self.OPTIONAL_HEADER.get_file_offset() + self.FILE_HEADER.SizeOfOptionalHeader
        if offset != expected:
            raise PEFormatError("Expected the image's section table offset")
        return expected + 40*len(self.sections)

    def _directory_view(self, index, rva, size, loader):
        # Native views describe the image's declared directories only.
        if index >= len(self.OPTIONAL_HEADER.DATA_DIRECTORY):
            return None
        entry = self.OPTIONAL_HEADER.DATA_DIRECTORY[index]
        if not entry.VirtualAddress:
            return None
        if rva != entry.VirtualAddress or size != entry.Size:
            raise PEFormatError(f"Expected the declared {DIRECTORY_ENTRY[index]} range")
        return loader()

    def parse_exceptions_directory(self, rva, size):
        return self._directory_view(3, rva, size, self._exceptions)

    def parse_directory_bound_imports(self, rva, size):
        return self._directory_view(11, rva, size, self._bound_imports)

    def parse_debug_directory(self, rva, size):
        return self._directory_view(6, rva, size, self._debug)

    def parse_directory_tls(self, rva, size):
        return self._directory_view(9, rva, size, self._tls)

    def parse_directory_load_config(self, rva, size):
        return self._directory_view(10, rva, size, self._load_config)

    def parse_export_directory(self, rva, size, forwarded_only=False):
        return self._directory_view(0, rva, size, lambda: self._exports(forwarded_only))

    def parse_import_directory(self, rva, size, dllnames_only=False):
        return self._directory_view(1, rva, size, lambda: self._imports(dllnames_only))

    def parse_delay_import_directory(self, rva, size):
        return self._directory_view(13, rva, size, self._delay_imports)

    def parse_resource_entry(self, rva):
        desc = Structure("IMAGE_RESOURCE_DIRECTORY_ENTRY", self.get_offset_from_rva(rva),
                         "I:Name I:OffsetToData", self._data)
        vars(desc).update(NameOffset=desc.Name & 0x7fffffff, Id=desc.Name & 0xffff,
                          NameIsString=desc.Name >> 31, DataIsDirectory=desc.OffsetToData >> 31,
                          OffsetToDirectory=desc.OffsetToData & 0x7fffffff)
        return desc

    def parse_resource_data_entry(self, rva):
        return Structure("IMAGE_RESOURCE_DATA_ENTRY", self.get_offset_from_rva(rva),
                         "I:OffsetToData I:Size I:CodePage I:Reserved", self._data)

    def _resources(self):
        directory = self.OPTIONAL_HEADER.DATA_DIRECTORY[2]
        return self.parse_resources_directory(directory.VirtualAddress, directory.Size)

    def parse_resources_directory(self, rva, size=0, base_rva=None, level=0, dirs=None):
        tree = self.native.resource_tree
        if not tree:
            return None
        root = self.OPTIONAL_HEADER.DATA_DIRECTORY[2].VirtualAddress
        if base_rva is not None and base_rva != root:
            raise PEFormatError("Expected the declared resource root")
        seen = set(dirs or ())

        def walk(node, address, kind):
            if address in seen:
                self._warn(f"Repeated resource directory at {address:#x}")
                return None
            seen.add(address)
            header = Structure._record("IMAGE_RESOURCE_DIRECTORY", node["offset"], 16, {
                "Characteristics": (0, node["characteristics"]), "TimeDateStamp": (4, node["timestamp"]),
                "MajorVersion": (8, node["major"]), "MinorVersion": (10, node["minor"]),
                "NumberOfNamedEntries": (12, node["named"]), "NumberOfIdEntries": (14, node["ids"])})
            entries = []
            for item in node["entries"]:
                desc = Structure._record("IMAGE_RESOURCE_DIRECTORY_ENTRY", item["offset"], 8, {
                    "Name": (0, item["name_or_id"]), "OffsetToData": (4, item["target"])})
                vars(desc).update(NameOffset=desc.Name & 0x7fffffff, Id=desc.Name & 0xffff,
                                  NameIsString=desc.Name >> 31, DataIsDirectory=desc.OffsetToData >> 31,
                                  OffsetToDirectory=desc.OffsetToData & 0x7fffffff)
                name, ident = (item["name"], None) if desc.NameIsString else (None, desc.Id)
                if "directory" in item:
                    child = walk(item["directory"], root + desc.OffsetToDirectory, ident if address == root else kind)
                    if child:
                        entries.append(_View(struct=desc, id=ident, name=name, directory=child))
                else:
                    raw = item["data"]
                    data = Structure._record("IMAGE_RESOURCE_DATA_ENTRY", raw["offset"], 16, {
                        "OffsetToData": (0, raw["rva"]), "Size": (4, raw["size"]),
                        "CodePage": (8, raw["code_page"]), "Reserved": (12, raw["reserved"])})
                    leaf = _View(struct=data, lang=desc.Id & 1023, sublang=desc.Id >> 10)
                    entries.append(_View(struct=desc, id=ident, name=name, data=leaf))
                    if kind == 16:
                        try:
                            self.parse_version_information(data)
                        except PEFormatError as exc:
                            self._warn(f"Invalid version information: {exc}")
            return _View(struct=header, entries=entries)

        if rva == root:
            return walk(tree, root, None)
        for group in tree["entries"]:
            if "directory" not in group:
                continue
            kind = group["name_or_id"]
            for item in [group, *group["directory"]["entries"]]:
                if "directory" in item and root + (item["target"] & 0x7fffffff) == rva:
                    return walk(item["directory"], rva, kind)
        return None

    def parse_version_information(self, version_struct):
        start = self.get_offset_from_rva(version_struct.OffsetToData)
        if start in self._versions or len(self._versions) >= 64:
            return
        self._versions.add(start)
        info = self.native.parse_version_info(start, version_struct.Size)
        if info is None:
            self._warn(f"Invalid version information at {start:#x}")
            return
        for warning in info["warnings"]:
            self._warn(warning)

        def header(name, item):
            return Structure._record(name, item["offset"], 6, {
                "Length": (0, item["length"]), "ValueLength": (2, item["value_length"]),
                "Type": (4, item["type"])})

        root = header("VS_VERSIONINFO", info["header"])
        vars(root)["Key"] = info["header"]["key"].encode()
        vars(self).setdefault("VS_VERSIONINFO", []).append(root)
        if info["value"]:
            fields = ("Signature StrucVersion FileVersionMS FileVersionLS ProductVersionMS "
                      "ProductVersionLS FileFlagsMask FileFlags FileOS FileType FileSubtype FileDateMS FileDateLS")
            keys = ("signature struct_version file_version_ms file_version_ls product_version_ms "
                    "product_version_ls file_flags_mask file_flags file_os file_type file_subtype file_date_ms file_date_ls")
            fixed = Structure._record("VS_FIXEDFILEINFO", info["header"]["value_offset"], 52,
                                      {name: (4*i, info["value"][key])
                                       for i, (name, key) in enumerate(zip(fields.split(), keys.split()))})
            vars(self).setdefault("VS_FIXEDFILEINFO", []).append(fixed)
        groups = []
        for child in info["children"]:
            group = header("FileInfo", child)
            vars(group).update(Key=child["key"].encode(), name=child["key"])
            groups.append(group)
            if child["key"] == "StringFileInfo":
                tables = []
                for block in child["children"]:
                    table = header("StringTable", block)
                    values, offsets, lengths = {}, {}, {}
                    for item in block["children"]:
                        label, text = item["key"].encode(), item["text"]
                        values[label] = text.encode()
                        offsets[label] = (item["offset"] + 6, item["value_offset"])
                        lengths[label] = (len(item["key"]), len(text.encode("utf-16le")) // 2)
                    vars(table).update(LangID=block["key"].encode(), entries=values,
                                       entries_offsets=offsets, entries_lengths=lengths)
                    tables.append(table)
                vars(group)["StringTable"] = tables
            elif child["key"] == "VarFileInfo":
                entries = []
                for block in child["children"]:
                    if block["translations"]:
                        var = header("Var", block)
                        language, page = block["translations"][0]
                        vars(var)["entry"] = {block["key"].encode(): f"0x{language:04x} 0x{page:04x}"}
                        entries.append(var)
                vars(group)["Var"] = entries
        if groups:
            vars(self).setdefault("FileInfo", []).append(groups)

    dynamic_relocation_format_by_symbol = {
        3: ("IMAGE_IMPORT_CONTROL_TRANSFER_DYNAMIC_RELOCATION",
            ("I:12,PageRelativeOffset", "I:1,IndirectCall", "I:19,IATIndex")),
        4: ("IMAGE_INDIR_CONTROL_TRANSFER_DYNAMIC_RELOCATION",
            ("H:12,PageRelativeOffset", "H:1,IndirectCall", "H:1,RexWPrefix", "H:1,CfgCheck", "H:1,Reserved")),
        5: ("IMAGE_SWITCHTABLE_BRANCH_DYNAMIC_RELOCATION", ("H:12,PageRelativeOffset", "H:4,RegisterNumber")),
    }

    def parse_relocations(self, data_rva, rva, size):
        return self.parse_relocations_with_format(data_rva, rva, size, None)

    @staticmethod
    def _relocation_width(format):
        width = struct.calcsize("<" + format[1][0].split(":")[0]) if format else 2
        if width not in (2, 4):
            raise ValueError("Expected 16 or 32 bit relocation entries")
        return width

    def parse_relocations_with_format(self, data_rva, rva, size, format):
        width = self._relocation_width(format)
        offset = self.get_offset_from_rva(data_rva)
        values = self.native.read_relocation_entries(offset, size, width)
        return self._relocation_entries(offset, rva, values, format)

    def parse_image_base_relocation_list(self, rva, size, fmt=None):
        directory = self.OPTIONAL_HEADER.DATA_DIRECTORY
        if not fmt and len(directory) > 5 and (rva, size) == (directory[5].VirtualAddress, directory[5].Size):
            return self._relocations()
        blocks, complete = self.native.read_relocation_blocks(
            self.get_offset_from_rva(rva), size, self._relocation_width(fmt))
        if not complete:
            self._warn(f"Incomplete relocation range at {rva:#x}")
        return self._native_blocks(blocks, fmt)

    def parse_relocations_directory(self, rva, size):
        return self.parse_image_base_relocation_list(rva, size)

    def _relocations(self):
        directory = self.OPTIONAL_HEADER.DATA_DIRECTORY[5]
        source = self.native.directory_info[5]["offset"]
        if source is None:
            return []
        offset = self.get_offset_from_rva(directory.VirtualAddress)
        # Preserve the loaded-image view when raw and adjusted layouts differ.
        if offset != source:
            blocks, complete = self.native.read_relocation_blocks(offset, directory.Size)
            if not complete:
                self._warn("Incomplete mapped relocation range")
            return self._native_blocks(blocks)
        return self._native_blocks((b["offset"], b["page_rva"], b["block_size"], b["types_offsets"])
                                   for b in self.native.relocations)

    def has_dynamic_relocs(self):
        return bool(getattr(getattr(self, "DIRECTORY_ENTRY_LOAD_CONFIG", None), "dynamic_relocations", None))

    def parse_dynamic_relocations(self, dynamic_value_reloc_table_offset, dynamic_value_reloc_table_section):
        index = dynamic_value_reloc_table_section
        if not 1 <= index <= len(self.sections):
            return None
        section = sorted(self.sections, key=lambda s: s.get_file_offset())[index-1]
        if not 0 <= dynamic_value_reloc_table_offset < section.SizeOfRawData:
            return None
        expected = section.PointerToRawData + dynamic_value_reloc_table_offset + 8
        records = self.native.dynamic_relocations
        if not records or records[0]["offset"] != expected:
            return None
        return self._dynamic_relocations(records)

    def _dynamic_relocations(self, records=None):
        if records is None:
            records = self.native.dynamic_relocations
        results = []
        ptr = "Q" if self._wide else "I"
        for record in records:
            version, symbol, size = record["version"], record["symbol"], record["size"]
            layout = (f"{ptr}:Symbol I:BaseRelocSize" if version == 1 else
                      f"I:HeaderSize I:FixupInfoSize {ptr}:Symbol I:SymbolGroup I:Flags")
            name = "IMAGE_DYNAMIC_RELOCATION" + ("64" if self._wide else "") + ("_V2" if version == 2 else "")
            desc = Structure(name, record["offset"], layout, self._data)
            start = record["offset"] + record["header_size"]
            if symbol == 7:
                funcs, bdd = self._function_overrides(record)
                results.append(_View(struct=desc, symbol=symbol, func_relocs=funcs, bdd_relocs=bdd))
            else:
                fmt = self.dynamic_relocation_format_by_symbol.get(symbol)
                blocks = self._native_blocks(record["blocks"], fmt)
                results.append(_View(struct=desc, symbol=symbol, relocations=blocks,
                                     data=self._data[start:start+size]))
        return results or None

    def parse_function_override_data(self, rva):
        for record in self.native.dynamic_relocations:
            if record["symbol"] == 7 and self.get_rva_from_offset(record["offset"] + record["header_size"]) == rva:
                return self._function_overrides(record)
        return [], []

    @classmethod
    def _relocation_entries(cls, offset, page, values, fmt=None):
        width = cls._relocation_width(fmt)
        entries = []
        for i, value in enumerate(values):
            pos = offset + i*width
            if fmt:
                # A caller-defined layout names the fields of a native word.
                fields, shift = {}, 0
                for index, spec in enumerate(fmt[1]):
                    bits, name = spec.split(",")
                    count = int(bits.split(":")[1])
                    if count <= 0 or count + shift > 8*width:
                        raise ValueError("Invalid relocation bit field")
                    field = value[index] if isinstance(value, tuple) else (value >> shift) & ((1 << count) - 1)
                    fields[name] = (0, field)
                    shift += count
                item = Structure._record(fmt[0], pos, width, fields)
                entries.append(_View(struct=item, base_rva=page, rva=page + item.PageRelativeOffset))
            else:
                item = Structure._record("IMAGE_BASE_RELOCATION_ENTRY", pos, 2, {"Data": (0, value)})
                entries.append(_View(struct=item, base_rva=page, rva=page + (value & 4095), type=value >> 12))
        return entries

    @classmethod
    def _native_blocks(cls, records, fmt=None):
        blocks = []
        remaining = 262144
        for offset, page, size, values in records:
            if remaining <= 0:
                break
            desc = Structure._record("IMAGE_BASE_RELOCATION", offset, 8,
                                     {"VirtualAddress": (0, page), "SizeOfBlock": (4, size)})
            entries = cls._relocation_entries(offset + 8, page, values[:remaining], fmt)
            blocks.append(_View(struct=desc, entries=entries))
            remaining -= 1 + len(entries)
        return blocks

    def _function_overrides(self, record):
        functions, bdd = [], []
        for pos, original, bdd_offset, rvas, blocks in record["overrides"]:
            desc = Structure("IMAGE_FUNCTION_OVERRIDE_DYNAMIC_RELOCATION", pos,
                             "I:OriginalRva I:BDDOffset I:RvaSize I:BaseRelocSize", self._data)
            functions.append(_View(struct=desc, func_rva=original, override_rvas=rvas,
                                   relocations=self._native_blocks(blocks)))
        for pos, left, right, value in record["bdd"]:
            bdd.append(_View(struct=Structure._record("IMAGE_BDD_DYNAMIC_RELOCATION", pos, 8,
                                                      {"Left": (0, left), "Right": (2, right), "Value": (4, value)})))
        return functions, bdd

    def _bound_imports(self):
        def module(item, ref=False):
            name = "IMAGE_BOUND_FORWARDER_REF" if ref else "IMAGE_BOUND_IMPORT_DESCRIPTOR"
            field = "Reserved" if ref else "NumberOfModuleForwarderRefs"
            desc = Structure(name, item["offset"], f"I:TimeDateStamp H:OffsetModuleName H:{field}", self._data)
            entries = [module(child, True) for child in item["forwarders"]]
            return _View(struct=desc, name=item["name"], entries=entries)
        return [module(item) for item in self.native.bound_imports]

    def _exceptions(self):
        functions = []
        shared = {}
        by_begin = {}
        for record in self.native.exceptions:
            if record.get("architecture") == "arm64":
                rf = Structure("RUNTIME_FUNCTION_ARM64", record["offset"], "I:BeginAddress I:UnwindData", self._data)
                raw = record["unwind_info"]
                if raw["flag"]:
                    info = self._arm64_unwind(raw)
                else:
                    if raw["offset"] not in shared:
                        shared[raw["offset"]] = self._arm64_unwind(raw)
                    info = shared[raw["offset"]]
                functions.append(_View(struct=rf, EndAddress=record["end_address"], unwindinfo=info))
                continue
            rf = Structure("RUNTIME_FUNCTION", record["offset"],
                           "I:BeginAddress I:EndAddress I:UnwindData", self._data)
            if record["unwind_info"] and rf.UnwindData not in shared:
                shared[rf.UnwindData] = self._unwind(record["unwind_info"])
            function = _View(struct=rf, unwindinfo=shared.get(rf.UnwindData))
            by_begin[rf.BeginAddress] = function
            functions.append(function)
        for info in shared.values():
            if hasattr(info, "FunctionEntry"):
                vars(info)["_chained_entry"] = by_begin.get(info.FunctionEntry)
                if info.get_chained_function_entry() is None:
                    self._warn(f"Missing chained runtime function at {info.FunctionEntry:#x}")
        return functions

    @staticmethod
    def _arm64_unwind(raw):
        fields = dict(Flag=raw["flag"], FunctionLength=raw["function_length"], FileOffset=raw["offset"])
        if raw["flag"]:
            return _View(**fields, FrameSize=raw["frame_size"], IntegerRegisters=raw["integer_registers"],
                         FloatRegisters=raw["float_registers"], CR=raw["chain_return"], H=raw["homes_parameters"])
        codes = [_View(Index=i, Operation=op, Bytes=raw["bytecode"][i:i + size], Allocation=allocation)
                 for i, size, op, allocation in raw["codes"]]
        return _View(**fields, Version=raw["version"], ExceptionHandler=raw["handler"],
                     EpilogIndex=raw["single_epilog_index"], Epilogs=raw["epilogs"], UnwindCodes=codes)

    def _unwind(self, raw):
        slots = raw["slots"]
        flags = raw["flags"]
        fields = dict(Version=(0, raw["version"]), Flags=(0, flags),
                      SizeOfProlog=(1, raw["size_of_prolog"]), CountOfCodes=(2, len(slots)),
                      FrameRegister=(3, raw["frame_register"]), FrameOffset=(3, raw["frame_offset"]))
        tail = 4 + 2*((len(slots) + 1) & ~1)
        size = tail
        if flags & 4:
            fields["FunctionEntry"] = (tail, raw["chained_begin"])
            size += 12
        elif flags & 3:
            fields["ExceptionHandler"] = (tail, raw["handler"])
            size += 4
        info = UnwindInfo._record("UNWIND_INFO", raw["offset"], size, fields)
        codes = []
        vars(info).update(UNW_FLAG_EHANDLER=bool(flags & 1), UNW_FLAG_UHANDLER=bool(flags & 2),
                          UNW_FLAG_CHAININFO=bool(flags & 4), UnwindCodes=codes)
        for i, op, operand, code_offset, extra, value, first_epilog in raw["codes"]:
            key = {0: "Reg", 2: "AllocSizeInQwordsMinus8", 4: "Reg", 5: "Reg",
                   8: "Reg", 9: "Reg", 10: "PushErrorCode"}.get(op, "OpInfo")
            attrs = {"CodeOffset": (0, code_offset), "UnwindOp": (1, op), key: (1, operand)}
            if op == 6:
                attrs = {"UnwindOp": (1, op), "OffsetLow": (0, code_offset)}
                if first_epilog:
                    vars(info)["SizeOfEpilog"] = code_offset
                    attrs.update(Size=(0, code_offset), Flags=(1, operand))
                    if extra:
                        attrs.update(OffsetLow=(2, value & 255), OffsetHigh=(3, value >> 12))
                else:
                    attrs["OffsetHigh"] = (1, operand)
            elif extra:
                attr = {1: "AllocSize" if operand else "AllocSizeInQwords", 4: "OffsetInQwords",
                        8: "OffsetIn2Qwords"}.get(op, "Offset")
                attrs[attr] = (2, value)
            code = Structure._record("UNWIND_CODE_" + _UNWIND_OPS[op], raw["offset"] + 4 + 2*i,
                                     2*(extra + 1), attrs)
            view = _Allocation if op in (1, 2) else _OffsetCode if op in (4, 5, 6, 8, 9) else _UnwindCode
            codes.append(view(struct=code))
        return info

    def _debug(self):
        result = []
        payload_budget = 4*1024*1024
        for record in self.native.debug_info:
            desc = Structure._record("IMAGE_DEBUG_DIRECTORY", record["offset"], 28, {
                "Characteristics": (0, record["characteristics"]),
                "TimeDateStamp": (4, record["time_date_stamp"]),
                "MajorVersion": (8, record["major_version"]),
                "MinorVersion": (10, record["minor_version"]),
                "Type": (12, record["type"]),
                "SizeOfData": (16, record["sizeof_data"]),
                "AddressOfRawData": (20, record["address_of_raw_data"]),
                "PointerToRawData": (24, record["pointer_to_raw_data"]),
            })
            offset, size = desc.PointerToRawData, desc.SizeOfData
            entry = None
            if size > payload_budget:
                self._warn("Debug payload view limit reached")
                result.append(_View(struct=desc, entry=None))
                continue
            payload_budget -= size
            if size > len(self._data) - offset:
                self._warn(f"Truncated debug payload at {offset:#x}")
            elif record.get("signature") == "RSDS":
                layout70 = ("4s:CvSignature I:Signature_Data1 H:Signature_Data2 H:Signature_Data3 "
                            "B:Signature_Data4 B:Signature_Data5 6s:Signature_Data6 I:Age")
                entry = Structure("CV_INFO_PDB70", offset, layout70 + f" {size-24}s:PdbFileName", self._data)
                signature = uuid.UUID(bytes_le=record["guid"]).hex.upper()
                vars(entry).update(Signature_Data6_value=int.from_bytes(entry.Signature_Data6, "big"),
                                   Signature_String=signature + f"{entry.Age:X}")
            elif record.get("signature") == "NB10":
                entry = Structure("CV_INFO_PDB20", offset,
                                  f"I:CvHeaderSignature I:CvHeaderOffset I:Signature I:Age {size-16}s:PdbFileName",
                                  self._data)
            elif desc.Type == 4 and record["payload_decoded"]:
                entry = Structure("IMAGE_DEBUG_MISC", offset,
                                  f"I:DataType I:Length B:Unicode B:Reserved1 H:Reserved2 {size-12}s:Data", self._data)
            elif "vc_feature" in record:
                fields = ("PreVC11", "C_Cpp", "GS", "SDL", "GuardN")
                values = record["vc_feature"]
                entry = Structure._record("IMAGE_DEBUG_VC_FEATURE", offset, 4 * len(values),
                                          {fields[i]: (4*i, value) for i, value in enumerate(values)})
            elif "contributions" in record:
                entry = Structure._record("IMAGE_DEBUG_POGO", offset, 4, {"Signature": (0, record["pogo_signature"])})
                vars(entry)["entries"] = [
                    Structure._record("IMAGE_DEBUG_POGO_ENTRY", pos, 8 + len(name),
                                      {"Rva": (0, rva), "Size": (4, length), "Name": (8, name)})
                    for pos, rva, length, name in record["contributions"]]
            elif "ex_dll_characteristics" in record:
                entry = Structure._record("IMAGE_DEBUG_EX_DLLCHARACTERISTICS", offset, 4,
                                          {"ExDllCharacteristics": (0, record["ex_dll_characteristics"])})
            result.append(_View(struct=desc, entry=entry))
        return result

    def _thunk(self, offset):
        width = "Q" if self._wide else "I"
        return Structure("IMAGE_THUNK_DATA", offset,
                         width + ":ForwarderString|Function|Ordinal|AddressOfData", self._data)

    def _iat_entry(self, rva, index, original):
        if not rva:
            return None
        try:
            entry = self._thunk(self.get_offset_from_rva(rva) + index*(8 if self._wide else 4))
        except PEFormatError:
            self._warn("Truncated import address table")
            return None
        return entry if entry.AddressOfData and entry.AddressOfData != original else None

    def get_import_table(self, rva, max_length=None, contains_addresses=False):
        if not rva:
            return []
        start = self.get_offset_from_rva(rva)
        width = 8 if self._wide else 4
        length = len(self._data) - start
        if max_length is not None:
            length = min(length, max_length)
        table = []
        for i in range(min(length // width, 65536)):
            thunk = self._thunk(start + i*width)
            if not thunk.AddressOfData:
                break
            if contains_addresses:
                vars(thunk)["AddressOfData"] = self.normalize_import_va(thunk.AddressOfData)
            table.append(thunk)
        return table

    def parse_imports(self, original_first_thunk, first_thunk, forwarder_chain,
                      max_length=None, contains_addresses=False):
        table = original_first_thunk or first_thunk
        width = 8 if self._wide else 4
        ordinal_bit = 1 << (width*8 - 1)
        imports = []
        for i, thunk in enumerate(self.get_import_table(table, max_length, contains_addresses)):
            value = thunk.AddressOfData
            by_ordinal = bool(value & ordinal_bit)
            pos = None if by_ordinal else self.get_offset_from_rva(value)
            off = thunk.get_file_offset()
            iat = self._iat_entry(first_thunk, i, value)
            imports.append(_View(struct_table=thunk, struct_iat=iat, ordinal_offset=off,
                                 ordinal=value & 0xffff if by_ordinal else None, import_by_ordinal=by_ordinal,
                                 name_offset=None if by_ordinal else pos + 2,
                                 name=None if by_ordinal else self.get_string_at_rva(value+2, 1024),
                                 hint=None if by_ordinal else self.get_word_from_offset(pos),
                                 address=self.OPTIONAL_HEADER.ImageBase + first_thunk + i*width,
                                 bound=iat.AddressOfData if iat else None, hint_name_table_rva=None if by_ordinal else value,
                                 thunk_offset=off, thunk_rva=table + i*width))
        return imports

    def _tls(self):
        tls = self.native.tls
        if tls is None:
            self._warn("Unreadable TLS header")
            return None
        width = 8 if self._wide else 4
        fields = {
            "StartAddressOfRawData": (0, tls["start_address_of_raw_data"]),
            "EndAddressOfRawData": (width, tls["end_address_of_raw_data"]),
            "AddressOfIndex": (2*width, tls["address_of_index"]),
            "AddressOfCallBacks": (3*width, tls["address_of_callbacks"]),
            "SizeOfZeroFill": (4*width, tls["size_of_zero_fill"]),
            "Characteristics": (4*width+4, tls["characteristics"]),
        }
        return _View(struct=Structure._record("IMAGE_TLS_DIRECTORY", tls["offset"], 4*width+8, fields))

    def _load_config(self):
        config = self.native.load_config
        if not config:
            return None
        ptr = "Q" if self._wide else "I"
        affinity = "Q:ProcessAffinityMask I:ProcessHeapFlags" if self._wide else "I:ProcessHeapFlags I:ProcessAffinityMask"
        layout = f"""
        I:Size I:TimeDateStamp H:MajorVersion H:MinorVersion I:GlobalFlagsClear I:GlobalFlagsSet
        I:CriticalSectionDefaultTimeout {ptr}:DeCommitFreeBlockThreshold {ptr}:DeCommitTotalFreeThreshold
        {ptr}:LockPrefixTable {ptr}:MaximumAllocationSize {ptr}:VirtualMemoryThreshold {affinity}
        H:CSDVersion H:DependentLoadFlags {ptr}:EditList {ptr}:SecurityCookie {ptr}:SEHandlerTable
        {ptr}:SEHandlerCount {ptr}:GuardCFCheckFunctionPointer {ptr}:GuardCFDispatchFunctionPointer
        {ptr}:GuardCFFunctionTable {ptr}:GuardCFFunctionCount I:GuardFlags
        H:CodeIntegrityFlags H:CodeIntegrityCatalog I:CodeIntegrityCatalogOffset I:CodeIntegrityReserved
        {ptr}:GuardAddressTakenIatEntryTable {ptr}:GuardAddressTakenIatEntryCount
        {ptr}:GuardLongJumpTargetTable {ptr}:GuardLongJumpTargetCount {ptr}:DynamicValueRelocTable
        {ptr}:CHPEMetadataPointer {ptr}:GuardRFFailureRoutine {ptr}:GuardRFFailureRoutineFunctionPointer
        I:DynamicValueRelocTableOffset H:DynamicValueRelocTableSection H:Reserved2
        {ptr}:GuardRFVerifyStackPointerFunctionPointer I:HotPatchTableOffset I:Reserved3
        {ptr}:EnclaveConfigurationPointer {ptr}:VolatileMetadataPointer {ptr}:GuardEHContinuationTable
        {ptr}:GuardEHContinuationCount {ptr}:GuardXFGCheckFunctionPointer {ptr}:GuardXFGDispatchFunctionPointer
        {ptr}:GuardXFGTableDispatchFunctionPointer {ptr}:CastGuardOsDeterminedFailureMode {ptr}:GuardMemcpyFunctionPointer
        """
        pos = config["offset"]
        available = config["parsed_size"]
        fields = []
        for field in layout.split():
            available -= struct.calcsize("<" + field.split(":")[0])
            if available < 0:
                break
            fields.append(field)
        if fields:
            return _View(struct=Structure("IMAGE_LOAD_CONFIG_DIRECTORY", pos, " ".join(fields), self._data),
                         dynamic_relocations=self._dynamic_relocations())
        return None

    def parse_rich_header(self):
        rich = self.native.rich_header
        if not rich:
            return None
        key = struct.pack("<I", rich["xor_key"])
        start = rich["file_offset"]
        raw = self._data[start:start + 8*(1 + len(rich["values"]))]
        clear = bytes(b ^ key[i % 4] for i, b in enumerate(raw))
        return dict(checksum=rich["xor_key"], key=key, raw_data=raw, clear_data=clear,
                    values=[v for v, in struct.iter_unpack("<I", clear[16:])])

    def get_rich_header_hash(self, algorithm="md5"):
        rich = getattr(self, "RICH_HEADER", None)
        if not rich:
            return ""
        if algorithm not in ("md5", "sha1", "sha256", "sha512"):
            raise ValueError("Invalid hashing algorithm")
        return hashlib.new(algorithm, rich.clear_data).hexdigest()

    def get_resources_strings(self):
        if not hasattr(self, "DIRECTORY_ENTRY_RESOURCE"):
            return []
        return [text for resource in self.native.resources if resource.type == "RT_STRING"
                for text in (resource.interpret_string_table() or []) if text]

    def get_exphash(self):
        # type: () -> str
        exports = getattr(self, "DIRECTORY_ENTRY_EXPORT", None)
        if not exports:
            return ""
        names = [entry.name.lower() for entry in exports.symbols if entry.name is not None]
        return hashlib.md5(b",".join(names)).hexdigest() if names else ""

    def get_imphash(self):
        # type: () -> str
        # The conventional imphash excludes the delay import directory.
        if not hasattr(self, "DIRECTORY_ENTRY_IMPORT"):
            return ""
        names = []
        for lib in self.DIRECTORY_ENTRY_IMPORT:
            dll = lib.dll.lower()
            stem, dot, ext = dll.rpartition(b".")
            if dot and ext in (b"ocx", b"dll", b"sys"):
                dll = stem
            for entry in lib.imports:
                name = entry.name or f"ord{entry.ordinal}".encode()
                names.append(dll + b"." + name.lower())
        return hashlib.md5(b",".join(names)).hexdigest()

    def has_relocs(self):
        # type: () -> bool
        return bool(getattr(self, "DIRECTORY_ENTRY_BASERELOC", None))

    def get_overlay_data_start_offset(self):
        # type: () -> int | None
        # pefile counts certificate data as overlay. Native overlay_bytes skips it.
        ends = [self.OPTIONAL_HEADER.get_file_offset() + self.OPTIONAL_HEADER.sizeof()]
        ends.extend(s.PointerToRawData + s.SizeOfRawData for s in self.sections)
        for index, entry in enumerate(self.OPTIONAL_HEADER.DATA_DIRECTORY):
            if index == 4 or not entry.Size:
                continue
            try:
                ends.append(self.get_offset_from_rva(entry.VirtualAddress) + entry.Size)
            except PEFormatError:
                continue
        end = max((value for value in ends if value <= len(self._data)), default=0)
        return end if end < len(self._data) else None

    def get_overlay(self):
        # type: () -> bytes | None
        offset = self.get_overlay_data_start_offset()
        return None if offset is None else self._data[offset:]

    def trim(self):
        # type: () -> bytes
        return self._data[:self.get_overlay_data_start_offset()]

    def get_memory_mapped_image(self, max_virtual_address=0x10000000, ImageBase=None):
        if ImageBase is not None and ImageBase != self.OPTIONAL_HEADER.ImageBase:
            raise NotImplementedError("Rebasing is outside the read-only API")
        return self.native.get_memory_mapped_image(max_virtual_address)

    def generate_checksum(self):
        # type: () -> int
        field = self.OPTIONAL_HEADER.get_field_absolute_offset("CheckSum")
        total = 0
        for start, end in ((0, field), (field + 4, len(self._data))):
            chunk = memoryview(self._data)[start:end]
            total += sum(v for v, in struct.iter_unpack("<H", chunk[:len(chunk) & ~1]))
            if len(chunk) % 2:
                total += chunk[-1]
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        return total + len(self._data)

    def verify_checksum(self):
        # type: () -> bool
        return self.generate_checksum() == self.OPTIONAL_HEADER.CheckSum

    def is_dll(self):
        # type: () -> bool
        return self.FILE_HEADER.IMAGE_FILE_DLL

    def is_driver(self):
        # type: () -> bool
        self.parse_data_directories([1])
        imports = getattr(self, "DIRECTORY_ENTRY_IMPORT", [])
        drivers = {b"ntoskrnl.exe", b"hal.dll", b"ndis.sys", b"bootvid.dll", b"kdcom.dll"}
        if any(lib.dll.lower() in drivers for lib in imports):
            return True
        return bool(imports and self.OPTIONAL_HEADER.Subsystem in (1, 8)
                    and any(s.Name.rstrip(b"\0").lower() in (b"page", b"paged") for s in self.sections))

    def is_exe(self):
        # type: () -> bool
        return self.FILE_HEADER.IMAGE_FILE_EXECUTABLE_IMAGE and not self.is_dll() and not self.is_driver()
