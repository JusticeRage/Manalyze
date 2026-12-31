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

from . import ImportLoadType, PE as NativePE, nt

OPTIONAL_HEADER_MAGIC_PE = 0x10B
OPTIONAL_HEADER_MAGIC_PE_PLUS = 0x20B


class PEFormatError(Exception):
    pass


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
        return self._size

    def get_file_offset(self):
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
    def __init__(self, native, offset, data, pe):
        super().__init__("IMAGE_SECTION_HEADER", offset, _SECTION, data,
                         flags=("Characteristics", nt.SECTION_CHARACTERISTICS))
        alignment = pe.OPTIONAL_HEADER.SectionAlignment
        raw = pe.adjust_PointerToRawData(self.PointerToRawData)
        if alignment < 4096 and self.PointerToRawData == self.VirtualAddress:
            raw = self.VirtualAddress
        virtual = pe.adjust_SectionAlignment(self.VirtualAddress, alignment, pe.OPTIONAL_HEADER.FileAlignment)
        vars(self).update(_native=native, _data=data, PointerToRawData_adj=raw,
                          VirtualAddress_adj=virtual, next_section_virtual_address=None)

    def get_PointerToRawData_adj(self):
        return self.PointerToRawData_adj

    def get_VirtualAddress_adj(self):
        return self.VirtualAddress_adj

    def contains_offset(self, offset):
        return 0 <= offset - self.PointerToRawData_adj < self.SizeOfRawData

    def contains_rva(self, rva):
        size = self.Misc_VirtualSize
        if self.SizeOfRawData <= len(self._data) - self.PointerToRawData_adj:
            size = max(size, self.SizeOfRawData)
        if self.next_section_virtual_address and self.next_section_virtual_address > self.VirtualAddress:
            size = min(size, self.next_section_virtual_address - self.VirtualAddress_adj)
        return 0 <= rva - self.VirtualAddress_adj < size

    contains = contains_rva

    def get_offset_from_rva(self, rva):
        return self.PointerToRawData_adj + rva - self.VirtualAddress_adj

    def get_rva_from_offset(self, offset):
        return self.VirtualAddress_adj + offset - self.PointerToRawData_adj

    def get_data(self, start=None, length=None, ignore_padding=False):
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
        return self._native.entropy

    def get_hash_md5(self):
        return hashlib.md5(self.get_data()).hexdigest()

    def get_hash_sha1(self):
        return hashlib.sha1(self.get_data()).hexdigest()

    def get_hash_sha256(self):
        return hashlib.sha256(self.get_data()).hexdigest()

    def get_hash_sha512(self):
        return hashlib.sha512(self.get_data()).hexdigest()


class PE:
    """Read-only compatibility view. fast_load defers Python directory views only."""

    def __init__(self, name=None, data=None, fast_load=False):
        if (name is None) == (data is None):
            raise ValueError("Provide either name or data")
        self._data = Path(name).read_bytes() if data is None else bytes(memoryview(data))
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
        self.sections = [SectionStructure(section, table + 40*i, self._data, self)
                         for i, section in enumerate(self.native.sections)]
        self.sections.sort(key=lambda s: s.VirtualAddress)
        for previous, following in zip(self.sections, self.sections[1:]):
            vars(previous)["next_section_virtual_address"] = following.VirtualAddress
        self.header = self._data[:min((s.PointerToRawData for s in self.sections
                                      if s.PointerToRawData), default=self.OPTIONAL_HEADER.SizeOfHeaders)]
        self._parsed = set()
        self._versions = set()
        if not fast_load:
            self.full_load()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self.native = None
        self._data = b""
        self.header = b""
        self.sections = []

    def analyze(self, plugins, **kwargs):
        return self.native.analyze(plugins, **kwargs)

    def report(self, **kwargs):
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
        return val & ~511

    def adjust_SectionAlignment(self, val, section_alignment, file_alignment):
        if section_alignment < 4096 and section_alignment != file_alignment:
            self._warn("SectionAlignment below a page should equal FileAlignment")
        alignment = file_alignment if section_alignment < 4096 else section_alignment
        return val - val % alignment if alignment else val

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
        return next((s for s in self.sections if s.contains_rva(rva)), None)

    def get_section_by_offset(self, offset):
        return next((s for s in self.sections if s.contains_offset(offset)), None)

    def get_offset_from_rva(self, rva):
        section = self.get_section_by_rva(rva)
        if section:
            return section.get_offset_from_rva(rva)
        if 0 <= rva < len(self._data):
            return rva
        raise PEFormatError(f"Unmapped RVA {rva:#x}")

    get_physical_by_rva = get_offset_from_rva

    def get_rva_from_offset(self, offset):
        section = self.get_section_by_offset(offset)
        if section:
            return section.get_rva_from_offset(offset)
        if not self.sections or offset < self.sections[0].VirtualAddress:
            return offset
        return None

    def get_data(self, rva=0, length=None):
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
        return self._number(self._data, offset, 2)

    def get_dword_from_offset(self, offset):
        return self._number(self._data, offset, 4)

    def get_qword_from_offset(self, offset):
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
        return self._number_at_rva(rva, 2)

    def get_dword_at_rva(self, rva):
        return self._number_at_rva(rva, 4)

    def get_qword_at_rva(self, rva):
        return self._number_at_rva(rva, 8)

    def full_load(self):
        rich = self.parse_rich_header()
        self.RICH_HEADER = _View(**rich) if rich else None
        self.parse_data_directories()

    def parse_data_directories(self, directories=None, forwarded_exports_only=False, import_dllnames_only=False):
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

    def _imports(self, dllnames_only=False):
        libraries = []
        width = 8 if self._wide else 4
        layout = "I:OriginalFirstThunk|Characteristics I:TimeDateStamp I:ForwarderChain I:Name I:FirstThunk"
        pos = self._directory_offset(1)
        for lib in self.native.imports:
            if lib.type == ImportLoadType.DELAY_LOADED:
                continue
            desc = Structure("IMAGE_IMPORT_DESCRIPTOR", pos, layout, self._data)
            pos += desc.sizeof()
            first = desc.FirstThunk
            table = desc.OriginalFirstThunk or first
            entries = []
            for i, entry in enumerate([] if dllnames_only else lib.imports):
                ordinal = entry.address_of_data & 0xFFFF if not entry.name else None
                thunk = table + width*i
                off = self.get_offset_from_rva(thunk)
                raw = self._thunk(off)
                iat = self._iat_entry(first, i, raw.AddressOfData)
                name_rva = entry.address_of_data if ordinal is None else None
                entries.append(_View(
                    struct_table=raw, struct_iat=iat, bound=iat.AddressOfData if iat else None,
                    thunk_rva=thunk, thunk_offset=off,
                    ordinal_offset=off, name_offset=self.get_offset_from_rva(name_rva) + 2 if name_rva else None,
                    name=entry.name.encode() if entry.name else None,
                    ordinal=ordinal, import_by_ordinal=ordinal is not None,
                    hint=None if ordinal is not None else entry.hint,
                    address=self.OPTIONAL_HEADER.ImageBase + first + width*i,
                    hint_name_table_rva=name_rva,
                ))
            if dllnames_only or entries:
                libraries.append(self._library(lib.name.encode(), desc, entries))
        return libraries

    def _delay_imports(self):
        # ManaPE exposes the first delay descriptor. The pefile view needs every DLL.
        directory = self.OPTIONAL_HEADER.DATA_DIRECTORY[13]
        start = self._directory_offset(13)
        layout = "I:grAttrs I:szName I:phmod I:pIAT I:pINT I:pBoundIAT I:pUnloadIAT I:dwTimeStamp"
        width = 8 if self._wide else 4
        libraries = []
        remaining = 65536
        extent = min(len(self._data) - start, directory.Size or 32, 4096*32)
        for offset in range(start, start + extent - 31, 32):
            desc = Structure("IMAGE_DELAY_IMPORT_DESCRIPTOR", offset, layout, self._data)
            if desc.all_zeroes():
                break
            if remaining <= 0:
                self._warn("Delay import view limit reached")
                break
            legacy = not desc.grAttrs and self.FILE_HEADER.Machine == 0x14c
            if legacy:
                for key in ("szName", "phmod", "pIAT", "pINT", "pBoundIAT", "pUnloadIAT"):
                    vars(desc)[key] = self.normalize_import_va(getattr(desc, key))
            try:
                dll = self.get_string_at_rva(desc.szName, 512)
                entries = self.parse_imports(desc.pINT, desc.pIAT, None, remaining*width, legacy)
            except PEFormatError as exc:
                self._warn(f"Invalid delay import: {exc}")
                break
            remaining -= len(entries)
            if dll and entries:
                libraries.append(self._library(dll, desc, entries))
        return libraries

    def _exports(self, forwarded_only=False):
        desc = Structure("IMAGE_EXPORT_DIRECTORY", self._directory_offset(0),
                         "I:Characteristics I:TimeDateStamp H:MajorVersion H:MinorVersion I:Name "
                         "I:Base I:NumberOfFunctions I:NumberOfNames I:AddressOfFunctions "
                         "I:AddressOfNames I:AddressOfNameOrdinals", self._data)
        if desc.all_zeroes():
            return None
        functions = self.get_offset_from_rva(desc.AddressOfFunctions)
        exports = {item.ordinal: item for item in self.native.exports if item.address}
        symbols = []
        named = set()

        def append(item, name=None, ordinal_offset=None, name_offset=None):
            if forwarded_only and not item.forward_name:
                return
            symbols.append(_View(name=name, address=item.address, ordinal=item.ordinal,
                                 ordinal_offset=ordinal_offset, name_offset=name_offset,
                                 address_offset=functions + 4*(item.ordinal - desc.Base),
                                 forwarder=item.forward_name.encode() if item.forward_name else None,
                                 forwarder_offset=self.get_offset_from_rva(item.address) if item.forward_name else None))

        # Named exports follow the name pointer table, including aliases. The
        # remaining nonempty slots follow function table order.
        if desc.NumberOfNames:
            ordinals = self.get_offset_from_rva(desc.AddressOfNameOrdinals)
            pointers = self.get_offset_from_rva(desc.AddressOfNames)
            for i in range(min(desc.NumberOfNames, 65536)):
                index = self.get_word_from_offset(ordinals + 2*i)
                pointer = self.get_dword_from_offset(pointers + 4*i)
                if index is None or pointer is None:
                    break
                item = exports.get(desc.Base + index)
                if item is None:
                    continue
                name = self.get_string_at_rva(pointer, 4096)
                append(item, name, ordinals + 2*i, self.get_offset_from_rva(pointer))
                named.add(item.ordinal)
        for ordinal, item in exports.items():
            if ordinal not in named:
                append(item)
        try:
            module_name = self.get_string_at_rva(desc.Name, 512) if desc.Name else None
        except PEFormatError:
            module_name = None
        return _View(struct=desc, name=module_name, symbols=symbols)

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
        base = rva if base_rva is None else base_rva
        limit = base + (size or len(self._data))
        seen = set(dirs or ())
        remaining = 65536
        name_budget = 1024*1024

        def walk(address, depth, kind):
            nonlocal remaining, name_budget
            if depth > 8 or address in seen or not base <= address <= limit - 16:
                self._warn(f"Invalid or repeated resource directory at {address:#x}")
                return None
            seen.add(address)
            header = Structure("IMAGE_RESOURCE_DIRECTORY", self.get_offset_from_rva(address),
                               "I:Characteristics I:TimeDateStamp H:MajorVersion H:MinorVersion "
                               "H:NumberOfNamedEntries H:NumberOfIdEntries", self._data)
            count = header.NumberOfNamedEntries + header.NumberOfIdEntries
            if count > (limit - address - 16) // 8:
                self._warn("Resource directory entries exceed the declared extent")
                return None
            entries = []
            for i in range(count):
                pos = address + 16 + 8*i
                if remaining <= 0 or pos + 8 > limit:
                    self._warn("Resource directory limit reached")
                    break
                remaining -= 1
                desc = self.parse_resource_entry(pos)
                name, ident = None, desc.Id
                if desc.NameIsString:
                    start = base + desc.NameOffset
                    count = self.get_word_at_rva(start)
                    if count is None or start + 2 + count*2 > limit or count*2 > name_budget:
                        self._warn("Invalid resource name")
                        continue
                    name_budget -= count*2
                    name = self.get_data(start + 2, count*2).decode("utf-16le", "replace")
                    ident = None
                target = base + desc.OffsetToDirectory
                if desc.DataIsDirectory:
                    child = walk(target, depth+1, ident if depth == 0 else kind)
                    if child:
                        entries.append(_View(struct=desc, id=ident, name=name, directory=child))
                elif target <= limit - 16:
                    data = self.parse_resource_data_entry(target)
                    leaf = _View(struct=data, lang=desc.Id & 1023, sublang=desc.Id >> 10)
                    entries.append(_View(struct=desc, id=ident, name=name, data=leaf))
                    if kind == 16:
                        # Keep the leaf and its siblings even if decoding this value fails.
                        try:
                            self.parse_version_information(data)
                        except PEFormatError as exc:
                            self._warn(f"Invalid version information: {exc}")
            return _View(struct=header, entries=entries)
        return walk(rva, level, None)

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

    def parse_relocations_with_format(self, data_rva, rva, size, format):
        width = struct.calcsize("<" + format[1][0].split(":")[0]) if format else 2
        if width not in (2, 4):
            raise ValueError("Expected 16 or 32 bit relocation entries")
        offset = self.get_offset_from_rva(data_rva)
        data = self.get_data(data_rva, min(size, 65536*width))
        entries = []
        for pos in range(0, len(data) - width + 1, width):
            value = int.from_bytes(data[pos:pos+width], "little")
            if format:
                shift = 0
                fields = {}
                for spec in format[1]:
                    bits, name = spec.split(",")
                    count = int(bits.split(":")[1])
                    if count <= 0 or count + shift > 8*width:
                        raise ValueError("Invalid relocation bit field")
                    fields[name] = (0, (value >> shift) & ((1 << count) - 1))
                    shift += count
                desc = Structure._record(format[0], offset + pos, width, fields)
                entry = _View(struct=desc, base_rva=rva, rva=rva + desc.PageRelativeOffset)
            else:
                desc = Structure._record("IMAGE_BASE_RELOCATION_ENTRY", offset + pos, 2, {"Data": (0, value)})
                entry = _View(struct=desc, type=value >> 12, base_rva=rva, rva=rva + (value & 4095))
            entries.append(entry)
        return entries

    def parse_image_base_relocation_list(self, rva, size, fmt=None):
        blocks = []
        end = rva + size
        remaining = 262144
        while rva + 8 <= end and remaining > 0:
            desc = Structure("IMAGE_BASE_RELOCATION", self.get_offset_from_rva(rva),
                             "I:VirtualAddress I:SizeOfBlock", self._data)
            if not 8 <= desc.SizeOfBlock <= end - rva:
                self._warn(f"Invalid relocation block at {rva:#x}")
                break
            entries = self.parse_relocations_with_format(rva + 8, desc.VirtualAddress,
                                                        min(desc.SizeOfBlock - 8, remaining*2), fmt) if desc.SizeOfBlock > 8 else []
            blocks.append(_View(struct=desc, entries=entries))
            remaining -= 1 + len(entries)
            rva += desc.SizeOfBlock
        if remaining <= 0 and rva < end:
            self._warn("Relocation view limit reached")
        return blocks

    def parse_relocations_directory(self, rva, size):
        return self.parse_image_base_relocation_list(rva, size)

    def _relocations(self):
        directory = self.OPTIONAL_HEADER.DATA_DIRECTORY[5]
        return self.parse_relocations_directory(directory.VirtualAddress, directory.Size)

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
        budget = 524288
        for record in records:
            version, symbol, size = record["version"], record["symbol"], record["size"]
            layout = (f"{ptr}:Symbol I:BaseRelocSize" if version == 1 else
                      f"I:HeaderSize I:FixupInfoSize {ptr}:Symbol I:SymbolGroup I:Flags")
            name = "IMAGE_DYNAMIC_RELOCATION" + ("64" if self._wide else "") + ("_V2" if version == 2 else "")
            desc = Structure(name, record["offset"], layout, self._data)
            rva = self.get_rva_from_offset(record["offset"] + record["header_size"])
            if rva is None or size > budget:
                self._warn("Dynamic relocation data exceeds the available view")
                break
            budget -= size
            if symbol == 7:
                funcs, bdd = self._function_overrides(rva, size)
                results.append(_View(struct=desc, symbol=symbol, func_relocs=funcs, bdd_relocs=bdd))
            else:
                fmt = self.dynamic_relocation_format_by_symbol.get(symbol)
                blocks = self.parse_image_base_relocation_list(rva, size, fmt) if symbol >= 3 else []
                results.append(_View(struct=desc, symbol=symbol, relocations=blocks,
                                     data=self.get_data(rva, size) if size else b""))
        return results or None

    def parse_function_override_data(self, rva):
        for record in self.native.dynamic_relocations:
            if record["symbol"] == 7 and self.get_rva_from_offset(record["offset"] + record["header_size"]) == rva:
                return self._function_overrides(rva, min(record["size"], 524288))
        return [], []

    def _function_overrides(self, rva, size):
        functions, bdd = [], []
        if size < 4:
            return functions, bdd
        end = rva + size
        length = self.get_dword_at_rva(rva)
        if length is None:
            self._warn("Truncated function override length")
            return functions, bdd
        limit = rva + 4 + length
        rva += 4
        if limit > end:
            self._warn("Invalid function override length")
            return functions, bdd
        while rva + 16 <= limit:
            desc = Structure("IMAGE_FUNCTION_OVERRIDE_DYNAMIC_RELOCATION", self.get_offset_from_rva(rva),
                             "I:OriginalRva I:BDDOffset I:RvaSize I:BaseRelocSize", self._data)
            rva += 16
            if desc.RvaSize % 4 or rva + desc.RvaSize + desc.BaseRelocSize > limit:
                self._warn("Invalid function override record")
                return functions, bdd
            overrides = [self.get_dword_at_rva(i) for i in range(rva, rva + desc.RvaSize, 4)]
            rva += desc.RvaSize
            blocks = self.parse_image_base_relocation_list(rva, desc.BaseRelocSize)
            functions.append(_View(struct=desc, func_rva=desc.OriginalRva, override_rvas=overrides, relocations=blocks))
            rva += desc.BaseRelocSize
        if limit + 8 <= end:
            length = self.get_dword_at_rva(limit + 4)
            if length is not None and length <= end - limit - 8:
                for i in range(length // 8):
                    pos = self.get_offset_from_rva(limit + 8 + 8*i)
                    bdd.append(_View(struct=Structure("IMAGE_BDD_DYNAMIC_RELOCATION", pos,
                                                      "H:Left H:Right I:Value", self._data)))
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
        i = 0
        while i < len(slots):
            word = slots[i]
            op, operand = (word >> 8) & 15, word >> 12
            extra = {1: 1 if operand == 0 else 2, 4: 1, 5: 2, 8: 1, 9: 2}.get(op, 0)
            first_epilog = op == 6 and not hasattr(info, "SizeOfEpilog")
            if first_epilog and not operand & 1:
                extra = 1
            if i + extra >= len(slots) or op >= len(_UNWIND_OPS) or op == 7 or (op == 1 and operand > 1):
                self._warn(f"Invalid unwind code at {raw['offset'] + 4 + 2*i:#x}")
                break
            key = {0: "Reg", 2: "AllocSizeInQwordsMinus8", 4: "Reg", 5: "Reg",
                   8: "Reg", 9: "Reg", 10: "PushErrorCode"}.get(op, "OpInfo")
            attrs = {"CodeOffset": (0, word & 255), "UnwindOp": (1, op), key: (1, operand)}
            if op == 6:
                attrs = {"UnwindOp": (1, op), "OffsetLow": (0, word & 255)}
                if first_epilog:
                    vars(info)["SizeOfEpilog"] = word & 255
                    attrs.update(Size=(0, word & 255), Flags=(1, operand))
                    if extra:
                        attrs.update(OffsetLow=(2, slots[i+1] & 255), OffsetHigh=(3, slots[i+1] >> 12))
                else:
                    attrs["OffsetHigh"] = (1, operand)
            elif extra:
                value = slots[i+1] | (slots[i+2] << 16 if extra == 2 else 0)
                attr = {1: "AllocSize" if operand else "AllocSizeInQwords", 4: "OffsetInQwords",
                        8: "OffsetIn2Qwords"}.get(op, "Offset")
                attrs[attr] = (2, value)
            code = Structure._record("UNWIND_CODE_" + _UNWIND_OPS[op], raw["offset"] + 4 + 2*i,
                                     2*(extra + 1), attrs)
            view = _Allocation if op in (1, 2) else _OffsetCode if op in (4, 5, 6, 8, 9) else _UnwindCode
            codes.append(view(struct=code))
            i += extra + 1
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
            elif desc.Type == 12 and size >= 20:
                entry = Structure("IMAGE_DEBUG_VC_FEATURE", offset,
                                  "I:PreVC11 I:C_Cpp I:GS I:SDL I:GuardN", self._data)
            elif desc.Type == 13 and size >= 4:
                entry = Structure("IMAGE_DEBUG_POGO", offset, "4s:Signature", self._data)
                contributions = []
                pos = offset + 4
                while pos + 9 <= offset + size and len(contributions) < 16384:
                    end = self._data.find(b"\0", pos + 8, offset + size)
                    if end < 0:
                        self._warn("Unterminated POGO section name")
                        break
                    contributions.append(Structure("IMAGE_DEBUG_POGO_ENTRY", pos,
                                                   f"I:Rva I:Size {end-pos-8}s:Name", self._data))
                    pos += (end - pos + 4) & ~3
                vars(entry)["entries"] = contributions
            elif desc.Type == 20 and size >= 4:
                entry = Structure("IMAGE_DEBUG_EX_DLLCHARACTERISTICS", offset, "I:ExDllCharacteristics", self._data)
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
        return _View(struct=Structure._record("IMAGE_TLS_DIRECTORY", self._directory_offset(9), 4*width+8, fields))

    def _load_config(self):
        if not self.native.load_config:
            return None
        # The x86 directory size can be 64 for XP compatibility. Use the
        # structure's Size, limited to complete fields in the same file region.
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
        rva = self.OPTIONAL_HEADER.DATA_DIRECTORY[10].VirtualAddress
        pos = self._directory_offset(10)
        available = min(len(self.get_data(rva, 320)), self.native.load_config["size"])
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
        exports = getattr(self, "DIRECTORY_ENTRY_EXPORT", None)
        if not exports:
            return ""
        names = [entry.name.lower() for entry in exports.symbols if entry.name is not None]
        return hashlib.md5(b",".join(names)).hexdigest() if names else ""

    def get_imphash(self):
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
        return bool(getattr(self, "DIRECTORY_ENTRY_BASERELOC", None))

    def get_overlay_data_start_offset(self):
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
        offset = self.get_overlay_data_start_offset()
        return None if offset is None else self._data[offset:]

    def trim(self):
        return self._data[:self.get_overlay_data_start_offset()]

    def get_memory_mapped_image(self, max_virtual_address=0x10000000, ImageBase=None):
        if ImageBase is not None and ImageBase != self.OPTIONAL_HEADER.ImageBase:
            raise NotImplementedError("Rebasing is outside the read-only API")
        data = bytearray(self.header)
        for section in self.sections:
            start = section.get_VirtualAddress_adj()
            end = start + section.SizeOfRawData
            if not section.SizeOfRawData or end > max_virtual_address:
                continue
            if section.get_PointerToRawData_adj() + section.SizeOfRawData > len(self._data):
                continue
            if start > len(data):
                data.extend(bytes(start - len(data)))
            data[start:end] = section.get_data()
        return bytes(data)

    def generate_checksum(self):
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
        return self.generate_checksum() == self.OPTIONAL_HEADER.CheckSum

    def is_dll(self):
        return self.FILE_HEADER.IMAGE_FILE_DLL

    def is_driver(self):
        self.parse_data_directories([1])
        imports = getattr(self, "DIRECTORY_ENTRY_IMPORT", [])
        drivers = {b"ntoskrnl.exe", b"hal.dll", b"ndis.sys", b"bootvid.dll", b"kdcom.dll"}
        if any(lib.dll.lower() in drivers for lib in imports):
            return True
        return bool(imports and self.OPTIONAL_HEADER.Subsystem in (1, 8)
                    and any(s.Name.rstrip(b"\0").lower() in (b"page", b"paged") for s in self.sections))

    def is_exe(self):
        return self.FILE_HEADER.IMAGE_FILE_EXECUTABLE_IMAGE and not self.is_dll() and not self.is_driver()
