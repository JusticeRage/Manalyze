"""Opt-in differential checks. Input bytes and parsed values stay in the worker."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from corpus import inputs, run
import pefile as reference
from manalyze import pefile as candidate


def imports(pe, attr):
    return [(lib.dll, [(i.name, i.ordinal, i.hint, i.address) for i in lib.imports])
            for lib in getattr(pe, attr, [])]


def resources(pe):
    items = []

    def walk(directory, path):
        for item in directory.entries:
            key = path + (str(item.name) if item.name is not None else item.id,)
            if hasattr(item, "directory"):
                walk(item.directory, key)
            elif hasattr(item, "data"):
                info = item.data.struct
                items.append((key, info.OffsetToData, info.Size, info.CodePage))

    walk(pe.DIRECTORY_ENTRY_RESOURCE, ())
    return items


def sections(pe):
    return [(s.Name, s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData,
             s.Misc_VirtualSize, s.Characteristics, s.get_file_offset()) for s in pe.sections]


def unwind(pe):
    return [(f.struct.BeginAddress, f.struct.EndAddress, f.struct.UnwindData,
             f.unwindinfo and (f.unwindinfo.Version, f.unwindinfo.Flags, f.unwindinfo.SizeOfProlog,
                               f.unwindinfo.CountOfCodes, f.unwindinfo.FrameRegister,
                               f.unwindinfo.FrameOffset, tuple(c.struct.UnwindOp for c in f.unwindinfo.UnwindCodes)))
            for f in pe.DIRECTORY_ENTRY_EXCEPTION]


def checks(left, right):
    for name in ("DOS_HEADER", "NT_HEADERS", "FILE_HEADER", "OPTIONAL_HEADER"):
        yield name, lambda p, name=name: getattr(p, name).dump_dict()
    yield "directories", lambda p: [(d.VirtualAddress, d.Size) for d in p.OPTIONAL_HEADER.DATA_DIRECTORY]
    yield "sections", sections
    yield "entry_offset", lambda p: p.get_offset_from_rva(p.OPTIONAL_HEADER.AddressOfEntryPoint)
    yield "entry_data", lambda p: p.get_data(p.OPTIONAL_HEADER.AddressOfEntryPoint, 32)
    for name in ("get_imphash", "get_exphash", "get_rich_header_hash", "parse_rich_header",
                 "get_overlay_data_start_offset", "is_dll", "is_exe", "is_driver",
                 "has_relocs", "has_dynamic_relocs", "get_memory_mapped_image", "generate_checksum"):
        yield name, lambda p, name=name: getattr(p, name)()
    for name, check in (
        ("IMPORT", lambda p: imports(p, "DIRECTORY_ENTRY_IMPORT")),
        ("DELAY_IMPORT", lambda p: imports(p, "DIRECTORY_ENTRY_DELAY_IMPORT")),
        ("BOUND_IMPORT", lambda p: [(x.name, x.struct.TimeDateStamp, [f.name for f in x.entries])
                                    for x in p.DIRECTORY_ENTRY_BOUND_IMPORT]),
        ("EXCEPTION", unwind),
        ("EXPORT", lambda p: [(s.ordinal, s.address, s.name, s.forwarder)
                              for s in p.DIRECTORY_ENTRY_EXPORT.symbols]),
        ("DEBUG", lambda p: [(e.struct.Type, e.struct.PointerToRawData, e.struct.SizeOfData,
                             getattr(e.entry, "PdbFileName", None)) for e in p.DIRECTORY_ENTRY_DEBUG]),
        ("BASERELOC", lambda p: [(b.struct.VirtualAddress, [(e.type, e.rva) for e in b.entries])
                                 for b in p.DIRECTORY_ENTRY_BASERELOC]),
        ("RESOURCE", resources),
        ("TLS", lambda p: p.DIRECTORY_ENTRY_TLS.struct.dump_dict()),
        ("LOAD_CONFIG", lambda p: p.DIRECTORY_ENTRY_LOAD_CONFIG.struct.dump_dict()),
    ):
        attr = "DIRECTORY_ENTRY_" + name
        if hasattr(left, attr) or hasattr(right, attr):
            yield name, check
    if hasattr(left, "FileInfo") or hasattr(right, "FileInfo"):
        yield "version", lambda p: [t.entries for group in p.FileInfo for g in group
                                    for t in getattr(g, "StringTable", [])]


def compare(data):
    """Return only result categories. Never include bytes, names or exception messages."""
    if data[:2] != b"MZ":
        return {"status": "non-MZ"}
    images = []
    errors = []
    for parser in (candidate, reference):
        try:
            images.append(parser.PE(data=data))
            errors.append("ok")
        except Exception as exc:
            errors.append(type(exc).__name__)
    if len(images) != 2:
        return {"status": "/".join(errors)}
    a, b = images
    result = {"status": "parsed", "checks": {}}
    for name, check in checks(a, b):
        values = []
        outcomes = []
        for image in images:
            try:
                values.append(check(image))
                outcomes.append("ok")
            except Exception as exc:
                outcomes.append(type(exc).__name__)
        if len(values) != 2:
            verdict = "/".join(outcomes)
        else:
            verdict = "match" if values[0] == values[1] else "different"
        result["checks"][name] = verdict
    return result


def summarize(rows):
    statuses = Counter()
    checks = defaultdict(Counter)
    matches = 0
    for row in rows:
        statuses[row["status"]] += 1
        if row["status"] != "parsed":
            continue
        if all(v == "match" for v in row["checks"].values()):
            matches += 1
        for key, verdict in row["checks"].items():
            checks[key][verdict] += 1
    return {"reference": reference.__version__, "inputs": sum(statuses.values()),
            "status": statuses, "matched_all_applicable": matches, "checks": checks}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="directory of files or SHA-256 catalog JSON")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=240, help="seconds per input")
    parser.add_argument("--memory-mib", type=int, default=1400, help="address space per worker")
    args = parser.parse_args()
    if min(args.jobs, args.timeout, args.memory_mib) <= 0:
        parser.error("jobs, timeout and memory limit must be positive")
    results = run(inputs(args.root.resolve()), args.jobs, args.timeout, args.memory_mib, compare)
    print(json.dumps(summarize(row for _, row in results), indent=2, sort_keys=True))
