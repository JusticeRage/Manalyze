.. _python_bindings:

************************
Python bindings (manapy)
************************

Overview
========

Manapy binds the ManaPE parser and Manalyze analysis engine directly to Python.
The CLI and Python use the same C++ plugin registry and reporting code.

Key points:

- The module is imported as ``manalyze``.
- Parsing happens in C++ and accepts files or in-memory data.
- ``PE`` expects a file path; use ``PE.from_bytes`` to parse from a bytes-like object.

Installation
============

From a wheel
------------

The ``manapy wheels`` workflow builds artifacts for CPython 3.10 and 3.13
on Linux, macOS and Windows. Extract the artifact for your platform and
interpreter, then install from the directory containing the wheel::

    $ python -m pip install --no-index --find-links=. manalyze

The wheel includes native type stubs and a ``py.typed`` marker. The
workflow tests each installed wheel before retaining it as a build
artifact. It does not publish packages to a registry.

From source
-----------

Configure Manalyze first to fetch YARA and the hash library. From the repository root::

	$ cmake -S . -B .

	$ python -m pip install -e manapy

Requirements:

- Python 3.8+
- A C++17 compiler
- CMake 3.18+ and pybind11

If you need system packages (example for Debian/Ubuntu)::

	$ sudo apt install -y g++ cmake pybind11-dev

Tests
-----

The Python tests mirror the C++ tests in ``test/``. From the repository root::

	$ python -m pip install -e manapy
	$ python -m pip install pytest pefile==2024.8.26 mypy
	$ python -m pytest manapy/tests
	$ python -m mypy --strict manapy/tests/typing_usage.py

Set ``MANALYZE_TEST_CLI`` to the path of a built Manalyze executable to
include the CLI comparison tests. Relative paths start at the repository
root. Only these tests launch the CLI. They compare hashes, dumps and
offline plugin results on three repository fixtures.

Quickstart
==========

Basic parsing::

	import manalyze

	pe = manalyze.PE("sample.exe")
	if pe.is_valid:
		print(pe.architecture, pe.filesize)
	for section in pe.sections:
		print(section.name, hex(section.virtual_address))

Parsing from memory
-------------------

``PE.from_bytes`` accepts a bytes-like object and returns a ``PE`` instance::

	import manalyze

	data = open("sample.exe", "rb").read()
	pe = manalyze.PE.from_bytes(data)
	print(pe.is_valid)

ManaPE takes an independent snapshot. You can modify or release a
``bytearray`` after construction. A strided ``memoryview`` is read in its
logical order. Contiguous byte buffers pass directly to the native
constructor without an intermediate Python string or C++ vector.

On glibc the backing store is an in-memory stream. Windows uses a
delete-on-close temporary file. Other POSIX platforms use ``tmpfile()``.
Keep the ``PE`` object alive while accessing ``Resource`` objects so
their underlying file handle remains available.

Listing imports and exports::

	import manalyze

	pe = manalyze.PE("sample.exe")
	print(pe.imported_dlls())
	print(pe.imported_functions("KERNEL32.dll"))
	for export in pe.exports:
		print(export.name, export.ordinal)

Plugin analysis and reports
===========================

Use either interface to run the native plugins::

    import manalyze

    print(manalyze.available_plugins())
    pe = manalyze.PE("sample.exe")
    for result in pe.analyze(plugins=["compilers", "packer", "imports"]):
        print(result.plugin, result.verdict.name, result.summary)
        print(result.information)

    report = pe.report(dump=["summary", "rich"], hashes=True)
    print(report["Summary"])
    print(pe.report(output="raw", dump="imports"))

``available_plugins()`` returns plugin identifiers and descriptions.
``analyze()`` requires an explicit selection. It returns a list of
``PluginResult`` objects for plugins with findings. An empty list means the
selected plugins emitted no findings. It does not certify that the sample is safe.
``ThreatLevel`` has the values ``SAFE``, ``NO_OPINION``, ``SUSPICIOUS`` and
``MALICIOUS``. Selecting ``all`` can include network-backed plugins such as
VirusTotal. Only select these if you intend to use those services.

``report()`` returns the per-file JSON object as a dictionary by default.
Pass ``output="raw"`` for formatted text. ``plugins`` and ``dump`` accept
sequences or comma-separated names. ``hashes=True`` includes hashes, and
``extract=directory`` requests resource and certificate extraction. By
default only the summary is requested.

Both entry points pass the existing ManaPE object to the C++ engine.
Python dictionaries and lists are built directly from the typed result
tree. No external executable or JSON parsing is required. Memory inputs
use the parser's existing backing store. Their display name is never used
to open an input file. Windows Authenticode verification requires a file.

Both methods accept a nested mapping of settings for one call::

    settings = {"packer": {"min_imports": 10}}
    results = pe.analyze("packer", config=settings)
    report = pe.report(plugins=["packer", "imports"], config=settings)

The outer keys are plugin IDs. Options override individual settings from
``manalyze.conf`` in the default directory or the supplied ``config_dir``.
Strings, numbers and booleans are converted to the text format used by
Manalyze. Unknown plugins raise ``ValueError``. Individual plugins interpret
their own option names and values. The mapping is never written to disk.

Plugin calls release the Python GIL. The binding serializes requests to
protect shared engine state. Within each request, selected plugins run in
parallel. A native plugin executes in the host process, so only load
trusted code. Use a worker process if you need to enforce a deadline.

The wheel includes the engine, shared libraries, standard rules and any
optional plugins enabled at build time. ClamAV signatures and API keys
are not packaged. ``config_dir`` selects the directory containing
``manalyze.conf`` per call. Set ``MANALYZE_PLUGIN_DIR``, ``MANALYZE_DATA_DIR``
or ``MANALYZE_CONFIG_DIR`` before first use to override the corresponding
search locations. ``MANALYZE_DATA_DIR`` should contain ``yara_rules``.
Use ``available_plugins()`` to check which plugins were loaded.
Unknown plugin IDs and dump categories raise ``manalyze.AnalysisError``.

Read-only pefile interface
==========================

Use the compatibility module without installing the upstream Python package::

    from manalyze import pefile

    with pefile.PE("sample.exe") as pe:
        print(hex(pe.OPTIONAL_HEADER.ImageBase), pe.get_imphash())
        for library in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            print(library.dll, [item.name for item in library.imports])
        print(pe.native.architecture)

``PE(name=...)`` and ``PE(data=...)`` accept a path and a bytes-like object,
respectively. Invalid PE data raises ``PEFormatError``. The compatibility
view keeps a file snapshot in memory. ``fast_load=True`` defers creation
of Python directory views until ``parse_data_directories(directories=[...])``
or ``full_load()``. Omitting ``fast_load`` uses the module setting, initially
false. ManaPE still parses the image on construction.

The constructor also accepts ``max_symbol_exports`` (8192) and
``max_repeated_symbol`` (120). The Python export view counts distinct
name/address pairs and ordinal-only addresses separately. It stops each
group at its first limit and records a warning. A named pair can occur
ten times, while ``max_repeated_symbol`` controls repetitions of an
ordinal-only address. These view limits leave ``pe.native.exports`` intact.

The interface includes DOS, NT, file and optional headers, sections,
field offsets, normal, delay and bound imports, exports, resource and
version trees, debug directory payloads, x64 and ARM64 runtime functions and unwind
codes, base and dynamic relocations, TLS, load configuration and Rich
headers. Use ``pe.native`` for the underlying ManaPE object.

Inspect x64 functions and parser diagnostics::

    with pefile.PE("sample.exe") as pe:
        for function in getattr(pe, "DIRECTORY_ENTRY_EXCEPTION", []):
            info = function.unwindinfo
            if info is not None:
                print(hex(function.struct.BeginAddress), info.SizeOfProlog)
                for code in info.UnwindCodes:
                    print(code.struct.UnwindOp)
        for msg in pe.get_warnings():
            print(msg)
        print(pe.dump_dict()["FILE_HEADER"])

``show_warnings()`` prints the messages. Each native PE retains up to 100
parser diagnostics, including nonfatal errors, independently of console
logging. The compatibility view may add messages when decoding fields.
``dump_dict()``, ``dump_info()`` and ``print_info()`` use the currently
loaded views. Call ``full_load()`` first for a complete dump after fast loading.

Directory methods can be called directly on an image loaded with
``fast_load=True``. For example::

    with pefile.PE("sample.exe", fast_load=True) as pe:
        index = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"]
        directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[index]
        records = pe.parse_debug_directory(directory.VirtualAddress, directory.Size)
        for record in records or []:
            if hasattr(record.entry, "PdbFileName"):
                print(record.entry.PdbFileName)

For native-backed directories pass the declared RVA and size. The
binding rejects a different range to avoid returning unrelated records.
``parse_data_directories()`` also accepts ``import_dllnames_only`` and
``forwarded_exports_only``. These filters operate on the Python views.

The two interfaces expose different conventions where scripts depend on them.

* ``get_imphash()`` excludes delay imports. ``manalyze.hash.hash_imports()``
  includes them. Ordinal resolution uses Manalyze's tables. A resolved
  ordinal keeps both its number and its name. For unknown DLLs the name
  stays unset. ManaPE walks all delay descriptors and normalizes legacy x86 VAs.
  Each native import carries its thunk RVA, file offset and bound IAT metadata.
* Named exports follow the name pointer table, including aliases. Unnamed
  exports follow in ordinal order. Empty address slots are skipped.
  A missing DLL name leaves the exported symbols available.
* ManaPE retains readable TLS headers even when there is no callback
  array. An invalid nonzero callback pointer produces a diagnostic.
  ManaPE also retains complete debug headers when payload decoding fails.
  The Python view exposes an undecoded payload as ``entry=None``.
* An invalid version record produces a warning without discarding the
  resource tree. A zero-length root uses the bounded resource extent
  when the version key is present. String values end at the first UTF-16
  terminator.
* ``get_overlay()`` can include the certificate table. Native
  ``overlay_bytes()`` starts after the certificate for signed files.
* ManaPE reads complete load configuration fields within
  the structure size and its containing file region. This handles the
  legacy 64-byte x86 directory size described in the
  `Microsoft PE specification <https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-load-configuration-structure-image-only>`_.
  Other directory sizes also constrain reads. The native ``parsed_size``
  reports the extent of the complete fields.

Compatibility limits
--------------------

Tests compare public read-only method signatures on ``PE``, ``Structure``
and ``SectionStructure`` against pefile 2024.8.26. Use the structures
returned by a parsed PE. Direct construction of standalone structures,
module-level helpers and language tables have different coverage. Diagnostic
messages reflect ManaPE's parser. Text formatting and some nested dump
fields, including resource language labels and version metadata, differ.
AMD64 exception parsing skips padding and function ranges that are empty,
reversed or extend past the image. A function can have ``unwindinfo``
set to ``None`` if its unwind data is unavailable. Parsing continues after
such records. Debug payloads include RSDS, NB10, MISC,
VC feature, POGO and extended DLL characteristics. Other types retain
their directory headers. Dynamic table versions 1 and 2 expose records,
with decoded control-transfer, switch-table and function override data.
Views have bounded record counts and sizes. Unusual alignments, malformed
inputs and uncommon ordinals can produce different results.
PE modification, rebasing and writing are outside the scope of this API.

Module layout
=============

The top-level module exports:

- Classes: ``PE``, ``Section``, ``Resource``, ``ImportedLibrary``, ``ImportEntry``,
  ``ExportedFunction``, ``ImageImportDescriptor``
- Enums: ``PEArchitecture``, ``ImportLoadType``
- Helpers: ``is_address_in_section``, ``find_section``
- Submodules: ``nt``, ``utils``, ``io``, ``utf8``
- Optional submodules (available when hash-library sources are compiled):
  ``hash``, ``ssdeep``

API reference
=============

PE
--

Constructor::

	pe = manalyze.PE("file.exe")

Properties:

- ``path``: file path as a string.
- ``filesize``: file size in bytes.
- ``architecture``: a ``PEArchitecture`` enum (``X86``, ``X64`` or ``ARM64``).
- ``is_valid``: boolean, whether parsing succeeded.

Headers (proxy objects or ``None`` when missing):

- ``dos_header``: DOS header fields.
- ``pe_header``: COFF header fields.
- ``optional_header``: optional header fields including ``directories``.

Each header is a lightweight proxy that supports both attribute access and dict-style
indexing. The raw dicts are also available as:

- ``dos_header_dict``
- ``pe_header_dict``
- ``optional_header_dict``

Example::

	pe = manalyze.PE("sample.exe")
	print(pe.optional_header.image_base)      # attribute access
	print(pe.optional_header["image_base"])   # dict access

``dos_header`` keys:

- ``e_magic`` (bytes, usually ``b\"MZ\"``)
- ``e_cblp``, ``e_cp``, ``e_crlc``, ``e_cparhdr``
- ``e_minalloc``, ``e_maxalloc``, ``e_ss``, ``e_sp``
- ``e_csum``, ``e_ip``, ``e_cs``, ``e_lfarlc``, ``e_ovno``
- ``e_res`` (tuple of 4)
- ``e_oemid``, ``e_oeminfo``
- ``e_res2`` (tuple of 10)
- ``e_lfanew``

``pe_header`` keys:

- ``signature`` (bytes, usually ``b\"PE\\x00\\x00\"``)
- ``machine``, ``number_of_sections``, ``time_date_stamp``
- ``pointer_to_symbol_table``, ``number_of_symbols``
- ``size_of_optional_header``, ``characteristics``

``optional_header`` keys:

- ``magic``
- ``major_linker_version``, ``minor_linker_version``
- ``size_of_code``, ``size_of_initialized_data``, ``size_of_uninitialized_data``
- ``address_of_entry_point``, ``base_of_code``, ``base_of_data``
- ``image_base``, ``section_alignment``, ``file_alignment``
- ``major_os_version``, ``minor_os_version``
- ``major_image_version``, ``minor_image_version``
- ``major_subsystem_version``, ``minor_subsystem_version``
- ``win32_version_value``
- ``size_of_image``, ``size_of_headers``
- ``checksum``
- ``subsystem``, ``dll_characteristics``
- ``sizeof_stack_reserve``, ``sizeof_stack_commit``
- ``sizeof_heap_reserve``, ``sizeof_heap_commit``
- ``loader_flags``, ``number_of_rva_and_sizes``
- ``directories``: list of 16 entries, each with ``virtual_address`` and ``size``.

Collections:

- ``sections``: list of ``Section`` objects.
- ``imports``: list of ``ImportedLibrary`` objects.
- ``exports``: list of ``ExportedFunction`` objects.
- ``resources`` lists distinct resource payloads. ``resource_tree`` retains
  directory headers, offsets and aliases at the type, name and language
  levels. ``resources_partial`` reports skipped or truncated records.
  The parser limits each directory to 4096 entries, all directories to
  10000 entries in total and resource names to 1 MiB of UTF-16 data.
- ``parse_version_info(file_offset, size)`` interprets one bounded version
  resource even if enumeration reached its limits. It returns the same
  dictionary as ``Resource.interpret_version_info()`` or ``None``. Unknown
  child blocks retain their headers and have no decoded children.
- ``warnings`` lists parser diagnostics for this PE.
- On x64, ``exceptions`` contains runtime functions with ``begin_address``,
  ``end_address``, ``unwind_data`` and optional ``unwind_info`` containing
  the header, raw slots, decoded ``codes`` and any handler or chained function.
  Each code contains its slot index, opcode, operand, prolog offset,
  extra slot count, extended value and first-epilog flag.
- On ARM64, ``exceptions`` uses the same range keys. ``unwind_data`` is
  the raw second word of the eight-byte runtime function entry.
  ``unwind_info`` gives the file offset, function length in bytes and flag.
  Flags 1 and 2 identify a packed function or fragment and expose frame
  size, saved register counts, parameter homing and return chaining.
  Flag 0 identifies a full record with raw bytecode, decoded instructions,
  optional handler RVA and either a single epilog index or explicit
  (function-relative byte offset, bytecode index) pairs.
  Each instruction gives its byte index, size, operation and optional
  allocation in bytes. Register operands remain in the bytecode.
  In the pefile view, the derived end RVA is ``function.EndAddress``.
  The on-disk fields are ``function.struct.BeginAddress`` and
  ``function.struct.UnwindData``. Inspect ``function.unwindinfo.Flag``
  to select ``FrameSize`` for packed records or ``UnwindCodes`` for full records.
  See Microsoft's `ARM64 exception handling <https://learn.microsoft.com/en-us/cpp/build/arm64-exception-handling>`_
  for the format.
- ``bound_imports`` contains descriptors with byte names, timestamps and forwarders.
- ``dynamic_relocations`` provides the offset, version, symbol, header size
  and payload size for each record. ``blocks`` gives the file offset, page
  RVA, size and entries of each relocation block. Function overrides
  carry ``overrides`` and binary decision diagram nodes in ``bdd``.
- ``debug_info``: list of debug directory entries (dicts).
- ``relocations``: list of base relocation entries (dicts).
- ``certificates``: list of certificates (dicts).

``debug_info`` entry keys:

- ``characteristics``
- ``time_date_stamp``
- ``major_version``, ``minor_version``
- ``type``, ``sizeof_data``
- ``address_of_raw_data``, ``pointer_to_raw_data``
- ``filename``
- ``payload_decoded`` indicates successful native payload decoding.
  The ``vc_feature`` tuple contains PreVC11, C_Cpp, GS and SDL, followed by
  GuardN when present. The 16-byte variant omits GuardN in both the tuple
  and the directory view. POGO entries have a
  ``pogo_signature`` and ``contributions`` containing file offset, RVA,
  size and name bytes. Extended flags use ``ex_dll_characteristics``.

Each debug entry also has a file ``offset``. CodeView entries expose
``signature`` and ``age``, plus ``guid`` for RSDS or ``pdb_offset`` and
``pdb_timestamp`` for NB10.

``relocations`` entry keys:

- ``page_rva``
- ``block_size``
- ``types_offsets``

``certificates`` entry keys:

- ``length``
- ``revision``
- ``certificate_type``
- ``certificate`` (bytes)

Optional fields (dict or ``None``):

- ``tls``: TLS directory.
- ``load_config``: load config directory.
- ``delay_load_tables`` contains all delay descriptors with their file offsets.
- ``delay_load_table`` returns the first descriptor.
- ``rich_header``: Rich header info.

``tls`` keys:

- ``start_address_of_raw_data``, ``end_address_of_raw_data``
- ``address_of_index``, ``address_of_callbacks``
- ``size_of_zero_fill``, ``characteristics``
- ``callbacks`` (list)

``load_config`` keys:

- ``size``, ``time_date_stamp``
- ``major_version``, ``minor_version``
- ``global_flags_clear``, ``global_flags_set``
- ``critical_section_default_timeout``
- ``decommit_free_block_threshold``, ``decommit_total_free_threshold``
- ``lock_prefix_table``, ``maximum_allocation_size``
- ``virtual_memory_threshold``, ``process_affinity_mask``
- ``process_heap_flags``
- ``csd_version``, ``reserved1``
- ``edit_list``
- ``security_cookie``
- ``se_handler_table``, ``se_handler_count``
- ``guard_cf_check_function_pointer``
- ``guard_cf_dispatch_function_pointer``
- ``guard_cf_function_table``
- ``guard_cf_function_count``
- ``guard_flags``
- ``code_integrity`` (sub-dict)
- ``guard_address_taken_iat_entry_table``, ``guard_address_taken_iat_entry_count``
- ``guard_long_jump_target_table``, ``guard_long_jump_target_count``

Additional load configuration fields include the dynamic relocation
table VA, offset and section, CHPE metadata, return flow guard pointers,
hot patch and enclave metadata, EH continuation records, XFG pointers
and ``guard_memcpy_function_pointer``. Fields outside the native parser's
declared extent are zero.

``load_config.code_integrity`` keys:

- ``flags``, ``catalog``, ``catalog_offset``, ``reserved``

``delay_load_table`` keys:

- ``attributes``, ``name``, ``module_handle``
- ``delay_import_address_table``, ``delay_import_name_table``
- ``bound_delay_import_table``, ``unload_delay_import_table``
- ``time_stamp``, ``name_str``

``rich_header`` keys:

- ``xor_key``
- ``file_offset``
- ``values`` (list of ``(compid, build, count)`` tuples)

Methods:

- ``rva_to_offset(rva)`` returns the file offset for an RVA. Zero indicates
  either the start of the file or an RVA with no file backing.
- ``offset_to_rva(offset)``: translate a file offset to a RVA.
- ``raw_bytes(size=INT_MAX)``: return the file bytes (up to ``size``).
- ``overlay_bytes(size=INT_MAX)``: return overlay bytes or ``None``.
- ``get_section_by_rva(rva)``: return a ``Section`` or ``None``.
- ``get_section_by_offset(offset)``: return a ``Section`` or ``None``.
- ``get_memory_mapped_image(max_virtual_address=0x10000000)`` returns the
  headers and aligned raw sections without rebasing. The limit bounds
  both the output size and the work spent copying overlapping sections.
- ``get_data(rva, size)`` reads up to ``size`` bytes, stopping at the end of
  the headers, the section's raw data, or the file. It returns ``None`` for
  an RVA in a section's zero-filled tail.
- ``get_bytes_at_offset(offset, size)``: read bytes at a file offset or return ``None``.
- ``imported_dlls()``: list of imported DLL names.
- ``imported_functions(dll)``: list of imported functions for a DLL.
- ``count_imported_functions()`` counts distinct imported function names across DLLs.
- ``find_imported_dlls(regex, case_sensitive=False)``: regex search on DLL names.
- ``find_imports(function_regex, dll_regex=None, case_sensitive=False)``:
  regex search on import names.

Example::

	pe = manalyze.PE("sample.exe")
	print(pe.pe_header["number_of_sections"])
	for name in pe.imported_dlls():
		print(name)

Section
-------

Properties:

- ``name``
- ``virtual_size``
- ``virtual_address``
- ``size_of_raw_data``
- ``pointer_to_raw_data``
- ``pointer_to_relocations``
- ``pointer_to_line_numbers``
- ``number_of_relocations``
- ``number_of_line_numbers``
- ``characteristics``
- ``entropy``

Methods:

- ``raw_data()``: return the section bytes.

Helper constructor (mostly for tests):

- ``Section.from_header(virtual_address=0, size_of_raw_data=0, virtual_size=0, file_size=0, name="")``

Example::

	section = pe.sections[0]
	print(section.name, section.entropy)
	data = section.raw_data()

Resource
--------

Properties:

- ``type``
- ``name``
- ``language``
- ``codepage``
- ``size``
- ``id``
- ``offset``
- ``timestamp``
- ``entropy``

Methods:

- ``raw_data()``: resource bytes.
- ``extract(path)``: write resource to disk.
- ``interpret_manifest()``: returns manifest string or ``None``.
- ``interpret_string_table()``: returns list of strings or ``None``.
- ``interpret_version_info()``: returns version info dict or ``None``.
- ``icon_extract(path, resources)``: reconstruct an icon file.

``interpret_version_info()`` returns a dict with:

- ``header``: ``length``, ``value_length``, ``type``, ``key``, ``offset``, ``value_offset``
- ``children`` preserves the nested version blocks. Each has the header
  fields above, its own ``children``, string ``text`` and a list of
  ``translations`` as language and code page pairs.
- ``warnings`` contains diagnostics from interpreting the resource.
- ``value``: ``signature``, ``struct_version``, ``file_version_ms``, ``file_version_ls``,
  ``product_version_ms``, ``product_version_ls``, ``file_flags_mask``, ``file_flags``,
  ``file_os``, ``file_type``, ``file_subtype``, ``file_date_ms``, ``file_date_ls``
- ``language``: string
- ``string_table``: list of ``(key, value)`` tuples

Example::

	res = pe.resources[0]
	print(res.type, res.language)
	print(res.raw_data()[:16])
	res.extract("resource.bin")

ImportedLibrary
---------------

Properties:

- ``type``: ``ImportLoadType`` enum.
- ``name``
- ``imports``: list of ``ImportEntry`` objects.
- ``image_import_descriptor``: ``ImageImportDescriptor`` or ``None``.

Example::

	for lib in pe.imports:
		print(lib.name, lib.type)

ImportEntry
-----------

Properties:

- ``address_of_data``
- ``hint``
- ``name``

ExportedFunction
----------------

Properties:

- ``ordinal``
- ``address``
- ``name``
- ``forward_name``

ImageImportDescriptor
---------------------

Properties:

- ``original_first_thunk``
- ``time_date_stamp``
- ``forwarder_chain``
- ``name``
- ``first_thunk``

Helpers
-------

``is_address_in_section(rva, section, check_raw_size=False)``:

- Returns ``True`` if the RVA is inside the section.
- Negative RVAs return ``False``.

``find_section(rva, sections)``:

- Returns the matching ``Section`` or ``None``.

Example::

	sec = manalyze.find_section(0x1000, pe.sections)
	if sec:
		print(sec.name)

Submodules
==========

nt
--

The ``nt`` module exposes lookup tables and helpers for translating Windows PE
flag values.

Tables (maps of name to value) include:

- ``PE_CHARACTERISTICS``, ``MACHINE_TYPES``, ``IMAGE_OPTIONAL_HEADER_MAGIC``
- ``SUBSYSTEMS``, ``DLL_CHARACTERISTICS``, ``SECTION_CHARACTERISTICS``
- ``RESOURCE_TYPES``, ``LANG_IDS``, ``CODEPAGES``
- ``FIXEDFILEINFO_FILEFLAGS``, ``FIXEDFILEINFO_FILEOS``, ``FIXEDFILEINFO_FILETYPE``
- ``FIXEDFILEINFO_FILESUBTYPE_DRV``, ``FIXEDFILEINFO_FILESUBTYPE_FONT``
- ``DEBUG_TYPES``, ``BASE_RELOCATION_TYPES``
- ``WIN_CERTIFICATE_REVISIONS``, ``WIN_CERTIFICATE_TYPES``
- ``GLOBAL_FLAGS``, ``HEAP_FLAGS``, ``GUARD_FLAGS``

Helpers:

- ``translate_to_flag(value, dict)``: returns a name string.
- ``translate_to_flags(value, dict)``: returns a list of flag names.

Example::

	name = manalyze.nt.translate_to_flag(pe.pe_header["machine"], manalyze.nt.MACHINE_TYPES)
	print(name)

utils
-----

Utility helpers:

- ``dosdate_to_string(dosdate)``: returns a timestamp string.
- ``timestamp_to_string(timestamp)``: returns a timestamp string.
- ``is_actually_posix(dosdate, pe_timestamp, threshold=0.001)``: boolean helper.
- ``b64encode(data)``: base64-encode bytes-like input.

Example::

	print(manalyze.utils.timestamp_to_string(0x40B349E2))

io
--

String escaping helpers:

- ``escape(s)``: escape raw bytes for console output.
- ``escape_json(s)``: escape strings suitable for JSON output.

Note: when passing a Python ``str``, the value is encoded as UTF-8 before escaping.
For byte-accurate behavior (matching C++ tests), pass ``bytes``.

Example::

	print(manalyze.io.escape(b"\\xe9"))      # -> "\\xe9"
	print(manalyze.io.escape_json("a\\n"))  # -> "a\\n"

utf8
----

UTF conversion helper:

- ``utf16_to_utf8(s)``: convert a Python ``str`` to UTF-8 bytes.

Example::

	print(manalyze.utf8.utf16_to_utf8("Hello"))

hash (optional)
--------------

This submodule is available when hash-library sources are compiled.

Digest helpers:

- ``hash_bytes(digest_or_list, bytes)``
- ``hash_file(digest_or_list, filename)``
- ``hash_imports(pe)``
- ``test_btc_address(address)``, ``test_xmr_address(address)``

Constants:

- ``ALL_DIGESTS`` and ``ALL_DIGESTS_*`` indices.

Example::

	md5 = manalyze.hash.hash_file(manalyze.hash.ALL_DIGESTS[manalyze.hash.ALL_DIGESTS_MD5], "file.exe")

ssdeep (optional)
-----------------

SSDEEP hashing helpers:

- ``hash_file(filename)``
- ``hash_buffer(bytes)``

Example::

	print(manalyze.ssdeep.hash_file("file.exe"))

Directory status and diagnostics
================================

Use ``pe.directory_info[index]`` with a PE data directory index (0 through 15).
For example, ``pe.directory_info[6]`` describes the debug directory. Each entry
contains the file offset of the directory table slot (``entry_offset``), the
file offset of the data (``offset``), the record count and a status. Unavailable
offsets are ``None``. The status distinguishes missing (``absent``), unhandled
(``unsupported``), empty (``empty``) and successfully parsed (``parsed``) directories.
Check for ``partial`` when diagnostics accompany retained records and ``invalid``
when parsing failed.

Each item in ``pe.diagnostics`` includes a parser stage (``code``), severity,
message, and optional directory index and file offset. The offset identifies
the directory start or its table slot when available. It may differ from
the exact byte that triggered the message. ``pe.warnings`` provides the messages
alone.

Use ``pe.mapped_offset(rva)`` and ``pe.mapped_rva(offset)`` for the aligned
section layout used by the mapped image and the pefile API. These return
``None`` when the address cannot be mapped. ``pe.section_layouts`` exposes
the adjusted ranges. ``pe.rva_to_offset(rva)`` retains the parser's original
directory lookup semantics.

For partial or invalid directories, inspect these additional fields in
``directory_info``. They remain available even if earlier warnings filled the
per-file diagnostic log.

- ``records`` counts retained records. ``declared_slots`` gives the number of
  slots advertised for export addresses, debug entries or supported runtime
  functions when known. A slot can be padding or an unused export ordinal.
  A retained record can have an unreadable payload.
- ``reason`` describes the first problem recorded by an instrumented check.
  ``problem_rva`` and ``problem_offset`` identify the affected address or field.
  For example, a resource descriptor can point to an unbacked payload RVA.
  The offset can identify the descriptor itself. Missing values are ``None``.
- ``limit_reached`` records whether an instrumented parser limit was hit,
  even when an earlier problem supplied the reason.

The ``structure`` plugin includes this information in text and JSON reports.
For a PE32 load configuration with zero internal size and a fully backed
64-byte directory, ManaPE preserves the zero and reads through
``SecurityCookie``. Its status is ``partial``.
