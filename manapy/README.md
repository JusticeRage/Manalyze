# manapy

Python bindings for Manalyze, imported as `manalyze`. The native API exposes
ManaPE. The read-only `manalyze.pefile` interface supports common analysis
scripts. Both use the same in-process C++ analysis engine as the Manalyze CLI.

## Build from a Manalyze checkout

Use Python 3.8+, CMake 3.18+, a C++17 compiler and the Manalyze build prerequisites.
Configuring CMake fetches YARA and the hash library needed by the extension.
From the repository root, with your virtual environment active, run

```sh
cmake -S . -B .
python -m pip install ./manapy
```

The wheel includes the native engine, shared libraries, bundled YARA rules and
the optional plugins available at build time. No CLI installation is required.
ClamAV signatures must be generated separately. To use a custom rules directory,
set `MANALYZE_DATA_DIR` to the parent of `yara_rules` before the first call.
Use `config_dir=` to select a directory containing `manalyze.conf` per call.
Only load trusted native plugins. They execute inside the Python process.

## Analyze a file

```python
import manalyze

pe = manalyze.PE("sample.exe")
if pe.is_valid:
    print(pe.architecture, pe.filesize, pe.warnings)
    print(manalyze.available_plugins())
    print(pe.report(dump=["summary", "rich"], hashes=True))
```

## Use the read-only compatibility API

```python
from manalyze import pefile

with pefile.PE("sample.exe") as pe:
    print(hex(pe.OPTIONAL_HEADER.ImageBase), pe.get_imphash())
    for result in pe.analyze(plugins=["compilers", "packer", "imports"]):
        print(result.plugin, result.verdict.name, result.summary)
    print(pe.native.rich_header)
    print(pe.dump_dict()["FILE_HEADER"])
    pe.show_warnings()
```

Pass per-call plugin settings as a nested dictionary, for example
`pe.analyze("packer", config={"packer": {"min_imports": 10}})`. Each option
overrides the corresponding setting in `manalyze.conf` for that call.

See [the API guide](../docs/python-bindings.rst) for supported operations and
differences from pefile. No binary writing is provided.

## Test

```sh
python -m pip install pytest pefile==2024.8.26
python -m pytest -q manapy/tests
```

The reference package is used only for differential testing. Those tests skip
when it is absent. Plugin tests run with subprocess creation disabled.

### Optional local corpus comparison

On Linux, use the test dependencies above and point the comparison tool at
a directory of files from the repository root.

```sh
python manapy/tools/compare_pefile.py /path/to/files --jobs 2
```

The tool also accepts a JSON array of records with a lowercase `sha256`
field. In this mode it expects a sibling `archives/` directory containing
one `<sha256>.7z` per record, encrypted with the conventional sample
password `infected`. It streams each archive through local 7-Zip, verifies
the digest and parses the bytes in memory. It does not execute samples,
invoke plugins or send data to a service. Run it in an isolated offline
environment for untrusted input.

The report contains aggregate counts. `matched_all_applicable` counts
images that matched on every check performed for that image. Optional
directory checks run if either parser exposes the directory. A pair such
as `AttributeError/ok` gives the manapy outcome first and pefile second.
Exceptions on both sides count as unresolved. Non-MZ inputs are skipped.
Each file runs in a separate worker with a default 240-second deadline and
1,400 MiB address space limit. For large inputs, use fewer workers and a
higher limit, for example `--jobs 1 --memory-mib 4096`.

### Compare two Manalyze revisions locally

On Linux, use the same copy of `manapy/tools/corpus_regression.py` with
two Python environments containing the respective builds. Each build
must expose `PE.directory_info` and `PE.analyze`. Both runs use the
same input formats and worker limits as the pefile comparison above.
Keep the inputs unchanged and write snapshots outside the input tree.

```sh
tool=manapy/tools/corpus_regression.py
umask 077
/path/to/baseline/bin/python "$tool" snapshot /path/to/catalog.json \
  --label baseline --goodware /path/to/goodware.json > before.json
/path/to/candidate/bin/python "$tool" snapshot /path/to/catalog.json \
  --label candidate --goodware /path/to/goodware.json > after.json
python "$tool" diff before.json after.json
```

The optional goodware file is a JSON list or object whose entries or
values contain a `sha256` field. Unlabelled files have unknown ground truth.
The default plugin is `structure`. Use e.g. `--plugins structure,imports`
on both runs to compare multiple offline plugins. On Linux, to include
every supported plugin with bundled rules, pass
`--plugins structure,imports,mitigation,compilers,packer,overlay,strings,resources,peid,findcrypt,cryptoaddress,authenticode`.
For large files and multiple plugins, try `--memory-mib 2560` on both builds.
ClamAV requires separately generated rules and is excluded. The tool rejects
`all` and network plugins. Use an isolated offline environment with
untrusted samples. Snapshots contain per-input fingerprints, counts,
statuses, verdicts and performance measurements. Keep them private.

The diff requires matching input digests, goodware labels and plugin
selections. It counts each distinct input once. Directory changes are
keyed by PE directory index. Gains and losses count retained records
per input, so changes in opposite directions stay visible. A change to
plugin text or details can change the output fingerprint without changing
the verdict. The `verdicts` and `goodware_verdicts` tables show per-plugin
counts on all parsed files and the labelled subset, including silent results.
Goodware alerts count files with at least one suspicious or
malicious verdict. Timeouts, signals and failures appear in the status
counts.

Performance pairs list baseline first and candidate second for files
parsed successfully by both. CPU time covers parsing, plugin analysis
and fingerprinting, excluding archive extraction. Peak worker RSS includes
input buffers. Repeat runs on the same host with the same worker limits
before drawing conclusions about small changes.

## Release checklist

- Build the wheel and reference CLI from the same commit. Check the
  [wheel workflow](../.github/workflows/manapy.yml) for Linux, macOS and
  Windows with Python 3.10 and 3.13.
- Install each repaired wheel in a clean environment. Check imports with
  `python -I`, then run `python -I -m mypy --strict manapy/tests/typing_usage.py`
  and `python -I -m pytest -q manapy/tests` with `MANALYZE_TEST_CLI` set
  to the reference executable. Install the pinned pefile test dependency
  above so the differential tests run.
- Run the local snapshot comparison on the same corpus and plugin set
  as the previous build. Review lost records, new worker failures,
  goodware verdict changes and large shifts in memory or CPU usage.
- Verify that the API guide covers new arguments, return types and
  intentional differences. Check the package version and bundled licenses
  before publishing.
