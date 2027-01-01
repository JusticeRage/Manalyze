from __future__ import annotations

import manalyze as m


def test_parse_imports() -> None:
    pe = m.PE("testfiles/manatest.exe")
    dlls = pe.imported_dlls()
    assert pe.count_imported_functions() == 56
    assert len(dlls) == 8
    assert dlls == [
        "KERNEL32.dll",
        "MSVCP140.dll",
        "VCRUNTIME140.dll",
        "api-ms-win-crt-runtime-l1-1-0.dll",
        "api-ms-win-crt-math-l1-1-0.dll",
        "api-ms-win-crt-stdio-l1-1-0.dll",
        "api-ms-win-crt-locale-l1-1-0.dll",
        "api-ms-win-crt-heap-l1-1-0.dll",
    ]

    functions = pe.imported_functions("KERNEL32.dll")
    assert len(functions) == 15
    assert functions == [
        "WriteProcessMemory",
        "OpenProcess",
        "CreateRemoteThread",
        "SetUnhandledExceptionFilter",
        "GetCurrentProcess",
        "TerminateProcess",
        "IsProcessorFeaturePresent",
        "QueryPerformanceCounter",
        "GetCurrentProcessId",
        "GetCurrentThreadId",
        "GetSystemTimeAsFileTime",
        "InitializeSListHead",
        "IsDebuggerPresent",
        "GetModuleHandleW",
        "UnhandledExceptionFilter",
    ]


def test_find_imports() -> None:
    pe = m.PE("testfiles/manatest.exe")
    functions = pe.find_imports(".*basic_ostream.*", "MSVCP\\d{3}.dll|KERNEL32.dll")
    assert len(functions) == 6
    expected = [
        "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QAEAAV01@P6AAAVios_base@1@AAV21@@Z@Z",
        "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QAEAAV01@P6AAAV01@AAV01@@Z@Z",
        "?cout@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A",
        "?_Osfx@?$basic_ostream@DU?$char_traits@D@std@@@std@@QAEXXZ",
        "?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QAEAAV12@XZ",
        "?put@?$basic_ostream@DU?$char_traits@D@std@@@std@@QAEAAV12@D@Z",
    ]
    assert functions == expected

    functions = pe.find_imports(".*basic_ostream.*")
    assert functions == expected


def test_find_dlls() -> None:
    pe = m.PE("testfiles/manatest.exe")
    dlls = pe.find_imported_dlls("Kernel32.dll")
    assert len(dlls) == 1

    dlls = pe.find_imported_dlls("I DON'T EXIST")
    assert len(dlls) == 0

    dlls = pe.find_imported_dlls(".*")
    assert len(dlls) == 8


def test_find_imports_no_match() -> None:
    pe = m.PE("testfiles/manatest.exe")
    functions = pe.find_imports("I DON'T EXIST")
    assert len(functions) == 0


def test_find_imports_case_insensitivity() -> None:
    pe = m.PE("testfiles/manatest.exe")
    functions = pe.find_imports("WRITEPROCESSMEMORY")
    assert functions == ["WriteProcessMemory"]

    functions = pe.find_imports("WRITEPROCESSMEMORY", None, True)
    assert len(functions) == 0
