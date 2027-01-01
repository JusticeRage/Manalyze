"""Static checks for consumers of the installed package."""
import manalyze as m
from manalyze import pefile


def inspect_image(data: bytes) -> list[m.PluginResult]:
    pe = m.PE.from_bytes(data)
    section: m.Section = pe.sections[0]
    offset: int | None = pe.mapped_offset(section.virtual_address)
    status: str = pe.directory_info[6]["status"]
    slots: int | None = pe.directory_info[6]["declared_slots"]
    cause: str | None = pe.directory_info[6]["reason"]
    limited: bool = pe.directory_info[6]["limit_reached"]
    count: int = pe.count_imported_functions()
    warnings: list[str] = [item["message"] for item in pe.diagnostics]
    machine: int = m.nt.MACHINE_TYPES["IMAGE_FILE_MACHINE_AMD64"]
    with pefile.PE(data=data) as view:
        digest: str = view.get_imphash()
        contents: bytes = view.sections[0].get_data()
        address: int = view.sections[0].VirtualAddress
        entry: int | None = view.get_dword_at_rva(address)
        view.parse_data_directories([1, 2])
    return pe.analyze(["imports", "mitigation"])
