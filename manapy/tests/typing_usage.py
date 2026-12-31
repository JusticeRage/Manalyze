"""Static checks for consumers of the installed package."""
import manalyze as m
from manalyze import pefile


def inspect_image(data: bytes) -> list[m.PluginResult]:
    pe = m.PE.from_bytes(data)
    section: m.Section = pe.sections[0]
    offset: int | None = pe.mapped_offset(section.virtual_address)
    status: str = pe.directory_info[6]["status"]
    warnings: list[str] = [item["message"] for item in pe.diagnostics]
    machine: int = m.nt.MACHINE_TYPES["IMAGE_FILE_MACHINE_AMD64"]
    with pefile.PE(data=data) as view:
        digest: str = view.get_imphash()
    return pe.analyze(["imports", "mitigation"])
