/*
    This file is part of Manalyze.

    Manalyze is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    Manalyze is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Manalyze.  If not, see <http://www.gnu.org/licenses/>.
*/

#include "plugin_framework/plugin_interface.h"
#include "plugin_framework/auto_register.h"

#include <algorithm>
#include <map>
#include <sstream>

namespace plugin {
namespace {

using Address = std::uint64_t;
struct Range {
    Address start, end;
    size_t index;
    bool contains(Address value) const { return start <= value && value < end; }
    bool overlaps(const Range& other) const { return start < other.end && other.start < end; }
};

std::string hex_address(Address value)
{
    std::ostringstream stream;
    stream << "0x" << std::hex << value;
    return stream.str();
}

std::string section(size_t index)
{
    return "Section #" + std::to_string(index + 1);
}

class Findings {
    std::map<std::string, std::vector<std::string>> groups;
    bool suspicious = false;

public:
    void add(const std::string& category, const std::string& message, bool escalate = false)
    {
        auto& items = groups[category];
        // Keep the reason for a raised verdict visible even on noisy images.
        if (escalate && !suspicious && items.size() >= 16) items[15] = message;
        suspicious |= escalate;
        if (items.size() < 16) items.push_back(message);
        else if (items.size() == 16) items.push_back("Additional findings omitted");
    }

    void report(const pResult& result) const
    {
        if (groups.empty()) return;
        for (const auto& group : groups) result->add_information(group.first, group.second);
        if (suspicious) result->raise_level(SUSPICIOUS);
        result->set_summary(suspicious ? "Suspicious entry point mapping" : "PE layout or parsing inconsistencies");
    }
};

// Compare with the furthest-reaching preceding range. This catches nested
// overlaps without producing a quadratic number of pairs.
void check_overlaps(std::vector<Range>& ranges, const std::string& location, Findings& findings)
{
    std::sort(ranges.begin(), ranges.end(), [](const Range& a, const Range& b) {
        return a.start == b.start ? a.index < b.index : a.start < b.start;
    });
    const Range* previous = nullptr;
    for (const auto& range : ranges) {
        if (previous && range.start < previous->end)
            findings.add("Sections", section(range.index) + " overlaps " + section(previous->index) +
                         " at " + location + hex_address(range.start));
        if (!previous || range.end > previous->end) previous = &range;
    }
}

void check_headers(const mana::image_optional_header& opt, Address file_size, Findings& findings)
{
    const auto file = opt.FileAlignment, memory = opt.SectionAlignment;
    if (!file || (file & (file - 1)) || !memory || (memory & (memory - 1)) ||
        memory < file || (memory < 4096 && memory != file))
        findings.add("Headers", "Inconsistent FileAlignment " + hex_address(file) +
                     " and SectionAlignment " + hex_address(memory));
    if (file && opt.SizeOfHeaders % file)
        findings.add("Headers", "Misaligned SizeOfHeaders " + hex_address(opt.SizeOfHeaders));
    if (memory && opt.SizeOfImage % memory)
        findings.add("Headers", "Misaligned SizeOfImage " + hex_address(opt.SizeOfImage));
    if (opt.SizeOfHeaders > file_size || opt.SizeOfHeaders > opt.SizeOfImage)
        findings.add("Headers", "Headers extend beyond the file or image to " + hex_address(opt.SizeOfHeaders));
}

// SizeOfHeaders includes padding after the last section descriptor.
// A short or oversized declaration must not move that boundary.
Address header_end(const mana::PE& pe)
{
    const auto dos = pe.get_dos_header();
    const auto coff = pe.get_pe_header();
    if (!dos || !coff) return 0;
    return Address(dos->e_lfanew) + sizeof(mana::pe_header) + coff->SizeOfOptionalHeader +
           Address(coff->NumberofSections) * sizeof(mana::image_section_header);
}

std::string header_overlap(Address start, Address table_end)
{
    return start < table_end ? " overlaps header structures at " : " reuses declared header padding at ";
}

void check_sections(const mana::PE& pe, const mana::image_optional_header& opt, Address table_end,
                    std::vector<Range>& raw, std::vector<Range>& mapped, Findings& findings)
{
    const auto sections = pe.get_sections();
    if (!sections) return;
    const auto header_limit = std::max<Address>(table_end, opt.SizeOfHeaders);
    if (opt.SizeOfHeaders < table_end)
        findings.add("Headers", "SizeOfHeaders ends before the section table ends at file offset " +
                     hex_address(table_end));
    const Address ep = opt.AddressOfEntryPoint, file_size = pe.get_filesize();
    const auto entry = "RVA " + hex_address(ep);
    std::optional<Address> entry_offset;
    std::optional<Address> padding_offset;
    bool found = false;
    for (size_t i = 0; i < sections->size(); ++i) {
        const auto& s = sections->at(i);
        const Address ptr = s->get_pointer_to_raw_data(), size = s->get_size_of_raw_data();
        const Address va = s->get_virtual_address();
        // Raw data includes file alignment padding. Only fall back to its
        // length when the section has no declared virtual size.
        const Address extent = s->get_virtual_size() ? s->get_virtual_size() : size;
        const auto label = section(i);
        if (size) {
            raw.push_back({ptr, ptr + size, i});
            if (ptr < header_limit)
                findings.add("Sections", label + header_overlap(ptr, table_end) + "file offset " + hex_address(ptr));
            if (ptr + size > file_size)
                findings.add("Sections", label + " extends beyond EOF to file offset " + hex_address(ptr + size));
            if (opt.FileAlignment && (ptr % opt.FileAlignment || size % opt.FileAlignment))
                findings.add("Sections", label + " has misaligned raw data at file offset " + hex_address(ptr) +
                             " with size " + hex_address(size));
        }
        if (!extent) continue;
        mapped.push_back({va, va + extent, i});
        if (va < header_limit)
            findings.add("Sections", label + header_overlap(va, table_end) + "RVA " + hex_address(va));
        if (va + extent > opt.SizeOfImage)
            findings.add("Sections", label + " extends beyond SizeOfImage to RVA " + hex_address(va + extent));
        if (opt.SectionAlignment && va % opt.SectionAlignment)
            findings.add("Sections", label + " has misaligned RVA " + hex_address(va));

        if (!ep || ep < va) continue;
        if (!mapped.back().contains(ep)) {
            // Prefer a real virtual match in a later section over raw padding.
            const auto delta = ep - va;
            if (delta < size && ptr + delta < file_size) padding_offset = ptr + delta;
            continue;
        }
        found = true;
        const auto flags = s->get_characteristics();
        const bool executable = flags & nt::SECTION_CHARACTERISTICS.at("IMAGE_SCN_MEM_EXECUTE");
        const bool writable = flags & nt::SECTION_CHARACTERISTICS.at("IMAGE_SCN_MEM_WRITE");
        const auto offset = ptr + (ep - va);
        if (ep - va >= size) {
            const bool wx = writable && executable;
            findings.add("Entry point", entry + " is in zero-filled space in " + label +
                         (wx ? " (writable and executable)" : ""), wx);
        } else if (offset >= file_size) {
            findings.add("Entry point", entry + " maps beyond EOF at file offset " + hex_address(offset));
        } else {
            if (entry_offset && *entry_offset != offset)
                findings.add("Entry point", entry + " maps to conflicting file offsets " +
                             hex_address(*entry_offset) + " and " + hex_address(offset), true);
            entry_offset = offset;
            if (!executable)
                findings.add("Entry point", entry + " is in non-executable " + label +
                             " at file offset " + hex_address(offset));
        }
    }
    if (ep && !found) {
        if (padding_offset)
            findings.add("Entry point", entry + " is beyond VirtualSize but inside raw data at file offset " +
                         hex_address(*padding_offset));
        else findings.add("Entry point", entry + " is outside all sections");
    }
    if (ep && ep >= opt.SizeOfImage) findings.add("Entry point", entry + " is outside SizeOfImage");
    check_overlaps(raw, "file offset ", findings);
    check_overlaps(mapped, "RVA ", findings);
}

void check_certificates(const mana::PE& pe, const mana::image_optional_header& opt, Address table_end,
                        const std::vector<Range>& raw, Findings& findings)
{
    // The security directory uses a file offset. Its bytes need not be mapped.
    const auto& security = opt.directories[IMAGE_DIRECTORY_ENTRY_SECURITY];
    if (pe.get_directory_info()[IMAGE_DIRECTORY_ENTRY_SECURITY].entry_offset && security.Size) {
        const Address start = security.VirtualAddress;
        const Range cert{start, start + security.Size, 0};
        const auto where = "Certificate table at file offset " + hex_address(start);
        if (start % 8) findings.add("Certificates", where + " is not 8-byte aligned");
        if (start < table_end || start < opt.SizeOfHeaders)
            findings.add("Certificates", "Certificate table" + header_overlap(start, table_end) +
                         "file offset " + hex_address(start));
        if (cert.end > pe.get_filesize()) findings.add("Certificates", where + " extends beyond EOF");
        for (const auto& range : raw)
            if (cert.overlaps(range)) findings.add("Certificates", where + " overlaps " + section(range.index));
    }
}

void check_directories(const mana::PE& pe, const mana::image_optional_header& opt,
                       const std::vector<Range>& mapped, Findings& findings)
{
    // Walk the union of declared ranges. A directory can span adjacent sections.
    const auto& info = pe.get_directory_info();
    if (opt.NumberOfRvaAndSizes > info.size() ||
        (opt.NumberOfRvaAndSizes && !info[opt.NumberOfRvaAndSizes - 1].entry_offset))
        findings.add("Headers", "Directory count exceeds the available optional header slots");
    for (size_t i = 0; i < info.size(); ++i) {
        const auto& state = info[i];
        if (!state.entry_offset || state.status == mana::directory_status::absent) continue;
        const auto& dir = opt.directories[i];
        const Address start = dir.VirtualAddress, end = start + dir.Size;
        auto where = "Directory #" + std::to_string(i) +
            (i == IMAGE_DIRECTORY_ENTRY_SECURITY ? " at file offset " : " at RVA ") + hex_address(start);
        if (state.offset && i != IMAGE_DIRECTORY_ENTRY_SECURITY)
            where += " (file offset " + hex_address(*state.offset) + ")";
        if (state.status == mana::directory_status::partial || state.status == mana::directory_status::invalid) {
            auto message = where + (state.status == mana::directory_status::partial ?
                " was partially parsed" : " could not be parsed");
            message += " (" + std::to_string(state.records) + " records retained";
            if (state.declared_slots)
                message += ", " + std::to_string(*state.declared_slots) + " declared slots";
            message += ")";
            if (!state.offset && i != IMAGE_DIRECTORY_ENTRY_SECURITY) {
                const auto section = pe.get_section_by_rva(start);
                if (section && start - section->get_virtual_address() >= section->get_size_of_raw_data())
                    message += " in virtual-only section data";
            }
            for (const auto& diagnostic : pe.get_diagnostics()) {
                if (diagnostic.directory == i) {
                    message += " (" + diagnostic.code + ")";
                    break;
                }
            }
            if (!state.reason.empty()) message += " - " + state.reason;
            if (state.problem_rva && *state.problem_rva != start)
                message += " at RVA " + hex_address(*state.problem_rva);
            if (state.problem_offset && state.problem_offset != state.offset)
                message += " at file offset " + hex_address(*state.problem_offset);
            if (state.limit_reached) message += " (parser limit reached)";
            findings.add("Incomplete analysis", message);
        }
        if (!dir.Size && i != IMAGE_DIRECTORY_ENTRY_GLOBALPTR)
            findings.add("Directories", where + " has zero declared size");
        if (i == IMAGE_DIRECTORY_ENTRY_SECURITY) continue;
        Address covered = start < opt.SizeOfHeaders ? opt.SizeOfHeaders : start;
        for (const auto& range : mapped) {
            if (range.start > covered || covered >= end) break;
            covered = std::max(covered, range.end);
        }
        if (!start || start >= opt.SizeOfImage || end > opt.SizeOfImage || covered < end)
            findings.add("Directories", where + " has an unmapped range of size " + hex_address(dir.Size));
    }
}

class StructurePlugin : public IPlugin {
    int get_api_version() const override { return 1; }
    pString get_id() const override { return std::make_shared<std::string>("structure"); }
    pString get_description() const override {
        return std::make_shared<std::string>("Reports inconsistent PE layouts and incomplete directory parsing.");
    }
    pResult analyze(const mana::PE& pe) override
    {
        auto result = create_result();
        if (const auto opt = pe.get_image_optional_header()) {
            Findings findings;
            check_headers(*opt, pe.get_filesize(), findings);
            std::vector<Range> raw, mapped;
            const auto table_end = header_end(pe);
            check_sections(pe, *opt, table_end, raw, mapped, findings);
            check_certificates(pe, *opt, table_end, raw, findings);
            check_directories(pe, *opt, mapped, findings);
            findings.report(result);
        }
        return result;
    }
};

AutoRegister<StructurePlugin> auto_register_structure;
} // namespace
} // namespace plugin
