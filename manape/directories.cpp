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

#include "manape/pe.h"
#include <algorithm>
#include <map>
#include <cstring>

namespace mana {
namespace {
using Bytes = std::vector<std::uint8_t>;

template<typename T>
T read(const Bytes& data, size_t pos)
{
    T result;
    std::memcpy(&result, data.data() + pos, sizeof(T));
    return result;
}

void decode_codes(unwind_info& info)
{
    bool seen_epilog = false;
    const auto& slots = info.slots;
    for (size_t i = 0; i < slots.size();) {
        const auto word = slots[i];
        const auto op = static_cast<std::uint8_t>((word >> 8) & 15);
        const auto operand = static_cast<std::uint8_t>(word >> 12);
        const bool first = op == 6 && !seen_epilog;
        if (first) seen_epilog = true;
        std::uint8_t extra = 0;
        if (op == 1) extra = operand ? 2 : 1;
        if (op == 4 || op == 8 || (first && !(operand & 1))) extra = 1;
        if (op == 5 || op == 9) extra = 2;
        if (op > 10 || op == 7 || (op == 1 && operand > 1) || i + extra >= slots.size()) {
            CAPPED_LOGGING_WARNING
                PRINT_WARNING << "Invalid unwind code at offset " << info.offset + 4 + 2*i << std::endl;
            CAPPED_LOGGING_END
            break;
        }
        std::uint32_t value = extra ? slots[i+1] : 0;
        if (extra == 2) value |= std::uint32_t(slots[i+2]) << 16;
        info.codes.push_back({static_cast<std::uint8_t>(i), op, operand,
            static_cast<std::uint8_t>(word), extra, value, first});
        i += 1 + extra;
    }
}

bool decode_blocks(const Bytes& data, std::uint64_t base, size_t pos, size_t end,
                   size_t width, std::vector<relocation_block>& blocks)
{
    while (pos < end) {
        if (end - pos < 8) return false;
        const auto size = read<std::uint32_t>(data, pos + 4);
        if (size < 8 || size > end - pos || (size - 8) % width) return false;
        relocation_block block{base + pos, read<std::uint32_t>(data, pos), size, {}};
        for (size_t i = pos + 8; i < pos + size; i += width) {
            block.entries.push_back({width == 4 ? read<std::uint32_t>(data, i) : read<std::uint16_t>(data, i)});
        }
        blocks.push_back(std::move(block));
        pos += size;
    }
    return true;
}

bool decode_fixups(const Bytes& data, std::uint64_t base, size_t pos, dynamic_relocation& record)
{
    const size_t end = pos + record.size;
    if (record.symbol < 3) return true;
    if (record.symbol != 7)
        return decode_blocks(data, base, pos, end, record.symbol == 3 ? 4 : 2, record.blocks);

    if (end - pos < 4) return false;
    const auto length = read<std::uint32_t>(data, pos);
    pos += 4;
    if (length > end - pos) return false;
    const auto limit = pos + length;
    while (pos < limit) {
        if (limit - pos < 16) return false;
        function_override item{base + pos, read<std::uint32_t>(data, pos),
            read<std::uint32_t>(data, pos + 4), {}, {}};
        const auto rvas = read<std::uint32_t>(data, pos + 8);
        const auto bytes = read<std::uint32_t>(data, pos + 12);
        pos += 16;
        if (rvas % 4 || rvas > limit - pos || bytes > limit - pos - rvas) return false;
        for (size_t i = 0; i < rvas; i += 4)
            item.override_rvas.push_back(read<std::uint32_t>(data, pos + i));
        pos += rvas;
        if (!decode_blocks(data, base, pos, pos + bytes, 2, item.blocks)) return false;
        record.overrides.push_back(std::move(item));
        pos += bytes;
    }
    if (pos == end) return true;
    if (end - pos < 8) return false;
    const auto bytes = read<std::uint32_t>(data, pos + 4);
    pos += 8;
    if (bytes % 8 || bytes > end - pos) return false;
    for (size_t i = pos; i < pos + bytes; i += 8)
        record.bdd.push_back({base + i, read<std::uint16_t>(data, i),
            read<std::uint16_t>(data, i + 2), read<std::uint32_t>(data, i + 4)});
    return true;
}

struct Region {
    std::uint64_t offset = 0, size = 0;
};
}

std::vector<relocation_block> PE::read_relocation_blocks(std::uint64_t offset,
    std::uint32_t size, unsigned width, bool& complete) const
{
    std::vector<relocation_block> blocks;
    complete = size == 0;
    if (!size || (width != 2 && width != 4)) return blocks;
    auto bytes = get_bytes_at_offset(offset, std::min<std::uint32_t>(size, 262144 * width));
    if (bytes) {
        complete = decode_blocks(*bytes, offset, 0, bytes->size(), width, blocks) && bytes->size() == size;
    }
    return blocks;
}

std::vector<std::uint32_t> PE::read_relocation_entries(std::uint64_t offset,
    std::uint32_t size, unsigned width) const
{
    std::vector<std::uint32_t> values;
    if (!size || (width != 2 && width != 4)) return values;
    auto bytes = get_bytes_at_offset(offset, std::min<std::uint32_t>(size, 65536 * width));
    if (!bytes) return values;
    for (size_t i = 0; i + width <= bytes->size(); i += width)
        values.push_back(width == 4 ? read<std::uint32_t>(*bytes, i) : read<std::uint16_t>(*bytes, i));
    return values;
}

shared_bytes PE::get_memory_mapped_image(std::uint32_t max_address) const
{
    if (!_initialized || !_ioh) return nullptr;
    auto sections = _sections;
    std::stable_sort(sections.begin(), sections.end(), [](const auto& a, const auto& b) {
        return a->get_virtual_address() < b->get_virtual_address();
    });
    std::uint64_t header_size = 0;
    for (const auto& section : sections) {
        const auto raw = section->get_pointer_to_raw_data();
        if (raw && (!header_size || raw < header_size)) header_size = raw;
    }
    if (!header_size) header_size = _ioh->SizeOfHeaders;
    header_size = std::min<std::uint64_t>({header_size, _file_size, max_address});
    auto image = std::make_shared<Bytes>(static_cast<size_t>(header_size));
    if (header_size && !_locked_read_at(0, image->data(), image->size())) return nullptr;
    const bool small = _ioh->SectionAlignment < 4096;
    const auto alignment = small ? _ioh->FileAlignment : _ioh->SectionAlignment;
    // Bound repeated copies even when many sections alias the same bytes.
    std::uint64_t remaining = std::uint64_t(max_address) * 2;
    for (const auto& section : sections) {
        const auto va = section->get_virtual_address();
        const auto raw = section->get_pointer_to_raw_data();
        const auto size = section->get_size_of_raw_data();
        const auto start = alignment ? va - va % alignment : va;
        const auto offset = small && raw == va ? raw : raw & ~511u;
        if (!size || start > max_address || size > max_address - start ||
            offset > _file_size || size > _file_size - offset) continue;
        if (size > remaining) return nullptr;
        remaining -= size;
        if (start + size > image->size()) image->resize(start + size);
        if (!_locked_read_at(offset, image->data() + start, size)) return nullptr;
    }
    return image;
}

void PE::_parse_extended_directories()
{
    if (!_ioh || !_h_pe) return;
    const auto& opt = *_ioh;
    if (!_config && !opt.directories[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT].VirtualAddress &&
        !opt.directories[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress) return;
    // Keep repeated unwind lookups logarithmic, even on images with many sections.
    std::map<std::uint32_t, Region> regions;
    regions.emplace(0, Region{0, std::min<std::uint64_t>(opt.SizeOfHeaders, _file_size)});
    for (const auto& section : _sections) {
        const auto start = section->get_pointer_to_raw_data();
        if (start < _file_size) {
            regions[section->get_virtual_address()] = {start,
                std::min<std::uint64_t>(section->get_size_of_raw_data(), _file_size - start)};
        }
    }
    auto locate = [&](std::uint64_t rva) -> Region {
        if (rva > UINT32_MAX) return {};
        const auto& [base, region] = *std::prev(regions.upper_bound(static_cast<std::uint32_t>(rva)));
        const auto delta = rva - base;
        if (delta >= region.size) return {};
        return {region.offset + delta, region.size - delta};
    };
    auto directory = [&](unsigned index) -> Region {
        if (index >= opt.NumberOfRvaAndSizes) return {};
        const auto& dir = opt.directories[index];
        if (!dir.VirtualAddress || !dir.Size) return {};
        auto region = locate(dir.VirtualAddress);
        if (dir.Size > region.size) {
            PRINT_WARNING << "Truncated data directory " << index << std::endl;
        }
        region.size = std::min<std::uint64_t>(region.size, dir.Size);
        return region;
    };

    const auto bound = directory(IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT);
    if (bound.size) {
        // Name offsets are 16-bit. Limit both the number of records and name length.
        auto bytes = get_bytes_at_offset(bound.offset, std::min<std::uint64_t>(bound.size, 65536 + 256));
        size_t pos = 0;
        auto module = [&](bound_module& out) {
            if (!bytes || pos + 8 > bytes->size()) return false;
            out.offset = bound.offset + pos;
            out.timestamp = read<std::uint32_t>(*bytes, pos);
            out.name_offset = read<std::uint16_t>(*bytes, pos + 4);
            out.count = read<std::uint16_t>(*bytes, pos + 6);
            pos += 8;
            if (!out.name_offset || out.name_offset >= bytes->size()) return false;
            auto begin = bytes->begin() + out.name_offset;
            auto end = begin + std::min<std::ptrdiff_t>(bytes->end() - begin, 257);
            auto nul = std::find(begin, end, 0);
            if (nul == end || nul == begin) return false;
            out.name.assign(begin, nul);
            return true;
        };
        while (bytes && pos + 8 <= bytes->size() && read<std::uint64_t>(*bytes, pos)) {
            bound_module item;
            if (!module(item) || item.count > (bytes->size() - pos) / 8) {
                PRINT_WARNING << "Invalid bound import descriptor" << std::endl;
                break;
            }
            item.forwarders.resize(item.count);
            if (!std::all_of(item.forwarders.begin(), item.forwarders.end(), module)) {
                PRINT_WARNING << "Invalid bound import forwarder" << std::endl;
                break;
            }
            _bound_imports.push_back(std::move(item));
        }
    }

    const auto functions = directory(IMAGE_DIRECTORY_ENTRY_EXCEPTION);
    if (_h_pe->Machine == 0x8664 && functions.size) {
        constexpr size_t max_functions = 262144;
        size_t unwind_budget = 16 * 1024 * 1024;
        std::map<std::uint32_t, std::shared_ptr<const unwind_info>> cache;
        auto decode = [&](std::uint32_t rva) -> std::shared_ptr<const unwind_info> {
            auto region = locate(rva);
            if (region.size < 4 || unwind_budget < 4) return {};
            auto header = get_bytes_at_offset(region.offset, 4);
            if (!header || header->size() != 4) return {};
            auto info = std::make_shared<unwind_info>();
            info->offset = region.offset;
            info->version = header->at(0) & 7;
            info->flags = header->at(0) >> 3;
            info->prolog = header->at(1);
            const size_t count = header->at(2);
            info->frame_register = header->at(3) & 15;
            info->frame_offset = header->at(3) >> 4;
            const size_t tail = 4 + ((count + 1) & ~size_t(1)) * 2;
            const bool chain = info->flags & 4;
            const size_t total = tail + (chain ? 12 : (info->flags & 3) ? 4 : 0);
            if ((info->version != 1 && info->version != 2) || total > region.size ||
                total > unwind_budget || (chain && (info->flags & 3))) return {};
            unwind_budget -= total;
            auto bytes = get_bytes_at_offset(region.offset, total);
            if (!bytes || bytes->size() != total) return {};
            for (size_t i = 0; i < count; ++i)
                info->slots.push_back(read<std::uint16_t>(*bytes, 4 + 2*i));
            decode_codes(*info);
            if (chain) {
                info->chained_begin = read<std::uint32_t>(*bytes, tail);
                info->chained_end = read<std::uint32_t>(*bytes, tail+4);
                info->chained_unwind = read<std::uint32_t>(*bytes, tail+8);
            } else if (info->flags & 3) {
                info->handler = read<std::uint32_t>(*bytes, tail);
            }
            return info;
        };
        if (functions.size % 12 || functions.size > max_functions * 12) {
            PRINT_WARNING << "Partial x64 runtime function table" << std::endl;
        }
        auto bytes = get_bytes_at_offset(functions.offset, std::min<std::uint64_t>(functions.size, max_functions * 12));
        bool warned_range = false;
        for (size_t pos = 0; bytes && pos + 12 <= bytes->size(); pos += 12) {
            runtime_function entry{functions.offset + pos, read<std::uint32_t>(*bytes, pos),
                read<std::uint32_t>(*bytes, pos+4), read<std::uint32_t>(*bytes, pos+8), {}};
            // Padding can precede valid entries. EndAddress is exclusive.
            if (!entry.begin && !entry.end && !entry.unwind_rva) continue;
            if (entry.begin >= entry.end || entry.end > opt.SizeOfImage) {
                if (!warned_range) {
                    PRINT_WARNING << "Skipping invalid x64 runtime function ranges" << std::endl;
                    warned_range = true;
                }
                continue;
            }
            if (entry.unwind_rva && !(entry.unwind_rva & 1)) {
                auto [it, fresh] = cache.try_emplace(entry.unwind_rva);
                if (fresh) {
                    it->second = decode(entry.unwind_rva);
                    if (!it->second) {
                        CAPPED_LOGGING_WARNING
                            PRINT_WARNING << "Invalid x64 unwind info at RVA " << entry.unwind_rva << std::endl;
                        CAPPED_LOGGING_END
                    }
                }
                entry.unwind = it->second;
            }
            _exceptions.push_back(entry);
        }
    }

    if (!_config) return;
    const bool wide = opt.Magic == 0x20b;
    const size_t width = wide ? 8 : 4;
    Region table;
    // Newer images identify the table by a one-based section number and
    // section-relative offset. Older images can carry its VA instead.
    const auto index = _config->DynamicValueRelocTableSection;
    const auto offset = _config->DynamicValueRelocTableOffset;
    if (index && index <= _sections.size()) {
        const auto& section = _sections[index - 1];
        if (offset < section->get_size_of_raw_data())
            table = locate(std::uint64_t(section->get_virtual_address()) + offset);
    }
    if (!table.size) {
        const auto va = _config->DynamicValueRelocTable;
        if (!va || va < opt.ImageBase) {
            if (index || va) {
                PRINT_WARNING << "Invalid dynamic relocation location" << std::endl;
            }
            return;
        }
        table = locate(va - opt.ImageBase);
    }
    if (table.size < 8) {
        PRINT_WARNING << "Truncated dynamic relocation header" << std::endl;
        return;
    }
    auto header = get_bytes_at_offset(table.offset, 8);
    if (!header || header->size() != 8) return;
    const auto version = read<std::uint32_t>(*header, 0);
    const auto length = read<std::uint32_t>(*header, 4);
    if ((version != 1 && version != 2) || length > table.size - 8 || length > 16 * 1024 * 1024) {
        PRINT_WARNING << "Invalid or unsupported dynamic relocation table" << std::endl;
        return;
    }
    auto bytes = get_bytes_at_offset(table.offset + 8, length);
    const size_t minimum = version == 1 ? width + 4 : width + 16;
    size_t pos = 0, budget = 512 * 1024;
    while (bytes && pos + minimum <= bytes->size() && _dynamic_relocations.size() < 65536) {
        auto symbol_pos = pos + (version == 1 ? 0 : 8);
        auto symbol = wide ? read<std::uint64_t>(*bytes, symbol_pos) : read<std::uint32_t>(*bytes, symbol_pos);
        auto size = read<std::uint32_t>(*bytes, pos + (version == 1 ? width : 4));
        auto prefix = version == 1 ? static_cast<std::uint32_t>(minimum) : read<std::uint32_t>(*bytes, pos);
        if (prefix < minimum || prefix > bytes->size() - pos || size > bytes->size() - pos - prefix) break;
        if (size > budget) {
            PRINT_WARNING << "Dynamic relocation payload limit reached" << std::endl;
            break;
        }
        budget -= size;
        dynamic_relocation record{table.offset + 8 + pos, symbol, size, prefix, version, {}, {}, {}};
        if (!decode_fixups(*bytes, table.offset + 8, pos + prefix, record)) {
            CAPPED_LOGGING_WARNING
                PRINT_WARNING << "Invalid dynamic relocation payload" << std::endl;
            CAPPED_LOGGING_END
        }
        _dynamic_relocations.push_back(std::move(record));
        pos += prefix + size;
    }
    if (pos != length) {
        PRINT_WARNING << "Incomplete dynamic relocation data" << std::endl;
    }
}
} // namespace mana
