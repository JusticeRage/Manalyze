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

// Windows ARM64 unwind instructions use variable-length, most-significant-byte-first
// encodings even though the .xdata header and epilog scopes are little endian.
bool decode_arm64_codes(arm64_unwind_info& info)
{
    const auto& bytes = info.bytecode;
    // Stop after the last referenced sequence so word padding is never decoded.
    auto last_start = info.single_epilog_index.value_or(0);
    for (const auto& scope : info.epilogs) last_start = std::max(last_start, scope.second);
    for (size_t i = 0; i < bytes.size();) {
        const auto op = bytes[i];
        const unsigned size = op < 0xc0 ? 1 : op < 0xe0 ? 2 : op == 0xe0 ? 4 :
                              op == 0xe2 ? 2 : op == 0xe7 ? 3 : 1;
        if (size > bytes.size() - i) return false;
        const char* name;
        std::optional<std::uint32_t> allocation;
        if (op < 0x20) {
            name = "alloc_s";
            allocation = op * 16;
        } else if (op < 0x40) name = "save_r19r20_x";
        else if (op < 0x80) name = "save_fplr";
        else if (op < 0xc0) name = "save_fplr_x";
        else if (op < 0xc8) {
            name = "alloc_m";
            allocation = ((op & 7) * 256 + bytes[i+1]) * 16;
        } else if (op < 0xd4) {
            static const char* const saves[] = {"save_regp", "save_regp_x", "save_reg"};
            name = saves[(op - 0xc8) / 4];
        } else if (op < 0xde) {
            static const char* const saves[] = {"save_reg_x", "save_lrpair", "save_fregp", "save_fregp_x", "save_freg"};
            name = saves[(op - 0xd4) / 2];
        } else if (op == 0xde) name = "save_freg_x";
        else if (op == 0xdf) name = "alloc_z";
        else if (op == 0xe0) {
            name = "alloc_l";
            allocation = (bytes[i+1] * 65536 + bytes[i+2] * 256 + bytes[i+3]) * 16;
        } else if (op == 0xe7) {
            if (bytes[i+1] & 0x80) return false;
            static const char* const saves[] = {"save_any_xreg", "save_any_dreg", "save_any_qreg"};
            const auto type = bytes[i+2] >> 6;
            if (type < 3) name = saves[type];
            else if (!(bytes[i+1] & 0x10)) name = "save_zreg";
            else name = (bytes[i+1] & 15) ? "save_preg" : "save_vg_sm";
        } else if (op <= 0xec) {
            static const char* const ops[] = {"set_fp", "add_fp", "nop", "end", "end_c", "save_next",
                nullptr, "trap_frame", "machine_frame", "context", "ec_context", "clear_unwound_to_call"};
            name = ops[op - 0xe1];
        } else if (op == 0xfc) name = "pac_sign_lr";
        else return false;
        info.codes.push_back({static_cast<std::uint16_t>(i), static_cast<std::uint8_t>(size), name, allocation});
        i += size;
        if (op == 0xe4 && i > last_start) break;
    }
    if (info.codes.empty() || bytes[info.codes.back().index] != 0xe4) return false;
    auto valid_index = [&](std::uint32_t index) {
        const auto it = std::lower_bound(info.codes.begin(), info.codes.end(), index,
            [](const arm64_unwind_code& code, std::uint32_t value) { return code.index < value; });
        return it != info.codes.end() && it->index == index;
    };
    if (info.single_epilog_index && !valid_index(*info.single_epilog_index)) return false;
    for (const auto& scope : info.epilogs) if (!valid_index(scope.second)) return false;
    return true;
}

std::shared_ptr<const arm64_unwind_info> arm64_xdata(const PE& pe, Region region, size_t& budget, bool& limited)
{
    if (budget < 4) limited = true;
    if (region.size < 4 || limited) return {};
    auto header = pe.get_bytes_at_offset(region.offset, std::min<std::uint64_t>(region.size, 8));
    if (!header || header->size() < 4) return {};
    const auto word = read<std::uint32_t>(*header, 0);
    if ((word >> 18) & 3) return {}; // Only version zero is defined.
    const bool handler = word & (1u << 20), single = word & (1u << 21);
    size_t count = (word >> 22) & 31, words = word >> 27;
    size_t pos = 4;
    if (!count && !words) {
        if (header->size() < 8) return {};
        const auto extended = read<std::uint32_t>(*header, 4);
        if (extended >> 24) return {};
        count = extended & 0xffff;
        words = (extended >> 16) & 255;
        pos += 4;
    }
    const size_t scopes = single ? 0 : count;
    const size_t total = pos + scopes * 4 + words * 4 + (handler ? 4 : 0);
    const size_t cost = total + scopes * 8 + words * 4 * sizeof(arm64_unwind_code);
    if (cost > budget) limited = true;
    if (!words || total > region.size || cost > budget) return {};
    budget -= cost;
    const auto data = pe.get_bytes_at_offset(region.offset, total);
    if (!data || data->size() != total) return {};
    auto info = std::make_shared<arm64_unwind_info>();
    info->offset = region.offset;
    info->length = (word & 0x3ffff) * 4;
    if (single) info->single_epilog_index = static_cast<std::uint32_t>(count);
    for (size_t n = 0; n < scopes; ++n, pos += 4) {
        const auto scope = read<std::uint32_t>(*data, pos);
        const auto start = (scope & 0x3ffff) * 4;
        if ((scope & 0x3c0000) || start >= info->length) return {};
        info->epilogs.emplace_back(start, scope >> 22);
    }
    info->bytecode.assign(data->begin() + pos, data->begin() + pos + words * 4);
    if (handler) info->handler = read<std::uint32_t>(*data, pos + words * 4);
    if (!decode_arm64_codes(*info)) return {};
    return info;
}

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
    std::uint64_t header_size = 0;
    for (const auto& section : _sections) {
        const auto raw = section->get_pointer_to_raw_data();
        if (raw && (!header_size || raw < header_size)) header_size = raw;
    }
    if (!header_size) header_size = _ioh->SizeOfHeaders;
    header_size = std::min<std::uint64_t>({header_size, _file_size, max_address});
    auto image = std::make_shared<Bytes>(static_cast<size_t>(header_size));
    if (header_size && !_locked_read_at(0, image->data(), image->size())) return nullptr;
    // Bound repeated copies even when many sections alias the same bytes.
    std::uint64_t remaining = std::uint64_t(max_address) * 2;
    for (const auto& section : _layouts) {
        const auto start = section.rva;
        const auto offset = section.raw;
        const auto size = section.raw_size;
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
            _directory_issue("directory exceeds file-backed data", std::uint64_t(dir.VirtualAddress) + region.size);
            PRINT_WARNING << "Truncated data directory " << index << std::endl;
        }
        region.size = std::min<std::uint64_t>(region.size, dir.Size);
        return region;
    };

    _active_directory = IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT;
    _diagnostic_code = "bound_imports";
    const auto bound = directory(IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT);
    if (bound.size && bound.size < 8)
        _directory_issue("incomplete bound import descriptor", {}, bound.offset);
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
                _directory_issue("invalid bound import descriptor", {}, item.offset);
                PRINT_WARNING << "Invalid bound import descriptor" << std::endl;
                break;
            }
            item.forwarders.resize(item.count);
            if (!std::all_of(item.forwarders.begin(), item.forwarders.end(), module)) {
                _directory_issue("invalid bound import forwarder", {}, bound.offset + pos - 8);
                PRINT_WARNING << "Invalid bound import forwarder" << std::endl;
                break;
            }
            _bound_imports.push_back(std::move(item));
        }
    }

    _active_directory = IMAGE_DIRECTORY_ENTRY_EXCEPTION;
    _diagnostic_code = "exceptions";
    if (_h_pe->Machine == 0x8664 || _h_pe->Machine == 0xaa64) {
        auto& info = _directory_info[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (info.status != directory_status::absent)
            info.declared_slots = opt.directories[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size / (_h_pe->Machine == 0x8664 ? 12 : 8);
    }
    const auto functions = directory(IMAGE_DIRECTORY_ENTRY_EXCEPTION);
    if (_h_pe->Machine == 0x8664 && functions.size) {
        constexpr size_t max_functions = 262144;
        size_t unwind_budget = 16 * 1024 * 1024;
        std::map<std::uint32_t, std::shared_ptr<const unwind_info>> cache;
        auto decode = [&](std::uint32_t rva) -> std::shared_ptr<const unwind_info> {
            auto region = locate(rva);
            if (region.size < 4) _directory_issue("unwind header has no file backing", rva);
            else if (unwind_budget < 4) _directory_issue("unwind budget exhausted", rva, {}, true);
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
            if (total > unwind_budget) _directory_issue("unwind budget exhausted", rva, region.offset, true);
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
            _directory_issue("partial x64 runtime function table", {}, functions.offset, functions.size > max_functions * 12);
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
                    _directory_issue("invalid x64 runtime function range", {}, entry.offset);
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
                        _directory_issue("invalid x64 unwind data", entry.unwind_rva);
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

    if (_h_pe->Machine == 0xaa64 && functions.size) {
        constexpr size_t max_bytes = 262144 * 8;
        size_t budget = 32 * 1024 * 1024;
        std::map<std::uint32_t, std::shared_ptr<const arm64_unwind_info>> cache;
        if (functions.size % 8 || functions.size > max_bytes) {
            _directory_issue("partial ARM64 runtime function table", {}, functions.offset, functions.size > max_bytes);
            PRINT_WARNING << "Partial ARM64 runtime function table" << std::endl;
        }
        const auto bytes = get_bytes_at_offset(functions.offset, std::min<std::uint64_t>(functions.size, max_bytes));
        bool warned = false;
        for (size_t pos = 0; bytes && pos + 8 <= bytes->size(); pos += 8) {
            const auto begin = read<std::uint32_t>(*bytes, pos);
            const auto data = read<std::uint32_t>(*bytes, pos + 4);
            if (!begin && !data) continue;
            const auto flag = data & 3;
            runtime_function entry{};
            entry.offset = functions.offset + pos;
            entry.begin = begin;
            if (flag == 1 || flag == 2) {
                auto info = std::make_shared<arm64_unwind_info>();
                info->offset = entry.offset + 4;
                info->flag = flag;
                info->length = ((data >> 2) & 0x7ff) * 4;
                const auto fp = (data >> 13) & 7;
                info->float_registers = fp ? fp + 1 : 0;
                info->integer_registers = (data >> 16) & 15;
                info->homes_parameters = data & (1u << 20);
                info->chain_return = (data >> 21) & 3;
                info->frame_size = (data >> 23) * 16;
                entry.packed_data = data;
                if (info->integer_registers <= 10) entry.arm64 = info;
            } else if (!flag && data && data < opt.SizeOfImage) {
                auto [it, fresh] = cache.try_emplace(data);
                if (fresh) {
                    bool limited = false;
                    it->second = arm64_xdata(*this, locate(data), budget, limited);
                    if (limited) _directory_issue("ARM64 unwind budget exhausted", data, {}, true);
                }
                entry.arm64 = it->second;
                entry.unwind_rva = data;
            }
            if (!entry.arm64 || !entry.arm64->length || (begin & 3) || begin >= opt.SizeOfImage ||
                entry.arm64->length > opt.SizeOfImage - begin) {
                if (!warned) {
                    _directory_issue("invalid ARM64 runtime function or unwind data", {}, entry.offset);
                    PRINT_WARNING << "Skipping invalid ARM64 runtime function or unwind data at file offset "
                                  << entry.offset << std::endl;
                    warned = true;
                }
                continue;
            }
            entry.end = begin + entry.arm64->length;
            _exceptions.push_back(entry);
        }
    }

    _active_directory = IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG;
    _diagnostic_code = "dynamic_relocations";
    if (!_config) return;
    const bool wide = opt.Magic == 0x20b;
    const size_t width = wide ? 8 : 4;
    Region table;
    std::uint64_t table_rva = 0;
    // Newer images identify the table by a one-based section number and
    // section-relative offset. Older images can carry its VA instead.
    const auto index = _config->DynamicValueRelocTableSection;
    const auto offset = _config->DynamicValueRelocTableOffset;
    if (index && index <= _sections.size()) {
        const auto& section = _sections[index - 1];
        if (offset < section->get_size_of_raw_data()) {
            table_rva = std::uint64_t(section->get_virtual_address()) + offset;
            table = locate(table_rva);
        }
    }
    if (!table.size) {
        const auto va = _config->DynamicValueRelocTable;
        if (!va || va < opt.ImageBase) {
            if (index || va) {
                _directory_issue("invalid dynamic relocation location", {}, _config->FileOffset);
                PRINT_WARNING << "Invalid dynamic relocation location" << std::endl;
            }
            return;
        }
        table_rva = va - opt.ImageBase;
        table = locate(table_rva);
    }
    if (table.size < 8) {
        _directory_issue("truncated dynamic relocation header", table_rva);
        PRINT_WARNING << "Truncated dynamic relocation header" << std::endl;
        return;
    }
    auto header = get_bytes_at_offset(table.offset, 8);
    if (!header || header->size() != 8) return;
    const auto version = read<std::uint32_t>(*header, 0);
    const auto length = read<std::uint32_t>(*header, 4);
    if ((version != 1 && version != 2) || length > table.size - 8 || length > 16 * 1024 * 1024) {
        _directory_issue("invalid or oversized dynamic relocation table", {}, table.offset, length > 16 * 1024 * 1024);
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
            _directory_issue("dynamic relocation payload limit reached", {}, table.offset + 8 + pos, true);
            PRINT_WARNING << "Dynamic relocation payload limit reached" << std::endl;
            break;
        }
        budget -= size;
        dynamic_relocation record{table.offset + 8 + pos, symbol, size, prefix, version, {}, {}, {}};
        if (!decode_fixups(*bytes, table.offset + 8, pos + prefix, record)) {
            _directory_issue("invalid dynamic relocation payload", {}, table.offset + 8 + pos + prefix);
            CAPPED_LOGGING_WARNING
                PRINT_WARNING << "Invalid dynamic relocation payload" << std::endl;
            CAPPED_LOGGING_END
        }
        _dynamic_relocations.push_back(std::move(record));
        pos += prefix + size;
    }
    if (pos != length) {
        _directory_issue("incomplete dynamic relocation data", {}, table.offset + 8 + pos, _dynamic_relocations.size() == 65536);
        PRINT_WARNING << "Incomplete dynamic relocation data" << std::endl;
    }
}
} // namespace mana
