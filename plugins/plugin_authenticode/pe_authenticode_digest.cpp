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

#include "pe_authenticode_digest.h"

#include <vector>

namespace plugin {

std::string get_authenticode_hash(const mana::PE& pe, const std::string& digest_oid)
{
    hash::pHash h = hash::create_hash(digest_oid);
    if (h == nullptr)
    {
        PRINT_WARNING << "[plugin_authenticode] Hashing algorithm " << digest_oid << " is not supported." << std::endl;
        return "";
    }

    auto dosh = pe.get_dos_header();
    auto peh = pe.get_pe_header();
    auto ioh = pe.get_image_optional_header();
    auto sections = pe.get_sections();
    if (!dosh || !peh || !ioh || !sections)
    {
        PRINT_WARNING << "The PE hasn't been parsed properly!" << std::endl;  // Should never be reached.
        return "";
    }

    // The authenticode specification describes a 15-step process to compute the PE's digest.
    // Sadly, it doesn't work for slightly malformed executables (i.e. unusual SizeOfHeaders, spacing
    // between sections, etc. The following way is much simpler and works in all cases: just hash everything
    // before the certificate data, only excluding two fields (Checksum and the IMAGE_DIRECTORY_ENTRY_SECURITY
    // information.
    const std::uint64_t checksum = static_cast<std::uint64_t>(dosh->e_lfanew) + sizeof(mana::pe_header) + 0x40;
    const auto security = checksum + 4 + (pe.get_architecture() == mana::PE::x64 ? 0x4C : 0x3C);
    const auto certificate = ioh->directories[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress;
    if (certificate < security + 8 || certificate > pe.get_filesize()) {
        return "";
    }

    auto add_range = [&](std::uint64_t offset, std::uint64_t end) {
        while (offset < end) {
            const auto count = static_cast<size_t>(std::min<std::uint64_t>(end - offset, 65536));
            auto bytes = pe.get_bytes_at_offset(offset, count);
            if (!bytes || bytes->size() != count) {
                return false;
            }
            h->add(bytes->data(), count);
            offset += count;
        }
        return true;
    };
    if (!add_range(0, checksum) || !add_range(checksum + 4, security) ||
        !add_range(security + 8, certificate)) {
        return "";
    }

    // Usually, I would need to use a smart pointer here as the received std::string is allocated in another module.
    // However, this is Linux only code, so there won't be a memory corruption when this plugin tries to free it.
    return h->getHash();
}

} // !namespace plugin
