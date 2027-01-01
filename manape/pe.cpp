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

#if defined(__GLIBC__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "manape/pe.h"
#include "manape/parser_internal.h"
#include "manape/pe_parser_internal.h"

#if defined(MANALYZE_PARSER_TESTING)
#include "manape/pe_test_hooks.h"
#endif

#if defined(_WIN32)
#include <windows.h>
#include <io.h>
#include <fcntl.h>
// windows.h defines ERROR after color.h, before CAPPED_LOGGING_ERROR expands.
#undef ERROR
#endif
#include <algorithm>
#include <array>
#include <iterator>
#include <limits>
#include <stdexcept>

namespace mana {

namespace {

bool read_bounded_ascii_string(FILE* file, std::uint64_t remaining, std::string& output)
{
	output.clear();
	while (remaining-- != 0) {
		char value = 0;
		if (fread(&value, 1, 1, file) != 1) return false;
		if (value == '\0') return true;
		output.push_back(value);
	}
	return false;
}

bool read_bounded_utf16_string(FILE* file, std::uint64_t remaining, std::string& output)
{
	output.clear();
	if (remaining % 2 != 0) return false;

	std::vector<std::uint16_t> input;
	while (remaining != 0) {
		std::uint8_t bytes[2] = {};
		if (fread(bytes, 1, sizeof(bytes), file) != sizeof(bytes)) return false;
		remaining -= sizeof(bytes);
		const std::uint16_t value = static_cast<std::uint16_t>(bytes[0]) |
			(static_cast<std::uint16_t>(bytes[1]) << 8);
		if (value != 0) {
			input.push_back(value);
			continue;
		}

		try {
			utf8::utf16to8(input.begin(), input.end(), std::back_inserter(output));
			return true;
		}
		catch (utf8::invalid_utf16&) {
			output.clear();
			return false;
		}
	}
	return false;
}

} // namespace

// Keep the first cause independently of the bounded per-image warning log.
void PE::_directory_issue(const char* reason, std::optional<std::uint64_t> rva,
	std::optional<std::uint64_t> offset, bool limit)
{
	if (!_active_directory) return;
	auto& info = _directory_info[*_active_directory];
	if (info.status == directory_status::absent) return;
	info.status = directory_status::partial;
	info.limit_reached |= limit;
	if (!info.reason.empty()) return;
	info.reason = reason;
	info.problem_rva = rva;
	info.problem_offset = offset;
}

void PE::_record_diagnostic(bool error, const std::string& message)
{
	std::optional<std::uint64_t> offset;
	if (_active_directory) {
		auto& entry = _directory_info[*_active_directory];
		offset = entry.offset ? entry.offset : entry.entry_offset;
		if (entry.status != directory_status::absent) entry.status = directory_status::partial;
	}
	_diagnostics.push_back({_diagnostic_code, message, error, _active_directory, offset});
}

PE::PE(const std::string& path)
	: _path(path),
	  _resource_path(path),
	  _initialized(false),
	  _file_backed(true),
	  _io_mutex(std::make_shared<std::mutex>())
{
#ifdef WITH_MANACOMMONS
    utils::DiagnosticScope diagnostics(_warnings, [this](bool error, const std::string& message) {
        _record_diagnostic(error, message);
    });
#endif
	FILE* f = fopen(_path.c_str(), "rb");
	if (f == nullptr)
	{
		PRINT_ERROR << "Could not open " << _path << "." << std::endl;
		return;
	}
	_file_handle = std::shared_ptr<FILE>(f, fclose);

	// Get the file size
	bool size_ok = true;
	if (fseek(_file_handle.get(), 0, SEEK_END)) {
		size_ok = false;
	}
	long end_pos = size_ok ? ftell(_file_handle.get()) : -1;
	if (end_pos < 0) {
		size_ok = false;
	}
	_file_size = size_ok ? static_cast<std::uint64_t>(end_pos) : 0;
	if (fseek(_file_handle.get(), 0, SEEK_SET)) {
		size_ok = false;
	}

	_initialize(detail::production_pe_parser_work_limits(), nullptr);
}

PE::PE(const std::string& display_path, pFile file_handle)
	: _path(display_path),
	  _resource_path(display_path),
	  _initialized(false),
	  _file_handle(file_handle),
	  _io_mutex(std::make_shared<std::mutex>())
{
#ifdef WITH_MANACOMMONS
    utils::DiagnosticScope diagnostics(_warnings, [this](bool error, const std::string& message) {
        _record_diagnostic(error, message);
    });
#endif
	if (_file_handle == nullptr)
	{
		PRINT_ERROR << "Could not open " << _path << "." << std::endl;
		return;
	}

	bool size_ok = true;
	if (fseek(_file_handle.get(), 0, SEEK_END)) {
		size_ok = false;
	}
	long end_pos = size_ok ? ftell(_file_handle.get()) : -1;
	if (end_pos < 0) {
		size_ok = false;
	}
	_file_size = size_ok ? static_cast<std::uint64_t>(end_pos) : 0;
	if (fseek(_file_handle.get(), 0, SEEK_SET)) {
		size_ok = false;
	}

	_initialize(detail::production_pe_parser_work_limits(), nullptr);
}

PE::PE(const std::string& display_path, pFile file_handle,
	const detail::PEParserWorkLimits& limits, detail::PEParserWorkStats* stats)
	: _path(display_path),
	  _resource_path(display_path),
	  _initialized(false),
	  _file_handle(file_handle),
	  _io_mutex(std::make_shared<std::mutex>())
{
#ifdef WITH_MANACOMMONS
    utils::DiagnosticScope diagnostics(_warnings, [this](bool error, const std::string& message) {
        _record_diagnostic(error, message);
    });
#endif
	if (_file_handle == nullptr)
	{
		PRINT_ERROR << "Could not open " << _path << "." << std::endl;
		return;
	}

	bool size_ok = true;
	if (fseek(_file_handle.get(), 0, SEEK_END)) size_ok = false;
	long end_pos = size_ok ? ftell(_file_handle.get()) : -1;
	if (end_pos < 0) size_ok = false;
	_file_size = size_ok ? static_cast<std::uint64_t>(end_pos) : 0;
	if (fseek(_file_handle.get(), 0, SEEK_SET)) size_ok = false;

	_initialize(limits, stats);
}

void PE::_initialize(const detail::PEParserWorkLimits& limits,
	detail::PEParserWorkStats* stats)
{
	if (!_parse_dos_header()) {
		return;
	}

	if (!_parse_pe_header()) {
		return;
	}

	if (!_parse_image_optional_header()) {
		return;
	}

	if (!_parse_section_table()) {
		return;
	}

	// Failure is acceptable from here on.
	_initialized = true;
	detail::WorkBudget rich_budget(limits.rich_entries);
	detail::WorkBudget coff_symbol_budget(limits.coff_symbol_records);
	detail::WorkBudget coff_string_budget(limits.coff_string_table_bytes);
	_diagnostic_code = "coff";
	_parse_coff_symbols(coff_symbol_budget, coff_string_budget, stats);
	_parse_directories(rich_budget, stats);
}

// ----------------------------------------------------------------------------

bool PE::_locked_read_at(std::uint64_t offset, void* dst, size_t size) const
{
	if (_file_handle == nullptr || _io_mutex == nullptr) {
		return false;
	}
	// FILE* fseek uses long offsets; reject offsets that cannot be represented.
	if (offset > static_cast<std::uint64_t>(std::numeric_limits<long>::max())) {
		return false;
	}
	if (size == 0) {
		return true;
	}

	std::lock_guard<std::mutex> guard(*_io_mutex);
	long saved = ftell(_file_handle.get());
	if (saved == -1) {
		return false;
	}
	bool ok = true;
	if (fseek(_file_handle.get(), static_cast<long>(offset), SEEK_SET)) {
		ok = false;
	}

	size_t read_bytes = 0;
	if (ok) {
		read_bytes = fread(dst, 1, size, _file_handle.get());
		if (read_bytes != size) {
			ok = false;
		}
	}

	if (fseek(_file_handle.get(), saved, SEEK_SET)) {
		ok = false;
	}
	return ok;
}

// ----------------------------------------------------------------------------

shared_bytes PE::_locked_read_vec(std::uint64_t offset, size_t size) const
{
	if (_file_handle == nullptr || _io_mutex == nullptr) {
		return nullptr;
	}
	if (offset > static_cast<std::uint64_t>(std::numeric_limits<long>::max())) {
		return nullptr;
	}

	auto res = std::make_shared<std::vector<std::uint8_t> >(size);
	if (size == 0) {
		return res;
	}
	if (!_locked_read_at(offset, &(*res)[0], size)) {
		return nullptr;
	}
	return res;
}


// ----------------------------------------------------------------------------

std::shared_ptr<PE> PE::create(const std::string& path) {
	return std::make_shared<PE>(path);
}

// ----------------------------------------------------------------------------

std::shared_ptr<PE> PE::create_from_bytes(const std::uint8_t* data,
											size_t size,
											const std::string& name_hint)
{
	return _create_from_bytes(data, size, name_hint,
		detail::production_pe_parser_work_limits(), nullptr);
}

std::shared_ptr<PE> PE::_create_from_bytes(const std::uint8_t* data,
											size_t size,
											const std::string& name_hint,
											const detail::PEParserWorkLimits& limits,
											detail::PEParserWorkStats* stats)
{
	auto construct = [&](pFile handle) {
#if defined(MANALYZE_PARSER_TESTING)
		if (stats != nullptr) {
			return std::shared_ptr<PE>(new PE(name_hint, handle, limits, stats));
		}
#endif
		return std::make_shared<PE>(name_hint, handle);
	};

	if (data == nullptr || size == 0) {
		return construct(pFile());
	}

#if defined(_WIN32)
	char temp_path[MAX_PATH + 1] = {0};
	char temp_file[MAX_PATH + 1] = {0};
	if (GetTempPathA(MAX_PATH, temp_path) == 0) {
		return construct(pFile());
	}
	if (GetTempFileNameA(temp_path, "mna", 0, temp_file) == 0) {
		return construct(pFile());
	}

	HANDLE hfile = CreateFileA(temp_file, GENERIC_READ | GENERIC_WRITE,
	                           FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
	                           FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE,
	                           nullptr);
	if (hfile == INVALID_HANDLE_VALUE) {
		return construct(pFile());
	}

	size_t remaining = size;
	const std::uint8_t* cursor = data;
	while (remaining > 0) {
		DWORD chunk = (remaining > MAXDWORD) ? MAXDWORD : static_cast<DWORD>(remaining);
		DWORD written = 0;
		BOOL ok = WriteFile(hfile, cursor, chunk, &written, nullptr);
		if (!ok || written != chunk) {
			CloseHandle(hfile);
			return construct(pFile());
		}
		remaining -= written;
		cursor += written;
	}
	SetFilePointer(hfile, 0, nullptr, FILE_BEGIN);

	int fd = _open_osfhandle(reinterpret_cast<intptr_t>(hfile), _O_RDONLY | _O_BINARY);
	if (fd == -1) {
		CloseHandle(hfile);
		return construct(pFile());
	}

	FILE* f = _fdopen(fd, "rb");
	if (f == nullptr) {
		_close(fd);
		return construct(pFile());
	}
	pFile handle(f, fclose);
	auto pe = construct(handle);
	pe->_resource_path = temp_file;
	return pe;
#else
#if defined(__GLIBC__)
	auto buffer = std::make_shared<std::vector<std::uint8_t> >(size);
	memcpy(buffer->data(), data, size);
	FILE* f = fmemopen(buffer->data(), size, "rb");
	if (f == nullptr) {
		return construct(pFile());
	}
	pFile handle(f, fclose);
	auto pe = construct(handle);
	pe->_backing_store = buffer;
	return pe;
#else
	// Fallback to a temporary file on other POSIX platforms.
	FILE* f = tmpfile();
	if (f == nullptr) {
		return construct(pFile());
	}
	if (size != fwrite(data, 1, size, f)) {
		fclose(f);
		return construct(pFile());
	}
	fseek(f, 0, SEEK_SET);
	pFile handle(f, fclose);
	return construct(handle);
#endif
#endif
}

#if defined(MANALYZE_PARSER_TESTING)
std::shared_ptr<PE> detail::PEParserTestAccess::create_from_bytes(
	const std::uint8_t* data, std::size_t size, const std::string& name,
	const PEParserWorkLimits& limits, PEParserWorkStats& stats)
{
	return PE::_create_from_bytes(data, size, name, limits, &stats);
}

std::size_t detail::PEParserTestAccess::retained_coff_symbols(const PE& pe)
{
	return pe._coff_symbols.size();
}

std::size_t detail::PEParserTestAccess::retained_coff_strings(const PE& pe)
{
	return pe._coff_string_table.size();
}
#endif

// ----------------------------------------------------------------------------

void* PE::operator new(size_t size)
{
	void* p = malloc(size);
	if (p == nullptr)
		throw std::bad_alloc();
	return p;
}

// ----------------------------------------------------------------------------

void PE::operator delete(void* p) {
	free(p);
}


// ----------------------------------------------------------------------------

std::uint64_t PE::get_filesize() const {
	return _file_size;
}

// ----------------------------------------------------------------------------

PE::PE_ARCHITECTURE PE::get_architecture() const {
	if (!_ioh || _ioh->Magic != nt::IMAGE_OPTIONAL_HEADER_MAGIC.at("PE32+")) return PE::x86;
	return _h_pe && _h_pe->Machine == 0xaa64 ? PE::arm64 : PE::x64;
}

// ----------------------------------------------------------------------------

shared_bytes PE::get_raw_bytes(size_t size) const
{
	if(_file_handle == nullptr) {
		return nullptr;
	}
	if (size > _file_size) {
		size = static_cast<size_t>(_file_size);
	}
	if (_backing_store && _backing_store->size() == size) {
        return _backing_store;
    }
    return _locked_read_vec(0, size);
}

// ----------------------------------------------------------------------------

shared_bytes PE::get_overlay_bytes(size_t size) const
{
    if (_file_handle == nullptr || !_ioh || size == 0) {
        return nullptr;
    }

    const auto sections = get_sections();
    if (!sections) {
        return nullptr;
    }

    // Find where the overlay data would be located.
    std::uint64_t max_offset = 0;

    // If the binary is signed, look after the authenticode signature.
    if (_ioh->directories[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress) 
    {
        max_offset = static_cast<uint64_t>(_ioh->directories[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress) + 
            _ioh->directories[IMAGE_DIRECTORY_ENTRY_SECURITY].Size;
    }
    else // Otherwise, look after the last section.
    {
        for (const auto& it : *sections)
        {
            if (static_cast<uint64_t>(it->get_pointer_to_raw_data()) + it->get_size_of_raw_data() > max_offset) {
                max_offset = static_cast<uint64_t>(it->get_pointer_to_raw_data()) + it->get_size_of_raw_data();
            }
        }
    }

    // The PE has no overlay data.
    if (max_offset >= get_filesize()) {
        return nullptr;
    }
    if (size > _file_size - max_offset) {
        size = static_cast<size_t>(_file_size - max_offset);
    }
    return _locked_read_vec(max_offset, size);
}

// ----------------------------------------------------------------------------

bool PE::_parse_dos_header()
{
	if (_file_handle == nullptr) {
		return false;
	}

	dos_header dos;
	memset(&dos, 0, sizeof(dos));
	if (sizeof(dos) > get_filesize())
	{
		PRINT_ERROR << "Input file is too small to be a valid PE." << DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}

	if (sizeof(dos) != fread(&dos, 1, sizeof(dos), _file_handle.get()))
	{
		PRINT_ERROR << "Could not read the DOS Header." << DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}
	if (dos.e_magic[0] != 'M' || dos.e_magic[1] != 'Z')
	{
		PRINT_ERROR << "DOS Header is invalid (wrong magic)." << DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}
	_h_dos = dos;
	return true;
}

// ----------------------------------------------------------------------------

bool PE::_parse_pe_header()
{
	if (!_h_dos || _file_handle == nullptr) {
		return false;
	}

	pe_header peh;
	memset(&peh, 0, sizeof(peh));

	if (fseek(_file_handle.get(), _h_dos->e_lfanew, SEEK_SET))
	{
		PRINT_ERROR << "Could not reach PE header (fseek to offset " <<  _h_dos->e_lfanew << " failed)."
					<< DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}
	if (sizeof(peh) != fread(&peh, 1, sizeof(peh), _file_handle.get()))
	{
		PRINT_ERROR << "Could not read the PE Header." << DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}
	if (peh.Signature[0] != 'P' || peh.Signature[1] != 'E' || peh.Signature[2] != '\x00' || peh.Signature[3] != '\x00')
	{
		PRINT_ERROR << "PE Header is invalid." << DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}
	_h_pe = peh;
	return true;
}

// ----------------------------------------------------------------------------

bool PE::_parse_coff_symbols(detail::WorkBudget& symbol_budget,
	detail::WorkBudget& string_budget, detail::PEParserWorkStats* stats)
{
	if (!_h_pe || _file_handle == nullptr) {
		return false;
	}

	if (_h_pe->NumberOfSymbols == 0 || _h_pe->PointerToSymbolTable == 0) {
		return true;
	}

	constexpr std::uint64_t COFF_SYMBOL_SIZE = 18;
	const std::uint64_t symbol_offset = _h_pe->PointerToSymbolTable;
	const std::uint64_t symbol_count = _h_pe->NumberOfSymbols;
	if (symbol_offset > _file_size ||
		symbol_offset > static_cast<std::uint64_t>(std::numeric_limits<long>::max()) ||
		symbol_count > (_file_size - symbol_offset) / COFF_SYMBOL_SIZE) {
		PRINT_ERROR << "COFF symbol table extends beyond the end of the file."
			<< DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}
	const std::uint64_t symbol_bytes = symbol_count * COFF_SYMBOL_SIZE;
	if (!symbol_budget.charge(symbol_count)) {
		CAPPED_LOGGING_WARNING
			PRINT_WARNING << "COFF symbol-record budget exhausted; stopping optional COFF parsing."
				<< DEBUG_INFO_INSIDEPE << std::endl;
		CAPPED_LOGGING_END
		return false;
	}

	if (fseek(_file_handle.get(), static_cast<long>(symbol_offset), SEEK_SET))
	{
		PRINT_ERROR << "Could not reach PE COFF symbols (fseek to offset " << symbol_offset << " failed)."
					<< DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}

	coff_symbol symbol;
	for (std::uint64_t bytes_read = 0; bytes_read < symbol_bytes;
		bytes_read += COFF_SYMBOL_SIZE)
	{
		memset(&symbol, 0, sizeof(symbol));

		if (COFF_SYMBOL_SIZE != fread(&symbol, 1, COFF_SYMBOL_SIZE, _file_handle.get()))
		{
			PRINT_ERROR << "Could not read a COFF symbol." << DEBUG_INFO_INSIDEPE << std::endl;
			return false;
		}
		if (stats) ++stats->coff_symbol_records_read;

		if (symbol.SectionNumber > _sections.size())
		{
			CAPPED_LOGGING_WARNING
				PRINT_WARNING << "COFF symbol's section number is bigger than the number of sections!"
							  << DEBUG_INFO_INSIDEPE << std::endl;
			CAPPED_LOGGING_END
			continue;
		}
	}

	// Read the COFF string table
	std::uint32_t table_size = 0;
	if (fread(&table_size, sizeof(table_size), 1, _file_handle.get()) != 1) {
		PRINT_ERROR << "Could not read the COFF String Table size."
			<< DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}
	if (table_size < sizeof(table_size)) {
		PRINT_ERROR << "COFF String Table size is smaller than its header."
			<< DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}

	const std::uint64_t payload_offset =
		symbol_offset + symbol_bytes + sizeof(table_size);
	const std::uint64_t payload_size = table_size - sizeof(table_size);
	if (payload_offset > _file_size || payload_size > _file_size - payload_offset)
	{
		PRINT_ERROR << "COFF String Table extends beyond the end of the file."
			<< DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}
	if (!string_budget.charge(payload_size)) {
		CAPPED_LOGGING_WARNING
			PRINT_WARNING << "COFF string-table byte budget exhausted; stopping optional COFF parsing."
				<< DEBUG_INFO_INSIDEPE << std::endl;
		CAPPED_LOGGING_END
		return false;
	}

	std::array<std::uint8_t, 4096> buffer{};
	std::uint64_t remaining = payload_size;
	bool final_byte_is_nul = payload_size == 0;
	while (remaining != 0)
	{
		const std::size_t chunk = static_cast<std::size_t>(
			std::min<std::uint64_t>(remaining, buffer.size()));
		if (fread(buffer.data(), 1, chunk, _file_handle.get()) != chunk) {
			return false;
		}
		final_byte_is_nul = buffer[chunk - 1] == 0;
		remaining -= chunk;
		if (stats) {
			stats->coff_string_bytes_read += chunk;
			++stats->coff_string_read_calls;
			stats->coff_max_buffer_bytes = std::max<std::uint64_t>(
				stats->coff_max_buffer_bytes, chunk);
		}
	}
	if (!final_byte_is_nul) {
		PRINT_ERROR << "COFF String Table contains an unterminated string."
			<< DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}

	return true;
}

// ----------------------------------------------------------------------------

bool PE::_parse_image_optional_header()
{
	if (!_h_pe || _file_handle == nullptr) {
		return false;
	}

	image_optional_header ioh;
	memset(&ioh, 0, sizeof(ioh));

	if (_h_pe->SizeOfOptionalHeader == 0)
	{
		PRINT_WARNING << "This PE has no Image Optional Header!." << DEBUG_INFO_INSIDEPE << std::endl;
		return true;
	}
	const std::uint64_t declared_size = _h_pe->SizeOfOptionalHeader;
	if (declared_size < sizeof(std::uint16_t)) {
		PRINT_ERROR << "SizeOfOptionalHeader is too small for IMAGE_OPTIONAL_HEADER."
			<< DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}

	if (fseek(_file_handle.get(), _h_dos->e_lfanew + sizeof(pe_header), SEEK_SET))
	{
		PRINT_ERROR << "Could not reach the Image Optional Header (fseek to offset "
			<<  _h_dos->e_lfanew + sizeof(pe_header) << " failed)." << DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}

	if (sizeof(ioh.Magic) != fread(&ioh.Magic, 1, sizeof(ioh.Magic), _file_handle.get()))
	{
		PRINT_ERROR << "Could not read the Image Optional Header." << DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}

	if (ioh.Magic != nt::IMAGE_OPTIONAL_HEADER_MAGIC.at("PE32") && ioh.Magic != nt::IMAGE_OPTIONAL_HEADER_MAGIC.at("PE32+"))
	{
		PRINT_ERROR << "Invalid Image Optional Header magic." << DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}

	const std::uint64_t fixed_size =
		ioh.Magic == nt::IMAGE_OPTIONAL_HEADER_MAGIC.at("PE32+") ? 112 : 96;
	if (declared_size < fixed_size) {
		PRINT_ERROR << "SizeOfOptionalHeader is too small for IMAGE_OPTIONAL_HEADER."
			<< DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}

	// Read the rest of the first 0x18 bytes; subsequent fields differ by architecture.
	if (0x18 - sizeof(ioh.Magic) != fread(
		reinterpret_cast<std::uint8_t*>(&ioh) + sizeof(ioh.Magic),
		1, 0x18 - sizeof(ioh.Magic), _file_handle.get()))
	{
		PRINT_ERROR << "Could not read the Image Optional Header." << DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}

	if (ioh.Magic == nt::IMAGE_OPTIONAL_HEADER_MAGIC.at("PE32"))
	{
		if (4 != fread(&ioh.BaseOfData, 1, 4, _file_handle.get()) || 4 != fread(&ioh.ImageBase, 1, 4, _file_handle.get()))
		{
			PRINT_ERROR << "Error reading the PE32 specific part of ImageOptionalHeader."
						<< DEBUG_INFO_INSIDEPE << std::endl;
			return false;
		}
	}
	else
	{
		// PE32+: BaseOfData doesn't exist, and ImageBase is a uint64.
		if (8 != fread(&ioh.ImageBase, 1, 8, _file_handle.get()))
		{
			PRINT_ERROR << "Error reading the PE32+ specific part of ImageOptionalHeader."
						<< DEBUG_INFO_INSIDEPE << std::endl;
			return false;
		}
	}

	// After this, PE32 and PE32+ structures are in sync for a while.
	if (0x28 != fread(&ioh.SectionAlignment, 1, 0x28, _file_handle.get()))
	{
		PRINT_ERROR << "Error reading the common part of ImageOptionalHeader."
					<< DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}

	// Reject malformed executables
	if (ioh.FileAlignment == 0 || ioh.SectionAlignment == 0)
	{
		PRINT_ERROR << "FileAlignment or SectionAlignment is null: the PE is invalid."
					<< DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}

	// The next 4 values may be uint32s or uint64s depending on whether this is a PE32+ header.
	// We store them in uint64s in any case.
	if (ioh.Magic == nt::IMAGE_OPTIONAL_HEADER_MAGIC.at("PE32+"))
	{
		if (40 != fread(&ioh.SizeofStackReserve, 1, 40, _file_handle.get()))
		{
			PRINT_ERROR << "Error reading SizeOfStackReserve for a PE32+ IMAGE OPTIONAL HEADER."
						<< DEBUG_INFO_INSIDEPE << std::endl;
			return false;
		}
	}
	else
	{
		fread(&ioh.SizeofStackReserve, 1, 4, _file_handle.get());
		fread(&ioh.SizeofStackCommit, 1, 4, _file_handle.get());
		fread(&ioh.SizeofHeapReserve, 1, 4, _file_handle.get());
		fread(&ioh.SizeofHeapCommit, 1, 4, _file_handle.get());
		fread(&ioh.LoaderFlags, 1, 4, _file_handle.get());
		fread(&ioh.NumberOfRvaAndSizes, 1, 4, _file_handle.get());
		if (feof(_file_handle.get()) || ferror(_file_handle.get()))
		{
			PRINT_ERROR << "Error reading SizeOfStackReserve for a PE32 IMAGE OPTIONAL HEADER." << DEBUG_INFO_INSIDEPE << std::endl;
			return false;
		}
	}

	// The Windows Loader disregards the value if it is greater than 0x10. This trick is supposedly used to crash parsers.
	// Source: http://opcode0x90.wordpress.com/2007/04/22/windows-loader-does-it-differently/
	// TODO: Move to an analysis module, since this denotes a suspicious intent.
	if (ioh.NumberOfRvaAndSizes > 0x10) {
		PRINT_WARNING << "NumberOfRvaAndSizes > 0x10. This PE may have manually been crafted." << DEBUG_INFO_INSIDEPE << std::endl;
	}

	const std::uint64_t available_directories = (declared_size - fixed_size) / 8;
	const std::uint32_t directory_count = std::min<std::uint32_t>(
		std::min<std::uint32_t>(ioh.NumberOfRvaAndSizes, 0x10),
		static_cast<std::uint32_t>(available_directories));
	for (std::uint32_t i = 0; i < directory_count; ++i)
	{
		_directory_info[i].entry_offset = std::uint64_t(_h_dos->e_lfanew) + sizeof(pe_header) + fixed_size + 8*i;
		if (8 != fread(&ioh.directories[i], 1, 8, _file_handle.get()))
		{
			PRINT_ERROR << "Could not read directory entry " << i << "." << DEBUG_INFO_INSIDEPE << std::endl;
			return false;
		}
	}

	_ioh = ioh;
	return true;
}

// ----------------------------------------------------------------------------

bool PE::_parse_section_table()
{
	if (!_h_pe || !_h_dos || _file_handle == nullptr) {
		return false;
	}

	if (fseek(_file_handle.get(), _h_dos->e_lfanew + sizeof(pe_header) + _h_pe->SizeOfOptionalHeader, SEEK_SET))
	{
		PRINT_ERROR << "Could not reach the Section Table (fseek to offset "
					<<  _h_dos->e_lfanew + sizeof(pe_header) + _h_pe->SizeOfOptionalHeader << " failed)."
					<< DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}

	for (int i = 0 ; i < _h_pe->NumberofSections ; ++i)
	{
		image_section_header sec;
		memset(&sec, 0, sizeof(image_section_header));
		if (sizeof(image_section_header) != fread(&sec, 1, sizeof(image_section_header), _file_handle.get()))
		{
			PRINT_ERROR << "Could not read section " << i << "." << DEBUG_INFO_INSIDEPE << std::endl;
			return false;
		}
		_sections.push_back(std::make_shared<Section>(sec, _file_handle, _file_size, _coff_string_table, _io_mutex));
	}

	if (_ioh) {
		const auto table = std::uint64_t(_h_dos->e_lfanew) + sizeof(pe_header) + _h_pe->SizeOfOptionalHeader;
		for (size_t i = 0; i < _sections.size(); ++i) {
			const auto& section = _sections[i];
			const auto va = section->get_virtual_address();
			const auto ptr = section->get_pointer_to_raw_data();
			const auto raw = _ioh->SectionAlignment < 4096 && ptr == va ? ptr : align_down(ptr, 512);
			const auto size = section->get_size_of_raw_data();
			auto extent = section->get_virtual_size();
			if (raw <= _file_size && size <= _file_size - raw) extent = std::max(extent, size);
			_layouts.push_back({table + i * sizeof(image_section_header), i, raw,
				aligned_rva(va, _ioh->SectionAlignment, _ioh->FileAlignment), size, extent});
		}
		std::stable_sort(_layouts.begin(), _layouts.end(), [&](const auto& a, const auto& b) {
			return _sections[a.index]->get_virtual_address() < _sections[b.index]->get_virtual_address();
		});
		for (size_t i = 1; i < _layouts.size(); ++i) {
			auto& previous = _layouts[i-1];
			const auto next = _sections[_layouts[i].index]->get_virtual_address();
			if (next > _sections[previous.index]->get_virtual_address())
				previous.mapped_size = std::min(previous.mapped_size, next - previous.rva);
		}
	}
	return true;
}

// ----------------------------------------------------------------------------

bool PE::_parse_debug()
{
	if (!_ioh || _file_handle == nullptr) {
		return false;
	}
	const auto& directory = _ioh->directories[IMAGE_DIRECTORY_ENTRY_DEBUG];
	auto& info = _directory_info[IMAGE_DIRECTORY_ENTRY_DEBUG];
	constexpr unsigned size = 6 * sizeof(std::uint32_t) + 2 * sizeof(std::uint16_t);
	if (info.status != directory_status::absent) info.declared_slots = directory.Size / size;
	if (!_reach_directory(IMAGE_DIRECTORY_ENTRY_DEBUG, size, "IMAGE_DEBUG_DIRECTORY")) { // No debug information.
		return true;
	}

	size_t payload_budget = 4 * 1024 * 1024;
	const auto available = _file_span(directory.VirtualAddress).size;
	if (directory.Size / size > 65536 && available / size > 65536)
		_directory_issue("debug entry limit reached", directory.VirtualAddress + 65536ULL * size, {}, true);
	if (directory.Size % size)
		_directory_issue("incomplete debug directory entry", std::uint64_t(directory.VirtualAddress) + directory.Size - directory.Size % size);
	if (directory.Size > available) {
		_directory_issue("debug directory exceeds file-backed data", directory.VirtualAddress + available);
		PRINT_WARNING << "Truncated debug directory." << std::endl;
	}
	const auto number_of_entries = std::min<std::uint64_t>({directory.Size / size, available / size, 65536});

	for (unsigned int i = 0 ; i < number_of_entries ; ++i)
	{
		auto debug = std::make_shared<debug_directory_entry>();
		memset(debug.get(), 0, size);
		if (size != fread(debug.get(), 1, size, _file_handle.get()))
		{
			_directory_issue("unreadable debug entry", {}, *_directory_info[IMAGE_DIRECTORY_ENTRY_DEBUG].offset + i * size);
			PRINT_ERROR << "Could not read the DEBUG_DIRECTORY_ENTRY" << DEBUG_INFO_INSIDEPE << std::endl;
			return false;
		}
		const long next_entry = ftell(_file_handle.get());
		if (next_entry < 0) {
			return false;
		}

		debug->FileOffset = next_entry - size;
		_debug_entries.push_back(debug);
		if (debug->Type == 12 || debug->Type == 13 || debug->Type == 20) {
			const auto length = debug->SizeofData;
			const auto offset = debug->PointerToRawData;
			// Linker 11 emits four VC feature counters, without GuardN.
			const bool short_feature = debug->Type == 12 && length == 16;
			if (length < 4 || (debug->Type == 12 && !short_feature && length < 20) || length > payload_budget ||
				offset > _file_size || length > _file_size - offset) {
				_directory_issue(length > payload_budget ? "debug payload budget exhausted" : "invalid debug payload",
					{}, offset, length > payload_budget);
				CAPPED_LOGGING_ERROR
				PRINT_ERROR << "Invalid or oversized debug payload." << DEBUG_INFO_INSIDEPE << std::endl;
				CAPPED_LOGGING_END
				continue;
			}
			payload_budget -= length;
			auto data = get_bytes_at_offset(offset, length);
			if (!data || data->size() != length) {
				_directory_issue("unreadable debug payload", {}, offset);
				continue;
			}
			auto word = [&](size_t pos) {
				std::uint32_t value;
				memcpy(&value, data->data() + pos, sizeof(value));
				return value;
			};
			debug->PayloadDecoded = true;
			if (debug->Type == 12) {
				debug->PreVC11 = word(0);
				debug->C_Cpp = word(4);
				debug->GS = word(8);
				debug->SDL = word(12);
				if (!short_feature) debug->GuardN = word(16);
			} else if (debug->Type == 20) {
				debug->ExDllCharacteristics = word(0);
			} else {
				debug->PogoSignature = word(0);
				size_t pos = 4;
				while (pos + 9 <= length && debug->Contributions.size() < 16384) {
					const auto first = data->begin() + pos + 8;
					const auto end = std::find(first, data->end(), 0);
					if (end == data->end()) {
						_directory_issue("unterminated POGO section name", {}, offset + pos + 8);
						PRINT_WARNING << "Unterminated POGO section name" << std::endl;
						break;
					}
					debug->Contributions.push_back({offset + pos, word(pos), word(pos + 4),
						std::string(first, end)});
					pos = (static_cast<size_t>(end - data->begin()) + 4) & ~size_t(3);
				}
				if (pos + 9 <= length && debug->Contributions.size() == 16384)
					_directory_issue("POGO record limit reached", {}, offset + pos, true);
			}
			continue;
		}
		// VC++ Debug information
		if (debug->Type == nt::DEBUG_TYPES.at("IMAGE_DEBUG_TYPE_CODEVIEW"))
		{
			const std::uint64_t data_offset = debug->PointerToRawData;
			if (debug->SizeofData < sizeof(std::uint32_t) || data_offset > _file_size ||
				debug->SizeofData > _file_size - data_offset ||
				fseek(_file_handle.get(), debug->PointerToRawData, SEEK_SET))
			{
				_directory_issue("invalid CodeView payload bounds", {}, data_offset);
				CAPPED_LOGGING_ERROR
					PRINT_ERROR << "Invalid CodeView debug entry."
						<< DEBUG_INFO_INSIDEPE << std::endl;
				CAPPED_LOGGING_END
				if (fseek(_file_handle.get(), next_entry, SEEK_SET)) return false;
				continue;
			}

			std::uint32_t signature = 0;
			if (fread(&signature, 1, sizeof(signature), _file_handle.get()) != sizeof(signature))
			{
				_directory_issue("unreadable CodeView signature", {}, data_offset);
				CAPPED_LOGGING_ERROR
					PRINT_ERROR << "Invalid CodeView debug entry."
						<< DEBUG_INFO_INSIDEPE << std::endl;
				CAPPED_LOGGING_END
				if (fseek(_file_handle.get(), next_entry, SEEK_SET)) return false;
				continue;
			}

			const std::uint32_t fixed_size = signature == 0x53445352 ? 24 :
				signature == 0x3031424e ? 16 : 0;
			if (fixed_size == 0 || debug->SizeofData <= fixed_size)
			{
				_directory_issue(fixed_size ? "truncated CodeView record" : "unrecognized CodeView signature", {}, data_offset);
				CAPPED_LOGGING_ERROR
					PRINT_ERROR << "Invalid CodeView debug entry."
						<< DEBUG_INFO_INSIDEPE << std::endl;
				CAPPED_LOGGING_END
				if (fseek(_file_handle.get(), next_entry, SEEK_SET)) return false;
				continue;
			}

			std::uint8_t fixed_data[20];
			const std::uint32_t remaining_fixed_size = fixed_size - sizeof(signature);
			std::string filename;
			if (fread(fixed_data, 1, remaining_fixed_size, _file_handle.get()) != remaining_fixed_size ||
				!read_bounded_ascii_string(_file_handle.get(), debug->SizeofData - fixed_size, filename))
			{
				_directory_issue("invalid CodeView header or filename", {}, data_offset);
				CAPPED_LOGGING_ERROR
					PRINT_ERROR << "Invalid CodeView debug entry."
						<< DEBUG_INFO_INSIDEPE << std::endl;
				CAPPED_LOGGING_END
				if (fseek(_file_handle.get(), next_entry, SEEK_SET)) return false;
				continue;
			}
			debug->Signature = signature;
            if (signature == 0x53445352) {
                memcpy(debug->Guid, fixed_data, 16);
                memcpy(&debug->Age, fixed_data + 16, 4);
            } else {
                memcpy(&debug->PdbOffset, fixed_data, 4);
                memcpy(&debug->PdbTimeDateStamp, fixed_data + 4, 4);
                memcpy(&debug->Age, fixed_data + 8, 4);
            }
			debug->Filename = filename;
			debug->PayloadDecoded = true;
            if (fseek(_file_handle.get(), next_entry, SEEK_SET)) return false;
		}
		else if (debug->Type == nt::DEBUG_TYPES.at("IMAGE_DEBUG_TYPE_MISC"))
		{
			image_debug_misc misc;
			constexpr unsigned int misc_size = 2 * sizeof(std::uint32_t) + 4 * sizeof(std::uint8_t);
			const std::uint64_t data_offset = debug->PointerToRawData;
			if (debug->SizeofData < misc_size || data_offset > _file_size ||
				debug->SizeofData > _file_size - data_offset)
			{
				_directory_issue("invalid MISC payload bounds", {}, data_offset);
				CAPPED_LOGGING_ERROR
					PRINT_ERROR << "Invalid IMAGE_DEBUG_MISC bounds." << DEBUG_INFO_INSIDEPE << std::endl;
				CAPPED_LOGGING_END
				if (fseek(_file_handle.get(), next_entry, SEEK_SET)) return false;
				continue;
			}
			memset(&misc, 1, misc_size);
			if (fseek(_file_handle.get(), debug->PointerToRawData, SEEK_SET) ||
				misc_size != fread(&misc, 1, misc_size, _file_handle.get()))
			{
				_directory_issue("unreadable MISC payload", {}, data_offset);
				CAPPED_LOGGING_ERROR
					PRINT_ERROR << "Could not read IMAGE_DEBUG_MISC information." << DEBUG_INFO_INSIDEPE << std::endl;
				CAPPED_LOGGING_END
				if (fseek(_file_handle.get(), next_entry, SEEK_SET)) return false;
				continue;
			}
			const bool is_unicode = misc.Unicode != 0;
			const unsigned int minimum_string_size = is_unicode ? 2 : 1;
			if (misc.Length < misc_size + minimum_string_size || misc.Length > debug->SizeofData ||
				(is_unicode && (misc.Length - misc_size) % 2 != 0))
			{
				_directory_issue("invalid MISC payload length", {}, data_offset + 4);
				CAPPED_LOGGING_ERROR
					PRINT_ERROR << "Invalid IMAGE_DEBUG_MISC Length." << DEBUG_INFO_INSIDEPE << std::endl;
				CAPPED_LOGGING_END
				if (fseek(_file_handle.get(), next_entry, SEEK_SET)) return false;
				continue;
			}
			const std::uint64_t string_size = misc.Length - misc_size;
			const bool valid_string = is_unicode ?
				read_bounded_utf16_string(_file_handle.get(), string_size, misc.DbgFile) :
				read_bounded_ascii_string(_file_handle.get(), string_size, misc.DbgFile);
			if (!valid_string)
			{
				_directory_issue("invalid MISC string", {}, data_offset + misc_size);
				CAPPED_LOGGING_ERROR
					PRINT_ERROR << "Invalid IMAGE_DEBUG_MISC string." << DEBUG_INFO_INSIDEPE << std::endl;
				CAPPED_LOGGING_END
				if (fseek(_file_handle.get(), next_entry, SEEK_SET)) return false;
				continue;
			}
			debug->Filename = misc.DbgFile;
			debug->PayloadDecoded = true;
			if (fseek(_file_handle.get(), next_entry, SEEK_SET)) return false;
		}
	}

	return true;
}

// ----------------------------------------------------------------------------

// Loaded-image views follow adjusted section addresses. On-disk directory
// readers below use the original RVAs and declared file alignment instead.
std::optional<std::uint64_t> PE::mapped_offset(std::uint64_t rva) const
{
	for (const auto& section : _layouts) {
		if (rva >= section.rva && rva - section.rva < section.mapped_size)
			return rva - section.rva + section.raw;
	}
	if (rva < _file_size) return rva;
	return std::nullopt;
}

std::optional<std::uint64_t> PE::mapped_rva(std::uint64_t offset) const
{
	for (const auto& section : _layouts) {
		if (offset >= section.raw && offset - section.raw < section.raw_size)
			return offset - section.raw + section.rva;
	}
	if (_layouts.empty() || offset < _sections[_layouts.front().index]->get_virtual_address()) return offset;
	return std::nullopt;
}

PE::file_span PE::_file_span(std::uint64_t rva) const
{
	if (!_ioh || rva > UINT32_MAX) return {};
	if (rva < _ioh->SizeOfHeaders || _sections.empty()) {
		const auto end = _sections.empty() ? _file_size : std::min<std::uint64_t>(_file_size, _ioh->SizeOfHeaders);
		if (rva >= end) return {};
		return {rva, end - rva};
	}

	const auto section = find_section(static_cast<unsigned int>(rva), _sections);
	if (!section) return {};
	const auto delta = rva - section->get_virtual_address();
	const auto size = section->get_size_of_raw_data();
	if (delta >= size) return {};
	const auto raw = section->get_pointer_to_raw_data();
	const auto aligned = align_down(raw, _ioh->FileAlignment);
	if (raw != aligned) {
		PRINT_WARNING << "The PE's sections are not aligned to its reported FileAlignment. "
					  << "It was almost certainly crafted manually." << DEBUG_INFO_INSIDEPE << std::endl;
	}
	const auto offset = aligned + delta;
	if (offset > UINT32_MAX || offset >= _file_size) return {};
	return {offset, std::min(size - delta, _file_size - offset)};
}

unsigned int PE::rva_to_offset(std::uint64_t rva) const
{
	return static_cast<unsigned int>(_file_span(rva).offset);
}

// ----------------------------------------------------------------------------

unsigned int PE::offset_to_rva(std::uint64_t offset) const
{
	if (!_ioh) {
		PRINT_ERROR << "Tried to convert an offset into a RVA, but ImageOptionalHeader was not parsed!"
					<< DEBUG_INFO_INSIDEPE << std::endl;
		return 0;
	}

	if (offset < _ioh->SizeOfHeaders) {
		return static_cast<unsigned int>(offset & 0xFFFFFFFF);
	}

	if (_sections.empty()) {
		return static_cast<unsigned int>(offset & 0xFFFFFFFF);
	}

	for (const auto& section : _sections)
	{
		std::uint32_t raw_ptr = section->get_pointer_to_raw_data();
		std::uint32_t raw_size = section->get_size_of_raw_data();
		const auto aligned_ptr = align_down(raw_ptr, _ioh->FileAlignment);

		if (offset >= aligned_ptr && offset < static_cast<std::uint64_t>(aligned_ptr) + raw_size)
		{
			return static_cast<unsigned int>(
				(offset - aligned_ptr + section->get_virtual_address()) & 0xFFFFFFFF);
		}
	}

	return 0;
}

// ----------------------------------------------------------------------------

pSection PE::get_section_by_rva(std::uint64_t rva) const
{
	return find_section(static_cast<unsigned int>(rva), _sections);
}

// ----------------------------------------------------------------------------

pSection PE::get_section_by_offset(std::uint64_t offset) const
{
	for (const auto& section : _sections)
	{
		std::uint32_t raw_ptr = section->get_pointer_to_raw_data();
		std::uint32_t raw_size = section->get_size_of_raw_data();
		std::uint32_t aligned_ptr = raw_ptr;

		if (_ioh && raw_ptr % _ioh->FileAlignment != 0) {
			aligned_ptr = (raw_ptr / _ioh->FileAlignment) * _ioh->FileAlignment;
		}

		if (offset >= aligned_ptr && offset < static_cast<std::uint64_t>(aligned_ptr) + raw_size) {
			return section;
		}
	}

	return pSection();
}

// ----------------------------------------------------------------------------

shared_bytes PE::get_bytes_at_offset(std::uint64_t offset, size_t size) const
{
	if (_file_handle == nullptr || size == 0) {
		return nullptr;
	}
	if (offset >= _file_size) {
		return nullptr;
	}

	if (size > _file_size - offset) {
		size = static_cast<size_t>(_file_size - offset);
	}
	return _locked_read_vec(offset, size);
}

// ----------------------------------------------------------------------------

shared_bytes PE::get_data(std::uint64_t rva, size_t size) const
{
	const auto span = _file_span(rva);
	if (!span.size || (!span.offset && rva)) return nullptr;
	return get_bytes_at_offset(span.offset, static_cast<size_t>(std::min<std::uint64_t>(size, span.size)));
}

// ----------------------------------------------------------------------------

unsigned int PE::_va_to_offset(std::uint64_t va) const
{
	if (!_ioh) // Image Optional Header was not parsed.
	{
		PRINT_ERROR << "Tried to convert a VA into an offset, but ImageOptionalHeader was not parsed!"
					<< DEBUG_INFO_INSIDEPE << std::endl;
		return 0;
	}
	return va > _ioh->ImageBase ? rva_to_offset(va - _ioh->ImageBase) : 0;
}

// ----------------------------------------------------------------------------

bool PE::_reach_directory(int directory, std::uint64_t minimum_size,
	const char* structure_name)
{
	if (_file_handle == nullptr) {
		return false;
	}
	const char* name = structure_name ? structure_name : "directory";

	if (directory < 0 || directory >= 0x10) // There can be no more than 16 directories.
	{
		PRINT_WARNING << "Tried to reach directory " << directory << ", maximum is 16."
					  << DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}

	if (!_ioh) // Image Optional Header was not parsed.
	{
		PRINT_ERROR << "Tried to reach a directory, but ImageOptionalHeader was not parsed!"
					<< DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}

	const auto& entry = _ioh->directories[directory];
	if (entry.VirtualAddress == 0 && entry.Size == 0) {
		return false; // Requested directory is empty.
	}
	else if (entry.Size == 0) // Weird, but continue anyway.
	{
		_directory_issue("zero directory size", entry.VirtualAddress);
		PRINT_WARNING << "directory " << directory << " has a size of 0! This PE may have been manually crafted!"
					  << DEBUG_INFO_INSIDEPE << std::endl;
	}
	else if (entry.VirtualAddress == 0)
	{
		_directory_issue("missing directory RVA", 0);
		PRINT_ERROR << "Invalid " << name << " RVA: 0 with a non-null size."
					<< DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}

	if (entry.Size < minimum_size) {
		_directory_issue("directory smaller than its header", entry.VirtualAddress);
		PRINT_ERROR << "Invalid " << name << " size."
			<< DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}
	const auto [offset, available] = _file_span(entry.VirtualAddress);
	if (!offset || minimum_size > available ||
		offset > static_cast<std::uint64_t>(std::numeric_limits<long>::max()) ||
		fseek(_file_handle.get(), static_cast<long>(offset), SEEK_SET)) {
		_directory_issue("directory header exceeds file-backed data", entry.VirtualAddress);
		PRINT_ERROR << "Invalid " << name << " bounds."
			<< DEBUG_INFO_INSIDEPE << std::endl;
		return false;
	}
	return true;
}

// ----------------------------------------------------------------------------

bool PE::_parse_directories(detail::WorkBudget& rich_budget,
	detail::PEParserWorkStats* stats)
{
	if (_file_handle == nullptr) {
		return false;
	}

	if (!_ioh) return false;
	for (unsigned i = 0; i < _directory_info.size(); ++i) {
		auto& info = _directory_info[i];
		const auto& dir = _ioh->directories[i];
		if (!info.entry_offset || (!dir.VirtualAddress && !dir.Size)) continue;
		info.status = directory_status::unsupported;
		const auto offset = i == IMAGE_DIRECTORY_ENTRY_SECURITY ? dir.VirtualAddress : rva_to_offset(dir.VirtualAddress);
		if (offset && offset < _file_size) info.offset = offset;
	}
	auto run = [&](unsigned index, const char* code, auto parser) {
		_active_directory = index;
		_diagnostic_code = code;
		if (!(this->*parser)() && _directory_info[index].status != directory_status::absent)
			_directory_info[index].status = directory_status::partial;
	};
	run(IMAGE_DIRECTORY_ENTRY_IMPORT, "imports", &PE::_parse_imports);
	run(IMAGE_DIRECTORY_ENTRY_EXPORT, "exports", &PE::_parse_exports);
	// A reserved-field warning should never hide the failed table or symbol.
	if (_ied && _ied->Characteristics)
		_directory_issue("reserved export characteristics are nonzero", {}, _ied->FileOffset);
	run(IMAGE_DIRECTORY_ENTRY_RESOURCE, "resources", &PE::_parse_resources);
	run(IMAGE_DIRECTORY_ENTRY_DEBUG, "debug", &PE::_parse_debug);
	run(IMAGE_DIRECTORY_ENTRY_BASERELOC, "relocations", &PE::_parse_relocations);
	run(IMAGE_DIRECTORY_ENTRY_TLS, "tls", &PE::_parse_tls);
	run(IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG, "load_config", &PE::_parse_config);
	run(IMAGE_DIRECTORY_ENTRY_SECURITY, "certificates", &PE::_parse_certificates);
	_parse_extended_directories();
	_active_directory.reset();
	auto finish = [&](unsigned index, size_t count, bool incomplete = false) {
		auto& info = _directory_info[index];
		if (info.status == directory_status::absent) return;
		info.records = count;
		if (!info.offset || incomplete || info.status == directory_status::partial)
			info.status = count ? directory_status::partial : directory_status::invalid;
		else info.status = count ? directory_status::parsed : directory_status::empty;
		if ((info.status == directory_status::partial || info.status == directory_status::invalid) &&
			info.reason.empty()) {
			info.reason = info.offset ? "incomplete directory data" : "directory has no file backing";
			if (index != IMAGE_DIRECTORY_ENTRY_SECURITY) info.problem_rva = _ioh->directories[index].VirtualAddress;
			info.problem_offset = info.offset;
		}
	};
	finish(IMAGE_DIRECTORY_ENTRY_IMPORT, _imports.size() - _delay_tables.size());
	finish(IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT, _delay_tables.size());
	finish(IMAGE_DIRECTORY_ENTRY_EXPORT, _exports.size(), !_ied);
	finish(IMAGE_DIRECTORY_ENTRY_RESOURCE, _resource_table.size(), _resources_partial);
	finish(IMAGE_DIRECTORY_ENTRY_DEBUG, _debug_entries.size());
	finish(IMAGE_DIRECTORY_ENTRY_BASERELOC, _relocations.size());
	finish(IMAGE_DIRECTORY_ENTRY_TLS, _tls.has_value(), !_tls);
	finish(IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG, _config.has_value(), !_config);
	finish(IMAGE_DIRECTORY_ENTRY_SECURITY, _certificates.size());
	finish(IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT, _bound_imports.size());
	if (_h_pe && (_h_pe->Machine == 0x8664 || _h_pe->Machine == 0xaa64))
		finish(IMAGE_DIRECTORY_ENTRY_EXCEPTION, _exceptions.size());
	_diagnostic_code = "rich";
	_parse_rich_header(rich_budget, stats);
	return true;
}

// ----------------------------------------------------------------------------

bool PE::_parse_exports()
{
	if (!_ioh || _file_handle == nullptr) {
		return false;
	}
	if (!_reach_directory(IMAGE_DIRECTORY_ENTRY_EXPORT, 40, "IMAGE_EXPORT_DIRECTORY"))	{
		return true; // No exports
	}

	image_export_directory ied;

	// Don't overwrite the std::string at the end of the structure.
	unsigned int ied_size = 9*sizeof(std::uint32_t) + 2*sizeof(std::uint16_t);
	memset(&ied, 0, ied_size);

	if (ied_size != fread(&ied, 1, ied_size, _file_handle.get()))
	{
		_directory_issue("unreadable export header", _ioh->directories[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
		PRINT_ERROR << "Could not read the IMAGE_EXPORT_DIRECTORY." << std::endl;
		return false;
	}

	ied.FileOffset = rva_to_offset(_ioh->directories[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
	_ied = ied;

	_directory_info[IMAGE_DIRECTORY_ENTRY_EXPORT].declared_slots = ied.NumberOfFunctions;
	if (_ied->Characteristics != 0) {
		PRINT_WARNING << "IMAGE_EXPORT_DIRECTORY field Characteristics is reserved and should be 0!"
					  << DEBUG_INFO_INSIDEPE << std::endl; // TODO: Move to structural plugin?
	}
	if (_ied->NumberOfFunctions == 0) {
		return true; // No exports
	}

	const auto [functions_offset, functions_available] = _file_span(_ied->AddressOfFunctions);
	if (!functions_offset || _ied->NumberOfFunctions > functions_available / sizeof(std::uint32_t) ||
		functions_offset > static_cast<std::uint64_t>(std::numeric_limits<long>::max()) ||
		fseek(_file_handle.get(), static_cast<long>(functions_offset), SEEK_SET)) {
		_directory_issue("export address table exceeds file-backed data", _ied->AddressOfFunctions);
		PRINT_ERROR << "Invalid export address table extent." << DEBUG_INFO_INSIDEPE << std::endl;
		_ied.reset();
		return true;
	}

	// A missing DLL name does not invalidate the independent function table.
	unsigned int offset = rva_to_offset(_ied->Name);
	if (!_ied->Name || !offset || !utils::read_string_at_offset(_file_handle.get(), offset, _ied->NameStr))
	{
		_directory_issue("missing or unreadable export DLL name", _ied->Name);
		PRINT_WARNING << "Could not read the exported DLL name." << DEBUG_INFO_INSIDEPE << std::endl;
	}

	// Name ordinals are 16-bit indices into the address table, including holes.
	std::vector<pexported_function> slots;
	const auto slot_count = std::min<std::uint32_t>(_ied->NumberOfFunctions, 65536);
	if (slot_count < _ied->NumberOfFunctions) {
		_directory_issue("export address table limit reached", _ied->AddressOfFunctions, {}, true);
		PRINT_WARNING << "Export address table limit reached." << std::endl;
	}
	for (unsigned int i = 0 ; i < slot_count ; ++i)
	{
		pexported_function ex = std::make_shared<exported_function>();
		if (4 != fread(&(ex->Address), 1, 4, _file_handle.get()))
		{
			_directory_issue("unreadable export address", {}, functions_offset + 4ULL*i);
			PRINT_ERROR << "Could not read an exported function's address."
						<< DEBUG_INFO_INSIDEPE << std::endl;
			return true;
		}
		const std::uint64_t ordinal = static_cast<std::uint64_t>(_ied->Base) + i;
		if (ordinal > std::numeric_limits<std::uint32_t>::max())
		{
			_directory_issue("export ordinal overflow", {}, functions_offset + 4ULL*i);
			PRINT_ERROR << "Export ordinal cannot be represented."
						<< DEBUG_INFO_INSIDEPE << std::endl;
			break;
		}
		ex->Ordinal = static_cast<std::uint32_t>(ordinal);
		ex->AddressOffset = functions_offset + 4ULL*i;
		slots.push_back(ex);
		if (!ex->Address) continue;

		// If the address is located in the export directory, then it is a forwarded export.
		image_data_directory export_dir = _ioh->directories[IMAGE_DIRECTORY_ENTRY_EXPORT];
		const std::uint64_t export_end = static_cast<std::uint64_t>(export_dir.VirtualAddress) + export_dir.Size;
		if (ex->Address > export_dir.VirtualAddress && ex->Address < export_end)
		{
			offset = rva_to_offset(ex->Address);
			ex->ForwardOffset = offset;
			if (!offset || !utils::read_string_at_offset(_file_handle.get(), offset, ex->ForwardName))
			{
				_directory_issue("invalid forwarded export name", ex->Address);
				PRINT_ERROR << "Could not read a forwarded export name." << DEBUG_INFO_INSIDEPE << std::endl;
				return true;
			}
		}

		_exports.push_back(ex);
	}

    if (_ied->NumberOfNames == 0) {
        return true;
    }

	// Associate possible exported names with the RVAs we just obtained. First, read the name and ordinal table.
	const auto [names_offset, names_available] = _file_span(_ied->AddressOfNames);
	const auto [ords_offset, ords_available] = _file_span(_ied->AddressOfNameOrdinals);
	const std::uint64_t count = _ied->NumberOfNames;
	if (!names_offset || count > names_available / sizeof(std::uint32_t)) {
		_directory_issue("invalid export name table", _ied->AddressOfNames);
		PRINT_ERROR << "Invalid export name-pointer table extent."
					<< DEBUG_INFO_INSIDEPE << std::endl;
		return true;
	}
	if (!ords_offset || count > ords_available / sizeof(std::uint16_t)) {
		_directory_issue("invalid export ordinal table", _ied->AddressOfNameOrdinals);
		PRINT_ERROR << "Invalid export ordinal table extent."
					<< DEBUG_INFO_INSIDEPE << std::endl;
		return true;
	}

	if (count > 65536) {
		_directory_issue("export name table limit reached", _ied->AddressOfNames, {}, true);
		PRINT_WARNING << "Export name table limit reached." << std::endl;
		return true;
	}
	std::vector<std::uint32_t> names;
	std::vector<std::uint16_t> ords;
	try
	{
		// ied.NumberOfNames is an untrusted value. Allocate in a try-catch block to prevent crashes. See issue #1.
		names.resize(_ied->NumberOfNames);
		ords.resize(_ied->NumberOfNames);
	}
	catch (const std::bad_alloc&)
	{
		PRINT_ERROR << "Could not allocate an array big enough to hold exported name RVAs. This PE may have been manually crafted."
					<< DEBUG_INFO_INSIDEPE << std::endl;
		return true;
	}
	catch (const std::length_error&)
	{
		PRINT_ERROR << "Could not allocate an array big enough to hold exported name RVAs. This PE may have been manually crafted."
					<< DEBUG_INFO_INSIDEPE << std::endl;
		return true;
	}
	if (fseek(_file_handle.get(), static_cast<long>(names_offset), SEEK_SET))
	{
		_directory_issue("unreachable export name table", {}, names_offset);
		PRINT_ERROR << "Could not reach exported function's name table." << DEBUG_INFO_INSIDEPE << std::endl;
		return true;
	}

	if (_ied->NumberOfNames * sizeof(std::uint32_t) != fread(names.data(), 1, _ied->NumberOfNames * sizeof(std::uint32_t), _file_handle.get()))
	{
		_directory_issue("unreadable export name table", {}, names_offset);
		PRINT_ERROR << "Could not read an exported function's name address." << DEBUG_INFO_INSIDEPE << std::endl;
		return true;
	}

	if (fseek(_file_handle.get(), static_cast<long>(ords_offset), SEEK_SET))
	{
		_directory_issue("unreachable export ordinal table", {}, ords_offset);
		PRINT_ERROR << "Could not reach exported functions NameOrdinals table." << DEBUG_INFO_INSIDEPE << std::endl;
		return true;
	}
	if (_ied->NumberOfNames * sizeof(std::uint16_t) != fread(ords.data(), 1, _ied->NumberOfNames * sizeof(std::uint16_t), _file_handle.get()))
	{
		_directory_issue("unreadable export ordinal table", {}, ords_offset);
		PRINT_ERROR << "Could not read an exported function's name ordinal." << DEBUG_INFO_INSIDEPE << std::endl;
		return true;
	}

	// Keep every alias in name-pointer order, then append ordinal-only exports.
	std::vector<pexported_function> symbols;
	for (size_t i = 0; i < names.size(); ++i) {
		offset = rva_to_offset(names[i]);
		if (ords[i] >= slots.size()) {
			_directory_issue("export ordinal outside address table", {}, ords_offset + 2*i);
			continue;
		}
		if (!slots[ords[i]]->Address) continue;
		if (!offset) {
			_directory_issue("export name has no file backing", names[i], names_offset + 4*i);
			continue;
		}
		auto& slot = slots[ords[i]];
		std::string name;
		// An empty string still occupies a name-table slot.
		if (offset >= _file_size || offset > static_cast<std::uint64_t>(std::numeric_limits<long>::max()) ||
			fseek(_file_handle.get(), static_cast<long>(offset), SEEK_SET) ||
			!read_bounded_ascii_string(_file_handle.get(), std::min<std::uint64_t>(_file_size - offset, 4096), name)) {
			_directory_issue("unreadable or unterminated export name", names[i], offset);
			continue;
		}
		auto symbol = slot->NameOffset ? std::make_shared<exported_function>(*slot) : slot;
		symbol->Name = std::move(name);
		symbol->OrdinalOffset = ords_offset + 2*i;
		symbol->NameOffset = offset;
		symbols.push_back(symbol);
	}
	for (const auto& slot : _exports) {
		if (!slot->NameOffset) symbols.push_back(slot);
	}
	_exports.swap(symbols);
	return true;
}

// ----------------------------------------------------------------------------

bool PE::_parse_relocations()
{
	if (!_ioh || _file_handle == nullptr) {
		return false;
	}

	if (!_reach_directory(IMAGE_DIRECTORY_ENTRY_BASERELOC))	{ // No relocation table
		return true;
	}

	const auto& directory = _ioh->directories[IMAGE_DIRECTORY_ENTRY_BASERELOC];
	const auto available = _file_span(directory.VirtualAddress).size;
	if (directory.Size > available) {
		_directory_issue("relocation directory exceeds file-backed data", directory.VirtualAddress + available);
		PRINT_WARNING << "Truncated relocation directory." << std::endl;
	}
	auto remaining_size = std::min<std::uint64_t>(directory.Size, available);
	constexpr unsigned int header_size = 2 * sizeof(std::uint32_t);
	while (remaining_size > 0)
	{
		if (remaining_size < header_size)
		{
			_directory_issue("incomplete relocation block header", std::uint64_t(directory.VirtualAddress) + directory.Size - remaining_size);
			PRINT_ERROR << "Invalid IMAGE_BASE_RELOCATION BlockSize." << DEBUG_INFO_INSIDEPE << std::endl;
			return false;
		}
		pimage_base_relocation reloc = std::make_shared<image_base_relocation>();
		const auto position = ftell(_file_handle.get());
		if (position < 0) return false;
		reloc->FileOffset = static_cast<std::uint64_t>(position);
		memset(reloc.get(), 0, header_size);
		if (header_size != fread(reloc.get(), 1, header_size, _file_handle.get()) || reloc->BlockSize > remaining_size)
		{
			_directory_issue("unreadable or oversized relocation block", {}, reloc->FileOffset);
			PRINT_ERROR << "Could not read an IMAGE_BASE_RELOCATION!" << DEBUG_INFO_INSIDEPE << std::endl;
			return false;
		}

		// It seems that sometimes, the end of the section is padded with zeroes. Break here
		// instead of reaching EOF. I have encountered this oddity in 4d7ca8d467770f657305c16474b845fe.
		if (reloc->BlockSize == 0) {
			return true;
		}
		if (reloc->BlockSize < header_size ||
			(reloc->BlockSize - header_size) % sizeof(std::uint16_t) != 0)
		{
			_directory_issue("invalid relocation block size", {}, reloc->FileOffset + 4);
			PRINT_ERROR << "Invalid IMAGE_BASE_RELOCATION BlockSize." << DEBUG_INFO_INSIDEPE << std::endl;
			return false;
		}

		// The remaining fields are an array of shorts. The number is deduced from the block size.
		for (unsigned int i = 0 ; i < (reloc->BlockSize - header_size) / sizeof(std::uint16_t) ; ++i)
		{
			std::uint16_t type_or_offset = 0;
			if (sizeof(std::uint16_t) != fread(&type_or_offset, 1, sizeof(std::uint16_t), _file_handle.get()))
			{
				_directory_issue("unreadable relocation entry", {}, reloc->FileOffset + header_size + 2ULL * i);
				PRINT_ERROR << "Could not read an IMAGE_BASE_RELOCATION's TypeOrOffset!"
							<< DEBUG_INFO_INSIDEPE << std::endl;
				return false;
			}
			reloc->TypesOffsets.push_back(type_or_offset);
		}

		_relocations.push_back(reloc);
		remaining_size -= reloc->BlockSize;
	}
	return true;
}

// ----------------------------------------------------------------------------

bool PE::_parse_tls()
{
	if (!_ioh || _file_handle == nullptr) {
		return false;
	}

	const bool pe32_plus =
		_ioh->Magic == nt::IMAGE_OPTIONAL_HEADER_MAGIC.at("PE32+");
	const std::uint64_t directory_size = pe32_plus ? 40 : 24;
	if (!_reach_directory(IMAGE_DIRECTORY_ENTRY_TLS, directory_size,
		"IMAGE_TLS_DIRECTORY"))	{
		return true;
	}

	detail::ImageView image{
		_file_size,
		_ioh->SizeOfHeaders,
		_ioh->SizeOfImage,
		_ioh->ImageBase,
		_ioh->FileAlignment,
		{},
		[this](std::uint64_t offset, void* destination, std::size_t size) {
			return _locked_read_at(offset, destination, size);
		},
	};
	image.sections.reserve(_sections.size());
	for (const auto& section : _sections) {
		image.sections.push_back({
			section->get_virtual_address(),
			section->get_virtual_size(),
			section->get_pointer_to_raw_data(),
			section->get_size_of_raw_data(),
		});
	}

	bool diagnosed = false;
	const auto callback_field = *_directory_info[IMAGE_DIRECTORY_ENTRY_TLS].offset + (pe32_plus ? 24 : 12);
	const auto diagnostics = [this, &diagnosed, callback_field](detail::ParserDiagnostic diagnostic) {
		diagnosed = true;
		switch (diagnostic) {
		case detail::ParserDiagnostic::tls_callback_va_invalid:
			_directory_issue("invalid TLS callback pointer", {}, callback_field);
			CAPPED_LOGGING_ERROR
			PRINT_ERROR << "Could not reach the TLS callback table."
				<< DEBUG_INFO_INSIDEPE << std::endl;
			CAPPED_LOGGING_END
			break;
		case detail::ParserDiagnostic::tls_callback_unterminated:
			_directory_issue("unterminated TLS callback table", {}, callback_field);
			CAPPED_LOGGING_ERROR
			PRINT_ERROR << "TLS callback table is not null-terminated within mapped data."
				<< DEBUG_INFO_INSIDEPE << std::endl;
			CAPPED_LOGGING_END
			break;
		case detail::ParserDiagnostic::tls_budget_exhausted:
			_directory_issue("TLS callback work budget exhausted", {}, {}, true);
			CAPPED_LOGGING_ERROR
			PRINT_ERROR << "TLS callback work budget exhausted."
				<< DEBUG_INFO_INSIDEPE << std::endl;
			CAPPED_LOGGING_END
			break;
		default:
			break;
		}
	};
	detail::WorkBudget callback_budget(1048576);
	const auto result = detail::parse_tls(image,
		_ioh->directories[IMAGE_DIRECTORY_ENTRY_TLS], pe32_plus,
		callback_budget, diagnostics);
	if (result.directory) {
		_tls = *result.directory;
	} else if (!diagnosed) {
		_directory_issue("unreadable TLS directory", _ioh->directories[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress);
		PRINT_ERROR << "Could not read the IMAGE_TLS_DIRECTORY."
			<< DEBUG_INFO_INSIDEPE << std::endl;
	}
	return true;
}

// ----------------------------------------------------------------------------

/**
 *	@brief	Helper function which simplifies the process of reading a field from
 *			the file's load configuration while checking if there are enough
 *			bytes available.
 *			
 *	@param	source		A pointer to the file to read from.
 *	@param	destination	Where the read value is to be put.
 *	@param	field_size	The size of the value to read.
 *	@param	extent		The maximum number of bytes available to the structure.
 *	@param	read_bytes	The number of bytes read so far, will be incremented.
 *	
 *	@return	Whether the value should be read. If false, EOF has been reached or
 *			the structure has no more fields to read.
 */
bool read_config_field(FILE* source, void* destination,
	std::uint64_t field_size, std::uint64_t extent,
	std::uint64_t& read_bytes)
{
	if (read_bytes > extent || field_size > extent - read_bytes) return false;
	if (fread(destination, 1, static_cast<size_t>(field_size), source) != field_size) return false;
	read_bytes += field_size;
	return true;
}

// ----------------------------------------------------------------------------

bool PE::_parse_config()
{
	if (!_ioh || _file_handle == nullptr) {
		return false;
	}

	if (!_reach_directory(IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG, 4, "IMAGE_LOAD_CONFIG_DIRECTORY")) { // No load configuration
		return true;
	}

	image_load_config_directory config;
	memset(&config, 0, sizeof(config));
	if (sizeof(config.Size) != fread(&config.Size, 1, sizeof(config.Size), _file_handle.get()))
	{
		_directory_issue("unreadable load configuration size", _ioh->directories[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress);
		PRINT_ERROR << "Could not read the IMAGE_LOAD_CONFIG_DIRECTORY."
					<< DEBUG_INFO_INSIDEPE << std::endl;
		return true; // Non fatal
	}
	const auto& directory = _ioh->directories[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
	const auto [root_offset, available] = _file_span(directory.VirtualAddress);
	const bool legacy = _ioh->Magic == nt::IMAGE_OPTIONAL_HEADER_MAGIC.at("PE32") && directory.Size == 64;
	// A zero internal size can still leave a complete PE32 prefix through
	// SecurityCookie. Keep the original Size and flag the recovery as partial.
	const bool recover = legacy && !config.Size && available >= directory.Size;
	if (recover) {
		_directory_issue("zero internal size, recovered the PE32 prefix", directory.VirtualAddress, root_offset);
		PRINT_WARNING << "Zero load configuration size. Using the 64-byte PE32 directory." << std::endl;
	} else if (config.Size < sizeof(config.Size)) {
		_directory_issue("invalid load configuration size", directory.VirtualAddress, root_offset);
		PRINT_ERROR << "Invalid IMAGE_LOAD_CONFIG_DIRECTORY size."
					<< DEBUG_INFO_INSIDEPE << std::endl;
		return true;
	}

	// Some PE32 linkers advertise 64 bytes even when later fields exist.
	const auto extent = recover ? directory.Size : config.Size;
	const auto effective_extent = std::min<std::uint64_t>({extent, legacy ? extent : directory.Size, available});
	if (effective_extent < sizeof(config.Size)) return true;
	const std::uint64_t architecture_field_size =
		_ioh->Magic == nt::IMAGE_OPTIONAL_HEADER_MAGIC.at("PE32") ? 4 : 8;
	std::uint64_t read_bytes = sizeof(config.Size);

	struct config_field {
		void* destination;
		std::uint64_t size;
	};
	// PE32 stores ProcessHeapFlags before ProcessAffinityMask.
	const config_field affinity{&config.ProcessAffinityMask, architecture_field_size};
	const config_field heap_flags{&config.ProcessHeapFlags, 4};
	const config_field fields[] = {
		{&config.TimeDateStamp, 4},
		{&config.MajorVersion, 2},
		{&config.MinorVersion, 2},
		{&config.GlobalFlagsClear, 4},
		{&config.GlobalFlagsSet, 4},
		{&config.CriticalSectionDefaultTimeout, 4},
		{&config.DeCommitFreeBlockThreshold, architecture_field_size},
		{&config.DeCommitTotalFreeThreshold, architecture_field_size},
		{&config.LockPrefixTable, architecture_field_size},
		{&config.MaximumAllocationSize, architecture_field_size},
		{&config.VirtualMemoryThreshold, architecture_field_size},
		architecture_field_size == 4 ? heap_flags : affinity,
		architecture_field_size == 4 ? affinity : heap_flags,
		{&config.CSDVersion, 2},
		{&config.Reserved1, 2},
		{&config.EditList, architecture_field_size},
		{&config.SecurityCookie, architecture_field_size},
		{&config.SEHandlerTable, architecture_field_size},
		{&config.SEHandlerCount, architecture_field_size},
		{&config.GuardCFCheckFunctionPointer, architecture_field_size},
		{&config.GuardCFDispatchFunctionPointer, architecture_field_size},
		{&config.GuardCFFunctionTable, architecture_field_size},
		{&config.GuardCFFunctionCount, architecture_field_size},
		{&config.GuardFlags, 4},
		{&config.CodeIntegrity, 12},
		{&config.GuardAddressTakenIatEntryTable, architecture_field_size},
		{&config.GuardAddressTakenIatEntryCount, architecture_field_size},
		{&config.GuardLongJumpTargetTable, architecture_field_size},
		{&config.GuardLongJumpTargetCount, architecture_field_size},
		{&config.DynamicValueRelocTable, architecture_field_size},
		{&config.CHPEMetadataPointer, architecture_field_size},
		{&config.GuardRFFailureRoutine, architecture_field_size},
		{&config.GuardRFFailureRoutineFunctionPointer, architecture_field_size},
		{&config.DynamicValueRelocTableOffset, 4},
		{&config.DynamicValueRelocTableSection, 2},
		{&config.Reserved2, 2},
		{&config.GuardRFVerifyStackPointerFunctionPointer, architecture_field_size},
		{&config.HotPatchTableOffset, 4},
		{&config.Reserved3, 4},
		{&config.EnclaveConfigurationPointer, architecture_field_size},
		{&config.VolatileMetadataPointer, architecture_field_size},
		{&config.GuardEHContinuationTable, architecture_field_size},
		{&config.GuardEHContinuationCount, architecture_field_size},
		{&config.GuardXFGCheckFunctionPointer, architecture_field_size},
		{&config.GuardXFGDispatchFunctionPointer, architecture_field_size},
		{&config.GuardXFGTableDispatchFunctionPointer, architecture_field_size},
		{&config.CastGuardOsDeterminedFailureMode, architecture_field_size},
		{&config.GuardMemcpyFunctionPointer, architecture_field_size}
	};
	for (const auto& field : fields)
	{
		if (!read_config_field(_file_handle.get(), field.destination, field.size,
			effective_extent, read_bytes)) {
			if (read_bytes + field.size <= effective_extent)
				_directory_issue("unreadable load configuration field", {}, root_offset + read_bytes);
			break;
		}
	}

	config.FileOffset = root_offset;
	config.ParsedSize = static_cast<std::uint32_t>(read_bytes);
	_config = config;
	return true;
}

// ----------------------------------------------------------------------------

bool PE::_parse_certificates()
{
	if (!_ioh || _file_handle == nullptr) {
		return false;
	}

	const auto& directory = _ioh->directories[IMAGE_DIRECTORY_ENTRY_SECURITY];
	const std::uint64_t directory_offset = directory.VirtualAddress;
	std::uint64_t remaining_bytes = directory.Size;
	constexpr std::uint64_t header_size = sizeof(std::uint32_t) + 2 * sizeof(std::uint16_t);

	if (directory_offset == 0) {
		if (remaining_bytes) _directory_issue("missing certificate file offset", {}, directory_offset);
		return true;
	}
	if (directory_offset > _file_size || remaining_bytes > _file_size - directory_offset ||
		directory_offset > static_cast<std::uint64_t>(std::numeric_limits<long>::max()) ||
		fseek(_file_handle.get(), static_cast<long>(directory_offset), SEEK_SET))
	{
		_directory_issue("certificate directory outside file", {}, directory_offset);
		PRINT_WARNING << "The PE's certificate directory is outside the file." << DEBUG_INFO_INSIDEPE << std::endl;
		return true;
	}

	while (remaining_bytes >= header_size)
	{
		const auto file_offset = directory_offset + (directory.Size - remaining_bytes);
		pwin_certificate cert = std::make_shared<win_certificate>();
		memset(cert.get(), 0, header_size);
		if (header_size != fread(cert.get(), 1, header_size, _file_handle.get()))
		{
			_directory_issue("unreadable certificate header", {}, file_offset);
			PRINT_WARNING << "Could not read a WIN_CERTIFICATE's header." << std::endl;
			return true; // Recoverable error.
		}

		// The certificate may point to garbage. Although other values than the ones defined in nt_values.h
		// are allowed by the PE specification (but which ones?), this is a good heuristic to determine
		// whether we have landed in random bytes.
		if (*nt::translate_to_flag(cert->CertificateType, nt::WIN_CERTIFICATE_TYPES) == "UNKNOWN" &&
			*nt::translate_to_flag(cert->Revision, nt::WIN_CERTIFICATE_REVISIONS) == "UNKNOWN")
		{
			_directory_issue("unknown certificate type and revision", {}, file_offset + 4);
			PRINT_WARNING << "The WIN_CERTIFICATE appears to be invalid." << DEBUG_INFO_INSIDEPE << std::endl;
			return true; // Recoverable error.
		}
		else if (cert->CertificateType != WIN_CERT_TYPE_PKCS_SIGNED_DATA)
		{
			_directory_issue("unsupported certificate type", {}, file_offset + 6);
			PRINT_WARNING << "Encountered a certificate of type " 
						  << *nt::translate_to_flag(cert->CertificateType, nt::WIN_CERTIFICATE_TYPES)
						  << ", but only WIN_CERT_TYPE_PKCS_SIGNED_DATA is supported by Windows!"
						  << DEBUG_INFO_INSIDEPE << std::endl;
			// Get the certificate data anyway.
		}

		cert->FileOffset = file_offset;
		const std::uint64_t padding = (8 - (cert->Length % 8)) % 8;
		const std::uint64_t consumed = static_cast<std::uint64_t>(cert->Length) + padding;
		if (cert->Length < header_size || consumed > remaining_bytes ||
			consumed > _file_size - file_offset)
		{
			_directory_issue("invalid certificate length or padding", {}, file_offset);
			PRINT_WARNING << "The WIN_CERTIFICATE and its alignment padding exceed the available certificate data."
						  << DEBUG_INFO_INSIDEPE << std::endl;
			return true;
		}

		const size_t payload_size = static_cast<size_t>(cert->Length - header_size);
		try {
			cert->Certificate.resize(payload_size);
		}
		catch (const std::exception& e)
		{
			_directory_issue("certificate allocation failed", {}, file_offset);
			PRINT_ERROR << "Failed to allocate enough space for a certificate! (" << e.what() << ")"
						<< DEBUG_INFO_INSIDEPE << std::endl;
			return false;
		}

		if (payload_size != 0 &&
			payload_size != fread(cert->Certificate.data(), 1, payload_size, _file_handle.get()))
		{
			_directory_issue("unreadable certificate payload", {}, file_offset + header_size);
			PRINT_ERROR << "Could not read a WIN_CERTIFICATE's data."
						<< DEBUG_INFO_INSIDEPE << std::endl;
			return false;
		}
		if (padding != 0 && fseek(_file_handle.get(), static_cast<long>(padding), SEEK_CUR)) {
			_directory_issue("unreadable certificate padding", {}, file_offset + cert->Length);
			return true;
		}
		remaining_bytes -= consumed;
		_certificates.push_back(cert);
	}
	if (remaining_bytes || !directory.Size)
		_directory_issue("incomplete certificate header", {}, directory_offset + directory.Size - remaining_bytes);

	return true;
}

// ----------------------------------------------------------------------------

bool PE::_parse_rich_header(detail::WorkBudget& budget,
	detail::PEParserWorkStats* stats)
{
	if (!_h_dos || _file_handle == nullptr) {
		return false;
	}

	const std::uint64_t scan_end = std::min(
		_file_size, static_cast<std::uint64_t>(_h_dos->e_lfanew));
	std::uint64_t rich_offset = 0;
	bool found_rich = false;
	for (std::uint64_t scan_offset = 0;
		scan_offset <= scan_end && sizeof(std::uint32_t) <= scan_end - scan_offset;
		scan_offset += sizeof(std::uint32_t))
	{
		std::uint32_t word = 0;
		if (!_locked_read_at(scan_offset, &word, sizeof(word))) return true;
		if (word == 0x68636952) {
			rich_offset = scan_offset;
			found_rich = true;
			break;
		}
	}
	if (!found_rich) return true;
	if (rich_offset > _file_size || sizeof(std::uint64_t) > _file_size - rich_offset) {
		PRINT_WARNING << "XOR key absent after the RICH header!" << DEBUG_INFO_INSIDEPE << std::endl;
		return true;
	}

	rich_header h;
	if (!_locked_read_at(rich_offset + sizeof(std::uint32_t),
		&h.xor_key, sizeof(h.xor_key))) {
		PRINT_WARNING << "XOR key absent after the RICH header!" << DEBUG_INFO_INSIDEPE << std::endl;
		return true;
	}

	const std::uint64_t possible_records = rich_offset / sizeof(std::uint64_t);
	h.values.reserve(static_cast<size_t>(std::min(possible_records, budget.remaining())));
	std::uint64_t cursor = rich_offset;
	bool found_dans = false;
	while (cursor >= sizeof(std::uint64_t)) {
		cursor -= sizeof(std::uint64_t);
		std::uint64_t encoded = 0;
		if (!_locked_read_at(cursor, &encoded, sizeof(encoded))) return true;
		if (stats) ++stats->rich_records_read;

		const std::uint32_t count = static_cast<std::uint32_t>(encoded >> 32) ^ h.xor_key;
		const std::uint32_t id_value = static_cast<std::uint32_t>(encoded) ^ h.xor_key;
		if (id_value == 0x536E6144) {
			found_dans = true;
			h.file_offset = static_cast<std::uint32_t>(cursor);
			break;
		}
		if (!budget.charge(1)) {
			CAPPED_LOGGING_WARNING
				PRINT_WARNING << "Rich header entry budget exhausted; discarding optional Rich header."
					<< DEBUG_INFO_INSIDEPE << std::endl;
			CAPPED_LOGGING_END
			return true;
		}
		h.values.emplace_back(
			static_cast<std::uint16_t>(id_value >> 16),
			static_cast<std::uint16_t>(id_value), count);
		if (stats) ++stats->rich_entries_appended;
	}

	if (!found_dans) return true;
	std::reverse(h.values.begin(), h.values.end());
	if (stats) stats->rich_reverse_passes = 1;
	_rich_header = std::move(h);
	return true;
}

} // !namespace mana
