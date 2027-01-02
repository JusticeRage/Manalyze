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

#pragma once

#include <stdio.h>
#include <string.h>
#include <iostream>
#include <sstream>
#include <algorithm>
#include <array>
#include <utility>
#include <string>
#include <mutex>
#include <vector>
#include <set>
#include <exception>
#include <climits>

#include <memory>
#include <optional>
#include <cstdint>
#include "manape/nt_values.h"			// Windows-related #defines flags are declared in this file.
#include "manape/pe_structs.h"			// All typedefs and structs are over there
#include "manape/ordinals.h"			// Translation between known ordinals and corresponding function names
#include "manape/io_types.h"
#include "manape/utils.h"
#include "manape/resources.h"			// Definition of the Resource class
#include "manape/section.h"				// Definition of the Section class
#include "manape/imported_library.h"	// Definition of the ImportedLibrary class
#include "manape/color.h"				// Colored output if available

#if defined _WIN32 && !defined DECLSPEC
# if defined MANAPE_STATIC
#  define DECLSPEC
# elif defined MANAPE_EXPORT
#  define DECLSPEC __declspec(dllexport)
# else
#  define DECLSPEC __declspec(dllimport)
# endif
#elif !defined _WIN32 && !defined DECLSPEC
# define DECLSPEC
#endif

namespace mana {

namespace detail {
class WorkBudget;
struct PEParserWorkLimits;
struct PEParserWorkStats;
#if defined(MANALYZE_PARSER_TESTING)
struct PEParserTestAccess;
#endif
} // namespace detail

typedef std::shared_ptr<Section> pSection;
typedef std::shared_ptr<std::vector<std::string> > shared_strings;
typedef std::shared_ptr<const std::vector<std::string> > const_shared_strings;
typedef std::shared_ptr<const std::vector<std::wstring> > const_shared_wstrings;
typedef std::shared_ptr<std::vector<pSection> > shared_sections;
typedef std::shared_ptr<std::vector<pResource> > shared_resources;
typedef std::shared_ptr<const std::vector<std::uint8_t> > shared_bytes;
typedef std::shared_ptr<const std::vector<pexported_function> > shared_exports;
struct bound_module {
    std::uint64_t offset;
    std::uint32_t timestamp;
    std::uint16_t name_offset, count;
    std::string name;
    std::vector<bound_module> forwarders;
};

struct unwind_code {
    std::uint8_t slot, opcode, operand, code_offset, extra_slots;
    std::uint32_t value;
    bool first_epilog;
};

struct unwind_info {
    std::vector<unwind_code> codes;
    std::uint64_t offset;
    std::uint8_t version, flags, prolog, frame_register, frame_offset;
    std::vector<std::uint16_t> slots;
    std::optional<std::uint32_t> handler, chained_begin, chained_end, chained_unwind;
};

struct arm64_unwind_code {
    std::uint16_t index; // Byte index in the unwind stream.
    std::uint8_t size;
    const char* operation;
    std::optional<std::uint32_t> allocation; // Bytes for alloc_s, alloc_m and alloc_l.
};

struct arm64_unwind_info {
    std::uint64_t offset = 0; // Packed word in .pdata or header in .xdata.
    std::uint32_t length = 0; // Bytes.
    std::uint8_t flag = 0; // 0 = full, 1 = packed, 2 = packed fragment.
    std::uint8_t integer_registers = 0, float_registers = 0, chain_return = 0;
    bool homes_parameters = false;
    std::uint32_t frame_size = 0;
    std::optional<std::uint32_t> handler, single_epilog_index;
    // Pairs of function-relative byte offset and unwind byte index.
    std::vector<std::pair<std::uint32_t, std::uint32_t>> epilogs;
    std::vector<std::uint8_t> bytecode;
    std::vector<arm64_unwind_code> codes;
};

struct runtime_function {
    std::uint64_t offset;
    std::uint32_t begin, end, unwind_rva;
    std::shared_ptr<const unwind_info> unwind;
    std::shared_ptr<const arm64_unwind_info> arm64;
    std::uint32_t unwind_data() const { return arm64 && arm64->flag ? packed_data : unwind_rva; }
    std::uint32_t packed_data = 0;
};

struct relocation_entry {
    std::uint32_t raw;
    std::uint16_t page_offset() const { return raw & 0xfff; }
    bool indirect_call() const { return raw & 0x1000; }
    std::uint32_t iat_index() const { return raw >> 13; }
    bool rex_w() const { return raw & 0x2000; }
    bool cfg_check() const { return raw & 0x4000; }
    std::uint8_t register_number() const { return (raw >> 12) & 15; }
};

struct relocation_block {
    std::uint64_t offset;
    std::uint32_t page_rva, size;
    std::vector<relocation_entry> entries;
};

struct function_override {
    std::uint64_t offset;
    std::uint32_t original_rva, bdd_offset;
    std::vector<std::uint32_t> override_rvas;
    std::vector<relocation_block> blocks;
};

struct bdd_node {
    std::uint64_t offset;
    std::uint16_t left, right;
    std::uint32_t value;
};

struct dynamic_relocation {
    std::uint64_t offset, symbol;
    std::uint32_t size, header_size, version;
    std::vector<relocation_block> blocks;
    std::vector<function_override> overrides;
    std::vector<bdd_node> bdd;
};

typedef std::shared_ptr<const std::vector<pdebug_directory_entry> > shared_debug_info;
typedef std::shared_ptr<const std::vector<pimage_base_relocation> > shared_relocations;
typedef std::shared_ptr<const image_tls_directory> shared_tls;
typedef std::shared_ptr<const image_load_config_directory> shared_config;
typedef std::shared_ptr<const delay_load_directory_table> shared_dldt;
typedef std::shared_ptr<const std::vector<pwin_certificate> > shared_certificates;
typedef std::shared_ptr<const std::vector<pImportedLibrary> > shared_imports;
typedef std::shared_ptr<const rich_header> shared_rich_header;
typedef std::shared_ptr<std::string> pString;

// Source order is preserved by index even when loaded addresses are out of order.
struct section_layout {
    std::uint64_t header_offset;
    size_t index;
    std::uint32_t raw, rva, raw_size, mapped_size;
};

enum class directory_status { absent, unsupported, empty, parsed, partial, invalid };

struct directory_info {
    directory_status status = directory_status::absent;
    std::optional<std::uint64_t> entry_offset, offset;
    size_t records = 0;
    // Fixed-width tables may contain holes or padding, so slots and retained
    // records are not interchangeable. Variable-length tables have no count.
    std::optional<std::uint64_t> declared_slots;
    std::string reason;
    std::optional<std::uint64_t> problem_rva, problem_offset;
    bool limit_reached = false;
};

struct parse_diagnostic {
    std::string code, message;
    bool error;
    std::optional<unsigned> directory;
    std::optional<std::uint64_t> offset;
};

class PE
{

public:
	DECLSPEC PE(const std::string& path);
	DECLSPEC PE(const std::string& display_path, pFile file_handle);
	DECLSPEC virtual ~PE() {}
	DECLSPEC static std::shared_ptr<PE> create(const std::string& path);
	DECLSPEC static std::shared_ptr<PE> create_from_bytes(const std::uint8_t* data,
															size_t size,
															const std::string& name_hint = "<memory>");

	DECLSPEC std::uint64_t get_filesize() const;

    const std::array<directory_info, 16>& get_directory_info() const { return _directory_info; }
    const std::vector<parse_diagnostic>& get_diagnostics() const { return _diagnostics; }
    const std::vector<std::string>& get_warnings() const { return _warnings; }
    const std::vector<runtime_function>& get_exceptions() const { return _exceptions; }
    const std::vector<bound_module>& get_bound_imports() const { return _bound_imports; }
    const std::vector<dynamic_relocation>& get_dynamic_relocations() const { return _dynamic_relocations; }

    // A name supplied to create_from_bytes is for display only.
    bool is_file_backed() const { return _file_backed; }

    DECLSPEC pString get_path() const {
		return std::make_shared<std::string>(_path);
	}

	/**
	 *	@brief	Get the sections of the PE.
	 *
	 *	@return	A shared object containing the section information.
	 */
	DECLSPEC shared_sections get_sections() const {
		return std::make_shared<std::vector<pSection> >(_sections);
	}


	/**
	 *	@brief	Returns the list of DLLs imported by the PE.
	 *
	 *	Implementation is located in imports.cpp.
	 */
	DECLSPEC const_shared_strings get_imported_dlls() const;

	/**
	 *	@brief	Returns the list of functions imported from a specified DLL.
	 *
	 *	@param	const std::string& dll The DLL from which we want the imported functions.
	 *
	 *	@return	A shared vector in which the imported function names will be stored. Functions
	 *			imported by ordinal will be returned as "#N",  N being the ordinal number.
	 *
	 *	Implementation is located in imports.cpp.
	 */
	DECLSPEC const_shared_strings get_imported_functions(const std::string& dll) const;

	/**
	 *	@brief	Returns the number of unique imported function names across all imported DLLs.
	 *
	 *	@return	The number of unique imported functions.
	 *
	 *	Implementation is located in imports.cpp.
	 */
	DECLSPEC size_t count_imported_functions() const;

	/**
	*	@brief	Finds imported DLLs whose names match a particular regular expression.
	*
	*	@param	const std::string& name_regexp The regular expression used to match DLL names.
	*	@param	std::vector<pimage_library_descriptor>& destination The vector into which the result should be stored.
	*	@param	bool case_sensitivity Whether the regular expression should be case sensitive (default is false).
	*
	*	@return	A shared vector of matching ImportedLibrary objects.
	*
	*	Implementation is located in imports.cpp.
	*/
	DECLSPEC shared_imports find_imported_dlls(const std::string& name_regexp, bool case_sensitivity = false) const;

	/**
	 *	@brief	Finds imported functions matching regular expressions.
	 *
	 *	@param	const std::string& function_name_regexp		The regular expression selecting function names.
	 *	@param	const std::optional<std::string>& dll_name_regexp
	 *														Optional regular expression selecting imported DLLs into which
	 *														the functions should be searched. std::nullopt means all DLLs.
	 *	@param	bool case_sensitivity						Whethter the regular expression should be case sensitive (default is false).
	 *
	 *	@return	A shared vector containing the matching function names.
	 *
	 *	Note that functions will only be returned if they match the WHOLE input sequence.
	 *	/!\ Warning: Functions imported by ordinal can NOT be found using this function!
	 *
	 *	Implementation is located in imports.cpp.
	 */
	DECLSPEC const_shared_strings find_imports(const std::string& function_name_regexp,
											   const std::optional<std::string>& dll_name_regexp = std::nullopt,
											   bool  case_sensitivity = false) const;

	const std::vector<section_layout>& get_section_layouts() const { return _layouts; }
	DECLSPEC std::optional<std::uint64_t> mapped_offset(std::uint64_t rva) const;
	DECLSPEC std::optional<std::uint64_t> mapped_rva(std::uint64_t offset) const;
	static std::uint32_t align_down(std::uint32_t value, std::uint32_t alignment) {
		return alignment ? value - value % alignment : value;
	}
	static std::uint32_t aligned_rva(std::uint32_t value, std::uint32_t section, std::uint32_t file) {
		return align_down(value, section < 4096 ? file : section);
	}

	// Translate an on-disk RVA. Zero indicates that no file offset is available.
	DECLSPEC unsigned int rva_to_offset(std::uint64_t rva) const;
	DECLSPEC unsigned int offset_to_rva(std::uint64_t offset) const;

	DECLSPEC pSection get_section_by_rva(std::uint64_t rva) const;
	DECLSPEC pSection get_section_by_offset(std::uint64_t offset) const;

	DECLSPEC shared_bytes get_data(std::uint64_t rva, size_t size) const;
	DECLSPEC shared_bytes get_bytes_at_offset(std::uint64_t offset, size_t size) const;

	DECLSPEC std::optional<dos_header> get_dos_header() const {
		return _h_dos;
	}

	DECLSPEC std::optional<pe_header> get_pe_header() const {
		return _h_pe;
	}

	DECLSPEC std::optional<image_optional_header> get_image_optional_header() const {
		return _ioh;
	}

	DECLSPEC std::shared_ptr<const image_resource_directory> get_resource_tree() const { return _resource_tree; }
	bool resources_partial() const { return _resources_partial; }
	DECLSPEC shared_bytes get_memory_mapped_image(std::uint32_t max_address = 0x10000000) const;
	const std::optional<image_export_directory>& get_export_directory() const { return _ied; }

	DECLSPEC shared_resources get_resources() const {
		return _initialized? std::make_shared<std::vector<pResource> >(_resource_table) : shared_resources();
	}

	// Interpret one RT_VERSION leaf independently of resource enumeration limits.
	DECLSPEC pversion_info parse_version_info(std::uint32_t file_offset, std::uint32_t size) const;

	DECLSPEC shared_exports get_exports() const {
		return _initialized? std::make_shared<std::vector<pexported_function> >(_exports) : shared_exports();
	}

	DECLSPEC shared_debug_info get_debug_info() const {
		return _initialized? std::make_shared<std::vector<pdebug_directory_entry> >(_debug_entries) :
			shared_debug_info();
	}

	// Explicit ranges use file offsets, just like parse_version_info.
	DECLSPEC std::vector<relocation_block> read_relocation_blocks(std::uint64_t offset,
		std::uint32_t size, unsigned width, bool& complete) const;
	DECLSPEC std::vector<std::uint32_t> read_relocation_entries(std::uint64_t offset,
		std::uint32_t size, unsigned width) const;

	DECLSPEC shared_relocations get_relocations() const {
		return _initialized ? std::make_shared<std::vector<pimage_base_relocation> >(_relocations) :
			shared_relocations();
	}

	DECLSPEC shared_tls get_tls() const {
		return (_initialized && _tls) ? std::make_shared<image_tls_directory>(*_tls) : shared_tls();
	}

	DECLSPEC shared_config get_config() const {
		return (_initialized && _config) ? std::make_shared<image_load_config_directory>(*_config) : shared_config();
	}

	const std::vector<delay_load_directory_table>& get_delay_load_tables() const { return _delay_tables; }
	DECLSPEC shared_dldt get_delay_load_table() const {
		return _delay_tables.empty() ? nullptr :
			std::make_shared<delay_load_directory_table>(_delay_tables.front());
	}

	DECLSPEC shared_certificates get_certificates() const {
		return _initialized ? std::make_shared<shared_certificates::element_type>(_certificates) :
			std::make_shared<shared_certificates::element_type>();
	}

	DECLSPEC shared_rich_header get_rich_header() const	{
		return (_initialized && _rich_header) ?
			std::make_shared<rich_header>(*_rich_header) : shared_rich_header();
	}

	DECLSPEC shared_imports get_imports() const	{
		return (_initialized) ? std::make_shared<std::vector<pImportedLibrary> >(_imports) : shared_imports();
	}

	enum PE_ARCHITECTURE { x86, x64, arm64 };

	/**
	 *	@brief	Returns the architecture of the executable.
	 *
	 *	@return	x86, x64 or arm64.
	 */
	DECLSPEC PE_ARCHITECTURE get_architecture() const;

	/**
	 *	@brief	Tells whether the PE could be parsed.
	 *
	 *	@return	True if the PE was parsed successfully (i.e. is valid), false otherwise.
	 */
	DECLSPEC bool is_valid()	const {
		return _initialized;
	}

	/**
	 *	@brief	Provides direct access to the file's bytes.
	 *
	 *	/!\ Warning: the whole file will be loaded in memory!
	 *
	 *	@param	std::uint64_t size If specified, only the [size] first bytes of the file
	 *			will be provided. By default, the whole file is read.
	 *
	 *	@return	A vector containing the bytes of the file.
	*/
	DECLSPEC shared_bytes get_raw_bytes(size_t size = INT_MAX) const;

    /**
	 *	@brief	Returns the bytes of the file located after the PE.
	 *
	 *  Some malware embed additional data at the end of the file, which can be accessed 
	 *  through this function.
	 *	/!\ Warning: the whole file will be loaded in memory!
	 *
	 *	@param	std::uint64_t size If specified, only the [size] first bytes of the file
	 *			will be provided. By default, the whole file is read.
	 *
	 *	@return	A vector containing the bytes of the overlay.
	*/
	DECLSPEC shared_bytes get_overlay_bytes(size_t size = INT_MAX) const;

	/**
	 *	@brief	The delete operator. "new" had to be re-implemented in order to make it private.
	 *
	 *	@param	void* p	The memory to free.
	 */
	DECLSPEC void operator delete(void* p);

private:
	PE(const std::string& display_path, pFile file_handle,
		const detail::PEParserWorkLimits& limits, detail::PEParserWorkStats* stats);
	static std::shared_ptr<PE> _create_from_bytes(
		const std::uint8_t* data, size_t size, const std::string& name_hint,
		const detail::PEParserWorkLimits& limits, detail::PEParserWorkStats* stats);
	void _initialize(const detail::PEParserWorkLimits& limits,
		detail::PEParserWorkStats* stats);
	bool _locked_read_at(std::uint64_t offset, void* dst, size_t size) const;
	shared_bytes _locked_read_vec(std::uint64_t offset, size_t size) const;
	/**
	 *	@brief	The new operator, re-implemented only so it could be made private.
	 *
	 *	Users can't be allowed to allocate objects on the heap themselves. If this happens across DLL
	 *	boundaries, the heap will get corrupted.
	 */
	void* operator new(size_t);
	void* operator new[](size_t);

	/**
	 * Reads the first bytes of the file to reconstruct the DOS header.
	 */
	bool _parse_dos_header();

	/**
	 * Reads the PE header of an executable.
	 * /!\ This relies on the information gathered in _parse_dos_header. Please do not call
	 *     this function first! Actually, please don't call it at all. Let the constructor
	 *     handle the parsing.
	 */
	bool _parse_pe_header();

	/**
	 * Reads the (optional) PE COFF symbols of an executable.
	 * /!\ This relies on the information gathered in _parse_pe_header.
	 */
	bool _parse_coff_symbols(detail::WorkBudget& symbol_budget,
		detail::WorkBudget& string_budget, detail::PEParserWorkStats* stats);

	/**
	 *	@brief	Parses the IMAGE_OPTIONAL_HEADER structure of a PE.
	 *	/!\ This relies on the information gathered in _parse_pe_header.
	 */
	bool _parse_image_optional_header();

	/**
	 *	@brief	Parses the IMAGE_SECTION_HEADERs of a PE.
	 *	/!\ This relies on the information gathered in _parse_pe_header.
	 */
	bool _parse_section_table();

	/**
	 *	@brief	Courtesy function used to parse all the PE directories (imports, exports, resources, ...).
	 *	/!\ This relies on the information gathered in _parse_image_optional_header.
	 */
	bool _parse_directories(detail::WorkBudget& rich_budget,
		detail::PEParserWorkStats* stats);

	/**
	 *	@brief	Parses a Hint/Name table.
	 *
	 *	Implemented in imports.cpp.
	 */
	bool _parse_hint_name_table(pimport_lookup_table import) const;

	/**
	 *	@brief	Parses an IMPORT_LOOKUP_TABLE.
	 *
	 *	Implemented in imports.cpp.
	 */
	bool _parse_import_lookup_table(unsigned int offset, pImportedLibrary library) const;

	/**
	 *	@brief	Parses the imports of a PE.
	 *
	 *	Included in the _parse_directories call.
	 *	/!\ This relies on the information gathered in _parse_image_optional_header.
	 *
	 *	Implemented in imports.cpp
	 */
	bool _parse_imports();

	/**
	 *	@brief	Parses the delayed imports of a PE.
	 *
	 *	Included in the _parse_directories call.
	 *	/!\ This relies on the information gathered in _parse_image_optional_header.
	 *
	 *	Implemented in imports.cpp
	 */
	bool _parse_delayed_imports();

	/**
	 *	@brief	Parses the exports of a PE.
	 *
	 *	Included in the _parse_directories call.
	 *	/!\ This relies on the information gathered in _parse_image_optional_header.
	 */
	bool _parse_exports();

	/**
	 *	@brief	Parses the resources of a PE.
	 *
	 *	Included in the _parse_directories call.
	 *	/!\ This relies on the information gathered in _parse_pe_header.
	 *
	 *	Implemented in resources.cpp
	 */
	bool _parse_resources();

	/**
	 *	@brief	Parses the relocation table of a PE.
	 *
	 *	Included in the _parse_directories call.
	 *	/!\ This relies on the information gathered in _parse_pe_header.
	 */
	bool _parse_relocations();

	/**
	 *	@brief	Parses the Thread Local Storage callback table of a PE.
	 *
	 *	Included in the _parse_directories call.
	 *	/!\ This relies on the information gathered in _parse_pe_header.
	 */
	bool _parse_tls();

	/**
	 *	@brief	Parses the Load Configuration of a PE.
	 *
	 *  Included in the _parse_directories call.
	 *	/!\ This relies on the information gathered in _parse_pe_header.
	 */
	bool _parse_config();

	/**
	 *	@brief	Parses the debug information of a PE.
	 *
	 *	Included in the _parse_directories call.
	 *	/!\ This relies on the information gathered in _parse_pe_header.
	 *
	 *	Implemented in resources.cpp
	 */
	bool _parse_debug();
    void _parse_extended_directories();

	/**
	 *	@brief	Parses the certificate information (Authenticode) of a PE.
	 *
	 *	Included in the _parse_directories call.
	 *	/!\ This relies on the information gathered in _parse_pe_header.
	 */
	bool _parse_certificates();

	/**
	 *	@brief	Parses the opaque RICH header.
	 *	
	 *	Included in the _parse_directories call.
	 *	/!\ This relies on the information gathered in _parse_pe_header.
	 */
	bool _parse_rich_header(detail::WorkBudget& budget,
		detail::PEParserWorkStats* stats);

#if defined(MANALYZE_PARSER_TESTING)
	friend struct detail::PEParserTestAccess;
#endif

	/**
	 *	@brief	Translates a Virtual Address (*not relative to the image base*) into an offset in the file.
	 *
	 *	@param	std::uint32_t rva The VA to translate
	 *
	 *	@return	The corresponding offset in the file, or 0 if the VA could not be translated.
	 */
	unsigned int _va_to_offset(std::uint64_t va) const;

	// One contiguous file-backed range. Zero-filled image tails have no bytes.
	struct file_span {
		std::uint64_t offset = 0, size = 0;
	};
	file_span _file_span(std::uint64_t rva) const;

	/**
	 *	@brief	Moves the file cursor to the target directory.
	 *
	 *	@param	int directory	The directory to reach, i.e. IMAGE_DIRECTORY_ENTRY_EXPORT.
	 *	@param	std::uint64_t minimum_size	The fixed root size required at the directory RVA.
	 *	@param	const char* structure_name	The root structure name used in error messages.
	 *
	 *	@return	Whether the directory was successfully reached.
	 */
	bool _reach_directory(int directory,
		std::uint64_t minimum_size = 0,
		const char* structure_name = nullptr);

	/**
	 *	@brief	Reads an image_resource_directory at the current position in a file.
	 *
	 *	@param	image_resource_directory& dir The structure to fill.
	 *	@param	size_t& remaining_entries The remaining resource-tree entry budget.
	 *	@param	std::uint64_t relative_offset The offset at which to jump before reading the directory.
	 *			The offset is relative to the beginning of the resource "section" (NOT a RVA).
	 *
	 *	Implementation is located in resources.cpp
	 *
	 *	@return	The result of reading the directory.
	 */
	enum class resource_directory_result
	{
		success,
		read_error,
		limit_exceeded,
	};

	resource_directory_result _read_image_resource_directory(image_resource_directory& dir,
												  size_t& remaining_entries, size_t& name_bytes,
												  std::uint64_t relative_offset = 0);

	std::string							_path;
	std::string							_resource_path;
    bool								_initialized;
    bool _file_backed = false;
	std::uint64_t						_file_size;
	std::shared_ptr<std::vector<std::uint8_t> > _backing_store;
	pFile								_file_handle;
	std::shared_ptr<std::mutex>		_io_mutex;

	/*
	    -----------------------------------
	    Fields related to the PE structure.
	    -----------------------------------
	    Those fields that are extremely close to the PE format and offer little abstraction.
	*/
	std::optional<dos_header>						_h_dos;
	std::optional<pe_header>						_h_pe;
	std::optional<image_optional_header>			_ioh;
	std::vector<pcoff_symbol>						_coff_symbols;		// This debug information is parsed (crudely) but
	std::vector<pString>							_coff_string_table;	// not displayed, because that's IDA's job.
	std::vector<section_layout> _layouts;
	std::vector<pSection>							_sections;
	std::vector<pImportedLibrary>					_imports;
	std::optional<image_export_directory>			_ied;
	std::vector<pexported_function>					_exports;
	std::vector<pResource>							_resource_table;
	std::vector<pdebug_directory_entry>				_debug_entries;
	std::vector<pimage_base_relocation>				_relocations;		// Not displayed either, because of how big it is.
	std::optional<image_tls_directory>			_tls;
	std::optional<image_load_config_directory>	_config;
	std::vector<delay_load_directory_table> _delay_tables;
	pimage_resource_directory _resource_tree;
	bool _resources_partial = false;
	std::vector<pwin_certificate>					_certificates;
	std::optional<rich_header>                   _rich_header;
    std::array<directory_info, 16> _directory_info{};
    std::vector<parse_diagnostic> _diagnostics;
    std::optional<unsigned> _active_directory;
    const char* _diagnostic_code = "headers";
    void _directory_issue(const char* reason,
        std::optional<std::uint64_t> rva = {}, std::optional<std::uint64_t> offset = {},
        bool limit = false);
    void _record_diagnostic(bool error, const std::string& message);
    std::vector<std::string> _warnings;
    std::vector<runtime_function> _exceptions;
    std::vector<bound_module> _bound_imports;
    std::vector<dynamic_relocation> _dynamic_relocations;
};


} /* !namespace sg */
