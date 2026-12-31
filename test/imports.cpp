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

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <sstream>

#include "fixtures.h"
#include "import_tls_fixtures.h"
#include "manacommons/color.h"
#include "manape/pe.h"
#include "import_hash.h"

std::vector<std::uint8_t> make_delay_import_pe(std::uint32_t attributes,
	bool add_second_descriptor);
std::vector<std::uint8_t> make_delay_import_standard_exhaustion_pe();

namespace {

class ErrorCapture
{
public:
	ErrorCapture()
		: previous_level(utils::get_log_level()),
		  previous_buffer(std::cerr.rdbuf(captured.rdbuf()))
	{ utils::set_log_level(utils::LogLevel::ERROR); }

	~ErrorCapture()
	{
		std::cerr.rdbuf(previous_buffer);
		utils::set_log_level(previous_level);
	}

	std::string str() const { return captured.str(); }

private:
	utils::LogLevel previous_level;
	std::ostringstream captured;
	std::streambuf* previous_buffer;
};

std::vector<std::uint8_t> make_standard_import_failure_with_valid_delay(
	bool malformed_name)
{
	auto bytes = read_binary_file("testfiles/manatest3.exe");
	constexpr std::size_t first_descriptor = 0x26e8;
	write_u32(bytes, first_descriptor + (malformed_name ? 12 : 0),
		0xfffffff0);
	return bytes;
}

std::vector<std::uint8_t> make_import_exhaustion_pe()
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	constexpr std::size_t optional_header = 0x108;
	constexpr std::size_t section_table = 0x1e8;
	constexpr std::size_t new_section = section_table + 6 * 40;
	constexpr std::size_t original_descriptor = 0x1c6c;
	constexpr std::uint32_t raw_offset = 0x4000;
	constexpr std::uint32_t section_rva = 0x8000;
	constexpr std::uint32_t descriptor_count = 65537;
	constexpr std::uint32_t descriptor_bytes = descriptor_count * 20;
	constexpr std::uint32_t raw_size =
		(descriptor_bytes + 0x1ff) & ~std::uint32_t{0x1ff};
	constexpr std::uint32_t image_size =
		(section_rva + descriptor_bytes + 0xfff) & ~std::uint32_t{0xfff};
	constexpr std::size_t import_directory = optional_header + 96 +
		IMAGE_DIRECTORY_ENTRY_IMPORT * 8;

	std::vector<std::uint8_t> descriptor(
		bytes.begin() + original_descriptor,
		bytes.begin() + original_descriptor + 20);
	write_u32(descriptor, 12, 0xfffffff0);
	bytes.resize(raw_offset + raw_size, 0);
	write_u16(bytes, 0xf6, 7);
	write_u32(bytes, optional_header + 56, image_size);
	std::fill_n(bytes.begin() + new_section, 40, 0);
	const char name[] = ".imps";
	std::copy(name, name + sizeof(name) - 1, bytes.begin() + new_section);
	write_u32(bytes, new_section + 8, descriptor_bytes);
	write_u32(bytes, new_section + 12, section_rva);
	write_u32(bytes, new_section + 16, raw_size);
	write_u32(bytes, new_section + 20, raw_offset);
	write_u32(bytes, new_section + 36, 0x40000040);
	for (std::uint32_t i = 0; i < descriptor_count; ++i) {
		std::copy(descriptor.begin(), descriptor.end(),
			bytes.begin() + raw_offset + static_cast<std::size_t>(i) * 20);
	}
	write_u32(bytes, import_directory, section_rva);
	write_u32(bytes, import_directory + 4, descriptor_bytes);
	return bytes;
}

std::vector<std::uint8_t> make_import_name_boundary_pe(bool terminate)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	constexpr std::size_t first_descriptor = 0x1c6c;
	constexpr std::size_t name_offset = 0x255d;
	constexpr std::uint32_t name_rva = 0x3f5d;
	write_u32(bytes, first_descriptor + 12, name_rva);
	const std::string name = terminate ? "EDGE" : "EDGEX";
	std::copy(name.begin(), name.end(), bytes.begin() + name_offset);
	if (terminate) bytes[name_offset + name.size()] = 0;
	bytes[0x2562] = 0;
	return bytes;
}

std::vector<std::uint8_t> make_repeated_import_objects_pe()
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	constexpr std::size_t optional_header = 0x108;
	constexpr std::size_t import_directory = optional_header + 96 +
		IMAGE_DIRECTORY_ENTRY_IMPORT * 8;
	constexpr std::size_t first_descriptor = 0x1c6c;
	std::copy_n(bytes.begin() + first_descriptor, 20,
		bytes.begin() + first_descriptor + 20);
	std::fill_n(bytes.begin() + first_descriptor + 40, 20, 0);
	write_u32(bytes, import_directory + 4, 60);
	return bytes;
}

void check_valid_delay_import(const mana::PE& pe)
{
	const auto delay = pe.get_delay_load_table();
	BOOST_REQUIRE(delay);
	BOOST_CHECK_EQUAL(delay->NameStr, "ADVAPI32.dll");
	const auto functions = pe.find_imports("CryptAcquireContextW");
	BOOST_REQUIRE(functions);
	BOOST_CHECK_EQUAL(functions->size(), 1);
}

} // namespace

// ----------------------------------------------------------------------------
BOOST_FIXTURE_TEST_SUITE(resources, SetWorkingDirectory)
// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(parse_imports)
{
	mana::PE pe("testfiles/manatest.exe");
	BOOST_ASSERT(pe.get_imported_dlls());
	auto dlls = *pe.get_imported_dlls();
	BOOST_ASSERT(dlls.size() == 8);
	std::vector<std::string> expected_dlls;
	expected_dlls.push_back("KERNEL32.dll");
	expected_dlls.push_back("MSVCP140.dll");
	expected_dlls.push_back("VCRUNTIME140.dll");
	expected_dlls.push_back("api-ms-win-crt-runtime-l1-1-0.dll");
	expected_dlls.push_back("api-ms-win-crt-math-l1-1-0.dll");
	expected_dlls.push_back("api-ms-win-crt-stdio-l1-1-0.dll");
	expected_dlls.push_back("api-ms-win-crt-locale-l1-1-0.dll");
	expected_dlls.push_back("api-ms-win-crt-heap-l1-1-0.dll");
	BOOST_ASSERT(dlls == expected_dlls);

	BOOST_ASSERT(pe.get_imported_functions("KERNEL32.dll"));
	auto functions = *pe.get_imported_functions("KERNEL32.dll");
	BOOST_ASSERT(functions.size() == 15);
	std::vector<std::string> expected_functions;
	expected_functions.push_back("WriteProcessMemory");
	expected_functions.push_back("OpenProcess");
	expected_functions.push_back("CreateRemoteThread");
	expected_functions.push_back("SetUnhandledExceptionFilter");
	expected_functions.push_back("GetCurrentProcess");
	expected_functions.push_back("TerminateProcess");
	expected_functions.push_back("IsProcessorFeaturePresent");
	expected_functions.push_back("QueryPerformanceCounter");
	expected_functions.push_back("GetCurrentProcessId");
	expected_functions.push_back("GetCurrentThreadId");
	expected_functions.push_back("GetSystemTimeAsFileTime");
	expected_functions.push_back("InitializeSListHead");
	expected_functions.push_back("IsDebuggerPresent");
	expected_functions.push_back("GetModuleHandleW");
	expected_functions.push_back("UnhandledExceptionFilter");
	BOOST_CHECK(functions == expected_functions);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(find_imports)
{
	// Find functions by regular expression
	mana::PE pe("testfiles/manatest.exe");
	auto pfunctions = pe.find_imports(".*basic_ostream.*", "MSVCP\\d{3}.dll|KERNEL32.dll");
	BOOST_ASSERT(pfunctions);
	BOOST_ASSERT(pfunctions->size() == 6);
	std::vector<std::string> expected_functions;
	expected_functions.push_back("??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QAEAAV01@P6AAAVios_base@1@AAV21@@Z@Z");
	expected_functions.push_back("??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QAEAAV01@P6AAAV01@AAV01@@Z@Z");
	expected_functions.push_back("?cout@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A");
	expected_functions.push_back("?_Osfx@?$basic_ostream@DU?$char_traits@D@std@@@std@@QAEXXZ");
	expected_functions.push_back("?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QAEAAV12@XZ");
	expected_functions.push_back("?put@?$basic_ostream@DU?$char_traits@D@std@@@std@@QAEAAV12@D@Z");
	BOOST_CHECK(*pfunctions == expected_functions);

	// Verify that the same search on all DLLs returns the same results
	pfunctions = pe.find_imports(".*basic_ostream.*");
	BOOST_ASSERT(pfunctions);
	BOOST_CHECK(*pfunctions == expected_functions);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(find_dlls)
{
	mana::PE pe("testfiles/manatest.exe");
	auto dll = pe.find_imported_dlls("Kernel32.dll");
	BOOST_ASSERT(dll);
	BOOST_CHECK_EQUAL(dll->size(), 1);

	dll = pe.find_imported_dlls("I DON'T EXIST");
	BOOST_ASSERT(dll);
	BOOST_CHECK_EQUAL(dll->size(), 0);

	dll = pe.find_imported_dlls(".*");
	BOOST_ASSERT(dll);
	BOOST_CHECK_EQUAL(dll->size(), 8);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(find_imports_no_match)
{
	mana::PE pe("testfiles/manatest.exe");
	auto pfunctions = pe.find_imports("I DON'T EXIST");
	BOOST_ASSERT(pfunctions);
	BOOST_CHECK(pfunctions->size() == 0);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(find_imports_case_insensitivity)
{
	mana::PE pe("testfiles/manatest.exe");
	auto pfunctions = pe.find_imports("WRITEPROCESSMEMORY");
	BOOST_ASSERT(pfunctions);
	BOOST_ASSERT(pfunctions->size() == 1);
	BOOST_CHECK_EQUAL(pfunctions->at(0), "WriteProcessMemory");

	// Try again with case sensitivity on.
	pfunctions = pe.find_imports("WRITEPROCESSMEMORY", std::nullopt, true);
	BOOST_ASSERT(pfunctions);
	BOOST_ASSERT(pfunctions->size() == 0);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(count_imported_functions)
{
	mana::PE pe("testfiles/manatest.exe");
	BOOST_CHECK_EQUAL(pe.count_imported_functions(), 56);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(hash_imports)
{
	mana::PE pe("testfiles/manatest.exe");
	std::string h = hash::hash_imports(pe);
	BOOST_CHECK(h == "924ac5aa343a9f838d5c16a5d77de2ec");
}

BOOST_AUTO_TEST_CASE(import_descriptor_exact_boundary)
{
	const auto bytes = make_import_extent_pe(0x366c, 40, false);
	ErrorCapture logs;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(),
		"import-exact-boundary.exe");

	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_REQUIRE(pe->get_imported_dlls());
	BOOST_CHECK_EQUAL(pe->get_imported_dlls()->size(), 1);
	BOOST_CHECK_EQUAL(logs.str().find("IMAGE_IMPORT_DESCRIPTOR"),
		std::string::npos);
}

BOOST_AUTO_TEST_CASE(import_descriptor_beyond_declared_extent)
{
	const auto bytes = make_import_extent_pe(0x366c, 20, false);
	ErrorCapture logs;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(),
		"import-beyond-extent.exe");

	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_REQUIRE(pe->get_imported_dlls());
	BOOST_CHECK_EQUAL(pe->get_imported_dlls()->size(), 1);
	BOOST_CHECK_NE(logs.str().find(
		"Import descriptor table is not null-terminated within its mapped extent."),
		std::string::npos);
}

BOOST_AUTO_TEST_CASE(import_zero_size_header_extent)
{
	const auto bytes = make_import_extent_pe(0x3ec, 0, true);
	ErrorCapture logs;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(),
		"import-zero-header.exe");

	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_REQUIRE(pe->get_imported_dlls());
	BOOST_CHECK_EQUAL(pe->get_imported_dlls()->size(), 1);
	BOOST_CHECK_NE(logs.str().find(
		"Import descriptor table is not null-terminated within its mapped extent."),
		std::string::npos);
}

BOOST_AUTO_TEST_CASE(import_zero_size_section_extent)
{
	const auto bytes = make_import_extent_pe(0x3fec, 0, false);
	ErrorCapture logs;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(),
		"import-zero-section.exe");

	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_REQUIRE(pe->get_imported_dlls());
	BOOST_CHECK_EQUAL(pe->get_imported_dlls()->size(), 1);
	BOOST_CHECK_NE(logs.str().find(
		"Import descriptor table is not null-terminated within its mapped extent."),
		std::string::npos);
}

BOOST_AUTO_TEST_CASE(import_standard_malformed_name_preserves_delay)
{
	const auto bytes = make_standard_import_failure_with_valid_delay(true);
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(),
		"malformed-standard-name.exe");

	BOOST_REQUIRE(pe && pe->is_valid());
	check_valid_delay_import(*pe);
}

BOOST_AUTO_TEST_CASE(import_standard_malformed_thunk_preserves_delay)
{
	const auto bytes = make_standard_import_failure_with_valid_delay(false);
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(),
		"malformed-standard-thunk.exe");

	BOOST_REQUIRE(pe && pe->is_valid());
	check_valid_delay_import(*pe);
}

BOOST_AUTO_TEST_CASE(import_malformed_recovers_later_directories)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	constexpr std::size_t import_directory_size =
		0x108 + 96 + IMAGE_DIRECTORY_ENTRY_IMPORT * 8 + 4;
	write_u32(bytes, import_directory_size, 1);
	ErrorCapture logs;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(),
		"malformed-import.exe");

	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_REQUIRE(pe->get_debug_info());
	BOOST_CHECK_EQUAL(pe->get_debug_info()->size(), 4);
	BOOST_REQUIRE(pe->get_config());
	BOOST_CHECK_EQUAL(pe->get_config()->Size, 0x5c);
	BOOST_CHECK_NE(logs.str().find(
		"Import directory extent contains no complete IMAGE_IMPORT_DESCRIPTOR."),
		std::string::npos);
}

BOOST_AUTO_TEST_CASE(import_exhaustion_recovers_later_directories)
{
	const auto bytes = make_import_exhaustion_pe();
	ErrorCapture logs;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(),
		"import-exhaustion.exe");

	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_REQUIRE(pe->get_imported_dlls());
	BOOST_CHECK(pe->get_imported_dlls()->empty());
	BOOST_REQUIRE(pe->get_debug_info());
	BOOST_CHECK_EQUAL(pe->get_debug_info()->size(), 4);
	BOOST_REQUIRE(pe->get_config());
	BOOST_CHECK_EQUAL(pe->get_config()->Size, 0x5c);
	const auto output = logs.str();
	BOOST_CHECK_NE(output.find("Import parsing work budget exhausted."),
		std::string::npos);
}

BOOST_AUTO_TEST_CASE(import_name_accepts_nul_at_mapped_boundary)
{
	const auto bytes = make_import_name_boundary_pe(true);
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(),
		"import-name-boundary.exe");

	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_REQUIRE(pe->get_imported_dlls());
	BOOST_REQUIRE_EQUAL(pe->get_imported_dlls()->size(), 8);
	BOOST_CHECK_EQUAL(pe->get_imported_dlls()->front(), "EDGE");
}

BOOST_AUTO_TEST_CASE(import_name_does_not_cross_mapped_boundary)
{
	const auto bytes = make_import_name_boundary_pe(false);
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(),
		"import-name-unterminated.exe");

	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_REQUIRE(pe->get_imported_dlls());
	BOOST_CHECK(pe->get_imported_dlls()->empty());
}

BOOST_AUTO_TEST_CASE(import_name_objects_do_not_share_mutable_state)
{
	const auto bytes = make_repeated_import_objects_pe();
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(),
		"repeated-import-objects.exe");

	BOOST_REQUIRE(pe && pe->is_valid());
	const auto imports = pe->get_imports();
	BOOST_REQUIRE(imports);
	BOOST_REQUIRE_EQUAL(imports->size(), 2);
	const auto first_descriptor = imports->at(0)->get_image_import_descriptor();
	const auto second_descriptor = imports->at(1)->get_image_import_descriptor();
	BOOST_REQUIRE(first_descriptor && second_descriptor);
	BOOST_CHECK(first_descriptor != second_descriptor);
	first_descriptor->Name = 0;
	BOOST_CHECK_NE(first_descriptor->Name, second_descriptor->Name);

	const auto first_functions = imports->at(0)->get_imports();
	const auto second_functions = imports->at(1)->get_imports();
	BOOST_REQUIRE(first_functions && second_functions);
	BOOST_REQUIRE(!first_functions->empty() && !second_functions->empty());
	BOOST_CHECK(first_functions->front() != second_functions->front());
	first_functions->front()->Name = "mutated";
	BOOST_CHECK_NE(first_functions->front()->Name,
		second_functions->front()->Name);
}

BOOST_AUTO_TEST_CASE(delay_import_enumerates_both_descriptors)
{
	for (const std::uint32_t attributes : {0U, 1U}) {
		const auto bytes = make_delay_import_pe(attributes, true);
		auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(),
			"delay-rva-compatibility.exe");

		BOOST_REQUIRE(pe && pe->is_valid());
		const auto delay = pe->get_delay_load_table();
		BOOST_REQUIRE(delay);
		BOOST_CHECK_EQUAL(delay->Attributes, attributes);
		BOOST_CHECK_EQUAL(delay->NameStr, "ADVAPI32.dll");
		const auto imports = pe->get_imports();
		BOOST_REQUIRE(imports);
		BOOST_CHECK_EQUAL(std::count_if(imports->begin(), imports->end(),
			[](const mana::pImportedLibrary& library) {
				return library->get_type() ==
					mana::ImportedLibrary::DELAY_LOADED;
			}), 2);
		BOOST_CHECK_EQUAL(pe->get_delay_load_tables().size(), 2);
	}
}

BOOST_AUTO_TEST_CASE(delay_import_suppressed_after_standard_exhaustion)
{
	const auto bytes = make_delay_import_standard_exhaustion_pe();
	ErrorCapture logs;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(),
		"standard-exhaustion-with-delay.exe");

	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(!pe->get_delay_load_table());
	BOOST_REQUIRE(pe->find_imported_dlls("ADVAPI32\\.dll"));
	BOOST_CHECK(pe->find_imported_dlls("ADVAPI32\\.dll")->empty());
	BOOST_REQUIRE(pe->get_debug_info());
	BOOST_CHECK_EQUAL(pe->get_debug_info()->size(), 4);
	BOOST_REQUIRE(pe->get_config());
	BOOST_CHECK_EQUAL(pe->get_config()->Size, 0x94);
	BOOST_CHECK_NE(logs.str().find("Import parsing work budget exhausted."),
		std::string::npos);
}

// ----------------------------------------------------------------------------
BOOST_AUTO_TEST_SUITE_END()
// ----------------------------------------------------------------------------
