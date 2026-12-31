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

#include <boost/system/api_config.hpp>

#define BOOST_TEST_MODULE ManalyzeTests
#if !defined BOOST_WINDOWS_API
#	define BOOST_TEST_DYN_LINK
#endif

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <thread>

#if defined(_WIN32)
#	include <windows.h>
#elif defined(__APPLE__)
#	include <mach-o/dyld.h>
#	include <sys/wait.h>
#	include <unistd.h>
#elif defined(__FreeBSD__)
#	include <sys/types.h>
#	include <sys/sysctl.h>
#	include <sys/wait.h>
#	include <unistd.h>
#else
#	include <sys/wait.h>
#	include <unistd.h>
#endif

#include "fixtures.h"
#include "import_tls_fixtures.h"
#include "manacommons/color.h"
#include "manape/pe.h"

std::vector<std::uint8_t> make_tls_budget_exhaustion_pe();

namespace {

struct SilenceLogsFixture
{
	SilenceLogsFixture() {
		utils::set_log_level(utils::LogLevel::OFF);
	}
};

class ErrorCapture
{
public:
	explicit ErrorCapture(utils::LogLevel level = utils::LogLevel::ERROR)
		: previous_level(utils::get_log_level()),
		  previous_buffer(std::cerr.rdbuf(captured.rdbuf()))
	{
		utils::set_log_level(level);
	}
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

const char* const CAP_TEST_CHILD = "MANALYZE_CAP_TEST_CHILD";
const char* const CAP_TEST_NAME =
	"resources/cap_malformed_debug_diagnostics_without_stopping_scan";

std::string current_test_executable()
{
#if defined(_WIN32)
	std::vector<char> path(MAX_PATH);
	for (;;) {
		const DWORD length = ::GetModuleFileNameA(nullptr, path.data(),
			static_cast<DWORD>(path.size()));
		if (length == 0) {
			return {};
		}
		if (length < path.size()) {
			return std::string(path.data(), length);
		}
		path.resize(path.size() * 2);
	}
#elif defined(__APPLE__)
	std::uint32_t size = 0;
	_NSGetExecutablePath(nullptr, &size);
	std::vector<char> path(size);
	if (_NSGetExecutablePath(path.data(), &size) == 0) {
		return path.data();
	}
	return {};
#elif defined(__FreeBSD__)
	const int mib[] = { CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, -1 };
	size_t size = 0;
	if (::sysctl(mib, 4, nullptr, &size, nullptr, 0) != 0 || size == 0) {
		return {};
	}
	std::vector<char> path(size);
	if (::sysctl(mib, 4, path.data(), &size, nullptr, 0) == 0 && size != 0) {
		return path.data();
	}
	return {};
#elif defined(__linux__)
	std::vector<char> path(1024);
	for (;;) {
		const ssize_t length = ::readlink("/proc/self/exe", path.data(), path.size());
		if (length < 0) {
			return {};
		}
		if (static_cast<size_t>(length) < path.size()) {
			return std::string(path.data(), static_cast<size_t>(length));
		}
		path.resize(path.size() * 2);
	}
#else
	return {};
#endif
}

std::string fixture_compatible_argv0()
{
	const fs::path original(unit::master_test_suite().argv[0]);
	if (original.is_absolute()) {
		return original.string();
	}
	return (fs::current_path().parent_path() / "bin" / original.filename()).string();
}

int run_cap_test_child_impl(const char* test_name)
{
	const std::string executable = current_test_executable();
	if (executable.empty()) {
		return EXIT_FAILURE;
	}
	const std::string argv0 = fixture_compatible_argv0();
	const std::string run_test = std::string("--run_test=") + test_name;

#if defined(_WIN32)
	std::string command_line = "\"" + argv0 + "\" " + run_test + " --log_level=error";
	STARTUPINFOA startup_info = {};
	startup_info.cb = sizeof(startup_info);
	PROCESS_INFORMATION process_info = {};
	if (!::SetEnvironmentVariableA(CAP_TEST_CHILD, test_name)) {
		return EXIT_FAILURE;
	}
	const BOOL created = ::CreateProcessA(executable.c_str(), command_line.data(), nullptr,
		nullptr, FALSE, 0, nullptr, nullptr, &startup_info, &process_info);
	::SetEnvironmentVariableA(CAP_TEST_CHILD, nullptr);
	if (!created) {
		return EXIT_FAILURE;
	}
	bool succeeded = false;
	const DWORD wait_result = ::WaitForSingleObject(process_info.hProcess, INFINITE);
	if (wait_result == WAIT_OBJECT_0) {
		DWORD exit_code = EXIT_FAILURE;
		succeeded = ::GetExitCodeProcess(process_info.hProcess, &exit_code) && exit_code == 0;
	} else {
		constexpr DWORD reap_timeout_ms = 5000;
		const BOOL terminated = ::TerminateProcess(process_info.hProcess, EXIT_FAILURE);
		const DWORD reap_result = ::WaitForSingleObject(process_info.hProcess, reap_timeout_ms);
		if (!terminated || reap_result != WAIT_OBJECT_0) {
			succeeded = false;
		}
	}
	::CloseHandle(process_info.hThread);
	::CloseHandle(process_info.hProcess);
	return succeeded ? EXIT_SUCCESS : EXIT_FAILURE;
#else
	const pid_t pid = ::fork();
	if (pid == 0) {
		if (::setenv(CAP_TEST_CHILD, test_name, 1) != 0) {
			::_exit(EXIT_FAILURE);
		}
		char* const child_argv[] = {
			const_cast<char*>(argv0.c_str()),
			const_cast<char*>(run_test.c_str()),
			const_cast<char*>("--log_level=error"),
			nullptr
		};
		::execv(executable.c_str(), child_argv);
		::_exit(EXIT_FAILURE);
	}
	if (pid < 0) {
		return EXIT_FAILURE;
	}

	int status = 0;
	while (::waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR) {
			return EXIT_FAILURE;
		}
	}
	return WIFEXITED(status) ? WEXITSTATUS(status) : EXIT_FAILURE;
#endif
}

std::vector<std::uint8_t> make_certificate_pe(std::uint32_t directory_size,
	std::uint32_t certificate_length, const std::vector<std::uint8_t>& payload,
	const std::vector<std::uint8_t>& padding = {})
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	constexpr size_t optional_header = 0x108;
	constexpr size_t security_directory = optional_header + 96 + IMAGE_DIRECTORY_ENTRY_SECURITY * 8;
	constexpr std::uint32_t certificate_offset = 0x2e00;
	write_u32(bytes, security_directory, certificate_offset);
	write_u32(bytes, security_directory + 4, directory_size);
	write_u32(bytes, certificate_offset, certificate_length);
	write_u16(bytes, certificate_offset + 4, 0x0200);
	write_u16(bytes, certificate_offset + 6, WIN_CERT_TYPE_PKCS_SIGNED_DATA);
	if (certificate_offset + 8 + payload.size() + padding.size() > bytes.size()) {
		throw std::out_of_range("generated certificate exceeds fixture");
	}
	std::copy(payload.begin(), payload.end(), bytes.begin() + certificate_offset + 8);
	std::copy(padding.begin(), padding.end(), bytes.begin() + certificate_offset + 8 + payload.size());
	return bytes;
}

std::vector<std::uint8_t> make_debug_misc_pe(std::uint32_t length, std::uint8_t unicode,
	std::uint32_t data_size = 16, size_t misc_offset = 0x1880)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	constexpr size_t optional_header = 0x108;
	constexpr size_t debug_directory = optional_header + 96 + IMAGE_DIRECTORY_ENTRY_DEBUG * 8;
	constexpr size_t debug_entry = 0x17a0;
	write_u32(bytes, debug_directory + 4, 28);
	write_u32(bytes, debug_entry + 12, nt::DEBUG_TYPES.at("IMAGE_DEBUG_TYPE_MISC"));
	write_u32(bytes, debug_entry + 16, data_size);
	write_u32(bytes, debug_entry + 20, 0x3280);
	write_u32(bytes, debug_entry + 24, static_cast<std::uint32_t>(misc_offset));
	write_u32(bytes, misc_offset, 1);
	write_u32(bytes, misc_offset + 4, length);
	bytes[misc_offset + 8] = unicode;
	bytes[misc_offset + 9] = 0;
	bytes[misc_offset + 10] = 0;
	bytes[misc_offset + 11] = 0;
	if (bytes.size() - misc_offset >= 16) {
		bytes[misc_offset + 12] = 'L';
		bytes[misc_offset + 13] = unicode ? 0 : 'E';
		bytes[misc_offset + 14] = 0;
		bytes[misc_offset + 15] = 0;
	}
	return bytes;
}

void write_codeview_entry(std::vector<std::uint8_t>& bytes, size_t entry,
	size_t payload, std::uint32_t signature, const std::string& filename)
{
	write_u32(bytes, entry + 12, nt::DEBUG_TYPES.at("IMAGE_DEBUG_TYPE_CODEVIEW"));
	const std::uint32_t fixed_size = signature == 0x3031424e ? 16 : 24;
	write_u32(bytes, entry + 16, fixed_size + filename.size() + 1);
	write_u32(bytes, entry + 20, 0);
	write_u32(bytes, entry + 24, static_cast<std::uint32_t>(payload));
	write_u32(bytes, payload, signature);
	std::fill(bytes.begin() + payload + 4, bytes.begin() + payload + fixed_size, 0);
	std::copy(filename.begin(), filename.end(), bytes.begin() + payload + fixed_size);
	bytes[payload + fixed_size + filename.size()] = 0;
}

std::vector<std::uint8_t> make_relocation_pe(std::uint32_t directory_size, std::uint32_t block_size)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	constexpr size_t optional_header = 0x108;
	constexpr size_t relocation_directory = optional_header + 96 + IMAGE_DIRECTORY_ENTRY_BASERELOC * 8;
	constexpr size_t relocation_block = 0x2c00;
	write_u32(bytes, relocation_directory + 4, directory_size);
	write_u32(bytes, relocation_block + 4, block_size);
	return bytes;
}

std::vector<std::uint8_t> make_optional_extent_pe(std::uint16_t declared_size)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	constexpr size_t optional_header = 0x108;
	constexpr size_t old_section_table = 0x1e8;
	constexpr size_t section_bytes = 6 * 40;
	std::vector<std::uint8_t> sections(
		bytes.begin() + old_section_table,
		bytes.begin() + old_section_table + section_bytes);
	std::copy(sections.begin(), sections.end(), bytes.begin() + optional_header + declared_size);
	write_u16(bytes, 0x104, declared_size);
	return bytes;
}

std::vector<std::uint8_t> make_coff_string_pe(std::uint32_t table_size)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	write_u32(bytes, 0x00fc, 0x3f00);
	write_u32(bytes, 0x0100, 1);
	std::fill(bytes.begin() + 0x3f00, bytes.begin() + 0x3f12, 0);
	write_u32(bytes, 0x3f12, table_size);
	return bytes;
}

} // namespace

int run_cap_test_child(const char* test_name)
{
	return run_cap_test_child_impl(test_name);
}

bool is_cap_test_child(const char* test_name)
{
	const char* const marker = std::getenv(CAP_TEST_CHILD);
	return marker != nullptr && marker == std::string(test_name);
}

BOOST_GLOBAL_FIXTURE(SilenceLogsFixture);

// ----------------------------------------------------------------------------

/**
 * Helper function which compares all the fields of an image_section_header with the given values.
 */
void check_section(mana::pSection section,
				   const std::string&  name, 
				   std::uint32_t virtual_size,
				   std::uint32_t virtual_address,
   				   std::uint32_t size_raw_data,
	   			   std::uint32_t pointer_raw_data,
				   std::uint32_t pointer_reloc,
				   std::uint32_t pointer_line,
				   std::uint16_t number_reloc,
				   std::uint16_t number_line,
				   std::uint32_t characteristics)
{
	BOOST_CHECK(*section->get_name() == name);
	BOOST_CHECK(section->get_virtual_size() == virtual_size);
	BOOST_CHECK(section->get_virtual_address() == virtual_address);
	BOOST_CHECK(section->get_size_of_raw_data() == size_raw_data);
	BOOST_CHECK(section->get_pointer_to_raw_data() == pointer_raw_data);
	BOOST_CHECK(section->get_pointer_to_relocations() == pointer_reloc);
	BOOST_CHECK(section->get_pointer_to_line_numbers() == pointer_line);
	BOOST_CHECK(section->get_number_of_relocations() == number_reloc);
	BOOST_CHECK(section->get_number_of_line_numbers() == number_line);
	BOOST_CHECK(section->get_characteristics() == characteristics);
}

// ----------------------------------------------------------------------------
BOOST_FIXTURE_TEST_SUITE(resources, SetWorkingDirectory)
// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(parse_testfile)
{
    mana::PE pe("testfiles/manatest.exe");
	BOOST_CHECK_EQUAL(pe.get_filesize(), 16360);
	BOOST_ASSERT(pe.is_valid());
	BOOST_ASSERT(pe.get_path());
	BOOST_CHECK_EQUAL(*pe.get_path(), "testfiles/manatest.exe");
	mana::PE pe2("testfiles/manatest2.exe");
	BOOST_CHECK_EQUAL(pe2.get_filesize(), 72704);
	BOOST_ASSERT(pe2.is_valid());
	BOOST_ASSERT(pe2.get_path());
	BOOST_CHECK_EQUAL(*pe2.get_path(), "testfiles/manatest2.exe");
}

BOOST_AUTO_TEST_CASE(reject_coff_string_table_size_below_header)
{
	auto bytes = make_coff_string_pe(3);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "short-coff-table.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK_NE(errors.str().find("COFF String Table"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_unterminated_final_coff_string)
{
	auto bytes = make_coff_string_pe(6);
	bytes[0x3f16] = 'A';
	bytes[0x3f17] = 'B';
	bytes[0x3f18] = 0;
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "unterminated-coff.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK_NE(errors.str().find("COFF String Table"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(parse_coff_string_at_exact_boundary)
{
	auto bytes = make_coff_string_pe(6);
	bytes[0x3f16] = 'A';
	bytes[0x3f17] = 0;
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "bounded-coff.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK_EQUAL(errors.str().find("COFF String Table"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_coff_string_table_beyond_eof)
{
	auto bytes = make_coff_string_pe(0xd7);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "oversized-coff-table.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK_NE(errors.str().find("COFF String Table"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(parse_multiple_bounded_coff_strings)
{
	auto bytes = make_coff_string_pe(8);
	bytes[0x3f16] = 'A';
	bytes[0x3f17] = 0;
	bytes[0x3f18] = 'B';
	bytes[0x3f19] = 0;
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "multiple-coff-strings.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK_EQUAL(errors.str().find("COFF String Table"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_undersized_pe32_optional_header)
{
	auto bytes = make_optional_extent_pe(95);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "short-optional.exe");
	BOOST_REQUIRE(pe);
	BOOST_CHECK(!pe->is_valid());
	BOOST_CHECK_NE(errors.str().find("SizeOfOptionalHeader"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_undersized_pe32_plus_optional_header)
{
	auto bytes = read_binary_file("testfiles/manatest3.exe");
	write_u16(bytes, 0x104, 111);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "short-optional64.exe");
	BOOST_REQUIRE(pe);
	BOOST_CHECK(!pe->is_valid());
	BOOST_CHECK_NE(errors.str().find("SizeOfOptionalHeader"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(ignore_partial_data_directory_entry)
{
	auto bytes = make_optional_extent_pe(96 + 6 * 8 + 4);
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "partial-directory.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(pe->get_debug_info()->empty());
}

BOOST_AUTO_TEST_CASE(parse_data_directory_at_exact_optional_boundary)
{
	auto bytes = make_optional_extent_pe(96 + 7 * 8);
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "exact-directory.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(!pe->get_debug_info()->empty());
}

BOOST_AUTO_TEST_CASE(reject_export_directory_smaller_than_fixed_header)
{
	auto bytes = read_binary_file("testfiles/manatest2.exe");
	write_u32(bytes, 0x18c, 39);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "short-export-root.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(pe->get_exports()->empty());
	BOOST_CHECK_NE(errors.str().find("IMAGE_EXPORT_DIRECTORY"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_zero_rva_export_directory_with_named_error)
{
	auto bytes = read_binary_file("testfiles/manatest2.exe");
	write_u32(bytes, 0x188, 0);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "zero-rva-export.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(pe->get_exports()->empty());
	BOOST_CHECK_NE(errors.str().find("IMAGE_EXPORT_DIRECTORY"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_debug_directory_smaller_than_entry)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	write_u32(bytes, 0x19c, 27);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "short-debug-root.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(pe->get_debug_info()->empty());
	BOOST_CHECK_NE(errors.str().find("IMAGE_DEBUG_DIRECTORY"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_tls_directory_smaller_than_pe32_root)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	write_u32(bytes, 0x1b0, 0x3210);
	write_u32(bytes, 0x1b4, 23);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "short-tls32-root.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(pe->get_tls() == nullptr);
	BOOST_CHECK_NE(errors.str().find("IMAGE_TLS_DIRECTORY"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(parse_pe32_tls_at_exact_root_size)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	write_u32(bytes, 0x1b0, 0x3210);
	write_u32(bytes, 0x1b4, 24);
	write_u32(bytes, 0x1810, 0);
	write_u32(bytes, 0x1814, 0);
	write_u32(bytes, 0x1818, 0);
	write_u32(bytes, 0x181c, 0x403228);
	write_u32(bytes, 0x1820, 0);
	write_u32(bytes, 0x1824, 0);
	write_u32(bytes, 0x1828, 0);
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "exact-tls32-root.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	const auto tls = pe->get_tls();
	BOOST_REQUIRE(tls);
	BOOST_CHECK_EQUAL(tls->AddressOfCallbacks, 0x403228);
}

BOOST_AUTO_TEST_CASE(reject_tls_directory_smaller_than_pe32_plus_root)
{
	auto bytes = read_binary_file("testfiles/manatest3.exe");
	write_u32(bytes, 0x1c4, 39);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "short-tls64-root.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(pe->get_tls() == nullptr);
	BOOST_CHECK_NE(errors.str().find("IMAGE_TLS_DIRECTORY"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(tls_larger_declared_roots_decode_only_fixed_prefix)
{
	for (const bool pe32_plus : {false, true}) {
		auto bytes = make_tls_callbacks_pe(pe32_plus,
			{pe32_plus ? 0x1122334455667788ULL : 0x11223344ULL}, true);
		write_u64(bytes, pe32_plus ? 0x2ec0 + 40 : 0x2580 + 24,
			0xffffffffffffffffULL);
		write_u32(bytes, pe32_plus ? 0x1c4 : 0x1b4, pe32_plus ? 48 : 32);
		auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(),
			pe32_plus ? "large-tls64-root.exe" : "large-tls32-root.exe");
		BOOST_REQUIRE(pe && pe->is_valid());
		const auto tls = pe->get_tls();
		BOOST_REQUIRE(tls);
		BOOST_REQUIRE_EQUAL(tls->Callbacks.size(), 1);
		BOOST_CHECK_EQUAL(tls->Callbacks[0],
			pe32_plus ? 0x1122334455667788ULL : 0x11223344ULL);
		BOOST_CHECK_EQUAL(tls->SizeOfZeroFill, 0);
		BOOST_CHECK_EQUAL(tls->Characteristics, 0);
	}
}

BOOST_AUTO_TEST_CASE(tls_zero_callback_va_retains_header_and_recovers_later_directories)
{
	auto bytes = make_tls_callbacks_pe(false, {0x401234}, true);
	write_u32(bytes, 0x2580 + 12, 0);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(),
		"zero-tls-callback-va.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_REQUIRE(pe->get_tls());
	BOOST_CHECK(pe->get_tls()->Callbacks.empty());
	BOOST_CHECK_EQUAL(errors.str().find("Could not reach the TLS callback table."),
		std::string::npos);
	BOOST_REQUIRE(pe->get_config());
	BOOST_CHECK_EQUAL(pe->get_config()->SecurityCookie, 0x404004);
	BOOST_REQUIRE(pe->get_certificates());
	BOOST_CHECK(!pe->get_certificates()->empty());
	BOOST_REQUIRE(pe->get_rich_header());
}

BOOST_AUTO_TEST_CASE(tls_unterminated_table_retains_callbacks_and_recovers)
{
	auto bytes = make_tls_callbacks_pe(false, {0x401234}, false);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(),
		"unterminated-tls-callbacks.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	const auto tls = pe->get_tls();
	BOOST_REQUIRE(tls);
	BOOST_REQUIRE_EQUAL(tls->Callbacks.size(), 1);
	BOOST_CHECK_EQUAL(tls->Callbacks[0], 0x401234);
	BOOST_CHECK_NE(errors.str().find(
		"TLS callback table is not null-terminated within mapped data."),
		std::string::npos);
	BOOST_REQUIRE(pe->get_config());
	BOOST_REQUIRE(pe->get_certificates());
	BOOST_CHECK(!pe->get_certificates()->empty());
	BOOST_REQUIRE(pe->get_rich_header());
}

BOOST_AUTO_TEST_CASE(tls_production_budget_retains_prefix_and_recovers)
{
	auto bytes = make_tls_budget_exhaustion_pe();
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(),
		"tls-budget-exhaustion.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	const auto tls = pe->get_tls();
	BOOST_REQUIRE(tls);
	BOOST_CHECK_EQUAL(tls->Callbacks.size(), 1048576);
	BOOST_CHECK_NE(errors.str().find("TLS callback work budget exhausted."),
		std::string::npos);
	BOOST_REQUIRE(pe->get_config());
	BOOST_REQUIRE(pe->get_certificates());
	BOOST_CHECK(!pe->get_certificates()->empty());
	BOOST_REQUIRE(pe->get_rich_header());
}

BOOST_AUTO_TEST_CASE(reject_truncated_debug_directory_root)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	write_u32(bytes, 0x19c, 28);
	bytes.resize(0x17a0 + 27);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "truncated-debug-root.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(pe->get_debug_info()->empty());
	BOOST_CHECK_NE(errors.str().find("IMAGE_DEBUG_DIRECTORY"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(parse_export_tables_outside_directory_root)
{
	auto bytes = read_binary_file("testfiles/manatest2.exe");
	write_u32(bytes, 0x18c, 40);
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "external-export-tables.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_REQUIRE_EQUAL(pe->get_exports()->size(), 1);
	BOOST_CHECK_EQUAL(pe->get_exports()->front()->Name, "exported");
}

BOOST_AUTO_TEST_CASE(missing_export_module_name_preserves_symbols)
{
    auto bytes = read_binary_file("testfiles/manatest2.exe");
    write_u32(bytes, 0x150c, 0);
    ErrorCapture errors(utils::LogLevel::WARNING);
    auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "unnamed.exe");
    BOOST_REQUIRE(pe && pe->is_valid());
    BOOST_REQUIRE_EQUAL(pe->get_exports()->size(), 1);
    BOOST_CHECK_EQUAL(pe->get_exports()->front()->Name, "exported");
    BOOST_CHECK_NE(errors.str().find("DLL name"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(winsock_ordinal_names_depend_on_library)
{
    BOOST_CHECK_EQUAL(*nt::translate_ordinal(10, "WSOCK32.dll"), "inet_addr");
    BOOST_CHECK_EQUAL(*nt::translate_ordinal(11, "wsock32.dll"), "inet_ntoa");
    BOOST_CHECK_EQUAL(*nt::translate_ordinal(12, "wsock32.dll"), "ioctlsocket");
    BOOST_CHECK_EQUAL(*nt::translate_ordinal(10, "ws2_32.dll"), "ioctlsocket");
    BOOST_CHECK_EQUAL(*nt::translate_ordinal(11, "ws2_32.dll"), "inet_addr");
    BOOST_CHECK_EQUAL(*nt::translate_ordinal(12, "ws2_32.dll"), "inet_ntoa");
}

BOOST_AUTO_TEST_CASE(reject_export_name_count_before_allocation)
{
	auto bytes = read_binary_file("testfiles/manatest2.exe");
	write_u32(bytes, 0x1518, 0xffffffff);
	write_u32(bytes, 0x1520, 0x151fc);
	write_u32(bytes, 0x1524, 0x151fe);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "huge-export-count.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_REQUIRE_EQUAL(pe->get_exports()->size(), 1);
	BOOST_CHECK_EQUAL(pe->get_exports()->front()->Address, 0x1000);
	BOOST_CHECK_NE(errors.str().find("export name-pointer table extent"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(omit_export_with_unrepresentable_ordinal)
{
	auto bytes = read_binary_file("testfiles/manatest2.exe");
	write_u32(bytes, 0x1510, 0xffffffff);
	write_u32(bytes, 0x1514, 2);
	write_u32(bytes, 0x1518, 0);
	write_u32(bytes, 0x1528, 0x1000);
	write_u32(bytes, 0x152c, 0x1010);
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "wrapped-ordinal.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_REQUIRE_EQUAL(pe->get_exports()->size(), 1);
	BOOST_CHECK_EQUAL(pe->get_exports()->front()->Ordinal, 0xffffffff);
}

BOOST_AUTO_TEST_CASE(reject_export_name_count_beyond_name_table_extent)
{
	auto bytes = read_binary_file("testfiles/manatest2.exe");
	write_u32(bytes, 0x1518, 2);
	write_u32(bytes, 0x1520, 0x151fc);
	write_u32(bytes, 0x1524, 0x151fa);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "short-export-names.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_REQUIRE_EQUAL(pe->get_exports()->size(), 1);
	BOOST_CHECK(pe->get_exports()->front()->Name.empty());
	BOOST_CHECK_NE(errors.str().find("export name-pointer table extent"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_export_name_count_beyond_ordinal_table_extent)
{
	auto bytes = read_binary_file("testfiles/manatest2.exe");
	write_u32(bytes, 0x1518, 2);
	write_u32(bytes, 0x1520, 0x151f8);
	write_u32(bytes, 0x1524, 0x151fe);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "short-export-ordinals.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_REQUIRE_EQUAL(pe->get_exports()->size(), 1);
	BOOST_CHECK(pe->get_exports()->front()->Name.empty());
	BOOST_CHECK_NE(errors.str().find("export ordinal table extent"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(parse_export_tables_at_physical_boundary)
{
	auto bytes = read_binary_file("testfiles/manatest2.exe");
	write_u32(bytes, 0x1518, 1);
	write_u32(bytes, 0x1520, 0x151fc);
	write_u32(bytes, 0x1524, 0x151fa);
	write_u32(bytes, 0x11bfc, 0x253f);
	write_u16(bytes, 0x11bfa, 0);
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "boundary-export-tables.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_REQUIRE_EQUAL(pe->get_exports()->size(), 1);
	BOOST_CHECK_EQUAL(pe->get_exports()->front()->Name, "exported");
}

BOOST_AUTO_TEST_CASE(parse_forwarded_export_with_widened_directory_end)
{
	auto bytes = read_binary_file("testfiles/manatest2.exe");
	std::copy(bytes.begin() + 0x1500, bytes.begin() + 0x1528,
		bytes.begin() + 0x1d00);
	write_u32(bytes, 0x0260, 0x2000);
	write_u32(bytes, 0x0264, 0xfffff000);
	write_u32(bytes, 0x0268, 0x2000);
	write_u32(bytes, 0x0188, 0xfffff100);
	write_u32(bytes, 0x018c, 0x2000);
	write_u32(bytes, 0x1528, 0xfffffff8);
	const std::string forwarder = "KERNEL32.Sleep";
	std::copy(forwarder.begin(), forwarder.end(), bytes.begin() + 0x2bf8);
	bytes[0x2bf8 + forwarder.size()] = 0;

	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "overflowing-export-range.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_REQUIRE_EQUAL(pe->get_exports()->size(), 1);
	BOOST_CHECK_EQUAL(pe->get_exports()->front()->ForwardName, forwarder);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(reject_oversized_certificate_before_allocation)
{
	auto bytes = make_certificate_pe(8, 0xffffffffu, {});
	ErrorCapture errors;
	utils::set_log_level(utils::LogLevel::WARNING);
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "oversized-certificate.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(pe->get_certificates()->empty());
	BOOST_CHECK_NE(errors.str().find("WIN_CERTIFICATE"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_certificate_smaller_than_header)
{
	auto bytes = make_certificate_pe(8, 7, {});
	ErrorCapture errors;
	utils::set_log_level(utils::LogLevel::WARNING);
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "short-certificate.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(pe->get_certificates()->empty());
	BOOST_CHECK_NE(errors.str().find("WIN_CERTIFICATE"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_certificate_beyond_declared_directory)
{
	auto bytes = make_certificate_pe(12, 16, {1, 2, 3, 4, 5, 6, 7, 8});
	ErrorCapture errors;
	utils::set_log_level(utils::LogLevel::WARNING);
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "certificate-directory-overrun.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(pe->get_certificates()->empty());
	BOOST_CHECK_NE(errors.str().find("WIN_CERTIFICATE"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(parse_bounded_certificate_payload)
{
	auto bytes = make_certificate_pe(16, 12, {1, 2, 3, 4}, {0, 0, 0, 0});
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "bounded-certificate.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	auto certificates = pe->get_certificates();
	BOOST_REQUIRE_EQUAL(certificates->size(), 1);
	BOOST_CHECK_EQUAL(certificates->at(0)->Length, 12);
	const std::vector<std::uint8_t> expected{1, 2, 3, 4};
	BOOST_CHECK_EQUAL_COLLECTIONS(certificates->at(0)->Certificate.begin(),
		certificates->at(0)->Certificate.end(), expected.begin(), expected.end());
}

BOOST_AUTO_TEST_CASE(reject_certificate_with_padding_outside_directory)
{
	auto bytes = make_certificate_pe(9, 9, {0x5a});
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "invalid-asymmetric-padding.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(pe->get_certificates()->empty());
}

BOOST_AUTO_TEST_CASE(parse_certificate_with_seven_padding_bytes)
{
	auto bytes = make_certificate_pe(16, 9, {0x5a}, {1, 2, 3, 4, 5, 6, 7});
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "valid-asymmetric-padding.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	auto certificates = pe->get_certificates();
	BOOST_REQUIRE_EQUAL(certificates->size(), 1);
	const std::vector<std::uint8_t> expected{0x5a};
	BOOST_CHECK_EQUAL_COLLECTIONS(certificates->at(0)->Certificate.begin(),
		certificates->at(0)->Certificate.end(), expected.begin(), expected.end());
}

BOOST_AUTO_TEST_CASE(reject_relocation_block_smaller_than_header)
{
	auto bytes = make_relocation_pe(8, 4);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "short-relocation-block.exe");

	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(pe->get_relocations()->empty());
	BOOST_CHECK_NE(errors.str().find("IMAGE_BASE_RELOCATION"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_relocation_directory_smaller_than_header)
{
	auto bytes = make_relocation_pe(4, 0);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "short-relocation-directory.exe");

	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(pe->get_relocations()->empty());
	BOOST_CHECK_NE(errors.str().find("IMAGE_BASE_RELOCATION"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_odd_relocation_block_size)
{
	auto bytes = make_relocation_pe(9, 9);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "odd-relocation-block.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(pe->get_relocations()->empty());
	BOOST_CHECK_NE(errors.str().find("IMAGE_BASE_RELOCATION"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(accept_zero_relocation_padding)
{
	auto bytes = make_relocation_pe(8, 0);
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "padded-relocations.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(pe->get_relocations()->empty());
}

BOOST_AUTO_TEST_CASE(reject_relocation_block_beyond_directory)
{
	auto bytes = make_relocation_pe(8, 10);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "oversized-relocation-block.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(pe->get_relocations()->empty());
	BOOST_CHECK_NE(errors.str().find("IMAGE_BASE_RELOCATION"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_truncated_relocation_entry)
{
	auto bytes = make_relocation_pe(10, 10);
	bytes.resize(0x2c09);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "truncated-relocation-entry.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(pe->get_relocations()->empty());
	BOOST_CHECK_NE(errors.str().find("IMAGE_BASE_RELOCATION"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(parse_header_only_relocation_block)
{
	auto bytes = make_relocation_pe(8, 8);
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "empty-relocation-block.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	const auto relocations = pe->get_relocations();
	BOOST_REQUIRE_EQUAL(relocations->size(), 1);
	BOOST_CHECK(relocations->front()->TypesOffsets.empty());
}

static void check_undecoded_debug(const mana::PE& pe, size_t count)
{
	const auto entries = pe.get_debug_info();
	BOOST_REQUIRE_EQUAL(entries->size(), count);
	BOOST_CHECK(entries->front()->Filename.empty());
	BOOST_CHECK(!entries->front()->PayloadDecoded);
}

BOOST_AUTO_TEST_CASE(reject_debug_misc_shorter_than_header)
{
	for (bool unicode : {false, true}) {
		BOOST_TEST_CONTEXT("unicode=" << unicode) {
			auto bytes = make_debug_misc_pe(0, unicode);
			ErrorCapture errors;
			auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "short-debug-misc.exe");
			BOOST_REQUIRE(pe && pe->is_valid());
			check_undecoded_debug(*pe, 1);
			BOOST_CHECK_NE(errors.str().find("IMAGE_DEBUG_MISC"), std::string::npos);
		}
	}
}

BOOST_AUTO_TEST_CASE(reject_debug_misc_without_bounded_string)
{
	for (const auto& input : {std::make_pair(12u, false), std::make_pair(13u, true)}) {
		BOOST_TEST_CONTEXT("length=" << input.first << ", unicode=" << input.second) {
			auto bytes = make_debug_misc_pe(input.first, input.second);
			ErrorCapture errors;
			auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "unbounded-debug-misc.exe");
			BOOST_REQUIRE(pe && pe->is_valid());
			check_undecoded_debug(*pe, 1);
			BOOST_CHECK_NE(errors.str().find("IMAGE_DEBUG_MISC"), std::string::npos);
		}
	}
}

BOOST_AUTO_TEST_CASE(reject_debug_misc_with_odd_unicode_length)
{
	auto bytes = make_debug_misc_pe(15, true, 15);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "odd-debug-misc.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	check_undecoded_debug(*pe, 1);
	BOOST_CHECK_NE(errors.str().find("IMAGE_DEBUG_MISC"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_debug_misc_length_beyond_payload)
{
	auto bytes = make_debug_misc_pe(20, false, 16);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "oversized-debug-misc.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	check_undecoded_debug(*pe, 1);
	BOOST_CHECK_NE(errors.str().find("IMAGE_DEBUG_MISC"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_debug_misc_payload_beyond_file)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	const size_t misc_offset = bytes.size() - 12;
	bytes = make_debug_misc_pe(16, false, 16, misc_offset);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "truncated-debug-misc.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	check_undecoded_debug(*pe, 1);
	BOOST_CHECK_NE(errors.str().find("IMAGE_DEBUG_MISC"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(parse_bounded_debug_misc)
{
	for (bool unicode : {false, true}) {
		BOOST_TEST_CONTEXT("unicode=" << unicode) {
			auto bytes = make_debug_misc_pe(16, unicode);
			auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "bounded-debug-misc.exe");
			BOOST_REQUIRE(pe && pe->is_valid());
			const auto debug_info = pe->get_debug_info();
			BOOST_REQUIRE_EQUAL(debug_info->size(), 1);
			BOOST_CHECK_EQUAL(debug_info->front()->Filename, unicode ? "L" : "LE");
		}
	}
}

BOOST_AUTO_TEST_CASE(reject_unterminated_ascii_debug_misc_and_recover_sibling)
{
	auto bytes = make_debug_misc_pe(16, 0);
	std::fill(bytes.begin() + 0x188c, bytes.begin() + 0x1890, 'X');
	write_u32(bytes, 0x19c, 56);
	write_codeview_entry(bytes, 0x17bc, 0x2600, 0x53445352, "ok");
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "unterminated-ascii-misc.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	check_undecoded_debug(*pe, 2);
	BOOST_CHECK(pe->get_debug_info()->back()->PayloadDecoded);
	BOOST_CHECK_EQUAL(pe->get_debug_info()->back()->Filename, "ok");
	BOOST_CHECK_NE(errors.str().find("IMAGE_DEBUG_MISC"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_unterminated_utf16_debug_misc_and_recover_sibling)
{
	auto bytes = make_debug_misc_pe(16, 1);
	bytes[0x188c] = 'X';
	bytes[0x188d] = 0;
	bytes[0x188e] = 'Y';
	bytes[0x188f] = 0;
	write_u32(bytes, 0x19c, 56);
	write_codeview_entry(bytes, 0x17bc, 0x2600, 0x53445352, "ok");
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "unterminated-utf16-misc.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	check_undecoded_debug(*pe, 2);
	BOOST_CHECK(pe->get_debug_info()->back()->PayloadDecoded);
	BOOST_CHECK_EQUAL(pe->get_debug_info()->back()->Filename, "ok");
	BOOST_CHECK_NE(errors.str().find("IMAGE_DEBUG_MISC"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(parse_nonzero_debug_misc_unicode_boolean)
{
	auto bytes = make_debug_misc_pe(16, 2);
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "boolean-unicode-misc.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_REQUIRE_EQUAL(pe->get_debug_info()->size(), 1);
	BOOST_CHECK_EQUAL(pe->get_debug_info()->front()->Filename, "L");
}

BOOST_AUTO_TEST_CASE(reject_invalid_utf16_debug_misc_and_recover_sibling)
{
	auto bytes = make_debug_misc_pe(16, 1);
	bytes[0x188c] = 0;
	bytes[0x188d] = 0xd8;
	bytes[0x188e] = 0;
	bytes[0x188f] = 0;
	write_u32(bytes, 0x19c, 56);
	write_codeview_entry(bytes, 0x17bc, 0x2600, 0x53445352, "ok");
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "invalid-utf16-misc.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	check_undecoded_debug(*pe, 2);
	BOOST_CHECK(pe->get_debug_info()->back()->PayloadDecoded);
	BOOST_CHECK_EQUAL(pe->get_debug_info()->back()->Filename, "ok");
	BOOST_CHECK_NE(errors.str().find("IMAGE_DEBUG_MISC"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_codeview_filename_without_in_range_terminator)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	write_u32(bytes, 0x19c, 28);
	write_u32(bytes, 0x17b0, 25);
	bytes[0x1898] = 'X';
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "unterminated-codeview.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	check_undecoded_debug(*pe, 1);
	BOOST_CHECK_NE(errors.str().find("CodeView"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_codeview_size_below_rsds_header)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	write_u32(bytes, 0x19c, 28);
	write_u32(bytes, 0x17b0, 24);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "short-codeview.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	check_undecoded_debug(*pe, 1);
	BOOST_CHECK_NE(errors.str().find("CodeView"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_codeview_payload_beyond_eof)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	const size_t payload = bytes.size() - 24;
	write_u32(bytes, 0x19c, 28);
	write_u32(bytes, 0x17b0, 25);
	write_u32(bytes, 0x17b8, static_cast<std::uint32_t>(payload));
	write_u32(bytes, payload, 0x53445352);
	std::fill(bytes.begin() + payload + 4, bytes.end(), 0);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "eof-codeview.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	check_undecoded_debug(*pe, 1);
	BOOST_CHECK_NE(errors.str().find("CodeView"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(parse_codeview_filename_at_exact_boundary)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	write_u32(bytes, 0x19c, 28);
	write_u32(bytes, 0x17b0, 26);
	bytes[0x1898] = 'X';
	bytes[0x1899] = 0;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "exact-codeview.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_REQUIRE_EQUAL(pe->get_debug_info()->size(), 1);
	BOOST_CHECK_EQUAL(pe->get_debug_info()->front()->Filename, "X");
}

BOOST_AUTO_TEST_CASE(parse_bounded_nb10_codeview)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	write_u32(bytes, 0x19c, 28);
	write_codeview_entry(bytes, 0x17a0, 0x2600, 0x3031424e, "ok");
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "nb10.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_REQUIRE_EQUAL(pe->get_debug_info()->size(), 1);
	BOOST_CHECK_EQUAL(pe->get_debug_info()->front()->Filename, "ok");
}

BOOST_AUTO_TEST_CASE(recover_after_malformed_codeview_entry)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	write_u32(bytes, 0x19c, 56);
	write_u32(bytes, 0x17b0, 24);
	write_codeview_entry(bytes, 0x17bc, 0x2600, 0x53445352, "ok");
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "recover-debug.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	check_undecoded_debug(*pe, 2);
	BOOST_CHECK(pe->get_debug_info()->back()->PayloadDecoded);
	BOOST_CHECK_EQUAL(pe->get_debug_info()->back()->Filename, "ok");
	BOOST_CHECK_NE(errors.str().find("CodeView"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(recover_after_invalid_debug_misc_entry)
{
	auto bytes = make_debug_misc_pe(12, false);
	write_u32(bytes, 0x19c, 56);
	write_codeview_entry(bytes, 0x17bc, 0x2600, 0x53445352, "ok");
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "recover-misc.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	check_undecoded_debug(*pe, 2);
	BOOST_CHECK(pe->get_debug_info()->back()->PayloadDecoded);
	BOOST_CHECK_EQUAL(pe->get_debug_info()->back()->Filename, "ok");
	BOOST_CHECK_NE(errors.str().find("IMAGE_DEBUG_MISC"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(capped_logging_respects_message_severity)
{
	{
		ErrorCapture logs(utils::LogLevel::OFF);
		CAPPED_LOGGING_ERROR
			PRINT_ERROR << "hidden capped error" << std::endl;
		CAPPED_LOGGING_END
		BOOST_CHECK(logs.str().empty());
	}

	{
		ErrorCapture logs(utils::LogLevel::ERROR);
		for (size_t i = 0; i < LOG_CAP + 5; ++i) {
			CAPPED_LOGGING_WARNING
				PRINT_WARNING << "hidden capped warning" << std::endl;
			CAPPED_LOGGING_END
		}
		CAPPED_LOGGING_ERROR
			PRINT_ERROR << "visible capped error" << std::endl;
		CAPPED_LOGGING_END

		BOOST_CHECK_EQUAL(logs.str().find("hidden capped warning"), std::string::npos);
		BOOST_CHECK_NE(logs.str().find("visible capped error"), std::string::npos);
	}

	{
		ErrorCapture logs(utils::LogLevel::WARNING);
		CAPPED_LOGGING_WARNING
			PRINT_WARNING << "visible capped warning" << std::endl;
		CAPPED_LOGGING_END
		BOOST_CHECK_NE(logs.str().find("visible capped warning"), std::string::npos);
	}
}

BOOST_AUTO_TEST_CASE(concurrent_capped_logging_counter)
{
	const char* const test_name = "resources/concurrent_capped_logging_counter";
	if (!is_cap_test_child(test_name)) {
		BOOST_REQUIRE_EQUAL(run_cap_test_child(test_name), EXIT_SUCCESS);
		return;
	}

	constexpr size_t thread_count = 16;
	constexpr size_t calls_per_thread = 4;
	std::atomic<size_t> ready{0};
	std::atomic<bool> start{false};
	std::vector<std::thread> threads;
	threads.reserve(thread_count);
	for (size_t i = 0; i < thread_count; ++i) {
		threads.emplace_back([&]() {
			ready.fetch_add(1, std::memory_order_relaxed);
			while (!start.load(std::memory_order_acquire)) {
				std::this_thread::yield();
			}
			for (size_t call = 0; call < calls_per_thread; ++call) {
				utils::is_log_cap_reached();
			}
		});
	}
	while (ready.load(std::memory_order_relaxed) != thread_count) {
		std::this_thread::yield();
	}
	start.store(true, std::memory_order_release);
	for (auto& thread : threads) {
		thread.join();
	}
}

BOOST_AUTO_TEST_CASE(cap_malformed_debug_diagnostics_without_stopping_scan)
{
	if (!is_cap_test_child(CAP_TEST_NAME)) {
		BOOST_REQUIRE_EQUAL(run_cap_test_child(CAP_TEST_NAME), EXIT_SUCCESS);
		return;
	}

	auto bytes = read_binary_file("testfiles/manatest.exe");
	const size_t malformed_entries = LOG_CAP + 5;
	const size_t first_entry = 0x17a0;
	const size_t valid_entry = first_entry + malformed_entries * 28;
	write_u32(bytes, 0x19c, static_cast<std::uint32_t>((malformed_entries + 1) * 28));
	std::fill(bytes.begin() + first_entry, bytes.begin() + valid_entry + 28, 0);
	for (size_t i = 0; i < malformed_entries; ++i) {
		write_u32(bytes, first_entry + i * 28 + 12,
			nt::DEBUG_TYPES.at("IMAGE_DEBUG_TYPE_CODEVIEW"));
	}
	write_codeview_entry(bytes, valid_entry, 0x2600, 0x53445352, "ok");

	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "capped-debug-errors.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	check_undecoded_debug(*pe, malformed_entries + 1);
	BOOST_CHECK(pe->get_debug_info()->back()->PayloadDecoded);
	BOOST_CHECK_EQUAL(pe->get_debug_info()->back()->Filename, "ok");

	const std::string output = errors.str();
	const std::string diagnostic = "Invalid CodeView debug entry.";
	size_t diagnostic_count = 0;
	for (size_t offset = 0; (offset = output.find(diagnostic, offset)) != std::string::npos;
		offset += diagnostic.size()) {
		++diagnostic_count;
	}
	BOOST_CHECK_GT(diagnostic_count, 0);
	BOOST_CHECK_LT(diagnostic_count, malformed_entries);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(get_raw_bytes)
{
	mana::PE pe("testfiles/manatest.exe");
	auto bytes = pe.get_raw_bytes();
	BOOST_CHECK_EQUAL(bytes->size(), 16360);
	BOOST_CHECK_EQUAL(bytes->at(0), 'M');
	BOOST_CHECK_EQUAL(bytes->at(1), 'Z');
	BOOST_CHECK_EQUAL(bytes->at(16359), '\x00');
	BOOST_CHECK_EQUAL(bytes->at(16358), '\x00');
	BOOST_CHECK_EQUAL(bytes->at(16357), '\x00');
	BOOST_CHECK_EQUAL(bytes->at(16356), '\x00');
	BOOST_CHECK_EQUAL(bytes->at(16355), '\x0B');
	BOOST_CHECK_EQUAL(bytes->at(16354), '\x7C');

	bytes = pe.get_raw_bytes(0x80);
	BOOST_CHECK_EQUAL(bytes->size(), 0x80);
	std::string s(&(*bytes)[0x4E], &(*bytes)[0x75]);
	BOOST_CHECK_EQUAL(s, "This program cannot be run in DOS mode.");
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(parse_dos_header)
{
	mana::PE pe("testfiles/manatest.exe");

	std::optional<mana::dos_header> pdos = pe.get_dos_header();
	BOOST_ASSERT(pdos);
	mana::dos_header dos = *pdos;
	BOOST_CHECK(dos.e_magic[0] == 'M' && dos.e_magic[1] == 'Z');
	BOOST_CHECK_EQUAL(dos.e_cblp, 0x90);
	BOOST_CHECK_EQUAL(dos.e_cp, 3);
	BOOST_CHECK_EQUAL(dos.e_crlc, 0);
	BOOST_CHECK_EQUAL(dos.e_cparhdr, 4);
	BOOST_CHECK_EQUAL(dos.e_minalloc, 0);
	BOOST_CHECK_EQUAL(dos.e_maxalloc, 0xFFFF);
	BOOST_CHECK_EQUAL(dos.e_ss, 0);
	BOOST_CHECK_EQUAL(dos.e_sp, 0xB8);
	BOOST_CHECK_EQUAL(dos.e_csum, 0);
	BOOST_CHECK_EQUAL(dos.e_ip, 0);
	BOOST_CHECK_EQUAL(dos.e_cs, 0);
	BOOST_CHECK_EQUAL(dos.e_lfarlc, 0x40);
	BOOST_CHECK_EQUAL(dos.e_ovno, 0);
	for (int i = 0 ; i < 4 ; ++i) {
		BOOST_CHECK_EQUAL(dos.e_res[i], 0);
	}
	BOOST_CHECK_EQUAL(dos.e_oemid, 0);
	BOOST_CHECK_EQUAL(dos.e_oeminfo, 0);
	for (int i = 0 ; i < 10 ; ++i) {
		BOOST_CHECK_EQUAL(dos.e_res2[i], 0);
	}
	BOOST_CHECK_EQUAL(dos.e_lfanew, 0xF0);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(parse_pe_header)
{
	mana::PE pe("testfiles/manatest.exe");

	auto ppe_header = pe.get_pe_header();
	BOOST_ASSERT(ppe_header);
	mana::pe_header peh = *ppe_header;
	BOOST_CHECK(peh.Signature[0] == 'P' && peh.Signature[1] == 'E' && peh.Signature[2] == 0 && peh.Signature[3] == 0);
	BOOST_CHECK(*nt::translate_to_flag(peh.Machine, nt::MACHINE_TYPES) == "IMAGE_FILE_MACHINE_I386");
	BOOST_CHECK(peh.NumberofSections == 6);
	BOOST_CHECK(peh.TimeDateStamp == 0x569a5cdb);
	BOOST_CHECK(peh.PointerToSymbolTable == 0);
	BOOST_CHECK(peh.NumberOfSymbols == 0);
	std::vector<std::string> characteristics;
	characteristics.push_back("IMAGE_FILE_32BIT_MACHINE");
	characteristics.push_back("IMAGE_FILE_EXECUTABLE_IMAGE");
	BOOST_CHECK(*nt::translate_to_flags(peh.Characteristics, nt::PE_CHARACTERISTICS) == characteristics);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(parse_opt_header)
{
	mana::PE pe("testfiles/manatest.exe");

	auto popt = pe.get_image_optional_header();
	BOOST_ASSERT(popt);
	mana::image_optional_header opt = *popt;
	BOOST_CHECK(opt.Magic == 0x10B && *nt::translate_to_flag(opt.Magic, nt::IMAGE_OPTIONAL_HEADER_MAGIC) == "PE32");
	BOOST_CHECK(opt.MajorLinkerVersion == 14 && opt.MinorLinkerVersion == 0);
	BOOST_CHECK(opt.SizeOfCode == 0x1200);
	BOOST_CHECK(opt.SizeOfInitializedData == 0x1a00);
	BOOST_CHECK(opt.SizeOfUninitializedData == 0);
	BOOST_CHECK(opt.AddressOfEntryPoint == 0x1617);
	BOOST_CHECK(opt.BaseOfCode == 0x1000);
	BOOST_CHECK(opt.BaseOfData == 0x3000);
	BOOST_CHECK(opt.ImageBase == 0x00400000);
	BOOST_CHECK(opt.SectionAlignment == 0x1000);
	BOOST_CHECK(opt.FileAlignment == 0x200);
	BOOST_CHECK(opt.MajorOperatingSystemVersion == 6 && opt.MinorOperatingSystemVersion == 0);
	BOOST_CHECK(opt.MajorImageVersion == 0 && opt.MinorImageVersion == 0);
	BOOST_CHECK(opt.MajorSubsystemVersion == 6 && opt.MinorSubsystemVersion == 0);
	BOOST_CHECK(opt.Win32VersionValue == 0);
	BOOST_CHECK(opt.SizeOfImage == 0x8000);
	BOOST_CHECK(opt.SizeOfHeaders == 0x400);
	BOOST_CHECK(opt.Checksum == 0x965E);
	BOOST_CHECK(*nt::translate_to_flag(opt.Subsystem, nt::SUBSYSTEMS) == "IMAGE_SUBSYSTEM_WINDOWS_CUI");
	std::vector<std::string> characteristics;
	characteristics.clear();
	characteristics.push_back("IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE");
	characteristics.push_back("IMAGE_DLLCHARACTERISTICS_NX_COMPAT");
	characteristics.push_back("IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE");
	BOOST_CHECK(*nt::translate_to_flags(opt.DllCharacteristics, nt::DLL_CHARACTERISTICS) == characteristics);
	BOOST_CHECK(opt.SizeofStackReserve == 0x100000);
	BOOST_CHECK(opt.SizeofStackCommit == 0x1000);
	BOOST_CHECK(opt.SizeofHeapReserve == 0x100000);
	BOOST_CHECK(opt.SizeofHeapCommit == 0x1000);
	BOOST_CHECK(opt.LoaderFlags == 0);
	BOOST_CHECK(opt.NumberOfRvaAndSizes == 0x10);
	BOOST_CHECK(opt.directories[0].VirtualAddress == 0		 && opt.directories[0].Size == 0);
	BOOST_CHECK(opt.directories[1].VirtualAddress == 0x366C  && opt.directories[1].Size == 0xB4);
	BOOST_CHECK(opt.directories[2].VirtualAddress == 0x6000  && opt.directories[2].Size == 0x1E0);
	BOOST_CHECK(opt.directories[3].VirtualAddress == 0		 && opt.directories[3].Size == 0);
	BOOST_CHECK(opt.directories[4].VirtualAddress == 0x2E00  && opt.directories[4].Size == 0x11E8);
	BOOST_CHECK(opt.directories[5].VirtualAddress == 0x7000  && opt.directories[5].Size == 0x1AC);
	BOOST_CHECK(opt.directories[6].VirtualAddress == 0x31A0  && opt.directories[6].Size == 0x70);
	BOOST_CHECK(opt.directories[7].VirtualAddress == 0		 && opt.directories[7].Size == 0);
	BOOST_CHECK(opt.directories[8].VirtualAddress == 0		 && opt.directories[8].Size == 0);
	BOOST_CHECK(opt.directories[9].VirtualAddress == 0		 && opt.directories[9].Size == 0);
	BOOST_CHECK(opt.directories[10].VirtualAddress == 0x3210 && opt.directories[10].Size == 0x40);
	BOOST_CHECK(opt.directories[11].VirtualAddress == 0		 && opt.directories[11].Size == 0);
	BOOST_CHECK(opt.directories[12].VirtualAddress == 0x3000 && opt.directories[12].Size == 0x100);
	BOOST_CHECK(opt.directories[13].VirtualAddress == 0		 && opt.directories[13].Size == 0);
	BOOST_CHECK(opt.directories[14].VirtualAddress == 0		 && opt.directories[14].Size == 0);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(parse_sections)
{
	mana::PE pe("testfiles/manatest.exe");

	auto psections = pe.get_sections();
	BOOST_ASSERT(psections);
	auto sec = *psections;
	BOOST_ASSERT(sec.size() == 6);
	check_section(sec[0], ".text",  0x104b, 0x1000, 0x1200, 0x400,  0, 0, 0, 0, 0x60000020);
	check_section(sec[1], ".rdata", 0xf62,  0x3000, 0x1000, 0x1600, 0, 0, 0, 0, 0x40000040);
	check_section(sec[2], ".data",  0x384,  0x4000, 0x200,  0x2600, 0, 0, 0, 0, 0xC0000040);
	check_section(sec[3], ".gfids", 0x20,   0x5000, 0x200,  0x2800, 0, 0, 0, 0, 0x40000040);
	check_section(sec[4], ".rsrc",  0x1e0,  0x6000, 0x200,  0x2a00, 0, 0, 0, 0, 0x40000040);
	check_section(sec[5], ".reloc", 0x1ac,  0x7000, 0x200,  0x2c00, 0, 0, 0, 0, 0x42000040);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(offset_to_rva)
{
	mana::PE pe("testfiles/manatest.exe");
	BOOST_CHECK_EQUAL(pe.offset_to_rva(0x400), 0x1000);
	BOOST_CHECK_EQUAL(pe.offset_to_rva(0x1600), 0x3000);
	BOOST_CHECK_EQUAL(pe.offset_to_rva(0x2600), 0x4000);
	BOOST_CHECK_EQUAL(pe.offset_to_rva(0x2800), 0x5000);
	BOOST_CHECK_EQUAL(pe.offset_to_rva(0x2a00), 0x6000);
	BOOST_CHECK_EQUAL(pe.offset_to_rva(0x2c00), 0x7000);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(read_data_by_rva_and_offset)
{
	mana::PE pe("testfiles/manatest.exe");
	auto bytes = pe.get_bytes_at_offset(0, 2);
	BOOST_ASSERT(bytes);
	BOOST_CHECK_EQUAL(bytes->size(), 2);
	BOOST_CHECK_EQUAL(bytes->at(0), 'M');
	BOOST_CHECK_EQUAL(bytes->at(1), 'Z');

	auto data = pe.get_data(0x4E, 0x27);
	BOOST_ASSERT(data);
	std::string s(data->begin(), data->end());
	BOOST_CHECK_EQUAL(s, "This program cannot be run in DOS mode.");
}

// ----------------------------------------------------------------------------

/**
 *	@brief	Helper function which checks that a section contains the expected data.
 */
void check_debug_directory_entry(mana::debug_directory_entry d,
								 const std::string& type,
								 std::uint32_t size,
								 std::uint32_t address_raw_data,
								 std::uint32_t pointer_raw_data)
{
	BOOST_CHECK(*nt::translate_to_flag(d.Type, nt::DEBUG_TYPES) == type);
	BOOST_CHECK(d.SizeofData == size);
	BOOST_CHECK(d.AddressOfRawData == address_raw_data);
	BOOST_CHECK(d.PointerToRawData == pointer_raw_data);
	BOOST_CHECK(d.Characteristics == 0);
	BOOST_CHECK(d.MajorVersion == 0);
	BOOST_CHECK(d.MinorVersion == 0);
	BOOST_CHECK(d.TimeDateStamp == 0x569a5cdb);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(parse_exports)
{
	mana::PE pe("testfiles/manatest2.exe");
	auto pexports = pe.get_exports();
	BOOST_ASSERT(pexports);
	BOOST_ASSERT(pexports->size() == 1);
	auto exported = pexports->at(0);
	BOOST_CHECK_EQUAL(exported->Address, 0x1000);
	BOOST_CHECK_EQUAL(exported->ForwardName, "");
	BOOST_CHECK_EQUAL(exported->Name, "exported");
	BOOST_CHECK_EQUAL(exported->Ordinal, 1);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(runtime_functions_and_diagnostics)
{
    mana::PE image("testfiles/manatest3.exe");
    BOOST_REQUIRE(image.is_valid());
    const auto& functions = image.get_exceptions();
    BOOST_REQUIRE_EQUAL(functions.size(), 40u);
    BOOST_REQUIRE(functions.front().unwind);
    BOOST_CHECK_EQUAL(functions.front().unwind->slots.size(), 4u);
    BOOST_CHECK_EQUAL(functions.front().unwind->prolog, 27);
    BOOST_CHECK(image.get_warnings().empty());

    auto bytes = read_binary_file("testfiles/manatest3.exe");
    write_u32(bytes, functions.front().offset + 8, 0xfffffff0);
    ErrorCapture errors;
    auto partial = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "invalid-unwind.exe");
    BOOST_REQUIRE(partial && partial->is_valid());
    BOOST_REQUIRE_EQUAL(partial->get_exceptions().size(), functions.size());
    BOOST_CHECK(!partial->get_exceptions().front().unwind);
    BOOST_REQUIRE(!partial->get_warnings().empty());
    BOOST_CHECK_NE(partial->get_warnings().front().find("unwind"), std::string::npos);
    BOOST_CHECK(image.get_warnings().empty());
}

BOOST_AUTO_TEST_CASE(arm64_runtime_functions)
{
    mana::PE image("testfiles/manatest3.exe");
    auto bytes = read_binary_file("testfiles/manatest3.exe");
    write_u16(bytes, image.get_dos_header()->e_lfanew + 4, 0xaa64);
    const auto& directory = image.get_directory_info()[3];
    const auto pos = *directory.offset;
    write_u32(bytes, *directory.entry_offset + 4, 32);
    write_u32(bytes, pos, 0x1000);
    write_u32(bytes, pos + 4, 1 | (8 << 2) | (2 << 13) | (4 << 16) | (5 << 23));
    write_u32(bytes, pos + 8, 0x1020);
    write_u32(bytes, pos + 12, 3); // Reserved flag. Continue to the shared .xdata.
    const auto xdata = image.get_image_optional_header()->directories[3].VirtualAddress + 32;
    for (unsigned i = 0; i < 2; ++i) {
        write_u32(bytes, pos + 16 + 8*i, 0x1040 + i*32);
        write_u32(bytes, pos + 20 + 8*i, xdata);
    }
    write_u32(bytes, pos + 32, 8 | (1 << 21) | (1 << 27));
    write_u32(bytes, pos + 36, 0xe3e4afc0); // alloc_m 2800, end, padding
    ErrorCapture errors;
    auto parsed = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "arm64.exe");
    BOOST_REQUIRE(parsed && parsed->is_valid());
    const auto& entries = parsed->get_exceptions();
    BOOST_REQUIRE_EQUAL(entries.size(), 3u);
    BOOST_REQUIRE(entries[0].arm64);
    BOOST_CHECK_EQUAL(entries[0].end, 0x1020u);
    BOOST_CHECK_EQUAL(entries[0].arm64->float_registers, 3);
    BOOST_CHECK_EQUAL(entries[0].arm64->integer_registers, 4);
    BOOST_CHECK_EQUAL(entries[0].arm64->frame_size, 80u);
    BOOST_REQUIRE(entries[1].arm64);
    BOOST_CHECK(entries[1].arm64 == entries[2].arm64);
    BOOST_REQUIRE_EQUAL(entries[1].arm64->codes.size(), 2u);
    BOOST_CHECK(entries[1].arm64->codes[0].allocation == 2800u);
    const auto& status = parsed->get_directory_info()[3];
    BOOST_REQUIRE(status.declared_slots && status.problem_offset);
    BOOST_CHECK_EQUAL(*status.declared_slots, 4u);
    BOOST_CHECK_EQUAL(status.records, 3u);
    BOOST_CHECK_EQUAL(*status.problem_offset, pos + 8);
    BOOST_CHECK(!status.reason.empty() && !status.limit_reached);
    BOOST_CHECK(parsed->get_directory_info()[3].status == mana::directory_status::partial);
}

BOOST_AUTO_TEST_CASE(bound_import_directory)
{
    auto bytes = read_binary_file("testfiles/manatest.exe");
    const unsigned int pos = 0x380;
    write_u32(bytes, 0x1c0, pos);
    write_u32(bytes, 0x1c4, 24);
    std::fill(bytes.begin() + pos, bytes.begin() + pos + 24, 0);
    write_u32(bytes, pos, 123);
    write_u32(bytes, pos + 4, 16);
    std::memcpy(bytes.data() + pos + 16, "abc.dll", 8);
    auto image = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "bound.exe");
    BOOST_REQUIRE(image && image->is_valid());
    BOOST_REQUIRE_EQUAL(image->get_bound_imports().size(), 1u);
    BOOST_CHECK_EQUAL(image->get_bound_imports().front().name, "abc.dll");
    BOOST_CHECK_EQUAL(image->get_bound_imports().front().timestamp, 123u);
}

BOOST_AUTO_TEST_CASE(parse_debug_info)
{
	mana::PE pe("testfiles/manatest.exe");
	
	auto pdebug = pe.get_debug_info();
	BOOST_ASSERT(pdebug);
	auto debug = *pdebug;
	BOOST_ASSERT(debug.size() == 4);
	for (int i = 0 ; i < 4 ; i++) {
		BOOST_ASSERT(debug[i]);
	}

	check_debug_directory_entry(*debug[0], "IMAGE_DEBUG_TYPE_CODEVIEW", 71, 0x3280, 0x1880);
	check_debug_directory_entry(*debug[1], "IMAGE_DEBUG_TYPE_VC_FEATURE", 20, 0x32c8, 0x18c8);
	check_debug_directory_entry(*debug[2], "IMAGE_DEBUG_TYPE_POGO", 632, 0x32dc, 0x18dc);
	check_debug_directory_entry(*debug[3], "IMAGE_DEBUG_TYPE_ILTCG", 0, 0, 0);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(parse_config)
{
	mana::PE pe("testfiles/manatest.exe");

	auto pconfig = pe.get_config();
	BOOST_ASSERT(pconfig);
	auto config = *pconfig;
	
	BOOST_CHECK_EQUAL(config.Size, 0x5c);
	BOOST_CHECK_EQUAL(config.TimeDateStamp, 0);
	BOOST_CHECK_EQUAL(config.MajorVersion, 0);
	BOOST_CHECK_EQUAL(config.MinorVersion, 0);
	BOOST_CHECK_EQUAL(config.GlobalFlagsClear, 0);
	BOOST_CHECK_EQUAL(config.GlobalFlagsSet, 0);
	BOOST_CHECK_EQUAL(config.CriticalSectionDefaultTimeout, 0);
	BOOST_CHECK_EQUAL(config.DeCommitFreeBlockThreshold, 0);
	BOOST_CHECK_EQUAL(config.DeCommitTotalFreeThreshold, 0);
	BOOST_CHECK_EQUAL(config.LockPrefixTable, 0);
	BOOST_CHECK_EQUAL(config.MaximumAllocationSize, 0);
	BOOST_CHECK_EQUAL(config.VirtualMemoryThreshold, 0);
	BOOST_CHECK_EQUAL(config.ProcessAffinityMask, 0);
	BOOST_CHECK_EQUAL(config.ProcessHeapFlags, 0);
	BOOST_CHECK_EQUAL(config.CSDVersion, 0);
	BOOST_CHECK_EQUAL(config.Reserved1, 0);
	BOOST_CHECK_EQUAL(config.EditList, 0);
	BOOST_CHECK_EQUAL(config.SecurityCookie, 0x404004);
	BOOST_CHECK_EQUAL(config.SEHandlerTable, 0x403270);
	BOOST_CHECK_EQUAL(config.SEHandlerCount, 4);
}

BOOST_AUTO_TEST_CASE(parse_size_only_load_config)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	write_u32(bytes, 0x1810, 4);
	write_u32(bytes, 0x01bc, 4);
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "short-load-config.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	const auto config = pe->get_config();
	BOOST_REQUIRE(config);
	BOOST_CHECK_EQUAL(config->Size, 4);
	BOOST_CHECK_EQUAL(config->SecurityCookie, 0);
}

BOOST_AUTO_TEST_CASE(limit_nonlegacy_load_config_to_declared_directory)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	write_u32(bytes, 0x01bc, 66);
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "partial-field.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	const auto config = pe->get_config();
	BOOST_REQUIRE(config);
	BOOST_CHECK_EQUAL(config->SecurityCookie, 0x404004);
	BOOST_CHECK_EQUAL(config->SEHandlerTable, 0);
	BOOST_CHECK_EQUAL(config->SEHandlerCount, 0);
}

BOOST_AUTO_TEST_CASE(parse_full_load_config_when_directory_extent_allows_it)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	write_u32(bytes, 0x01bc, 0x5c);
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "full-load-config.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	const auto config = pe->get_config();
	BOOST_REQUIRE(config);
	BOOST_CHECK_EQUAL(config->SEHandlerTable, 0x403270);
	BOOST_CHECK_EQUAL(config->SEHandlerCount, 4);
}

BOOST_AUTO_TEST_CASE(reject_load_config_internal_size_below_size_field)
{
	auto bytes = read_binary_file("testfiles/manatest.exe");
	write_u32(bytes, 0x1810, 3);
	ErrorCapture errors;
	auto pe = mana::PE::create_from_bytes(bytes.data(), bytes.size(), "invalid-load-config.exe");
	BOOST_REQUIRE(pe && pe->is_valid());
	BOOST_CHECK(pe->get_config() == nullptr);
	BOOST_CHECK_NE(errors.str().find("IMAGE_LOAD_CONFIG_DIRECTORY"), std::string::npos);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(detect_architecture)
{
	mana::PE pe86("testfiles/manatest.exe");
	BOOST_CHECK(pe86.get_architecture() == mana::PE::x86);
	mana::PE pe64("testfiles/manatest3.exe");
	BOOST_CHECK(pe64.get_architecture() == mana::PE::x64);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(parse_tls)
{
	mana::PE pe("testfiles/manatest3.exe");
	auto tls = pe.get_tls();
	BOOST_ASSERT(tls != nullptr);

	BOOST_CHECK_EQUAL(tls->StartAddressOfRawData,					0x140007000);
	BOOST_CHECK_EQUAL(tls->EndAddressOfRawData,						0x140007001);
	BOOST_CHECK_EQUAL(tls->AddressOfIndex,							0x140005098);
	BOOST_CHECK_EQUAL(tls->AddressOfCallbacks,						0x140003228);
	BOOST_CHECK_EQUAL(tls->SizeOfZeroFill,							0);
	BOOST_CHECK_EQUAL(*nt::translate_to_flag(tls->Characteristics,	nt::SECTION_CHARACTERISTICS), "IMAGE_SCN_ALIGN_1BYTES");
	BOOST_ASSERT(tls->Callbacks.size() == 1);
	BOOST_CHECK_EQUAL(tls->Callbacks[0],							0x140001070);

	mana::PE control("testfiles/manatest.exe");
	tls = control.get_tls();
	BOOST_CHECK(tls == nullptr);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(parse_delayed_imports)
{
	mana::PE pe("testfiles/manatest3.exe");
	auto dldt = pe.get_delay_load_table();
	BOOST_ASSERT(dldt != nullptr);

	BOOST_CHECK_EQUAL(dldt->Attributes,					1);
	BOOST_CHECK_EQUAL(dldt->NameStr,					"ADVAPI32.dll");
	BOOST_CHECK_EQUAL(dldt->ModuleHandle,				0x5050);
	BOOST_CHECK_EQUAL(dldt->DelayImportAddressTable,	0x5038);
	BOOST_CHECK_EQUAL(dldt->DelayImportNameTable,		0x3ab0);
	BOOST_CHECK_EQUAL(dldt->BoundDelayImportTable,		0x3ad8);
	BOOST_CHECK_EQUAL(dldt->UnloadDelayImportTable,		0);
	BOOST_CHECK_EQUAL(dldt->TimeStamp,					0);

	auto delay_loaded_import = pe.find_imports("CryptAcquireContextW");
	BOOST_ASSERT(delay_loaded_import->size() == 1);
	BOOST_CHECK_EQUAL(delay_loaded_import->at(0), "CryptAcquireContextW");

	// Also check the underlying structure. First find the corresponding ImportedLibrary object.
	auto imports = pe.get_imports();
	BOOST_ASSERT(imports != nullptr);
	mana::pImportedLibrary lib;
	for (auto it = imports->begin() ; it != imports->end() ; ++it)
	{
		pString s = (*it)->get_name();
		if (s != nullptr && *s == "ADVAPI32.dll")
		{
			lib = *it;
			break;
		}
	}

	BOOST_ASSERT(lib != nullptr);
	BOOST_CHECK_EQUAL(lib->get_type(), mana::ImportedLibrary::DELAY_LOADED);
	BOOST_CHECK(lib->get_image_import_descriptor() == nullptr); // No image import descriptor for delay-loaded DLLs.
	BOOST_CHECK_EQUAL(lib->get_imports()->size(), 1);
	BOOST_REQUIRE(!imports->empty());
	BOOST_CHECK(imports->back() == lib);
	BOOST_CHECK_EQUAL(imports->back()->get_imports()->front()->Name,
		"CryptAcquireContextW");
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(parse_overlay)
{
    mana::PE pe("testfiles/manatest3.exe");
    auto overlay = pe.get_overlay_bytes();
    BOOST_ASSERT(overlay);
    std::string s(overlay->begin(), overlay->end());
    BOOST_CHECK_EQUAL(s, "Overlay Bytes :)");

    overlay = pe.get_overlay_bytes(8);
    BOOST_ASSERT(overlay);
    std::string s2(overlay->begin(), overlay->end());
    BOOST_CHECK_EQUAL(s2, "Overlay ");

    overlay = pe.get_overlay_bytes(0);
    BOOST_ASSERT(!overlay);
}

// ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(rich_compiler_ids)
{
	for (int id = 0; id <= 0x10E; ++id) {
		BOOST_CHECK_EQUAL(nt::COMP_ID_TYPE.count(id), 1u);
	}
	BOOST_CHECK_EQUAL(nt::COMP_ID_TYPE.at(0x091), "Linker");
	BOOST_CHECK_EQUAL(nt::COMP_ID_TYPE.at(0x094), "Resource objects");
	BOOST_CHECK_EQUAL(nt::COMP_ID_TYPE.at(0x0DD), "Imports");
	BOOST_CHECK_EQUAL(nt::COMP_ID_TYPE.at(0x0ED), "Resource objects");
	BOOST_CHECK_EQUAL(nt::COMP_ID_TYPE.at(0x0E5), "C++ objects (LTCG)");

	BOOST_CHECK_EQUAL(nt::rich_build_name(0x06E, 50727), "VS2005 build 50727");
	BOOST_CHECK_EQUAL(nt::rich_build_name(0x0CC, 50727), "VS2012 build 50727");
	BOOST_CHECK_EQUAL(nt::rich_build_name(0x105, 0x5B6E), "VS2015 toolset build 23406");
	BOOST_CHECK_EQUAL(nt::rich_build_name(0x105, 27050), "VS2017 v15.9.55 compiler 27050");
	BOOST_CHECK_EQUAL(nt::rich_build_name(0x104, 35717), "VS2026 v18.0.0 build 35717");
	BOOST_CHECK_EQUAL(nt::rich_build_name(0x102, 35207), "VS2022 v17.14.0 build 35207");
	BOOST_CHECK_EQUAL(nt::rich_build_name(0x104, 37029), "VS2026 v18.12.1 build 37029");
	BOOST_CHECK_EQUAL(nt::rich_build_name(0x105, 65535), "65535");

	BOOST_CHECK_EQUAL(nt::rich_build_name(0x07F, 50727), "50727");
	BOOST_CHECK_EQUAL(nt::rich_build_name(0x105, 29913),
		"VS2019 Update 9 (16.9.2-3) compiler 29913 / VS 2015/2017/2019 runtime 29913");
	BOOST_CHECK_EQUAL(nt::rich_build_name(0x104, 32532),
		"VS2022 Update 6 (17.6.0) compiler 32532 / VS 2015-2022 runtime 32532");

	for (const auto& entry : nt::COMP_ID_PRODID) {
		const auto& candidate = entry.second;
		BOOST_CHECK_LE(candidate.min_product_id, candidate.max_product_id);
		for (auto product : {candidate.min_product_id, candidate.max_product_id}) {
			// Ranges for the same description must not overlap.
			const auto names = nt::rich_build_name(product, entry.first);
			BOOST_CHECK_NE(names.find(candidate.description), std::string::npos);
			BOOST_CHECK_EQUAL(names.find(candidate.description), names.rfind(candidate.description));
		}
	}
}

BOOST_AUTO_TEST_CASE(parse_rich_header)
{
	mana::PE pe("testfiles/manatest.exe");
	auto rich = pe.get_rich_header();
	BOOST_ASSERT(rich != nullptr);
	BOOST_CHECK_EQUAL(rich->xor_key, 0x374baddd);
	BOOST_CHECK_EQUAL(rich->file_offset, 0x80);
	BOOST_CHECK_EQUAL(rich->values.size(), 11);

	BOOST_CHECK_EQUAL(std::get<0>(rich->values.at(0)),  0);
	BOOST_CHECK_EQUAL(std::get<1>(rich->values.at(0)),  0);
	BOOST_CHECK_EQUAL(std::get<2>(rich->values.at(0)),  0);
	BOOST_CHECK_EQUAL(std::get<0>(rich->values.at(1)),  0x0093);
	BOOST_CHECK_EQUAL(std::get<1>(rich->values.at(1)),  0x7809);
	BOOST_CHECK_EQUAL(std::get<2>(rich->values.at(1)),  0xa);
	BOOST_CHECK_EQUAL(std::get<0>(rich->values.at(2)),  0x0103);
	BOOST_CHECK_EQUAL(std::get<1>(rich->values.at(2)),  0x5b6e);
	BOOST_CHECK_EQUAL(std::get<2>(rich->values.at(2)),  1);
	BOOST_CHECK_EQUAL(std::get<0>(rich->values.at(3)),  0x105);
	BOOST_CHECK_EQUAL(std::get<1>(rich->values.at(3)),  0x5b6e);
	BOOST_CHECK_EQUAL(std::get<2>(rich->values.at(3)),  17);
	BOOST_CHECK_EQUAL(std::get<0>(rich->values.at(10)), 0x0102);
	BOOST_CHECK_EQUAL(std::get<1>(rich->values.at(10)), 0x5bd2);
	BOOST_CHECK_EQUAL(std::get<2>(rich->values.at(10)), 1);
}

// ----------------------------------------------------------------------------
BOOST_AUTO_TEST_SUITE_END()
// ----------------------------------------------------------------------------
