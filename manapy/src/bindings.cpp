#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

#include <memory>
#include <mutex>

#include <algorithm>
#include <climits>
#include <cstring>
#include <iterator>
#include <tuple>

#include "hash-library/cryptocurrency.h"
#include "hash-library/hashes.h"
#include "hash-library/ssdeep.h"
#include "manape/imported_library.h"
#include "manape/nt_values.h"
#include "manape/pe.h"
#include "manape/pe_structs.h"
#include "manape/resources.h"
#include "manape/section.h"
#include "manape/utils.h"
#include "manacommons/base64.h"
#include "manacommons/color.h"
#include "manacommons/escape.h"
#include "manacommons/utf8/utf8.h"
#include "import_hash.h"

namespace py = pybind11;

PYBIND11_DECLARE_HOLDER_TYPE(T, std::shared_ptr<T>);

#include "output_formatter.h"

void bind_analysis(py::module_& module);
extern std::mutex analysis_mutex;

namespace {

py::bytes bytes_from_vector(const std::vector<std::uint8_t>& data)
{
	if (data.empty()) {
		return py::bytes();
	}
	return py::bytes(reinterpret_cast<const char*>(data.data()), data.size());
}

py::bytes bytes_from_shared(const mana::shared_bytes& data)
{
	if (!data || data->empty()) {
		return py::bytes();
	}
	return py::bytes(reinterpret_cast<const char*>(data->data()), data->size());
}

py::bytes bytes_from_array(const std::uint8_t* data, size_t size)
{
	if (!data || size == 0) {
		return py::bytes();
	}
	return py::bytes(reinterpret_cast<const char*>(data), size);
}

std::vector<std::uint8_t> to_byte_vector(const py::object& obj)
{
	if (py::isinstance<py::bytes>(obj)) {
		std::string data = obj.cast<std::string>();
		return std::vector<std::uint8_t>(data.begin(), data.end());
	}

	try {
		py::buffer buffer(obj);
		py::buffer_info info = buffer.request();
		if (info.itemsize != 1) {
			throw py::type_error("Expected a bytes-like object with itemsize 1");
		}
		auto* ptr = static_cast<const unsigned char*>(info.ptr);
		return std::vector<std::uint8_t>(ptr, ptr + info.size);
	} catch (const py::error_already_set&) {
		throw py::type_error("Expected bytes, bytearray, or buffer");
	}
}

py::dict to_dict(const mana::image_data_directory& dir)
{
	py::dict d;
	d["virtual_address"] = dir.VirtualAddress;
	d["size"] = dir.Size;
	return d;
}

py::dict to_dict(const mana::dos_header& h)
{
	py::dict d;
	d["e_magic"] = bytes_from_array(h.e_magic, sizeof(h.e_magic));
	d["e_cblp"] = h.e_cblp;
	d["e_cp"] = h.e_cp;
	d["e_crlc"] = h.e_crlc;
	d["e_cparhdr"] = h.e_cparhdr;
	d["e_minalloc"] = h.e_minalloc;
	d["e_maxalloc"] = h.e_maxalloc;
	d["e_ss"] = h.e_ss;
	d["e_sp"] = h.e_sp;
	d["e_csum"] = h.e_csum;
	d["e_ip"] = h.e_ip;
	d["e_cs"] = h.e_cs;
	d["e_lfarlc"] = h.e_lfarlc;
	d["e_ovno"] = h.e_ovno;
	d["e_res"] = py::make_tuple(h.e_res[0], h.e_res[1], h.e_res[2], h.e_res[3]);
	d["e_oemid"] = h.e_oemid;
	d["e_oeminfo"] = h.e_oeminfo;
	d["e_res2"] = py::make_tuple(h.e_res2[0], h.e_res2[1], h.e_res2[2], h.e_res2[3], h.e_res2[4],
	                             h.e_res2[5], h.e_res2[6], h.e_res2[7], h.e_res2[8], h.e_res2[9]);
	d["e_lfanew"] = h.e_lfanew;
	return d;
}

py::dict to_dict(const mana::pe_header& h)
{
	py::dict d;
	d["signature"] = bytes_from_array(h.Signature, sizeof(h.Signature));
	d["machine"] = h.Machine;
	d["number_of_sections"] = h.NumberofSections;
	d["time_date_stamp"] = h.TimeDateStamp;
	d["pointer_to_symbol_table"] = h.PointerToSymbolTable;
	d["number_of_symbols"] = h.NumberOfSymbols;
	d["size_of_optional_header"] = h.SizeOfOptionalHeader;
	d["characteristics"] = h.Characteristics;
	return d;
}

py::dict to_dict(const mana::image_optional_header& h)
{
	py::dict d;
	d["magic"] = h.Magic;
	d["major_linker_version"] = h.MajorLinkerVersion;
	d["minor_linker_version"] = h.MinorLinkerVersion;
	d["size_of_code"] = h.SizeOfCode;
	d["size_of_initialized_data"] = h.SizeOfInitializedData;
	d["size_of_uninitialized_data"] = h.SizeOfUninitializedData;
	d["address_of_entry_point"] = h.AddressOfEntryPoint;
	d["base_of_code"] = h.BaseOfCode;
	d["base_of_data"] = h.BaseOfData;
	d["image_base"] = h.ImageBase;
	d["section_alignment"] = h.SectionAlignment;
	d["file_alignment"] = h.FileAlignment;
	d["major_os_version"] = h.MajorOperatingSystemVersion;
	d["minor_os_version"] = h.MinorOperatingSystemVersion;
	d["major_image_version"] = h.MajorImageVersion;
	d["minor_image_version"] = h.MinorImageVersion;
	d["major_subsystem_version"] = h.MajorSubsystemVersion;
	d["minor_subsystem_version"] = h.MinorSubsystemVersion;
	d["win32_version_value"] = h.Win32VersionValue;
	d["size_of_image"] = h.SizeOfImage;
	d["size_of_headers"] = h.SizeOfHeaders;
	d["checksum"] = h.Checksum;
	d["subsystem"] = h.Subsystem;
	d["dll_characteristics"] = h.DllCharacteristics;
	d["sizeof_stack_reserve"] = h.SizeofStackReserve;
	d["sizeof_stack_commit"] = h.SizeofStackCommit;
	d["sizeof_heap_reserve"] = h.SizeofHeapReserve;
	d["sizeof_heap_commit"] = h.SizeofHeapCommit;
	d["loader_flags"] = h.LoaderFlags;
	d["number_of_rva_and_sizes"] = h.NumberOfRvaAndSizes;

	py::list dirs;
	for (size_t i = 0; i < 0x10; ++i) {
		dirs.append(to_dict(h.directories[i]));
	}
	d["directories"] = dirs;
	return d;
}

py::dict bound_dict(const mana::bound_module& entry)
{
    py::dict result;
    result["offset"] = entry.offset;
    result["timestamp"] = entry.timestamp;
    result["name"] = py::bytes(entry.name);
    result["name_offset"] = entry.name_offset;
    result["count"] = entry.count;
    py::list refs;
    for (const auto& ref : entry.forwarders) refs.append(bound_dict(ref));
    result["forwarders"] = refs;
    return result;
}

py::dict arm64_unwind(const mana::arm64_unwind_info& info)
{
    py::dict data;
    data["offset"] = info.offset;
    data["flag"] = info.flag;
    data["function_length"] = info.length;
    if (info.flag) {
        data["integer_registers"] = info.integer_registers;
        data["float_registers"] = info.float_registers;
        data["homes_parameters"] = info.homes_parameters;
        data["chain_return"] = info.chain_return;
        data["frame_size"] = info.frame_size;
    } else {
        data["version"] = 0;
        data["handler"] = info.handler;
        data["single_epilog_index"] = info.single_epilog_index;
        data["epilogs"] = info.epilogs;
        data["bytecode"] = py::bytes(reinterpret_cast<const char*>(info.bytecode.data()), info.bytecode.size());
        py::list codes;
        for (const auto& code : info.codes)
            codes.append(py::make_tuple(code.index, code.size, code.operation, code.allocation));
        data["codes"] = codes;
    }
    return data;
}

py::list exceptions(const mana::PE& pe)
{
    py::list result;
    py::dict shared;
    for (const auto& entry : pe.get_exceptions()) {
        py::dict item;
        item["offset"] = entry.offset;
        item["begin_address"] = entry.begin;
        item["end_address"] = entry.end;
        item["unwind_data"] = entry.unwind_data();
        item["unwind_info"] = py::none();
        if (entry.arm64 && entry.arm64->flag) {
            item["architecture"] = "arm64";
            item["unwind_info"] = arm64_unwind(*entry.arm64);
        } else if (entry.arm64) {
            item["architecture"] = "arm64";
            py::int_ key(entry.arm64->offset);
            if (!shared.contains(key)) shared[key] = arm64_unwind(*entry.arm64);
            item["unwind_info"] = shared[key];
        } else if (entry.unwind) {
            const auto& info = *entry.unwind;
            py::int_ key(entry.unwind_rva);
            if (!shared.contains(key)) {
                py::dict data;
                data["offset"] = info.offset;
                data["version"] = info.version;
                data["flags"] = info.flags;
                data["size_of_prolog"] = info.prolog;
                data["frame_register"] = info.frame_register;
                data["frame_offset"] = info.frame_offset;
                data["slots"] = info.slots;
                py::list codes;
                for (const auto& code : info.codes) {
                    codes.append(py::make_tuple(code.slot, code.opcode, code.operand,
                        code.code_offset, code.extra_slots, code.value, code.first_epilog));
                }
                data["codes"] = codes;
                data["handler"] = info.handler;
                data["chained_begin"] = info.chained_begin;
                data["chained_end"] = info.chained_end;
                data["chained_unwind"] = info.chained_unwind;
                shared[key] = data;
            }
            item["unwind_info"] = shared[key];
        }
        result.append(item);
    }
    return result;
}

py::dict to_dict(const mana::debug_directory_entry& e)
{
	py::dict d;
	d["characteristics"] = e.Characteristics;
	d["time_date_stamp"] = e.TimeDateStamp;
	d["major_version"] = e.MajorVersion;
	d["minor_version"] = e.MinorVersion;
	d["type"] = e.Type;
	d["sizeof_data"] = e.SizeofData;
	d["address_of_raw_data"] = e.AddressOfRawData;
	d["pointer_to_raw_data"] = e.PointerToRawData;
	// CodeView paths can use a legacy code page. Keep the original bytes
    // available through the PdbFileName field of the directory view.
    d["filename"] = py::bytes(e.Filename).attr("decode")("utf-8", "replace");
    d["offset"] = e.FileOffset;
    d["payload_decoded"] = e.PayloadDecoded;
    if (e.PayloadDecoded && e.Type == 12) {
        if (e.SizeofData == 16)
            d["vc_feature"] = py::make_tuple(e.PreVC11, e.C_Cpp, e.GS, e.SDL);
        else
            d["vc_feature"] = py::make_tuple(e.PreVC11, e.C_Cpp, e.GS, e.SDL, e.GuardN);
    } else if (e.PayloadDecoded && e.Type == 20) {
        d["ex_dll_characteristics"] = e.ExDllCharacteristics;
    } else if (e.PayloadDecoded && e.Type == 13) {
        d["pogo_signature"] = py::bytes(reinterpret_cast<const char*>(&e.PogoSignature), 4);
        py::list entries;
        for (const auto& c : e.Contributions)
            entries.append(py::make_tuple(c.offset, c.rva, c.size, py::bytes(c.name)));
        d["contributions"] = entries;
    }
    if (e.Signature) {
        d["age"] = e.Age;
        if (e.Signature == 0x53445352) {
            d["signature"] = "RSDS";
            d["guid"] = bytes_from_array(e.Guid, sizeof(e.Guid));
        } else {
            d["signature"] = "NB10";
            d["pdb_offset"] = e.PdbOffset;
            d["pdb_timestamp"] = e.PdbTimeDateStamp;
        }
    }
	return d;
}

py::dict to_dict(const mana::image_base_relocation& r)
{
	py::dict d;
	d["offset"] = r.FileOffset;
	d["page_rva"] = r.PageRVA;
	d["block_size"] = r.BlockSize;
	d["types_offsets"] = r.TypesOffsets;
	return d;
}

py::dict to_dict(const mana::image_tls_directory& t)
{
	py::dict d;
	d["offset"] = t.FileOffset;
	d["start_address_of_raw_data"] = t.StartAddressOfRawData;
	d["end_address_of_raw_data"] = t.EndAddressOfRawData;
	d["address_of_index"] = t.AddressOfIndex;
	d["address_of_callbacks"] = t.AddressOfCallbacks;
	d["size_of_zero_fill"] = t.SizeOfZeroFill;
	d["characteristics"] = t.Characteristics;
	d["callbacks"] = t.Callbacks;
	return d;
}

py::dict to_dict(const mana::win_certificate& c)
{
	py::dict d;
	d["length"] = c.Length;
	d["revision"] = c.Revision;
	d["offset"] = c.FileOffset;
	d["certificate_type"] = c.CertificateType;
	d["certificate"] = bytes_from_vector(c.Certificate);
	return d;
}

py::dict to_dict(const mana::image_load_config_code_integrity& c)
{
	py::dict d;
	d["flags"] = c.Flags;
	d["catalog"] = c.Catalog;
	d["catalog_offset"] = c.CatalogOffset;
	d["reserved"] = c.Reserved;
	return d;
}

py::dict to_dict(const mana::image_load_config_directory& c)
{
	py::dict d;
	d["size"] = c.Size;
	d["offset"] = c.FileOffset;
	d["parsed_size"] = c.ParsedSize;
	d["time_date_stamp"] = c.TimeDateStamp;
	d["major_version"] = c.MajorVersion;
	d["minor_version"] = c.MinorVersion;
	d["global_flags_clear"] = c.GlobalFlagsClear;
	d["global_flags_set"] = c.GlobalFlagsSet;
	d["critical_section_default_timeout"] = c.CriticalSectionDefaultTimeout;
	d["decommit_free_block_threshold"] = c.DeCommitFreeBlockThreshold;
	d["decommit_total_free_threshold"] = c.DeCommitTotalFreeThreshold;
	d["lock_prefix_table"] = c.LockPrefixTable;
	d["maximum_allocation_size"] = c.MaximumAllocationSize;
	d["virtual_memory_threshold"] = c.VirtualMemoryThreshold;
	d["process_affinity_mask"] = c.ProcessAffinityMask;
	d["process_heap_flags"] = c.ProcessHeapFlags;
	d["csd_version"] = c.CSDVersion;
	d["reserved1"] = c.Reserved1;
	d["edit_list"] = c.EditList;
	d["security_cookie"] = c.SecurityCookie;
	d["se_handler_table"] = c.SEHandlerTable;
	d["se_handler_count"] = c.SEHandlerCount;
	d["guard_cf_check_function_pointer"] = c.GuardCFCheckFunctionPointer;
	d["guard_cf_dispatch_function_pointer"] = c.GuardCFDispatchFunctionPointer;
	d["guard_cf_function_table"] = c.GuardCFFunctionTable;
	d["guard_cf_function_count"] = c.GuardCFFunctionCount;
	d["guard_flags"] = c.GuardFlags;
	d["code_integrity"] = to_dict(c.CodeIntegrity);
	d["guard_address_taken_iat_entry_table"] = c.GuardAddressTakenIatEntryTable;
	d["guard_address_taken_iat_entry_count"] = c.GuardAddressTakenIatEntryCount;
	d["guard_long_jump_target_table"] = c.GuardLongJumpTargetTable;
	d["guard_long_jump_target_count"] = c.GuardLongJumpTargetCount;
	d["dynamic_value_reloc_table"] = c.DynamicValueRelocTable;
	d["chpe_metadata_pointer"] = c.CHPEMetadataPointer;
	d["guard_rf_failure_routine"] = c.GuardRFFailureRoutine;
	d["guard_rf_failure_routine_function_pointer"] = c.GuardRFFailureRoutineFunctionPointer;
	d["dynamic_value_reloc_table_offset"] = c.DynamicValueRelocTableOffset;
	d["dynamic_value_reloc_table_section"] = c.DynamicValueRelocTableSection;
	d["reserved2"] = c.Reserved2;
	d["guard_rf_verify_stack_pointer_function_pointer"] = c.GuardRFVerifyStackPointerFunctionPointer;
	d["hot_patch_table_offset"] = c.HotPatchTableOffset;
	d["reserved3"] = c.Reserved3;
	d["enclave_configuration_pointer"] = c.EnclaveConfigurationPointer;
	d["volatile_metadata_pointer"] = c.VolatileMetadataPointer;
	d["guard_eh_continuation_table"] = c.GuardEHContinuationTable;
	d["guard_eh_continuation_count"] = c.GuardEHContinuationCount;
	d["guard_xfg_check_function_pointer"] = c.GuardXFGCheckFunctionPointer;
	d["guard_xfg_dispatch_function_pointer"] = c.GuardXFGDispatchFunctionPointer;
	d["guard_xfg_table_dispatch_function_pointer"] = c.GuardXFGTableDispatchFunctionPointer;
	d["cast_guard_os_determined_failure_mode"] = c.CastGuardOsDeterminedFailureMode;
	d["guard_memcpy_function_pointer"] = c.GuardMemcpyFunctionPointer;
	return d;
}

py::dict to_dict(const mana::delay_load_directory_table& dldt)
{
	py::dict d;
	d["offset"] = dldt.FileOffset;
	d["attributes"] = dldt.Attributes;
	d["name"] = dldt.Name;
	d["module_handle"] = dldt.ModuleHandle;
	d["delay_import_address_table"] = dldt.DelayImportAddressTable;
	d["delay_import_name_table"] = dldt.DelayImportNameTable;
	d["bound_delay_import_table"] = dldt.BoundDelayImportTable;
	d["unload_delay_import_table"] = dldt.UnloadDelayImportTable;
	d["time_stamp"] = dldt.TimeStamp;
	d["name_str"] = dldt.NameStr;
	return d;
}

py::dict to_dict(const mana::rich_header& r)
{
	py::dict d;
	d["xor_key"] = r.xor_key;
	d["file_offset"] = r.file_offset;
	py::list values;
	for (const auto& entry : r.values) {
		values.append(py::make_tuple(std::get<0>(entry), std::get<1>(entry), std::get<2>(entry)));
	}
	d["values"] = values;
	return d;
}

py::dict to_dict(const mana::vs_version_info_header& header)
{
	py::dict d;
	d["length"] = header.Length;
	d["value_length"] = header.ValueLength;
	d["type"] = header.Type;
	d["key"] = header.Key;
	d["offset"] = header.FileOffset;
	d["value_offset"] = header.ValueOffset;
	return d;
}

py::dict to_dict(const mana::fixed_file_info& info)
{
	py::dict d;
	d["signature"] = info.Signature;
	d["struct_version"] = info.StructVersion;
	d["file_version_ms"] = info.FileVersionMS;
	d["file_version_ls"] = info.FileVersionLS;
	d["product_version_ms"] = info.ProductVersionMS;
	d["product_version_ls"] = info.ProductVersionLS;
	d["file_flags_mask"] = info.FileFlagsMask;
	d["file_flags"] = info.FileFlags;
	d["file_os"] = info.FileOs;
	d["file_type"] = info.FileType;
	d["file_subtype"] = info.FileSubtype;
	d["file_date_ms"] = info.FileDateMS;
	d["file_date_ls"] = info.FileDateLS;
	return d;
}

py::list relocation_blocks(const std::vector<mana::relocation_block>& blocks, std::uint64_t symbol)
{
    py::list result;
    for (const auto& block : blocks) {
        py::list entries;
        for (const auto& entry : block.entries) {
            if (symbol == 3)
                entries.append(py::make_tuple(entry.page_offset(), int(entry.indirect_call()), entry.iat_index()));
            else if (symbol == 4)
                entries.append(py::make_tuple(entry.page_offset(), int(entry.indirect_call()),
                    int(entry.rex_w()), int(entry.cfg_check()), entry.raw >> 15));
            else if (symbol == 5)
                entries.append(py::make_tuple(entry.page_offset(), entry.register_number()));
            else entries.append(entry.raw);
        }
        result.append(py::make_tuple(block.offset, block.page_rva, block.size, entries));
    }
    return result;
}

py::dict resource_tree(const mana::image_resource_directory& dir)
{
	py::dict result;
	result["offset"] = dir.FileOffset;
	result["characteristics"] = dir.Characteristics;
	result["timestamp"] = dir.TimeDateStamp;
	result["major"] = dir.MajorVersion;
	result["minor"] = dir.minorVersion;
	result["named"] = dir.NumberOfNamedEntries;
	result["ids"] = dir.NumberOfIdEntries;
	py::list entries;
	for (const auto& entry : dir.Entries) {
		if (!entry->Directory && !entry->Data) continue;
		py::dict item;
		item["offset"] = entry->FileOffset;
		item["name_or_id"] = entry->NameOrId;
		item["name"] = entry->NameStr;
		item["target"] = entry->OffsetToData;
		if (entry->Directory) item["directory"] = resource_tree(*entry->Directory);
		if (entry->Data) {
			const auto& leaf = *entry->Data;
			py::dict data;
			data["offset"] = leaf.FileOffset;
			data["rva"] = leaf.OffsetToData;
			data["size"] = leaf.Size;
			data["code_page"] = leaf.Codepage;
			data["reserved"] = leaf.Reserved;
			item["data"] = data;
		}
		entries.append(item);
	}
	result["entries"] = entries;
	return result;
}

py::list version_children(const std::vector<mana::version_block>& blocks)
{
	py::list result;
	for (const auto& block : blocks) {
		auto item = to_dict(block.Header);
		item["children"] = version_children(block.Children);
		item["text"] = block.Text;
		item["translations"] = block.Translations;
		result.append(item);
	}
	return result;
}

py::dict to_dict(const mana::version_info& info)
{
	py::dict d;
	d["header"] = to_dict(info.Header);
	d["children"] = version_children(info.Children);
	if (info.Value) {
		d["value"] = to_dict(*info.Value);
	} else {
		d["value"] = py::none();
	}
	d["language"] = info.Language;
	py::list string_table;
	for (const auto& entry : info.StringTable) {
		if (!entry) {
			string_table.append(py::none());
			continue;
		}
		string_table.append(py::make_tuple(entry->first, entry->second));
	}
	d["string_table"] = string_table;
	return d;
}

template<typename Parse>
py::object version_result(Parse parse)
{
	std::vector<std::string> warnings;
	utils::DiagnosticScope diagnostics(warnings);
	auto info = parse();
	if (!info) return py::none();
	auto result = to_dict(*info);
	result["warnings"] = warnings;
	return result;
}

py::list string_list(const std::shared_ptr<const std::vector<std::string> >& strings)
{
	py::list out;
	if (!strings) {
		return out;
	}
	for (const auto& s : *strings) {
		out.append(s);
	}
	return out;
}

py::object string_or_none(const std::shared_ptr<std::string>& value)
{
	if (!value) {
		return py::none();
	}
	return py::cast(*value);
}

py::bytes utf16_to_utf8_bytes(const std::wstring& input)
{
	std::string out;
	if (sizeof(wchar_t) == 2) {
		utf8::utf16to8(input.begin(), input.end(), std::back_inserter(out));
	} else {
		utf8::unchecked::utf32to8(input.begin(), input.end(), std::back_inserter(out));
	}
	return py::bytes(out);
}

} // namespace

PYBIND11_MODULE(_manalyze, m)
{
	m.doc() = "Manalyze Python bindings";
	bind_analysis(m);
	utils::set_log_level(utils::LogLevel::OFF);

	py::enum_<utils::LogLevel>(m, "LogLevel")
		.value("OFF", utils::LogLevel::OFF)
		.value("ERROR", utils::LogLevel::ERROR)
		.value("WARNING", utils::LogLevel::WARNING)
		.value("INFO", utils::LogLevel::INFO)
		.value("DEBUG", utils::LogLevel::DEBUG);

	m.def("set_log_level", [](utils::LogLevel level) {
		utils::set_log_level(level);
	});
	m.def("set_log_level", [](const std::string& level) {
		if (!utils::set_log_level_from_string(level)) {
			throw py::value_error("log level must be one of: off, error, warning, info, debug");
		}
	});
	m.def("get_log_level", []() {
		return std::string(utils::log_level_to_string(utils::get_log_level()));
	});

	py::enum_<mana::PE::PE_ARCHITECTURE>(m, "PEArchitecture")
		.value("X86", mana::PE::PE_ARCHITECTURE::x86)
		.value("X64", mana::PE::PE_ARCHITECTURE::x64)
		.value("ARM64", mana::PE::PE_ARCHITECTURE::arm64);

	py::class_<mana::import_lookup_table, mana::pimport_lookup_table>(m, "ImportEntry")
		.def_readonly("thunk_offset", &mana::import_lookup_table::ThunkOffset)
		.def_readonly("thunk_rva", &mana::import_lookup_table::ThunkRva)
		.def_readonly("iat_offset", &mana::import_lookup_table::IatOffset)
		.def_readonly("bound_address", &mana::import_lookup_table::BoundAddress)
		.def_readonly("address_of_data", &mana::import_lookup_table::AddressOfData)
		.def_readonly("hint", &mana::import_lookup_table::Hint)
		.def_readonly("name", &mana::import_lookup_table::Name);

	py::enum_<mana::ImportedLibrary::LOAD_TYPE>(m, "ImportLoadType")
		.value("STANDARD", mana::ImportedLibrary::LOAD_TYPE::STANDARD)
		.value("DELAY_LOADED", mana::ImportedLibrary::LOAD_TYPE::DELAY_LOADED);

	py::class_<mana::image_import_descriptor, mana::pimage_import_descriptor>(m, "ImageImportDescriptor")
		.def_readonly("offset", &mana::image_import_descriptor::FileOffset)
		.def_readonly("original_first_thunk", &mana::image_import_descriptor::OriginalFirstThunk)
		.def_readonly("time_date_stamp", &mana::image_import_descriptor::TimeDateStamp)
		.def_readonly("forwarder_chain", &mana::image_import_descriptor::ForwarderChain)
		.def_readonly("name", &mana::image_import_descriptor::Name)
		.def_readonly("first_thunk", &mana::image_import_descriptor::FirstThunk);

	py::class_<mana::Section, mana::pSection>(m, "Section")
		.def_static("from_header", [](std::uint32_t virtual_address,
		                              std::uint32_t size_of_raw_data,
		                              std::uint32_t virtual_size,
		                              std::uint64_t file_size,
		                              const std::string& name) {
			mana::image_section_header header = {};
			header.VirtualAddress = virtual_address;
			header.SizeOfRawData = size_of_raw_data;
			header.VirtualSize = virtual_size;
			if (!name.empty()) {
				std::memcpy(header.Name, name.data(),
				            std::min(name.size(), sizeof(header.Name)));
			}
			return std::make_shared<mana::Section>(header, mana::pFile(), file_size);
		}, py::arg("virtual_address") = 0, py::arg("size_of_raw_data") = 0,
		py::arg("virtual_size") = 0, py::arg("file_size") = 0, py::arg("name") = "")
		.def_property_readonly("name", [](const mana::Section& s) { return string_or_none(s.get_name()); })
		.def_property_readonly("virtual_size", &mana::Section::get_virtual_size)
		.def_property_readonly("virtual_address", &mana::Section::get_virtual_address)
		.def_property_readonly("size_of_raw_data", &mana::Section::get_size_of_raw_data)
		.def_property_readonly("pointer_to_raw_data", &mana::Section::get_pointer_to_raw_data)
		.def_property_readonly("pointer_to_relocations", &mana::Section::get_pointer_to_relocations)
		.def_property_readonly("pointer_to_line_numbers", &mana::Section::get_pointer_to_line_numbers)
		.def_property_readonly("number_of_relocations", &mana::Section::get_number_of_relocations)
		.def_property_readonly("number_of_line_numbers", &mana::Section::get_number_of_line_numbers)
		.def_property_readonly("characteristics", &mana::Section::get_characteristics)
		.def_property_readonly("entropy", &mana::Section::get_entropy)
		.def("raw_data", [](const mana::Section& s) { return bytes_from_shared(s.get_raw_data()); });

	py::class_<mana::Resource, mana::pResource>(m, "Resource")
		.def_property_readonly("type", [](const mana::Resource& r) { return string_or_none(r.get_type()); })
		.def_property_readonly("name", [](const mana::Resource& r) { return string_or_none(r.get_name()); })
		.def_property_readonly("language", [](const mana::Resource& r) { return string_or_none(r.get_language()); })
		.def_property_readonly("codepage", &mana::Resource::get_codepage)
		.def_property_readonly("size", &mana::Resource::get_size)
		.def_property_readonly("id", &mana::Resource::get_id)
		.def_property_readonly("offset", &mana::Resource::get_offset)
		.def_property_readonly("timestamp", &mana::Resource::get_timestamp)
		.def_property_readonly("entropy", &mana::Resource::get_entropy)
		.def("raw_data", [](const mana::Resource& r) { return bytes_from_shared(r.get_raw_data()); })
		.def("extract", [](mana::Resource& r, const std::string& path) { return r.extract(path); })
		.def("interpret_manifest", [](mana::Resource& r) -> py::object {
			auto res = r.interpret_as<mana::pString>();
			if (!res) {
				return py::none();
			}
			return py::cast(*res);
		})
		.def("interpret_string_table", [](mana::Resource& r) -> py::object {
			auto res = r.interpret_as<mana::const_shared_strings>();
			if (!res) {
				return py::none();
			}
			return string_list(res);
		})
		.def("interpret_version_info", [](mana::Resource& r) -> py::object {
			return version_result([&] { return r.interpret_as<mana::pversion_info>(); });
		})
		.def("icon_extract", [](mana::Resource& r, const std::string& path,
		                        const std::vector<mana::pResource>& resources) {
			return r.icon_extract(path, resources);
		});

	py::class_<mana::ImportedLibrary, mana::pImportedLibrary>(m, "ImportedLibrary")
		.def_property_readonly("type", &mana::ImportedLibrary::get_type)
		.def_property_readonly("name", [](const mana::ImportedLibrary& lib) { return string_or_none(lib.get_name()); })
		.def_property_readonly("imports", [](const mana::ImportedLibrary& lib) {
			py::list out;
			auto imports = lib.get_imports();
			if (!imports) {
				return out;
			}
			for (const auto& entry : *imports) {
				out.append(entry);
			}
			return out;
		})
		.def_property_readonly("image_import_descriptor", [](const mana::ImportedLibrary& lib) {
			return lib.get_image_import_descriptor();
		});

	py::class_<mana::exported_function, mana::pexported_function>(m, "ExportedFunction")
		.def_readonly("name_offset", &mana::exported_function::NameOffset)
		.def_readonly("ordinal_offset", &mana::exported_function::OrdinalOffset)
		.def_readonly("address_offset", &mana::exported_function::AddressOffset)
		.def_readonly("forwarder_offset", &mana::exported_function::ForwardOffset)
		.def_property_readonly("name_bytes", [](const mana::exported_function& e) { return py::bytes(e.Name); })
		.def_property_readonly("forwarder_bytes", [](const mana::exported_function& e) { return py::bytes(e.ForwardName); })
		.def_readonly("ordinal", &mana::exported_function::Ordinal)
		.def_readonly("address", &mana::exported_function::Address)
		.def_readonly("name", &mana::exported_function::Name)
		.def_readonly("forward_name", &mana::exported_function::ForwardName);

	py::class_<mana::PE, std::shared_ptr<mana::PE>>(m, "PE")
		.def(py::init([](const std::string& path) { return mana::PE::create(path); }), py::arg("path"))
		.def(py::init([](const py::object& data, const std::string& name_hint) {
			auto bytes = to_byte_vector(data);
			return mana::PE::create_from_bytes(bytes.data(), bytes.size(), name_hint);
		}), py::arg("data"), py::arg("name_hint") = "<memory>")
		.def_static("create", &mana::PE::create)
		.def_static("create_from_bytes", [](const py::object& data, const std::string& name_hint) {
			auto bytes = to_byte_vector(data);
			return mana::PE::create_from_bytes(bytes.data(), bytes.size(), name_hint);
		}, py::arg("data"), py::arg("name_hint") = "<memory>")
		.def_static("from_bytes", [](const py::object& data, const std::string& name_hint) {
			auto bytes = to_byte_vector(data);
			return mana::PE::create_from_bytes(bytes.data(), bytes.size(), name_hint);
		}, py::arg("data"), py::arg("name_hint") = "<memory>")
		.def_property_readonly("path", [](const mana::PE& pe) { return string_or_none(pe.get_path()); })
		.def_property_readonly("filesize", &mana::PE::get_filesize)
		.def_property_readonly("architecture", &mana::PE::get_architecture)
		.def_property_readonly("is_valid", &mana::PE::is_valid)
		.def_property_readonly("section_layouts", [](const mana::PE& pe) {
			py::list result;
			for (const auto& s : pe.get_section_layouts()) {
				py::dict item;
				item["index"] = s.index;
				item["offset"] = s.header_offset;
				item["raw"] = s.raw;
				item["rva"] = s.rva;
				item["mapped_size"] = s.mapped_size;
				result.append(item);
			}
			return result;
		})
		.def_static("align_down", &mana::PE::align_down)
		.def_static("aligned_rva", &mana::PE::aligned_rva)
		.def("mapped_offset", &mana::PE::mapped_offset)
		.def("mapped_rva", &mana::PE::mapped_rva)
		.def("rva_to_offset", &mana::PE::rva_to_offset)
		.def("offset_to_rva", &mana::PE::offset_to_rva)
		.def("get_section_by_rva", &mana::PE::get_section_by_rva)
		.def("get_section_by_offset", &mana::PE::get_section_by_offset)
		.def("get_data", [](const mana::PE& pe, std::uint64_t rva, size_t size) -> py::object {
			auto data = pe.get_data(rva, size);
			if (!data) {
				return py::none();
			}
			return bytes_from_shared(data);
		}, py::arg("rva"), py::arg("size"))
		.def("get_bytes_at_offset", [](const mana::PE& pe, std::uint64_t offset, size_t size) -> py::object {
			auto data = pe.get_bytes_at_offset(offset, size);
			if (!data) {
				return py::none();
			}
			return bytes_from_shared(data);
		}, py::arg("offset"), py::arg("size"))
		.def("get_memory_mapped_image", [](const mana::PE& pe, std::uint32_t limit) {
			auto bytes = pe.get_memory_mapped_image(limit);
			if (!bytes) throw py::value_error("Cannot build bounded mapped image");
			return bytes_from_shared(bytes);
		}, py::arg("max_virtual_address") = 0x10000000)
		.def("raw_bytes", [](const mana::PE& pe, size_t size) { return bytes_from_shared(pe.get_raw_bytes(size)); },
		     py::arg("size") = static_cast<size_t>(INT_MAX))
		.def("overlay_bytes", [](const mana::PE& pe, size_t size) -> py::object {
			auto bytes = pe.get_overlay_bytes(size);
			if (!bytes) {
				return py::none();
			}
			return bytes_from_shared(bytes);
		}, py::arg("size") = static_cast<size_t>(INT_MAX))
		.def_property_readonly("dos_header", [](const mana::PE& pe) -> py::object {
			auto h = pe.get_dos_header();
			if (!h) {
				return py::none();
			}
			return to_dict(*h);
		})
		.def_property_readonly("pe_header", [](const mana::PE& pe) -> py::object {
			auto h = pe.get_pe_header();
			if (!h) {
				return py::none();
			}
			return to_dict(*h);
		})
		.def_property_readonly("optional_header", [](const mana::PE& pe) -> py::object {
			auto h = pe.get_image_optional_header();
			if (!h) {
				return py::none();
			}
			return to_dict(*h);
		})
		.def_property_readonly("sections", [](const mana::PE& pe) {
			py::list out;
			auto sections = pe.get_sections();
			if (!sections) {
				return out;
			}
			for (const auto& section : *sections) {
				out.append(section);
			}
			return out;
		})
		.def_property_readonly("imports", [](const mana::PE& pe) {
			py::list out;
			auto imports = pe.get_imports();
			if (!imports) {
				return out;
			}
			for (const auto& lib : *imports) {
				out.append(lib);
			}
			return out;
		})
		.def("imported_dlls", [](const mana::PE& pe) { return string_list(pe.get_imported_dlls()); })
		.def("count_imported_functions", &mana::PE::count_imported_functions)
		.def("imported_functions", [](const mana::PE& pe, const std::string& dll) {
			return string_list(pe.get_imported_functions(dll));
		})
		.def("find_imported_dlls", [](const mana::PE& pe, const std::string& regex, bool case_sensitive) {
			py::list out;
			auto libs = pe.find_imported_dlls(regex, case_sensitive);
			if (!libs) {
				return out;
			}
			for (const auto& lib : *libs) {
				out.append(lib);
			}
			return out;
		}, py::arg("regex"), py::arg("case_sensitive") = false)
		.def("find_imports", [](const mana::PE& pe, const std::string& func_regex,
		                         const std::optional<std::string>& dll_regex, bool case_sensitive) {
			return string_list(pe.find_imports(func_regex, dll_regex, case_sensitive));
		}, py::arg("function_regex"), py::arg("dll_regex") = py::none(), py::arg("case_sensitive") = false)
		.def_property_readonly("export_directory_offset", [](const mana::PE& pe) -> py::object {
			const auto& dir = pe.get_export_directory();
			if (!dir) return py::none();
			return py::int_(dir->FileOffset);
		})
		.def_property_readonly("has_export_directory", [](const mana::PE& pe) {
			return pe.get_export_directory().has_value();
		})
		.def_property_readonly("export_module_name", [](const mana::PE& pe) {
			const auto& dir = pe.get_export_directory();
			return py::bytes(dir ? dir->NameStr : "");
		})
		.def_property_readonly("exports", [](const mana::PE& pe) {
			py::list out;
			auto exports = pe.get_exports();
			if (!exports) {
				return out;
			}
			for (const auto& func : *exports) {
				out.append(func);
			}
			return out;
		})
		.def("parse_version_info", [](const mana::PE& pe, std::uint32_t offset, std::uint32_t size) {
			return version_result([&] { return pe.parse_version_info(offset, size); });
		}, py::arg("file_offset"), py::arg("size"))
		.def_property_readonly("resources_partial", &mana::PE::resources_partial)
		.def_property_readonly("resource_tree", [](const mana::PE& pe) -> py::object {
			const auto root = pe.get_resource_tree();
			if (!root) return py::none();
			return resource_tree(*root);
		})
		.def_property_readonly("resources", [](const mana::PE& pe) {
			py::list out;
			auto resources = pe.get_resources();
			if (!resources) {
				return out;
			}
			for (const auto& res : *resources) {
				out.append(res);
			}
			return out;
		})
		.def_property_readonly("directory_info", [](const mana::PE& pe) {
			static const char* states[] = {"absent", "unsupported", "empty", "parsed", "partial", "invalid"};
			py::list result;
			for (const auto& entry : pe.get_directory_info()) {
				py::dict item;
				item["status"] = states[static_cast<unsigned>(entry.status)];
				item["entry_offset"] = entry.entry_offset;
				item["offset"] = entry.offset;
				item["declared_slots"] = entry.declared_slots;
				item["reason"] = entry.reason.empty() ? py::none() : py::cast(entry.reason);
				item["problem_rva"] = entry.problem_rva;
				item["problem_offset"] = entry.problem_offset;
				item["limit_reached"] = entry.limit_reached;
				item["records"] = entry.records;
				result.append(item);
			}
			return result;
		})
		.def_property_readonly("diagnostics", [](const mana::PE& pe) {
			py::list result;
			for (const auto& diagnostic : pe.get_diagnostics()) {
				py::dict item;
				item["code"] = diagnostic.code;
				item["severity"] = diagnostic.error ? "error" : "warning";
				item["directory"] = diagnostic.directory;
				item["offset"] = diagnostic.offset;
				item["message"] = py::bytes(diagnostic.message).attr("decode")("utf-8", "replace");
				result.append(item);
			}
			return result;
		})
		.def_property_readonly("warnings", [](const mana::PE& pe) {
            py::list out;
            for (const auto& message : pe.get_warnings()) {
                out.append(py::bytes(message).attr("decode")("utf-8", "replace"));
            }
            return out;
        })
        .def_property_readonly("exceptions", &exceptions)
        .def_property_readonly("bound_imports", [](const mana::PE& pe) {
            py::list out;
            for (const auto& item : pe.get_bound_imports()) out.append(bound_dict(item));
            return out;
        })
        .def_property_readonly("dynamic_relocations", [](const mana::PE& pe) {
            py::list out;
            for (const auto& entry : pe.get_dynamic_relocations()) {
                py::dict item;
                item["offset"] = entry.offset;
                item["symbol"] = entry.symbol;
                item["size"] = entry.size;
                item["version"] = entry.version;
                item["header_size"] = entry.header_size;
                item["blocks"] = relocation_blocks(entry.blocks, entry.symbol);
                py::list overrides, bdd;
                for (const auto& fn : entry.overrides)
                    overrides.append(py::make_tuple(fn.offset, fn.original_rva, fn.bdd_offset,
                        fn.override_rvas, relocation_blocks(fn.blocks, 0)));
                for (const auto& node : entry.bdd)
                    bdd.append(py::make_tuple(node.offset, node.left, node.right, node.value));
                item["overrides"] = overrides;
                item["bdd"] = bdd;
                out.append(item);
            }
            return out;
        })
        .def_property_readonly("debug_info", [](const mana::PE& pe) {
			py::list out;
			auto entries = pe.get_debug_info();
			if (!entries) {
				return out;
			}
			for (const auto& entry : *entries) {
				out.append(to_dict(*entry));
			}
			return out;
		})
		.def("read_relocation_entries", &mana::PE::read_relocation_entries,
			py::arg("offset"), py::arg("size"), py::arg("width") = 2)
		.def("read_relocation_blocks", [](const mana::PE& pe, std::uint64_t offset, std::uint32_t size,
			unsigned width) {
			bool complete;
			auto blocks = pe.read_relocation_blocks(offset, size, width, complete);
			return py::make_tuple(relocation_blocks(blocks, 0), complete);
		}, py::arg("offset"), py::arg("size"), py::arg("width") = 2)
		.def_property_readonly("relocations", [](const mana::PE& pe) {
			py::list out;
			auto relocations = pe.get_relocations();
			if (!relocations) {
				return out;
			}
			for (const auto& relocation : *relocations) {
				out.append(to_dict(*relocation));
			}
			return out;
		})
		.def_property_readonly("tls", [](const mana::PE& pe) -> py::object {
			auto tls = pe.get_tls();
			if (!tls) {
				return py::none();
			}
			return to_dict(*tls);
		})
		.def_property_readonly("load_config", [](const mana::PE& pe) -> py::object {
			auto cfg = pe.get_config();
			if (!cfg) {
				return py::none();
			}
			return to_dict(*cfg);
		})
		.def_property_readonly("delay_load_tables", [](const mana::PE& pe) {
			py::list tables;
			for (const auto& table : pe.get_delay_load_tables()) tables.append(to_dict(table));
			return tables;
		})
		.def_property_readonly("delay_load_table", [](const mana::PE& pe) -> py::object {
			auto table = pe.get_delay_load_table();
			if (!table) {
				return py::none();
			}
			return to_dict(*table);
		})
		.def_property_readonly("certificates", [](const mana::PE& pe) {
			py::list out;
			auto certs = pe.get_certificates();
			if (!certs) {
				return out;
			}
			for (const auto& cert : *certs) {
				out.append(to_dict(*cert));
			}
			return out;
		})
		.def_property_readonly("rich_header", [](const mana::PE& pe) -> py::object {
			auto header = pe.get_rich_header();
			if (!header) {
				return py::none();
			}
			return to_dict(*header);
		});

	m.def("is_address_in_section", [](long long rva, const mana::pSection& section, bool check_raw_size) {
		if (rva < 0) {
			return false;
		}
		return mana::is_address_in_section(static_cast<std::uint64_t>(rva), section, check_raw_size);
	}, py::arg("rva"), py::arg("section"), py::arg("check_raw_size") = false);

	m.def("find_section", [](std::uint32_t rva, const std::vector<mana::pSection>& sections) {
		return mana::find_section(rva, sections);
	});

	py::module_ nt = m.def_submodule("nt", "PE flags and helper functions");
	nt.attr("ORDINAL_MAP") = nt::ORDINAL_MAP;
	nt.attr("PE_CHARACTERISTICS") = nt::PE_CHARACTERISTICS;
	nt.attr("MACHINE_TYPES") = nt::MACHINE_TYPES;
	nt.attr("IMAGE_OPTIONAL_HEADER_MAGIC") = nt::IMAGE_OPTIONAL_HEADER_MAGIC;
	nt.attr("SUBSYSTEMS") = nt::SUBSYSTEMS;
	nt.attr("DLL_CHARACTERISTICS") = nt::DLL_CHARACTERISTICS;
	nt.attr("SECTION_CHARACTERISTICS") = nt::SECTION_CHARACTERISTICS;
	nt.attr("RESOURCE_TYPES") = nt::RESOURCE_TYPES;
	nt.attr("LANG_IDS") = nt::LANG_IDS;
	nt.attr("CODEPAGES") = nt::CODEPAGES;
	nt.attr("FIXEDFILEINFO_FILEFLAGS") = nt::FIXEDFILEINFO_FILEFLAGS;
	nt.attr("FIXEDFILEINFO_FILEOS") = nt::FIXEDFILEINFO_FILEOS;
	nt.attr("FIXEDFILEINFO_FILETYPE") = nt::FIXEDFILEINFO_FILETYPE;
	nt.attr("FIXEDFILEINFO_FILESUBTYPE_DRV") = nt::FIXEDFILEINFO_FILESUBTYPE_DRV;
	nt.attr("FIXEDFILEINFO_FILESUBTYPE_FONT") = nt::FIXEDFILEINFO_FILESUBTYPE_FONT;
	nt.attr("DEBUG_TYPES") = nt::DEBUG_TYPES;
	nt.attr("BASE_RELOCATION_TYPES") = nt::BASE_RELOCATION_TYPES;
	nt.attr("WIN_CERTIFICATE_REVISIONS") = nt::WIN_CERTIFICATE_REVISIONS;
	nt.attr("WIN_CERTIFICATE_TYPES") = nt::WIN_CERTIFICATE_TYPES;
	nt.attr("GLOBAL_FLAGS") = nt::GLOBAL_FLAGS;
	nt.attr("HEAP_FLAGS") = nt::HEAP_FLAGS;
	nt.attr("GUARD_FLAGS") = nt::GUARD_FLAGS;
	nt.attr("COMP_ID_TYPE") = nt::COMP_ID_TYPE;
	// Keep the Python name-to-build dictionary compatible with translate_to_flag.
	py::dict rich_builds;
	for (const auto& entry : nt::COMP_ID_PRODID) {
		rich_builds[py::str(entry.second.description)] = entry.first;
	}
	nt.attr("COMP_ID_PRODID") = rich_builds;
	nt.def("rich_build_name", &nt::rich_build_name, py::arg("product"), py::arg("build"));
	nt.def("translate_to_flags", [](int value, const nt::flag_dict& dict) {
		return string_list(nt::translate_to_flags(value, dict));
	});
	nt.def("translate_to_flag", [](unsigned int value, const nt::flag_dict& dict) -> py::object {
		auto res = nt::translate_to_flag(value, dict);
		if (!res) {
			return py::none();
		}
		return py::cast(*res);
	});

	py::module_ utils_mod = m.def_submodule("utils", "Miscellaneous helpers");
	utils_mod.def("dosdate_to_string", [](std::uint32_t dosdate) -> py::object {
		auto res = utils::dosdate_to_string(dosdate);
		if (!res) {
			return py::none();
		}
		return py::cast(*res);
	});
	utils_mod.def("timestamp_to_string", [](std::uint64_t timestamp) -> py::object {
		auto res = utils::timestamp_to_string(timestamp);
		if (!res) {
			return py::none();
		}
		return py::cast(*res);
	});
	utils_mod.def("is_actually_posix", &utils::is_actually_posix, py::arg("dosdate"),
	              py::arg("pe_timestamp"), py::arg("threshold") = 0.001f);
	utils_mod.def("b64encode", [](const py::object& data) -> py::object {
		auto bytes = to_byte_vector(data);
		auto res = utils::b64encode(bytes);
		if (!res) {
			return py::none();
		}
		return py::cast(*res);
	});

	py::module_ io_mod = m.def_submodule("io", "String escaping utilities");
	io_mod.def("escape", [](const std::string& input) -> py::object {
		auto res = io::escape(input);
		if (!res) {
			return py::none();
		}
		return py::cast(*res);
	});
	io_mod.def("escape_json", [](const std::string& input) -> py::object {
		auto res = io::escape<io::JsonFormatter>(input);
		if (!res) {
			return py::none();
		}
		return py::cast(*res);
	});

	py::module_ utf8_mod = m.def_submodule("utf8", "UTF-8 conversion helpers");
	utf8_mod.def("utf16_to_utf8", &utf16_to_utf8_bytes);

	py::module_ hash_mod = m.def_submodule("hash", "Hashing helpers");
	py::class_<Hash, std::shared_ptr<Hash>>(hash_mod, "Hash");
	hash_mod.attr("ALL_DIGESTS") = hash::ALL_DIGESTS;
	hash_mod.attr("ALL_DIGESTS_MD5") = ALL_DIGESTS_MD5;
	hash_mod.attr("ALL_DIGESTS_SHA1") = ALL_DIGESTS_SHA1;
	hash_mod.attr("ALL_DIGESTS_SHA256") = ALL_DIGESTS_SHA256;
	hash_mod.attr("ALL_DIGESTS_SHA512") = ALL_DIGESTS_SHA512;
	hash_mod.attr("ALL_DIGESTS_SHA3") = ALL_DIGESTS_SHA3;
	hash_mod.attr("ALL_DIGESTS_KECCAK") = ALL_DIGESTS_KECCAK;
	hash_mod.def("hash_imports", [](const mana::PE& pe) {
		std::lock_guard<std::mutex> lock(analysis_mutex);
		return hash::hash_imports(pe);
	});
	hash_mod.def("hash_file", [](const py::object& digest_or_list, const std::string& filename) -> py::object {
		if (py::isinstance<py::list>(digest_or_list) || py::isinstance<py::tuple>(digest_or_list)) {
			auto list = digest_or_list.cast<py::sequence>();
			std::vector<hash::pHash> digests;
			digests.reserve(static_cast<size_t>(list.size()));
			for (const auto& item : list) {
				digests.push_back(item.cast<hash::pHash>());
			}
			std::lock_guard<std::mutex> lock(analysis_mutex);
			auto res = hash::hash_file(digests, filename);
			if (!res) {
				return py::none();
			}
			return py::cast(*res);
		}
		auto digest = digest_or_list.cast<hash::pHash>();
		std::lock_guard<std::mutex> lock(analysis_mutex);
		auto res = hash::hash_file(*digest, filename);
		if (!res) {
			return py::none();
		}
		return py::cast(*res);
	});
	hash_mod.def("hash_bytes", [](const py::object& digest_or_list, const py::object& data) -> py::object {
		auto bytes = to_byte_vector(data);
		if (py::isinstance<py::list>(digest_or_list) || py::isinstance<py::tuple>(digest_or_list)) {
			auto list = digest_or_list.cast<py::sequence>();
			std::vector<hash::pHash> digests;
			digests.reserve(static_cast<size_t>(list.size()));
			for (const auto& item : list) {
				digests.push_back(item.cast<hash::pHash>());
			}
			std::lock_guard<std::mutex> lock(analysis_mutex);
			auto res = hash::hash_bytes(digests, bytes);
			if (!res) {
				return py::none();
			}
			return py::cast(*res);
		}
		auto digest = digest_or_list.cast<hash::pHash>();
		std::lock_guard<std::mutex> lock(analysis_mutex);
		auto res = hash::hash_bytes(*digest, bytes);
		if (!res) {
			return py::none();
		}
		return py::cast(*res);
	});
	hash_mod.def("test_btc_address", &hash::test_btc_address);
	hash_mod.def("test_xmr_address", &hash::test_xmr_address);

	py::module_ ssdeep_mod = m.def_submodule("ssdeep", "SSDEEP hashing");
	ssdeep_mod.def("hash_file", [](const std::string& filename) -> py::object {
		auto res = ssdeep::hash_file(filename);
		if (!res) {
			return py::none();
		}
		return py::cast(*res);
	});
	ssdeep_mod.def("hash_buffer", [](const py::object& data) -> py::object {
		auto bytes = to_byte_vector(data);
		auto res = ssdeep::hash_buffer(bytes);
		if (!res) {
			return py::none();
		}
		return py::cast(*res);
	});
}
