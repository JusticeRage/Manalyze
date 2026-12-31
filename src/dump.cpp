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
#include <filesystem>
#include <iomanip>
#include <string_view>
#include "dump.h"
#include "manacommons/paths.h"

namespace mana {

// ----------------------------------------------------------------------------

namespace {

bool starts_with(std::string_view value, std::string_view prefix)
{
	return value.size() >= prefix.size() &&
		   value.compare(0, prefix.size(), prefix) == 0;
}

} // namespace

void dump_dos_header(const mana::PE& pe, io::OutputFormatter& formatter)
{
	if (!pe.get_dos_header()) {
		return;
	}
	mana::dos_header header = *pe.get_dos_header();
	std::stringstream magic;
	magic << header.e_magic[0] << header.e_magic[1];

	io::pNode dos_header(new io::OutputTreeNode("DOS Header", io::OutputTreeNode::LIST));
	dos_header->append(std::make_shared<io::OutputTreeNode>("e_magic", magic.str()));
	dos_header->append(std::make_shared<io::OutputTreeNode>("e_cblp", header.e_cblp, io::OutputTreeNode::HEX));
	dos_header->append(std::make_shared<io::OutputTreeNode>("e_cp", header.e_cp, io::OutputTreeNode::HEX));
	dos_header->append(std::make_shared<io::OutputTreeNode>("e_crlc", header.e_crlc, io::OutputTreeNode::HEX));
	dos_header->append(std::make_shared<io::OutputTreeNode>("e_cparhdr", header.e_cparhdr, io::OutputTreeNode::HEX));
	dos_header->append(std::make_shared<io::OutputTreeNode>("e_minalloc", header.e_minalloc, io::OutputTreeNode::HEX));
	dos_header->append(std::make_shared<io::OutputTreeNode>("e_maxalloc", header.e_maxalloc, io::OutputTreeNode::HEX));
	dos_header->append(std::make_shared<io::OutputTreeNode>("e_ss", header.e_ss, io::OutputTreeNode::HEX));
	dos_header->append(std::make_shared<io::OutputTreeNode>("e_sp", header.e_sp, io::OutputTreeNode::HEX));
	dos_header->append(std::make_shared<io::OutputTreeNode>("e_csum", header.e_csum, io::OutputTreeNode::HEX));
	dos_header->append(std::make_shared<io::OutputTreeNode>("e_ip", header.e_ip, io::OutputTreeNode::HEX));
	dos_header->append(std::make_shared<io::OutputTreeNode>("e_cs", header.e_cs, io::OutputTreeNode::HEX));
	dos_header->append(std::make_shared<io::OutputTreeNode>("e_ovno", header.e_ovno, io::OutputTreeNode::HEX));
	dos_header->append(std::make_shared<io::OutputTreeNode>("e_oemid", header.e_oemid, io::OutputTreeNode::HEX));
	dos_header->append(std::make_shared<io::OutputTreeNode>("e_oeminfo", header.e_oeminfo, io::OutputTreeNode::HEX));
	dos_header->append(std::make_shared<io::OutputTreeNode>("e_lfanew", header.e_lfanew, io::OutputTreeNode::HEX));

	formatter.add_data(dos_header, *pe.get_path());
}

// ----------------------------------------------------------------------------

void dump_pe_header(const mana::PE& pe, io::OutputFormatter& formatter)
{
	if (!pe.get_pe_header()) {
		return;
	}
	mana::pe_header header = *pe.get_pe_header();
	io::pNode pe_header(new io::OutputTreeNode("PE Header", io::OutputTreeNode::LIST));
	std::stringstream ss;
	ss << header.Signature[0] << header.Signature[1];
	pe_header->append(std::make_shared<io::OutputTreeNode>("Signature", ss.str()));
	pe_header->append(std::make_shared<io::OutputTreeNode>("Machine", *nt::translate_to_flag(header.Machine, nt::MACHINE_TYPES)));
	pe_header->append(std::make_shared<io::OutputTreeNode>("NumberofSections", header.NumberofSections));
	pe_header->append(std::make_shared<io::OutputTreeNode>("TimeDateStamp", *utils::timestamp_to_string(header.TimeDateStamp)));
	pe_header->append(std::make_shared<io::OutputTreeNode>("PointerToSymbolTable", header.PointerToSymbolTable, io::OutputTreeNode::HEX));
	pe_header->append(std::make_shared<io::OutputTreeNode>("NumberOfSymbols", header.NumberOfSymbols));
	pe_header->append(std::make_shared<io::OutputTreeNode>("SizeOfOptionalHeader", header.SizeOfOptionalHeader, io::OutputTreeNode::HEX));
	pe_header->append(std::make_shared<io::OutputTreeNode>("Characteristics", *nt::translate_to_flags(header.Characteristics, nt::PE_CHARACTERISTICS)));

	formatter.add_data(pe_header, *pe.get_path());
}

// ----------------------------------------------------------------------------

void dump_image_optional_header(const mana::PE& pe, io::OutputFormatter& formatter)
{
	if (!pe.get_image_optional_header()) {
		return;
	}

	const bool is_64 = pe.get_architecture() != PE::x86;

	mana::image_optional_header ioh = *pe.get_image_optional_header();
	io::pNode ioh_header(new io::OutputTreeNode("Image Optional Header", io::OutputTreeNode::LIST));

	ioh_header->append(std::make_shared<io::OutputTreeNode>("Magic", *nt::translate_to_flag(ioh.Magic, nt::IMAGE_OPTIONAL_HEADER_MAGIC)));
	std::stringstream ss;
	ss << static_cast<int>(ioh.MajorLinkerVersion) << "." << static_cast<int>(ioh.MinorImageVersion);
	ioh_header->append(std::make_shared<io::OutputTreeNode>("LinkerVersion", ss.str()));
	ioh_header->append(std::make_shared<io::OutputTreeNode>("SizeOfCode", ioh.SizeOfCode, io::OutputTreeNode::HEX));
	ioh_header->append(std::make_shared<io::OutputTreeNode>("SizeOfInitializedData", ioh.SizeOfInitializedData, io::OutputTreeNode::HEX));
	ioh_header->append(std::make_shared<io::OutputTreeNode>("SizeOfUninitializedData", ioh.SizeOfUninitializedData, io::OutputTreeNode::HEX));


	mana::pSection sec = mana::find_section(ioh.AddressOfEntryPoint, *pe.get_sections());
	ss.str(std::string());
	if (sec != nullptr) {
		ss << std::hex << "0x" << std::uppercase << std::setfill('0') << std::setw(8 + is_64*8) << ioh.AddressOfEntryPoint << " (Section: " << *sec->get_name() << ")";
	}
	else {
		ss << std::hex << "0x" << std::uppercase << std::setfill('0') << std::setw(8 + is_64*8) << ioh.AddressOfEntryPoint << " (Section: ?)";
	}
	ioh_header->append(std::make_shared<io::OutputTreeNode>("AddressOfEntryPoint", ss.str()));
	ioh_header->append(std::make_shared<io::OutputTreeNode>("BaseOfCode", ioh.BaseOfCode, io::OutputTreeNode::HEX));

	// Field absent from PE32+ headers.
	if (!is_64) {
		ioh_header->append(std::make_shared<io::OutputTreeNode>("BaseOfData", ioh.BaseOfData, io::OutputTreeNode::HEX));
	}

	if (is_64) {
		ioh_header->append(std::make_shared<io::OutputTreeNode>("ImageBase", ioh.ImageBase, io::OutputTreeNode::HEX));
	}
	else {
		ioh_header->append(std::make_shared<io::OutputTreeNode>("ImageBase", static_cast<std::uint32_t>(ioh.ImageBase), io::OutputTreeNode::HEX));
	}

	ioh_header->append(std::make_shared<io::OutputTreeNode>("SectionAlignment", ioh.SectionAlignment, io::OutputTreeNode::HEX));
	ioh_header->append(std::make_shared<io::OutputTreeNode>("FileAlignment", ioh.FileAlignment, io::OutputTreeNode::HEX));

	ss.str(std::string());
	ss << static_cast<int>(ioh.MajorOperatingSystemVersion) << "." << static_cast<int>(ioh.MinorOperatingSystemVersion);
	ioh_header->append(std::make_shared<io::OutputTreeNode>("OperatingSystemVersion", ss.str()));
	ss.str(std::string());
	ss << static_cast<int>(ioh.MajorImageVersion) << "." << static_cast<int>(ioh.MinorImageVersion);
	ioh_header->append(std::make_shared<io::OutputTreeNode>("ImageVersion", ss.str()));
	ss.str(std::string());
	ss << static_cast<int>(ioh.MajorSubsystemVersion) << "." << static_cast<int>(ioh.MinorSubsystemVersion);
	ioh_header->append(std::make_shared<io::OutputTreeNode>("SubsystemVersion", ss.str()));

	ioh_header->append(std::make_shared<io::OutputTreeNode>("Win32VersionValue", ioh.Win32VersionValue));
	ioh_header->append(std::make_shared<io::OutputTreeNode>("SizeOfImage", ioh.SizeOfImage, io::OutputTreeNode::HEX));
	ioh_header->append(std::make_shared<io::OutputTreeNode>("SizeOfHeaders", ioh.SizeOfHeaders, io::OutputTreeNode::HEX));
	ioh_header->append(std::make_shared<io::OutputTreeNode>("Checksum", ioh.Checksum, io::OutputTreeNode::HEX));
	ioh_header->append(std::make_shared<io::OutputTreeNode>("Subsystem", *nt::translate_to_flag(ioh.Subsystem, nt::SUBSYSTEMS)));

	if (ioh.DllCharacteristics) {
			ioh_header->append(std::make_shared<io::OutputTreeNode>("DllCharacteristics", *nt::translate_to_flags(ioh.DllCharacteristics, nt::DLL_CHARACTERISTICS)));
	}

	if (is_64)
	{
		ioh_header->append(std::make_shared<io::OutputTreeNode>("SizeofStackReserve", ioh.SizeofStackReserve, io::OutputTreeNode::HEX));
		ioh_header->append(std::make_shared<io::OutputTreeNode>("SizeofStackCommit", ioh.SizeofStackCommit, io::OutputTreeNode::HEX));
		ioh_header->append(std::make_shared<io::OutputTreeNode>("SizeofHeapReserve", ioh.SizeofHeapReserve, io::OutputTreeNode::HEX));
		ioh_header->append(std::make_shared<io::OutputTreeNode>("SizeofHeapCommit", ioh.SizeofHeapCommit, io::OutputTreeNode::HEX));
	}
	else
	{
		ioh_header->append(std::make_shared<io::OutputTreeNode>("SizeofStackReserve", (std::uint32_t) ioh.SizeofStackReserve, io::OutputTreeNode::HEX));
		ioh_header->append(std::make_shared<io::OutputTreeNode>("SizeofStackCommit", (std::uint32_t) ioh.SizeofStackCommit, io::OutputTreeNode::HEX));
		ioh_header->append(std::make_shared<io::OutputTreeNode>("SizeofHeapReserve", (std::uint32_t) ioh.SizeofHeapReserve, io::OutputTreeNode::HEX));
		ioh_header->append(std::make_shared<io::OutputTreeNode>("SizeofHeapCommit", (std::uint32_t) ioh.SizeofHeapCommit, io::OutputTreeNode::HEX));
	}

	ioh_header->append(std::make_shared<io::OutputTreeNode>("LoaderFlags", ioh.LoaderFlags, io::OutputTreeNode::HEX));
	ioh_header->append(std::make_shared<io::OutputTreeNode>("NumberOfRvaAndSizes", ioh.NumberOfRvaAndSizes));

	formatter.add_data(ioh_header, *pe.get_path());
}

// ----------------------------------------------------------------------------

void dump_section_table(const mana::PE& pe, io::OutputFormatter& formatter, bool compute_hashes)
{
	mana::shared_sections sections = pe.get_sections();
	if (sections->empty()) {
		return;
	}

	io::pNode section_list(new io::OutputTreeNode("Sections", io::OutputTreeNode::LIST));

	for (std::size_t index = 0; index < sections->size(); ++index)
	{
		auto section = sections->at(index);
		io::pNode section_node;
		if (section->get_name() && !section->get_name()->empty()) {
			section_node.reset(new io::OutputTreeNode(*section->get_name(), io::OutputTreeNode::LIST));
		}
		else 
		{
			std::stringstream ss;
			ss << "Section_" << (index + 1);
			section_node.reset(new io::OutputTreeNode(ss.str(), io::OutputTreeNode::LIST));
		}
		if (compute_hashes)
		{
			const_shared_strings hashes = hash::hash_bytes(hash::ALL_DIGESTS, *section->get_raw_data());
			section_node->append(std::make_shared<io::OutputTreeNode>("MD5", hashes->at(ALL_DIGESTS_MD5)));
			section_node->append(std::make_shared<io::OutputTreeNode>("SHA1", hashes->at(ALL_DIGESTS_SHA1)));
			section_node->append(std::make_shared<io::OutputTreeNode>("SHA256", hashes->at(ALL_DIGESTS_SHA256)));
			section_node->append(std::make_shared<io::OutputTreeNode>("SHA3", hashes->at(ALL_DIGESTS_SHA3)));
		}
		section_node->append(std::make_shared<io::OutputTreeNode>("VirtualSize", section->get_virtual_size(), io::OutputTreeNode::HEX));
		section_node->append(std::make_shared<io::OutputTreeNode>("VirtualAddress", section->get_virtual_address(), io::OutputTreeNode::HEX));
		section_node->append(std::make_shared<io::OutputTreeNode>("SizeOfRawData", section->get_size_of_raw_data(), io::OutputTreeNode::HEX));
		section_node->append(std::make_shared<io::OutputTreeNode>("PointerToRawData", section->get_pointer_to_raw_data(), io::OutputTreeNode::HEX));
		section_node->append(std::make_shared<io::OutputTreeNode>("PointerToRelocations", section->get_pointer_to_relocations(), io::OutputTreeNode::HEX));
		section_node->append(std::make_shared<io::OutputTreeNode>("PointerToLineNumbers", section->get_pointer_to_line_numbers(), io::OutputTreeNode::HEX));
		section_node->append(std::make_shared<io::OutputTreeNode>("NumberOfLineNumbers", section->get_number_of_line_numbers()));
		section_node->append(std::make_shared<io::OutputTreeNode>("NumberOfRelocations", section->get_number_of_relocations()));
		section_node->append(std::make_shared<io::OutputTreeNode>("Characteristics", *nt::translate_to_flags(section->get_characteristics(), nt::SECTION_CHARACTERISTICS)));
		if (section->get_size_of_raw_data()) {
			section_node->append(std::make_shared<io::OutputTreeNode>("Entropy", section->get_entropy()));
		}

		section_list->append(section_node);
	}

	formatter.add_data(section_list, *pe.get_path());
}

// ----------------------------------------------------------------------------

void dump_imports(const mana::PE& pe, io::OutputFormatter& formatter)
{
	auto imported_dlls = pe.get_imports();
	if (imported_dlls->empty())	{
		return;
	}

	io::pNode imports(new io::OutputTreeNode("Imports", io::OutputTreeNode::LIST));
	for (const auto& it : *imported_dlls)
	{
		pString name = it->get_name();
		if (name == nullptr) {
			continue;
		}
		const_shared_strings functions = pe.get_imported_functions(*name);
		std::string display_name = it->get_type() == ImportedLibrary::DELAY_LOADED ? *name + " (delay-loaded)" : *name;
		io::pNode dll(new io::OutputTreeNode(display_name, *functions));
		imports->append(dll);
	}
	formatter.add_data(imports, *pe.get_path());
}

// ----------------------------------------------------------------------------

void dump_exports(const mana::PE& pe, io::OutputFormatter& formatter)
{
	shared_exports exports = pe.get_exports();
	if (exports->empty()) {
		return;
	}

	io::pNode exports_list(new io::OutputTreeNode("Exports", io::OutputTreeNode::LIST));
	std::uint32_t ignored_exports = 0;
	for (const auto& it : *exports)
	{
		// Make sure that the export points to a real RVA. This ensures that bogus tables
		// do not create an enormous number of entries.
		if (pe.rva_to_offset(it->Address) == 0) {
			++ignored_exports;
			continue;
		}

		// TODO: Demangle C++ names here
		auto name = it->Name;
		if (name.empty()) {
			name = "(Unnamed function)";
		}
		io::pNode ex(new io::OutputTreeNode(it->Name, io::OutputTreeNode::LIST));
		ex->append(std::make_shared<io::OutputTreeNode>("Ordinal", it->Ordinal));
		ex->append(std::make_shared<io::OutputTreeNode>("Address", it->Address, io::OutputTreeNode::HEX));
		if (it->ForwardName != "") {
			ex->append(std::make_shared<io::OutputTreeNode>("ForwardName", it->ForwardName));
		}
		exports_list->append(ex);
	}

	if (ignored_exports > 0) {
		PRINT_WARNING << ignored_exports << " invalid export(s) not shown." << std::endl;
	}
	formatter.add_data(exports_list, *pe.get_path());
}

// ----------------------------------------------------------------------------

void dump_resources(const mana::PE& pe, io::OutputFormatter& formatter, bool compute_hashes /* = false */)
{
	shared_resources resources = pe.get_resources();
	if (resources->empty()) {
		return;
	}

	io::pNode resource_list(new io::OutputTreeNode("Resources", io::OutputTreeNode::LIST));
	for (const auto& it : *resources)
	{
		io::pNode res(new io::OutputTreeNode(*it->get_name(), io::OutputTreeNode::LIST));
		res->append(std::make_shared<io::OutputTreeNode>("Type", *it->get_type()));
		res->append(std::make_shared<io::OutputTreeNode>("Language", *it->get_language()));
		res->append(std::make_shared<io::OutputTreeNode>("Codepage", *nt::translate_to_flag(it->get_codepage(), nt::CODEPAGES)));
		res->append(std::make_shared<io::OutputTreeNode>("Size", it->get_size(), io::OutputTreeNode::DEC));
		if (utils::is_actually_posix(it->get_timestamp(), pe.get_pe_header()->TimeDateStamp)) {
			res->append(std::make_shared<io::OutputTreeNode>("TimeDateStamp", *utils::timestamp_to_string(it->get_timestamp())));
		}
		else {
			res->append(std::make_shared<io::OutputTreeNode>("TimeDateStamp", *utils::dosdate_to_string(it->get_timestamp())));
		}
		
		res->append(std::make_shared<io::OutputTreeNode>("Entropy", it->get_entropy()));

		yara::const_matches m = detect_filetype(it);
		if (m && !m->empty())
		{
			for (auto it2 = m->begin() ; it2 != m->end() ; ++it2) {
				res->append(std::make_shared<io::OutputTreeNode>("Detected Filetype", (*it2)->operator[]("description")));
			}
		}

		if (compute_hashes)
		{
			const_shared_strings hashes = hash::hash_bytes(hash::ALL_DIGESTS, *it->get_raw_data());
			res->append(std::make_shared<io::OutputTreeNode>("MD5", hashes->at(ALL_DIGESTS_MD5)));
			res->append(std::make_shared<io::OutputTreeNode>("SHA1", hashes->at(ALL_DIGESTS_SHA1)));
			res->append(std::make_shared<io::OutputTreeNode>("SHA256", hashes->at(ALL_DIGESTS_SHA256)));
			res->append(std::make_shared<io::OutputTreeNode>("SHA3", hashes->at(ALL_DIGESTS_SHA3)));
		}

		resource_list->append(res);
	}
	formatter.add_data(resource_list, *pe.get_path());
}

// ----------------------------------------------------------------------------

void dump_version_info(const mana::PE& pe, io::OutputFormatter& formatter)
{
	pversion_info vi;
	mana::shared_resources resources = pe.get_resources();
	if (resources->empty()) {
		return;
	}

	for (const auto& it : *resources)
	{
		if (*it->get_type() == "RT_VERSION")
		{
			vi = it->interpret_as<mana::pversion_info>();
			if (vi == nullptr)
			{
				PRINT_WARNING << "Could not parse a VERSION_INFO resource!" << std::endl;
				continue;
			}

			io::pNode existing_node = formatter.find_node("Version Info", *pe.get_path());
			io::pNode version_info_node;
			if (existing_node) {
				version_info_node = existing_node;
			}
			else {
				version_info_node = std::make_shared<io::OutputTreeNode>("Version Info", io::OutputTreeNode::LIST);
			}

			version_info_node->append(std::make_shared<io::OutputTreeNode>("Resource LangID", *it->get_language()));
			io::pNode key_values = std::make_shared<io::OutputTreeNode>(vi->Header.Key, io::OutputTreeNode::LIST);
			key_values->append(std::make_shared<io::OutputTreeNode>("Signature", vi->Value->Signature, io::OutputTreeNode::HEX));
			key_values->append(std::make_shared<io::OutputTreeNode>("StructVersion", vi->Value->StructVersion, io::OutputTreeNode::HEX));
			key_values->append(std::make_shared<io::OutputTreeNode>("FileVersion", io::uint64_to_version_number(vi->Value->FileVersionMS, vi->Value->FileVersionLS)));
			key_values->append(std::make_shared<io::OutputTreeNode>("ProductVersion", io::uint64_to_version_number(vi->Value->ProductVersionMS, vi->Value->ProductVersionLS)));
			key_values->append(std::make_shared<io::OutputTreeNode>("FileFlags", *nt::translate_to_flags(vi->Value->FileFlags & vi->Value->FileFlagsMask, nt::FIXEDFILEINFO_FILEFLAGS)));
			key_values->append(std::make_shared<io::OutputTreeNode>("FileOs", *nt::translate_to_flags(vi->Value->FileOs, nt::FIXEDFILEINFO_FILEOS)));
			key_values->append(std::make_shared<io::OutputTreeNode>("FileType", *nt::translate_to_flag(vi->Value->FileType, nt::FIXEDFILEINFO_FILETYPE)));
			if (vi->Value->FileType == nt::FIXEDFILEINFO_FILETYPE.at("VFT_DRV")) {
				key_values->append(std::make_shared<io::OutputTreeNode>("FileSubtype", *nt::translate_to_flag(vi->Value->FileSubtype, nt::FIXEDFILEINFO_FILESUBTYPE_DRV)));
			}
			else if (vi->Value->FileType == nt::FIXEDFILEINFO_FILETYPE.at("VFT_FONT")) {
				key_values->append(std::make_shared<io::OutputTreeNode>("FileSubtype", *nt::translate_to_flag(vi->Value->FileSubtype, nt::FIXEDFILEINFO_FILESUBTYPE_FONT)));
			}

			key_values->append(std::make_shared<io::OutputTreeNode>("Language", vi->Language));
			for (auto it2 = vi->StringTable.begin() ; it2 != vi->StringTable.end() ; ++it2) {
				key_values->append(std::make_shared<io::OutputTreeNode>((*it2)->first, (*it2)->second));
			}

			version_info_node->append(key_values);
			formatter.add_data(version_info_node, *pe.get_path());
		}
	}
}

// ----------------------------------------------------------------------------

void dump_debug_info(const mana::PE& pe, io::OutputFormatter& formatter)
{
	mana::shared_debug_info di = pe.get_debug_info();
	if (di->empty()) {
		return;
	}
	io::pNode debug_info_list(new io::OutputTreeNode("Debug Info", io::OutputTreeNode::LIST));
	for (const auto& it : *di)
	{
		io::pNode debug_info_node(new io::OutputTreeNode(*nt::translate_to_flag(it->Type, nt::DEBUG_TYPES), io::OutputTreeNode::LIST));
		debug_info_node->append(std::make_shared<io::OutputTreeNode>("Characteristics", it->Characteristics));
		debug_info_node->append(std::make_shared<io::OutputTreeNode>("TimeDateStamp", *utils::timestamp_to_string(it->TimeDateStamp)));
		std::stringstream ss;
		ss << it->MajorVersion << "." << it->MinorVersion;
		debug_info_node->append(std::make_shared<io::OutputTreeNode>("Version", ss.str()));
		debug_info_node->append(std::make_shared<io::OutputTreeNode>("SizeofData", it->SizeofData));
		debug_info_node->append(std::make_shared<io::OutputTreeNode>("AddressOfRawData", it->AddressOfRawData, io::OutputTreeNode::HEX));
		debug_info_node->append(std::make_shared<io::OutputTreeNode>("PointerToRawData", it->PointerToRawData, io::OutputTreeNode::HEX));
		if (it->Filename != "") {
			debug_info_node->append(std::make_shared<io::OutputTreeNode>("Referenced File", it->Filename));
		}
		debug_info_list->append(debug_info_node);
	}

	formatter.add_data(debug_info_list, *pe.get_path());
}

// ----------------------------------------------------------------------------

void dump_tls(const mana::PE& pe, io::OutputFormatter& formatter)
{
	mana::shared_tls tls = pe.get_tls();
	if (!tls) {
		return;
	}

	const bool is_64 = pe.get_architecture() != PE::x86;

	io::pNode tls_node(new io::OutputTreeNode("TLS Callbacks", io::OutputTreeNode::LIST));

	if (is_64)
	{
		tls_node->append(std::make_shared<io::OutputTreeNode>("StartAddressOfRawData", (std::uint64_t) tls->StartAddressOfRawData, io::OutputTreeNode::HEX));
		tls_node->append(std::make_shared<io::OutputTreeNode>("EndAddressOfRawData", (std::uint64_t) tls->EndAddressOfRawData, io::OutputTreeNode::HEX));
		tls_node->append(std::make_shared<io::OutputTreeNode>("AddressOfIndex", (std::uint64_t) tls->AddressOfIndex, io::OutputTreeNode::HEX));
		tls_node->append(std::make_shared<io::OutputTreeNode>("AddressOfCallbacks", (std::uint64_t) tls->AddressOfCallbacks, io::OutputTreeNode::HEX));
	}
	else
	{
		tls_node->append(std::make_shared<io::OutputTreeNode>("StartAddressOfRawData", (std::uint32_t) tls->StartAddressOfRawData, io::OutputTreeNode::HEX));
		tls_node->append(std::make_shared<io::OutputTreeNode>("EndAddressOfRawData", (std::uint32_t) tls->EndAddressOfRawData, io::OutputTreeNode::HEX));
		tls_node->append(std::make_shared<io::OutputTreeNode>("AddressOfIndex", (std::uint32_t) tls->AddressOfIndex, io::OutputTreeNode::HEX));
		tls_node->append(std::make_shared<io::OutputTreeNode>("AddressOfCallbacks", (std::uint32_t) tls->AddressOfCallbacks, io::OutputTreeNode::HEX));
	}

	tls_node->append(std::make_shared<io::OutputTreeNode>("SizeOfZeroFill", tls->SizeOfZeroFill, io::OutputTreeNode::HEX));
	// According to the 9.3 revision of the PE specification, Characteristics is no longer reserved but one of IMAGE_SCN_ALIGN_*.
	tls_node->append(std::make_shared<io::OutputTreeNode>("Characteristics", *nt::translate_to_flag(tls->Characteristics, nt::SECTION_CHARACTERISTICS)));

	std::vector<std::string> callbacks;
	for (const auto& it : tls->Callbacks)
	{
		std::stringstream ss;
		ss << std::hex << "0x" << std::uppercase << std::setfill('0') << std::setw(8 + is_64*8) << it;
		callbacks.push_back(ss.str());
	}
	tls_node->append(std::make_shared<io::OutputTreeNode>("Callbacks", callbacks));
	formatter.add_data(tls_node, *pe.get_path());
}

// ----------------------------------------------------------------------------

void dump_config(const mana::PE& pe, io::OutputFormatter& formatter)
{
	mana::shared_config config = pe.get_config();
	auto opt = pe.get_image_optional_header();
	if (config == nullptr || !opt) {
		return;
	}

	const bool is_64 = pe.get_architecture() != PE::x86;

	io::pNode config_node(new io::OutputTreeNode("Load Configuration", io::OutputTreeNode::LIST));
	config_node->append(std::make_shared<io::OutputTreeNode>("Size", config->Size));
	config_node->append(std::make_shared<io::OutputTreeNode>("TimeDateStamp", *utils::timestamp_to_string(config->TimeDateStamp)));
	std::stringstream ss;
	ss << config->MajorVersion << "." << config->MinorVersion;
	config_node->append(std::make_shared<io::OutputTreeNode>("Version", ss.str()));
	config_node->append(std::make_shared<io::OutputTreeNode>("GlobalFlagsClear", *nt::translate_to_flags(config->GlobalFlagsClear, nt::GLOBAL_FLAGS)));
	config_node->append(std::make_shared<io::OutputTreeNode>("GlobalFlagsSet", *nt::translate_to_flags(config->GlobalFlagsSet, nt::GLOBAL_FLAGS)));
	config_node->append(std::make_shared<io::OutputTreeNode>("CriticalSectionDefaultTimeout", config->CriticalSectionDefaultTimeout));

	if (is_64)
	{
		config_node->append(std::make_shared<io::OutputTreeNode>("DeCommitFreeBlockThreshold", static_cast<std::uint64_t>(config->DeCommitFreeBlockThreshold), io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("DeCommitTotalFreeThreshold", static_cast<std::uint64_t>(config->DeCommitTotalFreeThreshold), io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("LockPrefixTable", static_cast<std::uint64_t>(config->LockPrefixTable), io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("MaximumAllocationSize", static_cast<std::uint64_t>(config->MaximumAllocationSize), io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("VirtualMemoryThreshold", static_cast<std::uint64_t>(config->VirtualMemoryThreshold), io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("ProcessAffinityMask", static_cast<std::uint64_t>(config->ProcessAffinityMask), io::OutputTreeNode::HEX));
	}
	else
	{
		config_node->append(std::make_shared<io::OutputTreeNode>("DeCommitFreeBlockThreshold", static_cast<std::uint32_t>(config->DeCommitFreeBlockThreshold), io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("DeCommitTotalFreeThreshold", static_cast<std::uint32_t>(config->DeCommitTotalFreeThreshold), io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("LockPrefixTable", static_cast<std::uint32_t>(config->LockPrefixTable), io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("MaximumAllocationSize", static_cast<std::uint32_t>(config->MaximumAllocationSize), io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("VirtualMemoryThreshold", static_cast<std::uint32_t>(config->VirtualMemoryThreshold), io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("ProcessAffinityMask", static_cast<std::uint32_t>(config->ProcessAffinityMask), io::OutputTreeNode::HEX));

	}

	config_node->append(std::make_shared<io::OutputTreeNode>("ProcessHeapFlags", *nt::translate_to_flags(config->GlobalFlagsClear, nt::HEAP_FLAGS)));
	config_node->append(std::make_shared<io::OutputTreeNode>("CSDVersion", config->CSDVersion));
	config_node->append(std::make_shared<io::OutputTreeNode>("Reserved1", config->Reserved1, io::OutputTreeNode::HEX));

	if (is_64)
	{
		config_node->append(std::make_shared<io::OutputTreeNode>("EditList", static_cast<std::uint64_t>(config->EditList), io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("SecurityCookie", static_cast<std::uint64_t>(config->SecurityCookie), io::OutputTreeNode::HEX));
	}
	else
	{
		config_node->append(std::make_shared<io::OutputTreeNode>("EditList", static_cast<std::uint32_t>(config->EditList), io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("SecurityCookie", static_cast<std::uint32_t>(config->SecurityCookie), io::OutputTreeNode::HEX));
	}

	// The SE Handler fields are only available on x86 and should be 0 on x64.
	if (!is_64)
	{
		config_node->append(std::make_shared<io::OutputTreeNode>("SEHandlerTable", static_cast<std::uint32_t>(config->SEHandlerTable), io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("SEHandlerCount", static_cast<std::uint32_t>(config->SEHandlerCount)));
	}

	// Only show CFG fields if the binary was compiled with that option.
	auto characteristics = *nt::translate_to_flags(opt->DllCharacteristics, nt::DLL_CHARACTERISTICS);
	if (std::find(characteristics.begin(), characteristics.end(), "IMAGE_DLLCHARACTERISTICS_GUARD_CF") != characteristics.end())
	{
		config_node->append(std::make_shared<io::OutputTreeNode>("GuardCFCheckFunctionPointer", config->GuardCFCheckFunctionPointer, io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("GuardCFDispatchFunctionPointer", config->GuardCFDispatchFunctionPointer, io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("GuardCFFunctionTable", config->GuardCFFunctionTable, io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("GuardCFFunctionCount", config->GuardCFFunctionCount, io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("GuardFlags", *nt::translate_to_flags(config->GuardFlags, nt::GUARD_FLAGS)));

		config_node->append(std::make_shared<io::OutputTreeNode>("CodeIntegrity.Flags", config->CodeIntegrity.Flags, io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("CodeIntegrity.Catalog", config->CodeIntegrity.Catalog, io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("CodeIntegrity.CatalogOffset", config->CodeIntegrity.CatalogOffset, io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("CodeIntegrity.Reserved", config->CodeIntegrity.Reserved, io::OutputTreeNode::HEX));

		config_node->append(std::make_shared<io::OutputTreeNode>("GuardAddressTakenIatEntryTable", config->GuardAddressTakenIatEntryTable, io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("GuardAddressTakenIatEntryCount", config->GuardAddressTakenIatEntryCount));
		config_node->append(std::make_shared<io::OutputTreeNode>("GuardLongJumpTargetTable", config->GuardLongJumpTargetTable, io::OutputTreeNode::HEX));
		config_node->append(std::make_shared<io::OutputTreeNode>("GuardLongJumpTargetCount", config->GuardLongJumpTargetCount));
	}

	formatter.add_data(config_node, *pe.get_path());
}

// ----------------------------------------------------------------------------

void dump_dldt(const mana::PE& pe, io::OutputFormatter& formatter)
{
	const auto& tables = pe.get_delay_load_tables();
	if (tables.empty()) return;
	io::pNode dldt_node(new io::OutputTreeNode("Delayed Imports", io::OutputTreeNode::LIST));
	for (size_t i = 0; i < tables.size(); ++i) {
		const auto& table = tables[i];
		auto node = dldt_node;
		if (tables.size() > 1) {
			node = std::make_shared<io::OutputTreeNode>("Descriptor " + std::to_string(i), io::OutputTreeNode::LIST);
			dldt_node->append(node);
		}
		node->append(std::make_shared<io::OutputTreeNode>("Attributes", table.Attributes, io::OutputTreeNode::HEX));
		node->append(std::make_shared<io::OutputTreeNode>("Name", table.NameStr));
		node->append(std::make_shared<io::OutputTreeNode>("ModuleHandle", table.ModuleHandle, io::OutputTreeNode::HEX));
		node->append(std::make_shared<io::OutputTreeNode>("DelayImportAddressTable", table.DelayImportAddressTable, io::OutputTreeNode::HEX));
		node->append(std::make_shared<io::OutputTreeNode>("DelayImportNameTable", table.DelayImportNameTable, io::OutputTreeNode::HEX));
		node->append(std::make_shared<io::OutputTreeNode>("BoundDelayImportTable", table.BoundDelayImportTable, io::OutputTreeNode::HEX));
		node->append(std::make_shared<io::OutputTreeNode>("UnloadDelayImportTable", table.UnloadDelayImportTable, io::OutputTreeNode::HEX));
		node->append(std::make_shared<io::OutputTreeNode>("TimeStamp", *utils::timestamp_to_string(table.TimeStamp), io::OutputTreeNode::HEX));
	}
	formatter.add_data(dldt_node, *pe.get_path());
}

// ----------------------------------------------------------------------------

void dump_summary(const mana::PE& pe, io::OutputFormatter& formatter)
{
	if (!pe.get_pe_header() || !pe.get_image_optional_header()) {
		return;
	}

	io::pNode summary(new io::OutputTreeNode("Summary", io::OutputTreeNode::LIST));

	// Grab all detected languages
	std::set<std::string> languages;
	mana::shared_resources res = pe.get_resources();
	pversion_info vi;
	for (auto it = res->begin() ; it != res->end() ; ++it)
	{
		if (*(*it)->get_type() == "RT_VERSION")
		{
			vi = (*it)->interpret_as<mana::pversion_info>();
			if (vi == nullptr) {
				continue;
			}
			if (!starts_with(vi->Language, "UNKNOWN")) { // In debug builds, "UNKNOWN (0x1234ABCD)" is returned.
				languages.insert(vi->Language); // Some language info is also present in the VERSION_INFO resource.
			}
		}

		if (!starts_with(*(*it)->get_language(), "UNKNOWN")) {
			languages.insert(*(*it)->get_language());
		}
	}

	// Get PDB location if it is present
	std::set<std::string> debug_files;
	mana::shared_debug_info di = pe.get_debug_info();
	for (auto it = di->begin() ; it != di->end() ; ++it)
	{
		if ((*it)->Filename != "") {
			debug_files.insert((*it)->Filename);
		}
	}

	// Inform the user if some COFF debug information is present
	mana::pe_header h = *pe.get_pe_header();
	if (h.NumberOfSymbols > 0 && h.PointerToSymbolTable != 0) {
		debug_files.insert("Embedded COFF debugging symbols");
	}

	summary->append(std::make_shared<io::OutputTreeNode>("Architecture", *nt::translate_to_flag(h.Machine, nt::MACHINE_TYPES)));
	if (h.Machine == 0xaa64 && !pe.get_exceptions().empty()) {
		unsigned int packed = 0, fragments = 0, full = 0;
		for (const auto& function : pe.get_exceptions()) {
			if (!function.arm64) continue;
			if (function.arm64->flag == 1) ++packed;
			else if (function.arm64->flag == 2) ++fragments;
			else ++full;
		}
		summary->append(std::make_shared<io::OutputTreeNode>("ARM64 unwind records",
			std::to_string(full) + " full, " + std::to_string(packed) + " packed, " +
			std::to_string(fragments) + " packed fragments"));
	}
	mana::image_optional_header ioh = *pe.get_image_optional_header();
	summary->append(std::make_shared<io::OutputTreeNode>("Subsystem", *nt::translate_to_flag(ioh.Subsystem, nt::SUBSYSTEMS)));
	summary->append(std::make_shared<io::OutputTreeNode>("Compilation Date", *utils::timestamp_to_string(h.TimeDateStamp)));

	if (languages.size() > 0) {
		summary->append(std::make_shared<io::OutputTreeNode>("Detected languages", languages));
	}

	if (pe.get_tls() && pe.get_tls()->Callbacks.size() > 0)
	{
		std::stringstream ss;
		ss << pe.get_tls()->Callbacks.size() << " callback(s) detected.";
		summary->append(std::make_shared<io::OutputTreeNode>("TLS Callbacks", ss.str()));
	}

	if (debug_files.size() > 0)	{
		summary->append(std::make_shared<io::OutputTreeNode>("Debug artifacts", debug_files));
	}

	if (vi != nullptr)
	{
		for (auto it = vi->StringTable.begin() ; it != vi->StringTable.end() ; ++it)
		{
			if ((*it)->first != "" || (*it)->second != "") {
				summary->append(std::make_shared<io::OutputTreeNode>((*it)->first, (*it)->second));
			}
		}
	}

	formatter.add_data(summary, *pe.get_path());
}

// ----------------------------------------------------------------------------

void dump_rich_header(const mana::PE& pe, io::OutputFormatter& formatter)
{
	auto rich = pe.get_rich_header();
	if (rich == nullptr) {
		return; // No delayed imports.
	}

	io::pNode rich_node(new io::OutputTreeNode("RICH Header", io::OutputTreeNode::LIST));
	rich_node->append(std::make_shared<io::OutputTreeNode>("XOR Key", rich->xor_key, io::OutputTreeNode::HEX));
	for (auto it = rich->values.begin() ; it != rich->values.end() ; ++it)
	{
		std::stringstream ss;
		if (nt::COMP_ID_TYPE.find(std::get<0>(*it)) != nt::COMP_ID_TYPE.end()) {
			ss << nt::COMP_ID_TYPE.at(std::get<0>(*it));
		}
		else {
			ss << std::get<0>(*it);
		}

		if (std::get<1>(*it) != 0)
		{
			ss << " (" << nt::rich_build_name(std::get<0>(*it), std::get<1>(*it)) << ")";
		}
		rich_node->append(std::make_shared<io::OutputTreeNode>(ss.str(), std::get<2>(*it)));
	}
	formatter.add_data(rich_node, *pe.get_path());
}

// ----------------------------------------------------------------------------

void dump_hashes(const mana::PE& pe, io::OutputFormatter& formatter)
{
	const_shared_strings hashes;
	pString fuzzy;
	if (pe.is_file_backed() && std::filesystem::is_regular_file(*pe.get_path()))
	{
		// Stream large files without allocating a second copy of the input.
		hashes = hash::hash_file(hash::ALL_DIGESTS, *pe.get_path());
		fuzzy = ssdeep::hash_file(*pe.get_path());
	}
	else
	{
		auto bytes = pe.get_raw_bytes(SIZE_MAX);
		if (bytes && bytes->size() == pe.get_filesize()) {
			hashes = hash::hash_bytes(hash::ALL_DIGESTS, *bytes);
			fuzzy = ssdeep::hash_buffer(*bytes);
		}
	}
	if (!hashes) {
		PRINT_ERROR << "Could not read the PE for hashing." << std::endl;
		return;
	}
	io::pNode hashes_node(new io::OutputTreeNode("Hashes", io::OutputTreeNode::LIST));
	hashes_node->append(std::make_shared<io::OutputTreeNode>("MD5", hashes->at(ALL_DIGESTS_MD5)));
	hashes_node->append(std::make_shared<io::OutputTreeNode>("SHA1", hashes->at(ALL_DIGESTS_SHA1)));
	hashes_node->append(std::make_shared<io::OutputTreeNode>("SHA256", hashes->at(ALL_DIGESTS_SHA256)));
	hashes_node->append(std::make_shared<io::OutputTreeNode>("SHA3", hashes->at(ALL_DIGESTS_SHA3)));
	hashes_node->append(std::make_shared<io::OutputTreeNode>("SSDeep", fuzzy ? *fuzzy : ""));
	hashes_node->append(std::make_shared<io::OutputTreeNode>("Imports Hash", hash::hash_imports(pe)));
	formatter.add_data(hashes_node, *pe.get_path());
}

// ----------------------------------------------------------------------------

yara::const_matches detect_filetype(mana::pResource r)
{
	yara::pYara y = yara::Yara::create();
	if (y->load_rules(mana::paths::resolve_data_path("yara_rules/magic.yara")))
	{
		shared_bytes bytes = r->get_raw_data();
		if (bytes != nullptr) {
			return y->scan_bytes(*bytes);
		}
		else {
			return yara::matches();
		}
	}
	else {
		return yara::matches();
	}
}

// ----------------------------------------------------------------------------

bool extract_resources(const mana::PE& pe, const std::string& destination_folder)
{
	if (!bfs::exists(destination_folder) && !bfs::create_directory(destination_folder))
	{
		PRINT_ERROR << "Could not create directory " << destination_folder << "." << DEBUG_INFO << std::endl;
		return false;
	}

	bool res = true;
	bfs::path pe_path = *pe.get_path();
	auto base = pe_path.stem().string();
	auto resources = pe.get_resources();
	if (resources == nullptr) {
		return true;
	}

	for (const auto& it : *resources)
	{
		bfs::path destination_file;
		std::stringstream ss;
		if (*it->get_type() == "RT_GROUP_ICON" || *it->get_type() == "RT_GROUP_CURSOR")
		{
			ss << base << "_" << *it->get_name() << "_" << *it->get_type() << ".ico";
			res &= it->icon_extract(bfs::path(destination_folder) / bfs::path(ss.str()), *pe.get_resources());
		}
		else if (*it->get_type() == "RT_MANIFEST")
		{
			ss << base << "_" << *it->get_name() << "_RT_MANIFEST.xml";
			res &= it->extract(bfs::path(destination_folder) / bfs::path(ss.str()));
		}
		else if (*it->get_type() == "RT_BITMAP")
		{
			ss << base << "_" << *it->get_name() << "_RT_BITMAP.bmp";
			res &= it->extract(bfs::path(destination_folder) / bfs::path(ss.str()));
		}
		else if (*it->get_type() == "RT_ICON" || *it->get_type() == "RT_CURSOR" || *it->get_type() == "RT_VERSION") {
			// Ignore the following resource types: we don't want to extract them.
			continue;
		}
		else if (*it->get_type() == "RT_STRING")
		{
			// Append all the strings to the same file.
			destination_file = bfs::path(destination_folder) / bfs::path(base + "_RT_STRINGs.txt");
			res &= it->extract(destination_file.string());
		}
		else // General case
		{
			ss << base << "_" << *it->get_name();

			// Try to guess the file extension
			auto m = detect_filetype(it);
			if (m && m->size() > 0) {
				ss << "_" << *it->get_type() << m->at(0)->operator[]("extension");
			}
			else {
				ss << "_" << *it->get_type() << ".raw";
			}

			res &= it->extract(bfs::path(destination_folder) / bfs::path(ss.str()));
		}
	}
	return res;
}

// ----------------------------------------------------------------------------

bool extract_authenticode_certificates(const mana::PE& pe,
									   const std::string& destination_folder,
									   const std::string& filename)
{
	auto certs = pe.get_certificates();
	if (certs->empty()) { // The PE is unsigned, nothing to extract.
		return true;
	}
	
	std::string pkcs7_header = "-----BEGIN PKCS7-----\n";
	std::string pkcs7_footer = "\n-----END PKCS7-----\n";
	
	// Generate the output file name if needed.
	bfs::path pe_path = *pe.get_path();
	bfs::path out_path;
	if (filename == "") {
		out_path = bfs::path(destination_folder) / bfs::path(pe_path.stem().string() + ".p7b");
	}
	else {
		out_path = bfs::path(destination_folder) / bfs::path(filename);
	}
	
	FILE* f = fopen(out_path.string().c_str(), "w+");
	if (f == nullptr)
	{
		PRINT_WARNING << "Could not write the authenticode certificates to " << out_path 
					  << "." << std::endl;
		return false;
	}
	
	for (const auto& it : *certs)
	{
		if (it->CertificateType != WIN_CERT_TYPE_PKCS_SIGNED_DATA)
		{
			PRINT_WARNING << "Enountered a non-PKCS7 certificate. The extraction will not proceed." << std::endl;
			break;
		}
		fwrite(pkcs7_header.c_str(), pkcs7_header.length(), 1, f);
		auto cert_str = *utils::b64encode(it->Certificate);
		fwrite(cert_str.c_str(), cert_str.length(), 1, f);
		fwrite(pkcs7_footer.c_str(), pkcs7_footer.length(), 1, f);
	}
	
	fclose(f);
	return true;
}

} // !namespace mana
