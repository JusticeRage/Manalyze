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

namespace plugin {

class ExploitMitigationsPlugin : public IPlugin
{
    int get_api_version() const override { return 1; }

    pString get_id() const override {
        return std::make_shared<std::string>("mitigation");
    }

    pString get_description() const override {
        return std::make_shared<std::string>("Displays the enabled exploit mitigation techniques (DEP, ASLR, etc.).");
    }

    pResult analyze(const mana::PE& pe) override
    {
        pResult res = create_result();
        auto ioh = pe.get_image_optional_header();
        if (!ioh) {
            return res;
        }
        auto characteristics = *nt::translate_to_flags(ioh->DllCharacteristics, nt::DLL_CHARACTERISTICS);
        auto config = pe.get_config();

        if (config)
        {
            // /GS
            if (config->SecurityCookie != 0) {
                res->add_information("Stack Canary", "enabled");
            }
            else {
                res->add_information("Stack Canary", "disabled");
            }
        }
        else
        {
            // Actually, this may not be absolutely true. Some very old binaries may still have /GS enabled.
            // Add a Yara rule to detect the stack cookie's default value?
            res->add_information("Stack Canary", "disabled");
        }

        // SafeSEH
        if (std::find(characteristics.begin(), characteristics.end(), "IMAGE_DLLCHARACTERISTICS_NO_SEH") !=
            characteristics.end() || !config) {
            res->add_information("SafeSEH", "disabled");
        }
        else
        {
            std::stringstream ss;
			ss << "enabled (" << config->SEHandlerCount << " registered handler" << (config->SEHandlerCount == 1 ? "" : "s") << ")";
            res->add_information("SafeSEH", ss.str());
        }

        // ASLR
        if (std::find(characteristics.begin(), characteristics.end(), "IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE") !=
            characteristics.end()) {
            res->add_information("ASLR", "enabled");
        }
        else {
            res->add_information("ASLR", "disabled");
        }

        // DEP
        if (std::find(characteristics.begin(), characteristics.end(), "IMAGE_DLLCHARACTERISTICS_NX_COMPAT") !=
            characteristics.end()) {
            res->add_information("DEP", "enabled");
        }
        else {
            res->add_information("DEP", "disabled");
        }

        // Static declarations and linker metadata do not establish runtime enforcement.
        const bool declared = ioh->DllCharacteristics & nt::DLL_CHARACTERISTICS.at("IMAGE_DLLCHARACTERISTICS_GUARD_CF");
        const auto flags = config ? config->GuardFlags : 0;
        const bool instrumented = flags & nt::GUARD_FLAGS.at("IMAGE_GUARD_CF_INSTRUMENTED");
        const bool has_table = flags & nt::GUARD_FLAGS.at("IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT");
        const bool table = config && config->GuardCFFunctionTable;
        const auto count = config ? config->GuardCFFunctionCount : 0;
        res->add_information("CFG", declared ? (instrumented ? "enabled" : "declared only") :
                                           (instrumented ? "instrumented only" : "disabled"));
        if (has_table || table || count) {
            res->add_information("CFG function table", has_table && table && count ?
                std::to_string(count) + " targets" : "inconsistent flag, address or count");
        }

        const bool xfg = flags & nt::GUARD_FLAGS.at("IMAGE_GUARD_XFG_ENABLED");
        const bool pointers = config && (config->GuardXFGCheckFunctionPointer ||
            config->GuardXFGDispatchFunctionPointer || config->GuardXFGTableDispatchFunctionPointer);
        res->add_information("XFG", xfg ? (pointers ? "enabled" : "declared only") :
                                         (pointers ? "pointers only" : "not declared"));

        // IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS carries CET compatibility.
        bool compatible = false, incompatible = false, unreadable = false;
        if (auto entries = pe.get_debug_info()) {
            for (const auto& entry : *entries) {
                if (entry->Type != 20) continue;
                if (!entry->PayloadDecoded) unreadable = true;
                else if (entry->ExDllCharacteristics & 1) compatible = true;
                else incompatible = true;
            }
        }
        res->add_information("CET", compatible && incompatible ? "conflicting declarations" :
            compatible ? "compatible" : unreadable ? "unknown" : "not declared");
        res->set_summary("Exploit mitigation declarations and instrumentation");

        return res;
    }
};

AutoRegister<ExploitMitigationsPlugin> auto_register_exploitmitigations;

} // !namespace plugin
