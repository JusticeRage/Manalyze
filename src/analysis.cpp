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

#include "analysis.h"

#include <algorithm>
#include <future>
#include <stdexcept>

#include "dump.h"
#include "plugin_framework/plugin_manager.h"

namespace mana::analysis {

Runtime::Runtime(const std::string& plugin_directory)
{
    yara::Yara::initialize();
    try {
        plugin::PluginManager::get_instance().load_all(plugin_directory);
    }
    catch (...) {
        yara::Yara::finalize();
        throw;
    }
}

Runtime::~Runtime()
{
    plugin::PluginManager::get_instance().unload_all();
    yara::Yara::finalize();
}

const Names& categories()
{
    static const Names names = {"all", "summary", "dos", "pe", "opt", "sections", "imports", "exports", "resources", "version", "debug", "tls", "config", "delay", "rich"};
    return names;
}

std::map<std::string, std::string> available_plugins()
{
    std::map<std::string, std::string> result;
    for (const auto& plugin : plugin::PluginManager::get_instance().get_plugins()) {
        result.emplace(*plugin->get_id(), *plugin->get_description());
    }
    return result;
}

static void handle_dump_option(io::OutputFormatter& formatter, const std::vector<std::string>& categories, bool compute_hashes, const mana::PE& pe)
{
	bool dump_all = (std::find(categories.begin(), categories.end(), "all") != categories.end());
	if (dump_all || std::find(categories.begin(), categories.end(), "summary") != categories.end()) {
		mana::dump_summary(pe, formatter);
	}
	if (dump_all || std::find(categories.begin(), categories.end(), "dos") != categories.end())	{
		mana::dump_dos_header(pe, formatter);
	}
	if (dump_all || std::find(categories.begin(), categories.end(), "pe") != categories.end()) {
		mana::dump_pe_header(pe, formatter);
	}
	if (dump_all || std::find(categories.begin(), categories.end(), "opt") != categories.end()) {
		mana::dump_image_optional_header(pe, formatter);
	}
	if (dump_all || std::find(categories.begin(), categories.end(), "sections") != categories.end()) {
		mana::dump_section_table(pe, formatter, compute_hashes);
	}
	if (dump_all || std::find(categories.begin(), categories.end(), "imports") != categories.end()) {
		mana::dump_imports(pe, formatter);
	}
	if (dump_all || std::find(categories.begin(), categories.end(), "exports") != categories.end()) {
		mana::dump_exports(pe, formatter);
	}
	if (dump_all || std::find(categories.begin(), categories.end(), "resources") != categories.end()) {
		mana::dump_resources(pe, formatter, compute_hashes);
	}
	if (dump_all || std::find(categories.begin(), categories.end(), "version") != categories.end()) {
		mana::dump_version_info(pe, formatter);
	}
	if (dump_all || std::find(categories.begin(), categories.end(), "debug") != categories.end()) {
		mana::dump_debug_info(pe, formatter);
	}
	if (dump_all || std::find(categories.begin(), categories.end(), "tls") != categories.end()) {
		mana::dump_tls(pe, formatter);
	}
	if (dump_all || std::find(categories.begin(), categories.end(), "config") != categories.end()) {
		mana::dump_config(pe, formatter);
	}
	if (dump_all || std::find(categories.begin(), categories.end(), "delay") != categories.end()) {
		mana::dump_dldt(pe, formatter);
	}
	if (dump_all || std::find(categories.begin(), categories.end(), "rich") != categories.end()) {
		mana::dump_rich_header(pe, formatter);
	}
}

io::pNode analyze(const PE& pe, const Names& selected, const config& conf)
{
    auto plugins = plugin::PluginManager::get_instance().get_plugins();
    for (const auto& name : selected) {
        if (name != "all" && std::none_of(plugins.begin(), plugins.end(),
                [&](const auto& p) { return *p->get_id() == name; })) {
            throw std::invalid_argument("Unknown plugin: " + name);
        }
    }

    const bool all = std::find(selected.begin(), selected.end(), "all") != selected.end();
    std::vector<std::future<plugin::pResult>> jobs;
    for (const auto& p : plugins)
    {
        const auto id = *p->get_id();
        if (!all && std::find(selected.begin(), selected.end(), id) == selected.end()) {
            continue;
        }
        if (conf.count(id)) {
            p->set_config(conf.at(id));
        }
        // Futures join on destruction even if a plugin throws.
        jobs.emplace_back(std::async(std::launch::async, [p, &pe] { return p->analyze(pe); }));
    }

    auto results = std::make_shared<io::OutputTreeNode>("Plugins", io::OutputTreeNode::LIST);
    for (auto& job : jobs) {
        auto result = job.get();
        if (result && result->get_output() && result->get_information()->size()) {
            results->append(result->get_output());
        }
    }
    return results;
}

void report(const PE& pe, io::OutputFormatter& formatter, const Names& dumps,
            const Names& plugins, const config& conf, bool hashes,
            const std::string& extract_directory)
{
    for (const auto& name : dumps) {
        if (std::find(categories().begin(), categories().end(), name) == categories().end()) {
            throw std::invalid_argument("Unknown dump category: " + name);
        }
    }
    if (dumps.empty()) {
        dump_summary(pe, formatter);
    }
    else {
        handle_dump_option(formatter, dumps, hashes, pe);
    }
    if (hashes) {
        dump_hashes(pe, formatter);
    }
    if (!plugins.empty()) {
        formatter.add_data(analyze(pe, plugins, conf), *pe.get_path());
    }
    if (!extract_directory.empty()) {
        extract_resources(pe, extract_directory);
        extract_authenticode_certificates(pe, extract_directory);
    }
}

} // namespace mana::analysis
