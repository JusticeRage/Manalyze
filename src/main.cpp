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

#include <iostream>
#include <string>
#include <vector>
#include <algorithm>
#include "analysis.h"
#include <set>
#include <sstream>
#include <utility>
#include <optional>

#include <filesystem>

#include "CLI11.hpp"

#ifdef _WIN32
# include <direct.h>
# define chdir _chdir
#else
# include <unistd.h>
#endif


#include "config_parser.h"
#include "yara/yara_wrapper.h"

#include "manape/pe.h"
#include "manacommons/color.h"
#include "manacommons/paths.h"
#include "output_formatter.h"
#include "dump.h"
#include "cli.h"
#include "manalyze_version.h"

#ifdef ERROR
# undef ERROR
#endif

#if defined WITH_OPENSSL
# include <openssl/opensslv.h>  // Used to display OpenSSL's version
#endif

namespace bfs = std::filesystem;

namespace {

void apply_early_log_level_from_argv(int argc, char** argv)
{
	std::optional<utils::LogLevel> selected;
	for (int i = 1; i < argc; ++i)
	{
		const std::string arg = argv[i];
		if (arg == "-q" || arg == "--quiet")
		{
			selected = utils::LogLevel::ERROR;
			continue;
		}

		std::string value;
		if (arg.rfind("--log-level=", 0) == 0) {
			value = arg.substr(std::string("--log-level=").size());
		}
		else if (arg == "--log-level" && i + 1 < argc) {
			value = argv[++i];
		}

		if (!value.empty())
		{
			utils::LogLevel level = utils::LogLevel::WARNING;
			if (utils::parse_log_level(value, level)) {
				selected = level;
			}
		}
	}

	if (selected) {
		utils::set_log_level(*selected);
	}
}

} // namespace

/**
 *	@brief	Prints the help message of the program.
 *
 *	@param	CLI::App& app The CLI11 application descriptor.
 *	@param	const std::string& argv_0 argv[0], the program name.
 */
void print_help(const CLI::App& app, const std::string& argv_0)
{
	std::string help = app.help();
	std::istringstream help_stream(help);
	std::ostringstream help_out;
	std::string line;
	bool first_line = true;
	bool skipped_blank = false;
	while (std::getline(help_stream, line))
	{
		if (first_line)
		{
			if (line.rfind("Usage", 0) == 0) {
				line = "Usage:";
			}
			first_line = false;
		}
		else if (!skipped_blank && line.empty())
		{
			skipped_blank = true;
			continue;
		}
		help_out << line;
		if (!help_stream.eof()) {
			help_out << '\n';
		}
	}
	std::cout << help_out.str() << std::endl; // Standard usage

	// Plugin description
	const auto plugins = mana::analysis::available_plugins();

	if (!plugins.empty())
	{
		std::cout << "Available plugins:" << std::endl;
		for (const auto& it : plugins) {
			std::cout << "  - " << it.first << ": " << it.second << std::endl;
		}
		std::cout << "  - all: Run all the available plugins." << std::endl;
	}
	std::cout << std::endl;

	bfs::path argv_path(argv_0);
	std::string filename = argv_path.stem().string();
	std::string extension = argv_path.extension().string();
	if (!extension.empty()) {
		filename += extension;
	}

	std::cout << "Examples:" << std::endl;
	std::cout << "  " << filename << " program.exe" << std::endl;
	std::cout << "  " << filename << " -dresources -dexports -x out/ program.exe" << std::endl;
	std::cout << "  " << filename << " --dump=imports,sections --hashes program.exe" << std::endl;
	std::cout << "  " << filename << " -r malwares/ --plugins=peid,clamav --dump all" << std::endl;
}

// ----------------------------------------------------------------------------

/**
 *	@brief	Checks whether the given arguments are valid.
 *
 *	This consists in verifying that:
 *	- All the requested categories for the "dump" command exist
 *	- All the requested plugins exist
 *	- All the input files exist
 *	- The requested output formatter exists
 *
 *	If an error is detected, the help message is displayed.
 *
 *	@param	Options& opts The parsed arguments.
 *	@param	CLI::App& app The description of the arguments (only so it can be
 *			passed to print_help if needed).
 *	@param	char** argv The raw arguments (only so it can be passed to print_help if needed).
 *
 *	@return	True if the arguments are all valid, false otherwise.
 */
bool validate_args(const Options& opts, const CLI::App& app, char** argv)
{
	// Verify that the requested categories exist
	if (!opts.dump.empty())
	{
		const auto& selected_categories = opts.dump;
		const auto& categories = mana::analysis::categories();
		for (const auto& it : selected_categories)
		{
			auto found = std::find(categories.begin(), categories.end(), it);
			if (found == categories.end())
			{
				print_help(app, argv[0]);
				std::cout << std::endl;
				PRINT_ERROR << "category " << it << " does not exist!" << std::endl;
				return false;
			}
		}
	}

	// Verify that the requested plugins exist
	if (!opts.plugins.empty())
	{
		const auto& selected_plugins = opts.plugins;
		const auto plugins = mana::analysis::available_plugins();
		for (const auto& it : selected_plugins)
		{
			if (it == "all") {
				continue;
			}

			if (!plugins.count(it))
			{
				print_help(app, argv[0]);
				std::cout << std::endl;
				PRINT_ERROR << "plugin " << it << " does not exist!" << std::endl;
				return false;
			}
		}
	}

	// Verify that all the input files exist.
	for (const auto& it : opts.pe)
	{
		if (!bfs::exists(it))
		{
			PRINT_ERROR << it << " not found!" << std::endl;
			return false;
		}
	}

	// Verify that the requested output formatter exists
	if (opts.output_set)
	{
		const std::vector<std::string> formatters = {"raw", "json"};
		auto found = std::find(formatters.begin(), formatters.end(), opts.output);
		if (found == formatters.end())
		{
			print_help(app, argv[0]);
			std::cout << std::endl;
			PRINT_ERROR << "output formatter " << opts.output << " does not exist!" << std::endl;
			return false;
		}
	}

	return true;
}

// ----------------------------------------------------------------------------

/**
 *	@brief	Returns all the input files of the application
 *
 *	When the recursive option is specified, this function returns all the files in
 *	the requested directory (or directories).
 *
 *	@param	Options& opts The (parsed) arguments of the application.
 *
 *	@return	A set (to weed out duplicates) containing all the files to analyze.
 */
std::set<std::string> get_input_files(const Options& opts)
{
	std::set<std::string> targets;
	if (opts.recursive)
	{
		for (const auto& it : opts.pe)
		{
			if (!bfs::is_directory(it))
			{
				#if defined _WIN32
					std::string path = bfs::absolute(it).string();
					std::replace(path.begin(), path.end(), '\\', '/');
					targets.insert(path);
				#else
					targets.insert(bfs::absolute(it).string());
				#endif
			}
			else
			{
					bfs::directory_iterator end;
					for (bfs::directory_iterator dit(it) ; dit != end ; ++dit)
					{
						if (!bfs::is_directory(*dit)) { // Ignore subdirectories
						#if defined _WIN32
							std::string path = bfs::absolute(dit->path()).string();
							std::replace(path.begin(), path.end(), '\\', '/');
							targets.insert(path);
					#else
						targets.insert(bfs::absolute(dit->path()).string());
					#endif
					}
				}
			}
		}
	}
	else
	{
		for (const auto& it : opts.pe)
		{
			if (!bfs::is_directory(it)) {
				#if defined _WIN32
					std::string path = bfs::absolute(it).string();
					std::replace(path.begin(), path.end(), '\\', '/');
					targets.insert(path);
				#else
					targets.insert(bfs::absolute(it).string());
				#endif
			}
			else {
				PRINT_WARNING << it << " is a directory. Skipping (use the -r option for recursive analyses)." << std::endl;
			}
		}
	}
	return targets;
}

// ----------------------------------------------------------------------------

/**
 *	@brief	Does the actual analysis
 */
void perform_analysis(const std::string& path,
					  const Options& opts,
					  const std::string& extraction_directory,
					  const std::vector<std::string>& selected_categories,
					  const std::vector<std::string>& selected_plugins,
					  const config& conf,
					  std::shared_ptr<io::OutputFormatter> formatter)
{
	mana::PE pe(path);

	// Try to parse the PE
	if (!pe.is_valid())
	{
		PRINT_ERROR << "Could not parse " << path << "!" << std::endl;
		yara::Yara y = yara::Yara();
		// In case of failure, we try to detect the file type to inform the user.
		// Maybe they made a mistake and specified a wrong file?
		if (bfs::exists(path) &&
			!bfs::is_directory(path) &&
			y.load_rules(mana::paths::resolve_data_path("yara_rules/magic.yara")))
		{
			yara::const_matches m = y.scan_file(*pe.get_path());
			if (m && !m->empty())
			{
				std::cerr << "Detected file type(s):" << std::endl;
				for (const auto& it : *m) {
					std::cerr << "\t" << (it)->operator[]("description") << std::endl;
				}
			}
		}
		std::cerr << std::endl;
		return;
	}

	mana::analysis::report(pe, *formatter, selected_categories, selected_plugins,
	                       conf, opts.hashes, extraction_directory);
}

// ----------------------------------------------------------------------------

int main(int argc, char** argv)
{
	Options opts;
	std::string extraction_directory;
	std::vector<std::string> selected_plugins, selected_categories;

	mana::paths::initialize(argv[0]);
	apply_early_log_level_from_argv(argc, argv);
	const bfs::path config_dir(mana::paths::config_dir());
	const bfs::path plugin_dir(mana::paths::plugin_dir());

	// Initialize Yara and load plugins.
	mana::analysis::Runtime runtime(plugin_dir.string());

	if (!parse_args(opts, argc, argv, print_help, validate_args)) {
		return -1;
	}
	if (opts.version) {
		return 0;
	}
	if (opts.log_level_set) {
		utils::set_log_level_from_string(opts.log_level);
	}

	// Load the configuration
	config conf = parse_config((config_dir / "manalyze.conf").string());

	// Get all the paths now and make them absolute before changing the working directory
	std::set<std::string> targets = get_input_files(opts);
	if (opts.extract_set) {
		extraction_directory = bfs::absolute(opts.extract).string();
	}
	// Break complex arguments into a list once and for all.
	if (!opts.plugins.empty()) {
		selected_plugins = opts.plugins;
	}
	if (!opts.dump.empty()) {
		selected_categories = opts.dump;
	}

	// Instantiate the requested OutputFormatter
	std::shared_ptr<io::OutputFormatter> formatter;
	if (opts.output_set && opts.output == "json") {
		formatter.reset(new io::JsonFormatter());
	}
	else // Default: use the human-readable output.
	{
		formatter.reset(new io::RawFormatter());
		formatter->set_header("* Manalyze " MANALYZE_VERSION " *");
	}

	// Set the working directory to Manalyze's configuration folder.
	chdir(config_dir.string().c_str());

	// Do the actual analysis on all the input files
	unsigned int count = 0;
	unsigned int tsize = targets.size();
	for (const auto& it : targets)
	{
		perform_analysis(it, opts, extraction_directory, selected_categories, selected_plugins, conf, formatter);
		if (++count % 1000 == 0 && count < tsize) {
			formatter->format(std::cout, false); // Flush the formatter from time to time, to avoid eating up all the RAM when analyzing gigs of files.
		}
	}

	formatter->format(std::cout);

	return 0;
}
