#pragma once

#include <map>
#include <string>
#include <vector>

#include "config_parser.h"
#include "output_formatter.h"
#include "manape/pe.h"

namespace mana::analysis {

// One lifetime per frontend, spanning all plugin instances and their results.
class Runtime
{
public:
    explicit Runtime(const std::string& plugin_directory);
    ~Runtime();
    Runtime(const Runtime&) = delete;
    Runtime& operator=(const Runtime&) = delete;
};

using Names = std::vector<std::string>;

const Names& categories();
std::map<std::string, std::string> available_plugins();

io::pNode analyze(const PE& pe, const Names& selected, const config& conf);

void report(const PE& pe, io::OutputFormatter& formatter, const Names& dumps,
            const Names& plugins, const config& conf, bool hashes,
            const std::string& extract_directory);

} // namespace mana::analysis
