#include "yara_memory.h"

#include <mutex>

namespace yara {
namespace {

using Rules = std::shared_ptr<YR_RULES>;

Rules load_rules(const std::string& path)
{
    // At most one entry per bundled ruleset. Recompile on source changes.
    static std::mutex mutex;
    static std::map<std::string, std::pair<std::filesystem::file_time_type, Rules>> cache;
    std::lock_guard<std::mutex> lock(mutex);
    std::error_code ec;
    const auto modified = std::filesystem::last_write_time(path, ec);
    if (ec) {
        return {};
    }
    auto& entry = cache[path];
    if (entry.second && entry.first == modified) {
        return entry.second;
    }

    YR_COMPILER* compiler = nullptr;
    if (yr_compiler_create(&compiler) != ERROR_SUCCESS) {
        return {};
    }
    std::unique_ptr<YR_COMPILER, decltype(&yr_compiler_destroy)> owner(compiler, yr_compiler_destroy);
    yr_compiler_set_callback(compiler, compiler_callback, nullptr);
    std::unique_ptr<FILE, int(*)(FILE*)> source(fopen(path.c_str(), "rb"), fclose);
    YR_RULES* rules = nullptr;
    if (!source || yr_compiler_add_file(compiler, source.get(), nullptr, path.c_str()) != 0 ||
        yr_compiler_get_rules(compiler, &rules) != ERROR_SUCCESS) {
        return {};
    }
    entry = {modified, Rules(rules, yr_rules_destroy)};
    return entry.second;
}

} // namespace

const_matches scan_pe_bytes(const std::string& path, const std::vector<std::uint8_t>& bytes,
                            pmanape_data module)
{
    auto rules = load_rules(path);
    auto data = std::make_shared<callback_data>();
    data->pe_info = std::move(module);
    data->yara_matches = std::make_shared<match_vector>();
    if (!rules || yr_rules_scan_mem(rules.get(), bytes.data(), bytes.size(), SCAN_FLAGS_PROCESS_MEMORY,
                                    get_match_data, &data, 0) != ERROR_SUCCESS) {
        PRINT_ERROR << "Could not scan with " << path << std::endl;
        return {};
    }
    return data->yara_matches;
}

} // namespace yara
