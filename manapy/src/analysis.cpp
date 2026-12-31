#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

#include <filesystem>
#include <mutex>
#include <type_traits>

#include "analysis.h"
#include "manacommons/paths.h"
#include "manalyze_version.h"

namespace py = pybind11;
namespace fs = std::filesystem;
using mana::analysis::Names;

// Shared hash-library digest objects are also exposed by the Python hash helpers.
std::mutex analysis_mutex;

namespace {

py::str text(const std::string& value)
{
    auto result = PyUnicode_DecodeUTF8(value.data(), value.size(), "replace");
    if (!result) {
        throw py::error_already_set();
    }
    return py::reinterpret_steal<py::str>(result);
}

py::object to_python(const io::pNode& node)
{
    return node->visit([](const auto& value) -> py::object {
        using T = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<T, io::nodes>) {
            py::dict result;
            for (const auto& child : value) {
                result[text(*child->get_name())] = to_python(child);
            }
            return result;
        }
        else if constexpr (std::is_same_v<T, io::strings>) {
            py::list result;
            for (const auto& item : value) {
                result.append(text(item).attr("strip")());
            }
            return result;
        }
        else if constexpr (std::is_same_v<T, std::string>) {
            return text(value).attr("strip")();
        }
        else if constexpr (std::is_same_v<T, plugin::LEVEL>) {
            return py::int_(static_cast<int>(value));
        }
        else {
            return py::cast(value);
        }
    });
}

class PythonFormatter : public io::OutputFormatter
{
public:
    void format(std::ostream&, bool) override {}

    py::object result(const mana::PE& pe) const
    {
        auto file = _root->find_node(*pe.get_path());
        if (!file) {
            return py::dict();
        }
        return to_python(file);
    }
};

config configuration(const std::string& directory, const config& overrides)
{
    const fs::path base = directory.empty() ? mana::paths::config_dir() : directory;
    const auto path = base / "manalyze.conf";
    config result;
    if (!directory.empty() || fs::exists(path)) result = parse_config(path.string());
    for (const auto& [plugin, options] : overrides) {
        for (const auto& [key, value] : options) result[plugin][key] = value;
    }
    return result;
}

} // namespace

void bind_analysis(py::module_& module)
{
    module.def("_initialize_analysis", [](const std::string& directory) {
        mana::paths::initialize_from_directory(directory);
        static mana::analysis::Runtime runtime(mana::paths::plugin_dir());
    });
    module.def("_available_plugins", &mana::analysis::available_plugins);

    module.def("_analyze", [](const mana::PE& pe, const Names& plugins, const std::string& directory, const config& overrides) {
        io::pNode result;
        {
            py::gil_scoped_release release;
            std::lock_guard<std::mutex> lock(analysis_mutex);
            result = mana::analysis::analyze(pe, plugins, configuration(directory, overrides));
        }
        return to_python(result);
    });

    module.def("_report", [](const mana::PE& pe, const Names& plugins, const Names& dumps,
                             bool hashes, const std::string& extract, bool raw,
                             const std::string& directory, const config& overrides) -> py::object {
        PythonFormatter tree;
        io::RawFormatter formatter;
        formatter.set_header("* Manalyze " MANALYZE_VERSION " *");
        auto& sink = raw ? static_cast<io::OutputFormatter&>(formatter) : tree;
        {
            py::gil_scoped_release release;
            std::lock_guard<std::mutex> lock(analysis_mutex);
            mana::analysis::report(pe, sink, dumps, plugins, configuration(directory, overrides), hashes, extract);
        }
        if (raw) {
            std::ostringstream stream;
            formatter.format(stream);
            return text(stream.str());
        }
        return tree.result(pe);
    });
}
