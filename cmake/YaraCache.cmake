# The bundled YARA wrapper keys disk entries by basename. Build a patched
# copy until the wrapper itself distinguishes different data directories.
# Never modify the dependency checkout, including in offline builds.
set(wrapper "${PROJECT_SOURCE_DIR}/external/yara/yara_wrapper.cpp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${wrapper}")
file(READ "${wrapper}" original)
string(REPLACE [=[return bfs::path(cache_root) / "yara_rules" / compiled_name;]=]
    [=[const auto directory = bfs::absolute(source).parent_path().lexically_normal();
    const auto key = std::to_string(bfs::hash_value(directory));
    return bfs::path(cache_root) / "yara_rules" / key / compiled_name;]=]
    patched "${original}")
if(patched STREQUAL original)
    message(FATAL_ERROR "YARA cache implementation changed. Review cmake/YaraCache.cmake.")
endif()

set(copy "${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles/manalyze_yara_wrapper.cpp")
file(WRITE "${copy}.tmp" "${patched}")
configure_file("${copy}.tmp" "${copy}" COPYONLY)
get_target_property(sources yara SOURCES)
list(REMOVE_ITEM sources yara_wrapper.cpp)
set_property(TARGET yara PROPERTY SOURCES "${sources};${copy}")
