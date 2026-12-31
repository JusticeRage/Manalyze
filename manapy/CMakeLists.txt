find_package(Python REQUIRED COMPONENTS Interpreter Development.Module)
find_package(pybind11 CONFIG REQUIRED)

pybind11_add_module(_manalyze NO_EXTRAS src/bindings.cpp src/analysis.cpp)
target_link_libraries(_manalyze PRIVATE manalyze_engine)
set(manapy_targets _manalyze manape manacommons hash-library yara)
foreach(plugin IN ITEMS plugin_authenticode plugin_virustotal)
    if(TARGET ${plugin})
        add_dependencies(_manalyze ${plugin})
        list(APPEND manapy_targets ${plugin})
    endif()
endforeach()

if(APPLE)
    set(manapy_origin "@loader_path")
else()
    set(manapy_origin "$ORIGIN")
endif()
# Keep the CLI's install settings independent of the Python distribution.
set_target_properties(${manapy_targets} PROPERTIES INSTALL_RPATH "${manapy_origin}")
install(TARGETS ${manapy_targets}
    LIBRARY DESTINATION . COMPONENT manapy
    RUNTIME DESTINATION . COMPONENT manapy
    ARCHIVE DESTINATION . COMPONENT manapy-dev)
install(DIRECTORY ../bin/yara_rules DESTINATION . COMPONENT manapy
    FILES_MATCHING PATTERN "*.yara" PATTERN "clamav*" EXCLUDE)

install(FILES ../LICENSE.txt DESTINATION . COMPONENT manapy)
