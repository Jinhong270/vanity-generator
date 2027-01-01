set(manifest "${CMAKE_CURRENT_SOURCE_DIR}/vanity-generator.rc")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${manifest}")
file(STRINGS "${manifest}" resources REGEX "^VG_[A-Z0-9_]+[ \t]+RCDATA")
if(NOT resources)
    message(FATAL_ERROR "No OpenCL resources found in ${manifest}")
endif()
set(parts "")
foreach(resource IN LISTS resources)
    if(NOT resource MATCHES "^([A-Z0-9_]+)[ \t]+RCDATA[ \t]+\"([^\"]+)\"")
        message(FATAL_ERROR "Invalid OpenCL resource: ${resource}")
    endif()
    set(label "${CMAKE_MATCH_1}")
    set(path "${CMAKE_CURRENT_SOURCE_DIR}/${CMAKE_MATCH_2}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${path}")
    file(READ "${path}" source)
    string(APPEND parts "    if (name == \"${label}\") return R\"vgcl(${source})vgcl\";\n")
endforeach()

file(CONFIGURE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/opencl_sources.h" CONTENT [=[
#pragma once

#include <string_view>

inline std::string_view embedded_opencl_source(std::string_view name)
{
@parts@    return {};
}
]=] @ONLY)
