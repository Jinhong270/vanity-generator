cmake_minimum_required(VERSION 3.20)
project(vanity-generator LANGUAGES CXX)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "Use the Visual Studio project to build on Windows.")
endif()

option(VG_WITH_CUDA "Build the CUDA backend alongside OpenCL" OFF)
if(VG_WITH_CUDA)
    enable_language(CUDA)
endif()

find_package(Threads REQUIRED)
find_path(OPENCL_INCLUDE_DIR CL/cl.h HINTS ${CMAKE_CUDA_TOOLKIT_INCLUDE_DIRECTORIES} REQUIRED)
if(NOT EXISTS "${OPENCL_INCLUDE_DIR}/CL/cl_ext.h")
    message(FATAL_ERROR "Install the Khronos OpenCL C headers or set OPENCL_INCLUDE_DIR.")
endif()

include(cmake/OpenCLSources.cmake)

add_library(vg_runtime STATIC
    src/common/format.cpp
    src/common/hash.cpp
    src/common/secure.cpp
    src/opencl/opencl_cache.cpp
    src/opencl/opencl_devices.cpp
    src/opencl/opencl_program.cpp
)
target_compile_features(vg_runtime PUBLIC cxx_std_20)
target_include_directories(vg_runtime PRIVATE "${CMAKE_CURRENT_BINARY_DIR}" PUBLIC "${OPENCL_INCLUDE_DIR}")
target_link_libraries(vg_runtime PUBLIC Threads::Threads ${CMAKE_DL_LIBS})

add_executable(vanity-generator
    src/main.cpp
    src/benchmark/benchmark.cpp
    src/benchmark/options.cpp
    src/common/bip39.cpp
    src/common/console.cpp
    src/common/ed25519_cli.cpp
    src/common/ed25519_wallet.cpp
    src/common/gpu_backend.cpp
    src/common/gpu_options.cpp
    src/common/pattern.cpp
    src/common/process.cpp
    src/common/render.cpp
    src/common/session.cpp
    src/common/telemetry.cpp
    src/common/term.cpp
    src/common/ui_options.cpp
    src/eth/bip39_words.cpp
    src/eth/eth_cli.cpp
    src/eth/eth_host.cpp
    src/eth/eth_main.cpp
    src/eth/eth_selftest.cpp
    src/gpg/ed25519.cpp
    src/gpg/gpg_cli.cpp
    src/gpg/gpg_main.cpp
    src/gpg/openpgp.cpp
    src/monitor/monitor_main.cpp
    src/onion/onion_cli.cpp
    src/onion/onion_host.cpp
    src/onion/onion_main.cpp
    src/onion/onion_selftest.cpp
    src/opencl/opencl_backend.cpp
    src/sol/sol_cli.cpp
    src/sol/sol_host.cpp
    src/sol/sol_main.cpp
    src/sol/sol_selftest.cpp
    src/ton/ton_cli.cpp
    src/ton/ton_host.cpp
    src/ton/ton_main.cpp
    src/ton/ton_selftest.cpp
    src/tron/tron_cli.cpp
    src/tron/tron_host.cpp
    src/tron/tron_main.cpp
    src/tron/tron_selftest.cpp
    src/verify/exports.cpp
    src/verify/verify_main.cpp
    src/verify/wallet.cpp
)
target_link_libraries(vanity-generator PRIVATE vg_runtime)

if(VG_WITH_CUDA)
    target_sources(vanity-generator PRIVATE
        src/common/cuda_backend.cu
        src/common/gpu_ed25519.cu
        src/eth/gpu_eth.cu
        src/gpg/gpu.cu
        src/onion/gpu_onion.cu
    )
    target_compile_definitions(vanity-generator PRIVATE VG_WITH_CUDA)
    set_target_properties(vanity-generator PROPERTIES CUDA_STANDARD 17 CUDA_STANDARD_REQUIRED YES CUDA_RUNTIME_LIBRARY Static)
endif()

install(TARGETS vanity-generator RUNTIME DESTINATION bin)

include(CTest)
if(BUILD_TESTING)
    find_package(Python3 3.8 QUIET COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        add_test(NAME linux_cli COMMAND "${Python3_EXECUTABLE}"
                 "${CMAKE_CURRENT_SOURCE_DIR}/tests/linux_cli.py" "$<TARGET_FILE:vanity-generator>")
        set_tests_properties(linux_cli PROPERTIES TIMEOUT 90)
    endif()
    option(VG_TEST_OPENCL "Compile embedded kernels with installed OpenCL compilers during testing" OFF)
    if(VG_TEST_OPENCL)
        add_executable(opencl_kernels tests/opencl_kernels.cpp)
        target_link_libraries(opencl_kernels PRIVATE vg_runtime)
        add_test(NAME opencl_kernels COMMAND opencl_kernels)
        set_tests_properties(opencl_kernels PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 600)
    endif()
endif()
