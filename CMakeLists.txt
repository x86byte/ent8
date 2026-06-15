cmake_minimum_required(VERSION 3.20)
project(ent8 LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "ent8 is Windows-only.")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# ---- Dependencies via FetchContent (no vcpkg needed) ----
include(FetchContent)

# 1. Zycore (required by Zydis)
set(ZYAN_DEVKIT OFF CACHE BOOL "" FORCE)
FetchContent_Declare(zycore
    GIT_REPOSITORY https://github.com/zyantific/zycore-c.git
    GIT_TAG v1.5.2
)
FetchContent_MakeAvailable(zycore)

# Ensure zydis-compatible alias exists
if(NOT TARGET Zycore::Zycore AND TARGET zycore)
    add_library(Zycore::Zycore ALIAS zycore)
endif()

# 2. Zydis (creates target "Zydis")
set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_ZYAN_SOURCES OFF CACHE BOOL "" FORCE)
FetchContent_Declare(zydis
    GIT_REPOSITORY https://github.com/zyantific/zydis.git
    GIT_TAG v4.1.1
)
FetchContent_MakeAvailable(zydis)

# 3. Asmjit
set(ASMJIT_STATIC ON CACHE BOOL "" FORCE)
set(ASMJIT_BUILD_LIBRARY ON CACHE BOOL "" FORCE)
FetchContent_Declare(asmjit
    GIT_REPOSITORY https://github.com/asmjit/asmjit.git
    GIT_TAG 9eb6edbf711ceb25346ee40bae68b40a4505cdf5
)
FetchContent_MakeAvailable(asmjit)

# ---- Sources ----
set(SOURCES
    _MAIN/ent8_main.cpp
    Core/ent8_engine.cpp
    Core/obfuscation_profile.cpp
    PE/pe_parser.cpp
    PE/ent8_pe.cpp
    Utils/pdb_parser.cpp
    Instrumentation/ctrl_flatten.cpp
    Instrumentation/anti_disasm.cpp
    Instrumentation/anti_decomp.cpp
    Instrumentation/anti_linear.cpp
    Instrumentation/mutate_add.cpp
    Instrumentation/mutate_mov.cpp
    Instrumentation/mutate_lea.cpp
    Instrumentation/mutate_sub.cpp
    Instrumentation/mutate_logic.cpp
    Instrumentation/mutate_stack.cpp
     Instrumentation/iat_obf.cpp
     Instrumentation/bb_driver.cpp
     Instrumentation/inject_opaque.cpp
     Instrumentation/inject_dead.cpp
     Instrumentation/inject_loop.cpp
     Instrumentation/reg_randomize.cpp
     Instrumentation/block_shuffle.cpp
     Instrumentation/instr_interleave.cpp
     Instrumentation/anti_tamper.cpp
     Instrumentation/anti_analysis.cpp
     Instrumentation/mba_obfuscate.cpp
    Instrumentation/ent8_anti_disasm.cpp
    Instrumentation/ent8_flatten.cpp
    Instrumentation/ent8_mba_opaque.cpp
    Instrumentation/ent8_mutate.cpp
    Materialization/semantic_bridge.cpp
    Materialization/cfg_builder.cpp
    Materialization/ssa_form.cpp
    Materialization/loop_detect.cpp
    Materialization/crypto_detect.cpp
    Materialization/mem_map.cpp
    Materialization/callgraph.cpp
    Materialization/callsites.cpp
)

add_executable(ent8 ${SOURCES})
add_executable(crash_test crash_test.cpp)

target_include_directories(ent8 PRIVATE
    ${CMAKE_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/Core
    ${CMAKE_SOURCE_DIR}/Instrumentation
    ${CMAKE_SOURCE_DIR}/Materialization
    ${CMAKE_SOURCE_DIR}/PE
    ${CMAKE_SOURCE_DIR}/Utils
    ${CMAKE_SOURCE_DIR}/_MAIN
)

target_compile_definitions(ent8 PRIVATE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _CRT_SECURE_NO_WARNINGS
    UNICODE _UNICODE
)

if(MSVC)
    target_compile_options(ent8 PRIVATE
        /W3
        /wd4100
        /wd4996
        /wd4267
        /wd4244
        /wd4240
        /MP
        /utf-8
        /Zc:__cplusplus
        /bigobj
    )
endif()

target_link_libraries(ent8 PRIVATE
    Zydis
    asmjit::asmjit
    dbghelp.lib
)
target_link_libraries(crash_test PRIVATE dbghelp.lib)

set_target_properties(ent8 PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)
