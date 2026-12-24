cmake_minimum_required(VERSION 3.20)
project(ent8 LANGUAGES CXX)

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

# 4. RawPDB (replaces DIA SDK / dbghelp for PDB parsing)
set(RAWPDB_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
FetchContent_Declare(raw_pdb
    GIT_REPOSITORY https://github.com/MolecularMatters/raw_pdb.git
    GIT_TAG        43cc59b
)
FetchContent_MakeAvailable(raw_pdb)

# ---- Sources ----
set(SOURCES
    src/Core/Ent8Engine.cpp
    src/Core/Ent8LazyStr.cpp
    src/Core/Ent8Stub.cpp
    src/Analysis/BasicBlockDriver.cpp
    src/Analysis/SemanticBridge.cpp
    src/BinaryFormat/PEParser.cpp
    src/Support/PDBParser.cpp
    src/Target/Common/ControlFlow/BlockShuffle.cpp
    src/Target/Common/ControlFlow/CtrlFlatten.cpp
    src/Target/X86/X86Backend.cpp
    src/Target/X86/AntiAnalysis/AntiAnalysis.cpp
    src/Target/X86/AntiAnalysis/AntiDisasm.cpp
    src/Target/X86/AntiAnalysis/AntiLinear.cpp
    src/Target/X86/AntiAnalysis/JunkFragments.cpp
    src/Target/X86/ControlFlow/InjectLoop.cpp
    src/Target/X86/ControlFlow/InjectOpaque.cpp
    src/Target/X86/Mutation/InjectDead.cpp
    src/Target/X86/Mutation/InstrInterleave.cpp
    src/Target/X86/Mutation/MBAObfuscate.cpp
    src/Target/X86/Mutation/MutateAdd.cpp
    src/Target/X86/Mutation/MutateLea.cpp
    src/Target/X86/Mutation/MutateLogic.cpp
    src/Target/X86/Mutation/MutateMov.cpp
    src/Target/X86/Mutation/MutateStack.cpp
    src/Target/X86/Mutation/MutateSub.cpp
    src/Target/X86/Mutation/RegRandomize.cpp
    src/Target/X86/VMEngine/VMVirtualize.cpp
)

add_library(ent8_lib STATIC ${SOURCES})

target_include_directories(ent8_lib PUBLIC
    ${CMAKE_SOURCE_DIR}/include
)

if(WIN32)
    target_compile_definitions(ent8_lib PUBLIC
        WIN32_LEAN_AND_MEAN
        NOMINMAX
        UNICODE _UNICODE
    )
endif()

if(MSVC)
    target_compile_options(ent8_lib PUBLIC
        /W3
        /MP
        /utf-8
        /Zc:__cplusplus
        /bigobj
        /EHa
    )
else()
    find_package(Threads REQUIRED)
    target_compile_options(ent8_lib PUBLIC
        -Wall
        -Wno-unused-parameter
        -Wno-missing-field-initializers
    )
endif()

target_link_libraries(ent8_lib PUBLIC
    Zydis
    asmjit::asmjit
    raw_pdb
)
if(WIN32)
    target_link_libraries(ent8_lib PUBLIC bcrypt)
    add_executable(ent8 src/Driver/Ent8Main.cpp src/Driver/ent8.rc)
else()
    target_link_libraries(ent8_lib PUBLIC Threads::Threads)
    add_executable(ent8 src/Driver/Ent8Main.cpp)
endif()
target_link_libraries(ent8 PRIVATE ent8_lib)

set_target_properties(ent8 PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

option(BUILD_TESTING "Build ent8 unit tests" ON)
if(BUILD_TESTING)
    add_executable(ent8_tests tests/unit_tests.cpp)
    target_link_libraries(ent8_tests PRIVATE ent8_lib)
    set_target_properties(ent8_tests PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    enable_testing()
    add_test(NAME ent8_unit_tests COMMAND ent8_tests)
endif()
