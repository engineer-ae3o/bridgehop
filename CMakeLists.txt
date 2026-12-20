cmake_minimum_required(VERSION 4.0)

if(NOT CMAKE_TOOLCHAIN_FILE AND NOT DEFINED ENV{CMAKE_TOOLCHAIN_FILE})
    set(CMAKE_TOOLCHAIN_FILE ${CMAKE_SOURCE_DIR}/host_gcc.cmake)
endif()

project(BridgeHop)
enable_language(CXX)

find_program(CCACHE ccache)
if (CCACHE)
    set(CMAKE_C_COMPILER_LAUNCHER ${CCACHE})
    set(CMAKE_CXX_COMPILER_LAUNCHER ${CCACHE})
endif()

set(CMAKE_EXPORT_COMPILE_COMMANDS TRUE)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

set(BRIDGEHOP_SANITIZER "" CACHE STRING
    "Sanitizer to enable (empty, address, undefined, thread)")
set_property(CACHE BRIDGEHOP_SANITIZER PROPERTY STRINGS "" address undefined thread)

# Turn off CMake scanning for modules
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)

# Build flags for the different build configurations
set(CMAKE_C_FLAGS_DEBUG "-O0 -g3 -ggdb -DDEBUG")
set(CMAKE_C_FLAGS_RELEASE "-O3 -DNDEBUG")

set(CMAKE_CXX_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG}")
set(CMAKE_CXX_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE}")

# Enable link time optimization (if supported)
include(CheckIPOSupported)
check_ipo_supported(RESULT ipo_ok OUTPUT ipo_msg)

if(ipo_ok)
    set(CMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE ON)
else()
    message(STATUS "IPO not supported: ${ipo_msg}")
endif()

# Warnings
function(bh_flags langs ids)
    string(REPLACE ";" "," ids_csv "${ids}")
    foreach(lang IN LISTS langs)
        foreach(flag IN LISTS ARGN)
            add_compile_options(
                "$<$<AND:$<COMPILE_LANGUAGE:${lang}>,$<${lang}_COMPILER_ID:${ids_csv}>>:${flag}>")
        endforeach()
    endforeach()
endfunction()

# Common to GCC and Clang
add_compile_options(
    -Werror -Wall -Wextra
    -Wshadow
    -Wformat=2
    -Wwrite-strings
    -Wdouble-promotion
    -Wnull-dereference
    -Wcast-align
    -Wcast-qual
    -Wpointer-arith
    -Wvla
    -Wimplicit-fallthrough
    -Wunused-variable
    -Wunused-parameter
    -fstrict-overflow
    -fstrict-aliasing
)

# Common to GCC and Clang, C++ only
bh_flags(CXX "GNU;Clang"
    -Wold-style-cast
    -Wnon-virtual-dtor
    -Woverloaded-virtual
    -Wzero-as-null-pointer-constant
    -Wextra-semi
    -Wsuggest-override
)

# GCC only
bh_flags("C;CXX" "GNU"
    -Wduplicated-branches
    -Wduplicated-cond
    -Wlogical-op
    -Wstrict-aliasing=2
    -Wcast-align=strict
    -Wmissing-declarations
    -Wredundant-decls
    -Wformat-overflow=2
    -Wformat-truncation=2
    -Wtrampolines
    -fstack-usage
)
bh_flags(CXX "GNU"
    -Wuseless-cast
)

# Clang only
bh_flags("C;CXX" "Clang"
    -Wthread-safety
    -Wunreachable-code
)
bh_flags(C "Clang"
    -Wmissing-prototypes
)

# Sanitizers
if(NOT BRIDGEHOP_SANITIZER STREQUAL "")
    if(NOT BRIDGEHOP_SANITIZER MATCHES "^(address|undefined|thread)$")
        message(FATAL_ERROR "BRIDGEHOP_SANITIZER must be empty, address, undefined or thread (got '${BRIDGEHOP_SANITIZER}')")
    endif()
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        message(FATAL_ERROR "Sanitizers require GCC or Clang (got ${CMAKE_CXX_COMPILER_ID})")
    endif()

    set(BH_SAN_FLAGS -fsanitize=${BRIDGEHOP_SANITIZER} -fno-omit-frame-pointer)

    if(BRIDGEHOP_SANITIZER STREQUAL "undefined")
        # Fail the process on the first report; vptr needs RTTI, which is off.
        list(APPEND BH_SAN_FLAGS -fno-sanitize-recover=undefined -fno-sanitize=vptr)
    elseif(BRIDGEHOP_SANITIZER STREQUAL "address")
        list(APPEND BH_SAN_FLAGS -fno-optimize-sibling-calls)
    elseif(BRIDGEHOP_SANITIZER STREQUAL "thread" AND CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        # GCC 11+ warns on atomic_thread_fence under TSan; don't let -Werror kill the build.
        list(APPEND BH_SAN_FLAGS -Wno-error=tsan)
    endif()

    add_compile_options(${BH_SAN_FLAGS})
    add_link_options(-fsanitize=${BRIDGEHOP_SANITIZER})
    message(STATUS "Sanitizer enabled: ${BRIDGEHOP_SANITIZER}")
endif()

# Build project executable
set(BUILD_ELF_NAME bridgehop.elf)
add_executable(${BUILD_ELF_NAME} main.cpp)

set_target_properties(${BUILD_ELF_NAME} PROPERTIES
    CXX_STANDARD 23
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS ON
)

# Process and link the BridgeHop library
add_subdirectory(bridgehop/)
target_link_libraries(${BUILD_ELF_NAME} PUBLIC bridgehop)
target_link_options(${BUILD_ELF_NAME} PUBLIC -lcrypto)

# Process and link the BridgeHop simulator
if(RUN_SIMULATOR)
add_subdirectory(host/simulator/)
target_compile_definitions(${BUILD_ELF_NAME} PUBLIC RUN_SIMULATOR)
target_link_libraries(${BUILD_ELF_NAME} PUBLIC simulator)
endif()

# Process and link the BridgeHop test suite
if(BUILD_TESTS)
add_subdirectory(host/test/)
target_compile_definitions(${BUILD_ELF_NAME} PUBLIC BUILD_TESTS)
target_link_libraries(${BUILD_ELF_NAME} PUBLIC "$<LINK_LIBRARY:WHOLE_ARCHIVE,tests>")
endif()

# Targets for static analysis and formatting
find_program(CPPCHECK cppcheck)
find_program(CLANG_FORMAT clang-format)

if (CPPCHECK)
add_custom_target(cppcheck
    COMMAND mkdir -p ${CMAKE_BINARY_DIR}/.cppcheck
    COMMAND ${CPPCHECK}
        --enable=all
        -j$$(nproc)
        --inline-suppr
        --cppcheck-build-dir=${CMAKE_BINARY_DIR}/.cppcheck
        --suppressions-list=${CMAKE_SOURCE_DIR}/cppcheck_suppressions.txt
        --error-exitcode=1
        --check-level=exhaustive
        --project=${CMAKE_BINARY_DIR}/compile_commands.json
        --file-filter=${CMAKE_SOURCE_DIR}/*.cpp
        --file-filter=${CMAKE_SOURCE_DIR}/bridgehop/active/**
        --file-filter=${CMAKE_SOURCE_DIR}/bridgehop/passive/**
        --file-filter=${CMAKE_SOURCE_DIR}/bridgehop/utils/**
        --file-filter=${CMAKE_SOURCE_DIR}/host/test/src/**
        --file-filter=${CMAKE_SOURCE_DIR}/host/simulator/src/**
        --output-file=${CMAKE_BINARY_DIR}/cppcheck_report.txt
        --checkers-report=${CMAKE_BINARY_DIR}/cppcheck_checks.txt
    COMMENT "Running static analysis..."
)
else()
message(WARNING "Cppcheck not found. Static analysis will not be available for this target.")
endif()

if(CLANG_FORMAT)
add_custom_target(format
    COMMAND git ls-files -- '*.c' '*.h' '*.cpp' '*.hpp' '*.cc' '*.cxx' | xargs -r ${CLANG_FORMAT} -i
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    COMMENT "Formatting version controlled files...."
)
else()
message(WARNING "clang-format not found. Formatting will not be available for this target.")
endif()
