cmake_minimum_required(VERSION 4.0)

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

# Turn off CMake scanning for modules
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)

# Build flags for the different build configurations
set(CMAKE_C_FLAGS_DEBUG "-O0 -g3 -ggdb -DDEBUG")
set(CMAKE_C_FLAGS_RELEASE "-O3 -DNDEBUG")

set(CMAKE_CXX_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG}")
set(CMAKE_CXX_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE}")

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

# Enable link time optimization
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_BUILD_TYPE STREQUAL "Release")
    add_compile_options(-flto=auto)
    add_link_options(-flto=auto)
elseif(CMAKE_CXX_COMPILER_ID STREQUAL "Clang" AND CMAKE_BUILD_TYPE STREQUAL "Release")
    add_compile_options(-flto=thin)
    add_link_options(-flto=thin)
endif()

# Sanitizers
if(BUILD_WITH_SANITIZERS STREQUAL "ON")
    set(checks address,leak,undefined,float-divide-by-zero,float-cast-overflow)

    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        string(APPEND checks ,pointer-compare,pointer-subtract,bounds-strict)
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        string(APPEND checks ,local-bounds,nullability,implicit-conversion,integer)
    else()
        message(FATAL_ERROR "Sanitizer builds require GCC or Clang")
    endif()

    set(BRIDGEHOP_SANITIZER -fno-omit-frame-pointer -fsanitize=${checks} -fno-sanitize-recover=all)

    add_compile_options(${BRIDGEHOP_SANITIZER})
    add_link_options(${BRIDGEHOP_SANITIZER})
    message(STATUS "Sanitizers enabled: ${checks}")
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

# Process and link the BridgeHop test suite
if(BUILD_TESTS)
add_subdirectory(tests/)
target_compile_definitions(${BUILD_ELF_NAME} PUBLIC BUILD_TESTS)
target_link_libraries(${BUILD_ELF_NAME} PUBLIC "$<LINK_LIBRARY:WHOLE_ARCHIVE,tests>")
endif()

# Targets for static analysis via cppcheck
find_program(CPPCHECK cppcheck)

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
        --file-filter=${CMAKE_SOURCE_DIR}/tests/src/**
        --output-file=${CMAKE_BINARY_DIR}/cppcheck_report.txt
        --checkers-report=${CMAKE_BINARY_DIR}/cppcheck_checks.txt
    COMMENT "Running static analysis..."
    USES_TERMINAL
)
else()
message(WARNING "Cppcheck not found. Static analysis will not be available for this target.")
endif()

# clang-tidy and scan-build targets
find_program(CLANG NAMES clang)
find_program(CLANGXX NAMES clang++)
find_program(SCAN_BUILD NAMES scan-build)
find_program(RUN_CLANG_TIDY NAMES run-clang-tidy)

if(CLANG AND CLANGXX AND SCAN_BUILD)
    set(scan_dir ${CMAKE_BINARY_DIR}/clang/scan-build)
    set(scan_report ${CMAKE_BINARY_DIR}/clang/scan-report)

    # Empty toolchain: keeps the CC/CXX wrappers that scan-build exports
    set(scan_toolchain ${CMAKE_BINARY_DIR}/clang/scan_toolchain.cmake)
    file(WRITE ${scan_toolchain} "")
    set(scan ${SCAN_BUILD} --use-cc=${CLANG} --use-c++=${CLANGXX})

    # ccache hits would skip the analyzer, hence CCACHE_DISABLE
    add_custom_target(scan-build
        COMMAND mkdir -p ${scan_dir}
        COMMAND mkdir -p ${scan_report}
        COMMAND ${scan} ${CMAKE_COMMAND} --fresh -G ${CMAKE_GENERATOR} -S ${CMAKE_SOURCE_DIR} -B ${scan_dir}
            -DCMAKE_TOOLCHAIN_FILE=${scan_toolchain} -DBUILD_TESTS=ON
        COMMAND ${CMAKE_COMMAND} -E env CCACHE_DISABLE=1
            ${scan} --exclude ${CMAKE_SOURCE_DIR}/tests/doctest --status-bugs -o ${scan_report}
            ${CMAKE_COMMAND} --build ${scan_dir} --parallel
        COMMENT "Running scan-build..."
        USES_TERMINAL
        VERBATIM
    )
else()
    message(WARNING "clang or scan-build not found: no 'scan-build' target.")
endif()

if(CLANG AND CLANGXX AND RUN_CLANG_TIDY)
    set(tidy_dir ${CMAKE_BINARY_DIR}/clang/clang-tidy)

    add_custom_target(clang-tidy
        COMMAND mkdir -p ${tidy_dir}
        COMMAND ${RUN_CLANG_TIDY} -p ${tidy_dir} -quiet -warnings-as-errors=*
            "${CMAKE_SOURCE_DIR}/(main\\.cpp|bridgehop/|tests/src/)"
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        COMMENT "Running clang-tidy..."
        USES_TERMINAL
        VERBATIM
    )
else()
    message(WARNING "clang or run-clang-tidy not found: no 'tidy' target.")
endif()
