cmake_minimum_required(VERSION 4.0)

set(SRCS
    src/mesh.cpp
    src/relay.cpp
    src/cache.cpp
    src/common.cpp
    src/runner.cpp
    src/platform.cpp
    src/node_timer.cpp
    src/cache_drop.cpp
    src/active_node.cpp
    src/passive_node.cpp
    src/layout_constants.cpp
)

set(INC
    ../
    ./doctest/
    ../../bridgehop/
)

# Create tests library
add_library(tests STATIC ${SRCS})
target_include_directories(tests PUBLIC ${INC})

set_target_properties(tests PROPERTIES
    CXX_STANDARD 23
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS ON
)
