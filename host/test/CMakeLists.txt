cmake_minimum_required(VERSION 4.0)

set(SRCS
    src/test_relay.cpp
    src/test_timer.cpp
    src/test_cache.cpp
    src/test_types.cpp
    src/test_mutex.cpp
    src/test_packet.cpp
    src/test_common.cpp
    src/test_config.cpp
    src/test_runner.cpp
    # src/test_session.cpp
    src/test_platform.cpp
    src/test_constants.cpp
    src/test_rate_limit.cpp
    src/test_filesystem.cpp
    # src/test_active_node.cpp
    src/test_active_types.cpp
    src/test_passive_node.cpp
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
