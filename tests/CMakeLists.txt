cmake_minimum_required(VERSION 4.0)

set(SRCS
    # Unit Tests
    src/relay.cpp
    src/timer.cpp
    src/cache.cpp
    src/types.cpp
    src/mutex.cpp
    src/packet.cpp
    src/common.cpp
    src/config.cpp
    src/runner.cpp
    # src/session.cpp
    src/platform.cpp
    src/constants.cpp
    src/rate_limit.cpp
    src/filesystem.cpp
    src/active_node.cpp
    src/ossl_crypto.cpp
    src/active_types.cpp
    src/passive_node.cpp

    # Integration Tests
    # src/integration.cpp
)

set(INC ../ ../bridgehop/)

# Create tests library
add_library(tests STATIC ${SRCS})
target_include_directories(tests PUBLIC ${INC})

find_package(OpenSSL REQUIRED)
target_link_libraries(tests PUBLIC OpenSSL::Crypto)

set_target_properties(tests PROPERTIES
    CXX_STANDARD 23
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS ON
)
