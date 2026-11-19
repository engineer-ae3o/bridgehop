cmake_minimum_required(VERSION 4.0)

set(SRCS
    src/run.cpp
)

set(INC
    ../
    ../../bridgehop/
)

# Create simulator library
add_library(simulator STATIC ${SRCS})
target_include_directories(simulator PUBLIC ${INC})

set_target_properties(simulator PROPERTIES
    CXX_STANDARD 23
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS ON
)
