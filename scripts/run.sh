#!/bin/bash
set -euo pipefail

cmake --preset asan
cmake --preset tsan
cmake --preset ubsan
cmake --preset tests-debug
cmake --preset tests-release

cmake --build --preset asan
cmake --build --preset tsan
cmake --build --preset ubsan
cmake --build --preset tests-debug
cmake --build --preset tests-release

./build/asan/bridgehop.elf
./build/tsan/bridgehop.elf
./build/ubsan/bridgehop.elf
./build/tests-debug/bridgehop.elf
./build/tests-release/bridgehop.elf
