#!/bin/bash
set -euo pipefail

cmake --preset asan
cmake --build --preset asan
./build/asan/bridgehop.elf

cmake --preset tsan
cmake --build --preset tsan
./build/tsan/bridgehop.elf

cmake --preset ubsan
cmake --build --preset ubsan
./build/ubsan/bridgehop.elf
