#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."

export ASAN_OPTIONS=detect_invalid_pointer_pairs=2

cmake --preset gcc-tests-debug
cmake --preset gcc-tests-release
cmake --preset gcc-san

cmake --build --preset gcc-tests-debug
cmake --build --preset gcc-tests-release
cmake --build --preset gcc-san

./build/gcc/tests-debug/bridgehop.elf
./build/gcc/tests-release/bridgehop.elf
./build/gcc/sanitizer/bridgehop.elf
