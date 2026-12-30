#!/bin/bash
set -euo pipefail

cmake --preset gcc-tests-debug
cmake --preset gcc-tests-release

cmake --build --preset gcc-tests-debug
cmake --build --preset gcc-tests-release

./build/gcc-tests-debug/bridgehop.elf
./build/gcc-tests-release/bridgehop.elf
