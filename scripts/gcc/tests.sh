#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."

cmake --preset gcc-tests-debug
cmake --preset gcc-tests-release

cmake --build --preset gcc-tests-debug
cmake --build --preset gcc-tests-release

./build/gcc/tests-debug/bridgehop.elf
./build/gcc/tests-release/bridgehop.elf
