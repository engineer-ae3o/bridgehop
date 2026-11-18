#!/bin/bash
set -euo pipefail

echo "Running tests in debug build"
cmake --preset tests-debug
cmake --build --preset tests-debug
./build/tests-debug/bridgehop.elf

echo "Running tests in release build"
cmake --preset tests-release
cmake --build --preset tests-release
./build/tests-release/bridgehop.elf
