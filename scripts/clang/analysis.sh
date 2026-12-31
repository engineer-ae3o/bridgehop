#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."

cmake --preset clang-tests-debug
cmake --build --preset clang-tests-debug --target cppcheck
cmake --build --preset clang-tests-debug --target scan-build
cmake --build --preset clang-tests-debug --target clang-tidy
