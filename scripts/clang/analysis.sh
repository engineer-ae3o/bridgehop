#!/bin/bash
set -euo pipefail

cmake --preset clang-tests-debug
cmake --build --preset clang-tests-debug --target cppecheck
cmake --build --preset clang-tests-debug --target scan-build
cmake --build --preset clang-tests-debug --target clang-tidy
