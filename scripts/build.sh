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
