#!/bin/bash
set -euo pipefail

cmake --preset asan
cmake --preset tsan
cmake --preset ubsan
cmake --preset debug
cmake --preset release
cmake --preset tests-debug
cmake --preset tests-release

cmake --build --preset asan
cmake --build --preset tsan
cmake --build --preset ubsan
cmake --build --preset debug
cmake --build --preset release
cmake --build --preset tests-debug
cmake --build --preset tests-release
