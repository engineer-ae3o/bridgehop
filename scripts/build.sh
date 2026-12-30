#!/bin/bash
set -euo pipefail

cmake --preset tests-debug
cmake --preset tests-release
cmake --preset ubsan
cmake --preset asan

cmake --build --preset tests-debug
cmake --build --preset tests-release
cmake --build --preset ubsan
cmake --build --preset asan
