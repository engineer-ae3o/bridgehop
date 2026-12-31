#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."

cmake --preset clang-tests-debug
cmake --preset clang-tests-release
cmake --preset clang-san

cmake --build --preset clang-tests-debug
cmake --build --preset clang-tests-release
cmake --build --preset clang-san
