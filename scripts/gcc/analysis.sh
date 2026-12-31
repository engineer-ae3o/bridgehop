#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."

cmake --preset gcc-tests-debug
cmake --build --preset gcc-tests-debug --target cppcheck
