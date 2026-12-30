#!/bin/bash
set -euo pipefail

cmake --preset gcc-tests-debug
cmake --build --preset gcc-tests-debug --target cppecheck
