#!/bin/bash
set -euo pipefail

cmake --preset gcc-tests-debug
cmake --preset gcc-tests-release
cmake --preset gcc-san

cmake --build --preset gcc-tests-debug
cmake --build --preset gcc-tests-release
cmake --build --preset gcc-san
