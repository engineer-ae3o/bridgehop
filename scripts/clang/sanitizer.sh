#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."

cmake --preset clang-san
cmake --build --preset clang-san
./build/clang/sanitizer/bridgehop.elf
