#!/bin/bash
set -euo pipefail

cmake --preset clang-san
cmake --build --preset clang-san
./build/clang/sanitizer/bridgehop.elf
