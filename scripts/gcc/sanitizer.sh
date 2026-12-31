#!/bin/bash
set -euo pipefail

export ASAN_OPTIONS=detect_invalid_pointer_pairs=2

cmake --preset gcc-san
cmake --build --preset gcc-san
./build/gcc/sanitizer/bridgehop.elf
