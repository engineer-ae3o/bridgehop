#!/bin/bash
set -euo pipefail

cmake --preset gcc-san
cmake --build --preset gcc-san
./build/gcc-san/bridgehop.elf
