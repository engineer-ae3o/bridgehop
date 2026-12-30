#!/bin/bash
set -euo pipefail

echo "Formatting version controlled files..."
git ls-files -- '*.c' '*.h' '*.cpp' '*.hpp' | xargs -0 -r clang-format -i
