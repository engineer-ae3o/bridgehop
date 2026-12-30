#!/bin/bash
set -euo pipefail

echo "Checking the formatting status of version controlled files..."
git ls-files -- '*.c' '*.h' '*.cpp' '*.hpp' | xargs -0 -r clang-format --style=file --dry-run --Werror
