#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."

echo "Formatting version controlled files..."
git ls-files -z -- '*.c' '*.h' '*.cpp' '*.hpp' | xargs -0 -r clang-format --style=file -i
