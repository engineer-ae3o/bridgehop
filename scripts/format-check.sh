#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."

echo "Checking the formatting status of version controlled files..."
git ls-files -z -- '*.c' '*.h' '*.cpp' '*.hpp' | xargs -0 -r clang-format --style=file -i
