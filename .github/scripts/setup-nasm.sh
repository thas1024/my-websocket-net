#!/usr/bin/env bash
# Git Bash on Windows. CMake needs NASM when building boring-sys2 for x64.
set -euo pipefail
version=2.16.03
archive="nasm-$version-win64.zip"
sha256=3ee4782247bcb874378d02f7eab4e294a84d3d15f3f6ee2de2f47a46aa7226e6
work=$(mktemp -d "$(cygpath -u "$RUNNER_TEMP")/nasm.XXXXXXXX")
cd "$work"
curl --fail --silent --show-error --location --retry 3 --max-time 90 \
  "https://www.nasm.us/pub/nasm/releasebuilds/$version/win64/$archive" -o "$archive"
echo "$sha256  $archive" | sha256sum --check -
python -c 'import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as package:
    package.extract(sys.argv[2])' "$archive" "nasm-$version/nasm.exe"
"./nasm-$version/nasm.exe" -v
cygpath -w "$work/nasm-$version" >> "$GITHUB_PATH"
