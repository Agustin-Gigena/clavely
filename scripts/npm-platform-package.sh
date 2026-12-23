#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <platform> <version> <binary-path>" >&2
  exit 2
fi

platform="$1"
version="$2"
binary="$3"
os="${platform%-*}"
cpu="${platform#*-}"
case "$platform" in
  win32-x64) bin_name="clavely.exe" ;;
  *) bin_name="clavely" ;;
esac

dir="dist/npm/@clavely/$platform"
rm -rf "$dir"
mkdir -p "$dir/bin"
cp "$binary" "$dir/bin/$bin_name"
chmod +x "$dir/bin/$bin_name"

cat > "$dir/package.json" <<EOF
{
  "name": "@clavely/$platform",
  "version": "$version",
  "license": "MIT OR Apache-2.0",
  "repository": {
    "type": "git",
    "url": "https://github.com/Agustin-Gigena/clavely.git"
  },
  "os": ["$os"],
  "cpu": ["$cpu"],
  "files": ["bin"]
}
EOF
echo "built $dir"
