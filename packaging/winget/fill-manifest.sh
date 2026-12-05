#!/bin/sh
# usage: fill-manifest.sh <version> <checksums.txt> <manifest>
# Fills __VERSION__ and __SHA_WINDOWS_AMD64__ in the winget manifest.
set -eu
version=$1; checksums=$2; manifest=$3
sha=$(grep "windows_amd64.zip" "$checksums" | awk '{print toupper($1)}')
[ -n "$sha" ] || { echo "no windows_amd64.zip in $checksums" >&2; exit 1; }
sed -i -e "s/__VERSION__/$version/g" -e "s/__SHA_WINDOWS_AMD64__/$sha/" "$manifest"
