#!/bin/sh
# Install the Zig toolchain used by skye-arr-main/zig. The tarball hash is the
# official Zig 0.17.1 linux x86_64 digest.
set -eu
version=0.17.1
archive="zig-x86_64-linux-${version}.tar.xz"
url="https://ziglang.org/download/${version}/${archive}"
want=3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a
prefix="${ZIG_PREFIX:-$HOME/.local}"
if command -v zig >/dev/null 2>&1 && [ "$(zig version)" = "$version" ]; then
  exit 0
fi
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
curl -fsSL "$url" -o "$tmpdir/$archive"
got=$(sha256sum "$tmpdir/$archive" | awk '{print $1}')
if [ "$got" != "$want" ]; then
  echo "zig tarball hash mismatch" >&2
  exit 1
fi
mkdir -p "$prefix" "$prefix/bin"
tar --no-same-owner -xJf "$tmpdir/$archive" -C "$prefix"
ln -sfn "$prefix/zig-x86_64-linux-${version}/zig" "$prefix/bin/zig"
"$prefix/bin/zig" version
