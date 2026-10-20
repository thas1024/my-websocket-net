#!/usr/bin/env bash
# Unpacks the frozen R15 source, verifies every file's SHA-256 against the packed
# manifest, and prepares the isolated CARGO_HOME.
#
# Usage: unpack.sh  (run as root; idempotent per package if the tree is empty)
set -euo pipefail

ROOT=/root/wsnet-r15-isolated-20261016
SRC="$ROOT/source"
TOOLS="$ROOT/tools"
CH="$TOOLS/cargo-home"
ARCHIVE="$SRC/wsnet-r15-source.tar"
MANIFEST="$SRC/source-manifest.sha256"

[ -f "$ARCHIVE" ] || { echo "REFUSE_NO_ARCHIVE $ARCHIVE"; exit 3; }
[ -f "$MANIFEST" ] || { echo "REFUSE_NO_MANIFEST $MANIFEST"; exit 3; }

echo "=== isolated CARGO_HOME (shared registry, read-only) ==="
# Set up first: this is independent of whether the tree verifies, and a failed
# verification must not leave the home half-built.
mkdir -p "$CH"
if [ ! -e "$CH/registry" ]; then
  # The crates and the sparse index cache are already on this host; the isolated
  # build reads them through a symlink instead of downloading anything. Cargo only
  # *reads* sources it resolves; the lock file it does write is
  # `$CH/.package-cache`, inside the owned root.
  ln -s /root/.cargo/registry "$CH/registry"
elif [ -d "$CH/registry" ] && [ ! -L "$CH/registry" ] && [ -z "$(ls -A "$CH/registry")" ]; then
  # An earlier cargo run created the directory before the symlink existed.
  rmdir "$CH/registry"
  ln -s /root/.cargo/registry "$CH/registry"
fi
if [ ! -e "$CH/config.toml" ]; then
  printf '[net]\noffline = true\n' > "$CH/config.toml"
fi
ls -l "$CH"
readlink -f "$CH/registry"

echo "=== package identity ==="
stat -c '%n bytes=%s' "$ARCHIVE" "$MANIFEST"
sha256sum "$ARCHIVE" "$MANIFEST"

echo "=== unpack into a fresh tree ==="
# Never unpack over a live tree: the archive is the source identity, and an
# existing tree would silently mix two revisions. The old tree is ROTATED, never
# deleted — this domain keeps every source revision it has compiled.
if [ -e "$SRC/tree" ]; then
  rotated="$SRC/tree-$(stat -c %Y "$SRC/tree")"
  if [ -e "$rotated" ]; then rotated="$rotated.$$"; fi
  mv "$SRC/tree" "$rotated"
  echo "rotated_previous_tree=$rotated"
fi
mkdir -p "$SRC/tree"
tar -xf "$ARCHIVE" -C "$SRC/tree"
# Stamp every extracted file with one current time. The archive carries the
# packer's own mtimes, and cargo decides staleness from mtime+size; two revisions
# could otherwise present a changed file with an older mtime than the artifact
# cargo already built from it, which is exactly the stale-artifact trap. Stamping
# makes every workspace source newer than every artifact, so a rebuild is real.
find "$SRC/tree" -type f -exec touch {} +
echo "unpacked_files=$(find "$SRC/tree" -type f | wc -l)"

echo "=== verify every packed file against the manifest ==="
# The manifest lists paths relative to the workspace root with '/' separators.
missing=0
bad=0
checked=0
while IFS= read -r line; do
  [ -n "$line" ] || continue
  want="${line%%  *}"
  rel="${line#*  }"
  file="$SRC/tree/$rel"
  if [ ! -f "$file" ]; then
    echo "MISSING $rel"
    missing=$((missing + 1))
    continue
  fi
  got=$(sha256sum "$file" | awk '{print $1}')
  checked=$((checked + 1))
  if [ "$got" != "$want" ]; then
    echo "MISMATCH $rel want=$want got=$got"
    bad=$((bad + 1))
  fi
done < "$MANIFEST"
echo "checked=$checked missing=$missing mismatch=$bad"
[ "$missing" -eq 0 ] && [ "$bad" -eq 0 ] || { echo "REFUSE_MANIFEST_FAIL"; exit 5; }


echo "=== tree top level ==="
ls -1 "$SRC/tree"
echo "UNPACK_OK"
