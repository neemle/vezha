#!/usr/bin/env bash
# Packs a release binary with xsfx (a self-extracting packer), as the private release workflow does for the Linux
# and macOS agents, but FAILS CLOSED: it refuses to run a packer that is not pinned by a sha256 it has verified,
# and it never leaves the binary unpacked while reporting success.
#
#   xsfx-pack.sh ASSET XSFX_TARGET
#
# Environment (set by the release workflow, never read from the command line):
#   XSFX_REPO     GitHub repository that publishes the packer (owner/name)
#   XSFX_VERSION  release tag of the packer (for example v0.2.0)
#   XSFX_SHA256   sha256 (64 lowercase hex) of the release archive xsfx-<XSFX_TARGET>.tar.gz. REQUIRED: an empty
#                 value is an error (TODO(owner): the hash has to come from a review of that release; the private
#                 workflow pins the tag only).
#   GH_TOKEN      token for `gh release download` (the job's own read token is enough for a public repository)
#
# Steps: download the archive, compare its sha256 with XSFX_SHA256, unpack, run the packer on ASSET, replace ASSET by
# the packed file (mode 755). Any failure leaves ASSET as it was and exits 1. Needs gh, tar and sha256sum or shasum.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

[ $# -eq 2 ] || { echo "usage: xsfx-pack.sh ASSET XSFX_TARGET" >&2; exit 2; }
asset=$1
target=$2
[ -f "$asset" ] || { echo "::error::xsfx-pack: $asset is not a file"; exit 1; }
case "$target" in
  *[!A-Za-z0-9_-]* | '') echo "::error::xsfx-pack: odd target name"; exit 1 ;;
esac
repo=${XSFX_REPO:-}
version=${XSFX_VERSION:-}
pin=${XSFX_SHA256:-}
[ -n "$repo" ] && [ -n "$version" ] || { echo "::error::xsfx-pack: XSFX_REPO and XSFX_VERSION are required"; exit 1; }
if [ -z "$pin" ]; then
  echo "::error::xsfx is not pinned by a sha256 (TODO(owner)): refusing to ship an unpacked binary silently and to run an unverified packer"
  exit 1
fi
if ! [[ "$pin" =~ ^[0-9a-f]{64}$ ]]; then
  echo "::error::XSFX_SHA256 is not 64 lowercase hex characters"
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  sum() { sha256sum "$1" | cut -d' ' -f1; }
else
  sum() { shasum -a 256 "$1" | cut -d' ' -f1; }
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

gh release download "$version" --repo "$repo" --pattern "xsfx-$target.tar.gz" --output "$work/xsfx.tar.gz"
actual=$(sum "$work/xsfx.tar.gz")
if [ "$actual" != "$pin" ]; then
  echo "::error::the xsfx archive does not match the pinned sha256 (got $actual); not running it"
  exit 1
fi
mkdir "$work/x"
tar xzf "$work/xsfx.tar.gz" -C "$work/x"
packer=$(find "$work/x" -type f -name 'xsfx*' -print -quit)
[ -n "$packer" ] || { echo "::error::no xsfx binary in the archive"; exit 1; }
chmod +x "$packer"
"$packer" "$asset" "$work/packed" --target "$target"
[ -s "$work/packed" ] || { echo "::error::the packer produced no output"; exit 1; }
cp "$work/packed" "$asset"
chmod 755 "$asset"
ls -l "$asset"
