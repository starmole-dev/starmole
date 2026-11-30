#!/usr/bin/env bash
# Builds release tarballs into dist/: static x86_64 and aarch64 binaries on Linux (with
# Nix), or a binary for this Mac on macOS. Each holds starmole, the starmole-ssh link,
# starmole-verify-ssh, the systemd and launchd units and the README. Run it on both to get
# all three.
#
#   scripts/release.sh
set -euo pipefail
cd "$(dirname "$0")/.."

version=$(awk -F'"' '/^version = / {print $2; exit}' Cargo.toml)
mkdir -p dist

# pack <bin dir> <platform>: dist/starmole-<version>-<platform>.tar.gz
pack() {
  local bin=$1 platform=$2
  local name="starmole-$version-$platform"
  local stage
  stage=$(mktemp -d)
  mkdir -p "$stage/$name/bin"
  install -m 755 "$bin/starmole" "$bin/starmole-verify-ssh" "$stage/$name/bin/"
  ln -s starmole "$stage/$name/bin/starmole-ssh"
  cp -R contrib README.md LICENSE "$stage/$name/"
  tar -C "$stage" -czf "dist/$name.tar.gz" "$name"
  rm -rf "$stage"
  echo "dist/$name.tar.gz"
}

case $(uname -s) in
  Linux)
    for arch in x86_64 aarch64; do
      out=$(nix build ".#static-$arch" --no-link --print-out-paths)
      pack "$out/bin" "$arch-linux"
    done
    ;;
  Darwin)
    scripts/build-macos.sh
    pack target/release "$(uname -m)-macos"
    ;;
  *)
    echo "unsupported: $(uname -s)" >&2
    exit 1
    ;;
esac

(cd dist && shasum -a 256 starmole-"$version"-*.tar.gz > "SHA256SUMS-$(uname -s | tr '[:upper:]' '[:lower:]')")
