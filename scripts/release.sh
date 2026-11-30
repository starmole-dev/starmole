#!/usr/bin/env bash
# Builds release tarballs into dist/: static x86_64 and aarch64 binaries on Linux (with
# Nix), or a binary for this Mac on macOS. Each holds starmole, the starmole-ssh link,
# starmole-verify-ssh, starmole-oidc, the systemd and launchd units, the README and the
# license. Run it on both to get all three. Tagging a version (`v0.1.0`) builds them all
# platforms in CI instead and publishes them as a GitHub release.
#
#   scripts/release.sh                       # build and pack for this machine
#   scripts/release.sh pack BIN_DIR PLATFORM # pack binaries built elsewhere, as CI does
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
  install -m 755 "$bin/starmole" "$bin/starmole-verify-ssh" "$bin/starmole-oidc" "$stage/$name/bin/"
  ln -s starmole "$stage/$name/bin/starmole-ssh"
  cp -R contrib README.md LICENSE "$stage/$name/"
  tar -C "$stage" -czf "dist/$name.tar.gz" "$name"
  rm -rf "$stage"
  echo "dist/$name.tar.gz"
}

if [[ ${1:-} == pack ]]; then
  pack "$2" "$3"
  exit
fi

case $(uname -s) in
  Linux)
    for arch in x86_64 aarch64; do
      out=$(nix build ".#static-$arch" --no-link --print-out-paths)
      pack "$out/bin" "$arch-linux"
    done
    ;;
  Darwin)
    scripts/build-macos.sh
    pack target/release "$(uname -m | sed s/arm64/aarch64/)-macos"
    ;;
  *)
    echo "unsupported: $(uname -s)" >&2
    exit 1
    ;;
esac

(cd dist && shasum -a 256 starmole-"$version"-*.tar.gz > "SHA256SUMS-$(uname -s | tr '[:upper:]' '[:lower:]')")
