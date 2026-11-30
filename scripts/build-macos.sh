#!/usr/bin/env bash
# Builds release `starmole`, `starmole-verify-ssh` and `starmole-oidc` on macOS with Nix,
# linked against the system's libiconv rather than one in the Nix store, so they keep
# working after a garbage collection.
#
#   scripts/build-macos.sh      # writes them to target/release
set -euo pipefail
cd "$(dirname "$0")/.."

nix-shell -p cargo rustc libiconv --run "cargo build --release -p starmole-cli -p starmole-verify-ssh -p starmole-oidc"
for bin in target/release/starmole target/release/starmole-verify-ssh target/release/starmole-oidc; do
  nix_iconv=$(otool -L "$bin" | awk '/\/nix\/store\/.*libiconv/ {print $1}')
  if [[ -n "$nix_iconv" ]]; then
    install_name_tool -change "$nix_iconv" /usr/lib/libiconv.2.dylib "$bin"
    codesign -f -s - "$bin"
  fi
  if otool -L "$bin" | grep -q /nix/store; then
    echo "warning: $bin still links to the Nix store:" >&2
    otool -L "$bin" | grep /nix/store >&2
  fi
  ls -lh "$bin"
done
