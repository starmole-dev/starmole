#!/usr/bin/env bash
# Renders docs/*.md into site/docs/ with pandoc, for the website. The Pages workflow runs
# it before publishing; run it locally and open site/docs/index.html to preview.
set -euo pipefail
cd "$(dirname "$0")/.."

# page|title|description, in sidebar order.
docs=(
  "setup|Setting up a network|Install, invites, access rules, tun, macOS."
  "how-it-works|How it works|Keys, NAT traversal, certificates, revocation, and how a small network grows into one with sign-in."
  "fleet|Running many machines|Issuers limited to some tags, inviting from automation, and services several machines offer."
  "config|Configuration|Every config.toml setting."
  "nix|Nix|The flake, static builds, and NixOS, home-manager and nix-darwin modules."
  "extending|Extending starmole|Where other programs plug in, like credential helpers for starmole login."
  "library|Building on starmole|Programs that are nodes themselves, with protocols of their own."
)

out=site/docs
rm -rf "$out"
mkdir -p "$out"

# nav <current page>: the sidebar, with the current page marked.
nav() {
  local entry page title
  echo "    <a href=\"./\"$([[ $1 == index ]] && echo ' aria-current="page"')>Overview</a>"
  for entry in "${docs[@]}"; do
    IFS='|' read -r page title _ <<<"$entry"
    echo "    <a href=\"$page.html\"$([[ $1 == "$page" ]] && echo ' aria-current="page"')>$title</a>"
  done
}

render() {
  local page=$1 description=$2
  shift 2
  pandoc --from gfm --to html5 --standalone \
    --template scripts/docs/page.html --lua-filter scripts/docs/links.lua \
    --variable page="$page" --variable nav="$(nav "$page")" \
    --metadata description="$description" "$@" -o "$out/$page.html"
}

index=$(mktemp)
trap 'rm -f "$index"' EXIT
{
  echo '# Docs'
  echo
  echo 'Start with [Setting up a network](setup.md) to get two machines talking, then read'
  echo '[How it works](how-it-works.md) for what is going on underneath.'
  echo
  for entry in "${docs[@]}"; do
    IFS='|' read -r page title description <<<"$entry"
    echo "- [$title]($page.md): $description"
  done
} >"$index"
render index "Starmole documentation: setup, how it works, configuration and more." "$index"

for entry in "${docs[@]}"; do
  IFS='|' read -r page _ description <<<"$entry"
  render "$page" "$description" --toc --toc-depth 2 "docs/$page.md"
done
echo "$out"
