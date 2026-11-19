{ pkgs, ... }:

{
  languages.rust = {
    enable = true;
    channel = "stable";
    components = [
      "rustc"
      "cargo"
      "clippy"
      "rustfmt"
      "rust-analyzer"
      "rust-src"
    ];
  };

  packages = with pkgs; [
    cargo-nextest
    cargo-deny
    # Local relay for integration tests and the phase 4 self-hosted setup.
    iroh-relay
    # Network-namespace NAT labs.
    iproute2
    nftables
  ];

  git-hooks.hooks = {
    rustfmt.enable = true;
    clippy.enable = true;
  };
}
