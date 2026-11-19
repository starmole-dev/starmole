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
    targets = [ "x86_64-unknown-linux-musl" ];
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

  scripts.build-static.exec = ''
    cargo build --release --target x86_64-unknown-linux-musl --bins "$@"
    ls -lh target/x86_64-unknown-linux-musl/release/x
  '';

  scripts.test-tun.exec = ''
    cargo build -p tailormesh-cli && scripts/tun-netns-test.sh target/debug/x
  '';

  git-hooks.hooks = {
    rustfmt.enable = true;
    clippy.enable = true;
  };
}
