{ pkgs, lib, ... }:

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

  packages =
    with pkgs;
    [
      cargo-nextest
      cargo-deny
      # Local relay for integration tests and the phase 4 self-hosted setup.
      iroh-relay
      # Throughput benchmark over the tun device.
      iperf3
    ]
    # Network-namespace labs, Linux only.
    ++ lib.optionals stdenv.isLinux [
      iproute2
      nftables
      # Baselines and profiling for scripts/bench-netns.sh.
      wireguard-tools
      wireguard-go
      perf
    ];

  scripts.build-static.exec = ''
    cargo build --release --target x86_64-unknown-linux-musl --bins "$@"
    ls -lh target/x86_64-unknown-linux-musl/release/knit target/x86_64-unknown-linux-musl/release/knit-ssh
  '';

  scripts.test-tun.exec = ''
    cargo build -p meshknit-cli && scripts/tun-netns-test.sh target/debug/knit
  '';

  scripts.bench-tun.exec = ''
    cargo build --release -p meshknit-cli && TUN_BENCH=1 scripts/tun-netns-test.sh target/release/knit
  '';

  # Symbols and frame pointers so BENCH_PERF=dir gives readable profiles.
  scripts.bench-netns.exec = ''
    RUSTFLAGS="-C force-frame-pointers=yes" cargo build --profile profiling -p meshknit-cli --target-dir target/prof \
      && scripts/bench-netns.sh target/prof/profiling/knit
  '';

  git-hooks.hooks = {
    rustfmt.enable = true;
    clippy.enable = true;
  };
}
