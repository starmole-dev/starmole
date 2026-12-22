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
      cargo-fuzz
      # Local relay for integration tests and the phase 4 self-hosted setup.
      iroh-relay
      # Renders docs/ for the website (scripts/build-docs.sh).
      pandoc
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
    ls -lh target/x86_64-unknown-linux-musl/release/starmole
  '';

  scripts.test-tun.exec = ''
    cargo build -p starmole-cli && scripts/tun-netns-test.sh target/debug/starmole
  '';

  scripts.bench-tun.exec = ''
    cargo build --release -p starmole-cli && TUN_BENCH=1 scripts/tun-netns-test.sh target/release/starmole
  '';

  # `fuzz messages` for a minute, or `fuzz messages -max_total_time=3600`. Targets are in fuzz/.
  scripts.fuzz.exec = ''
    target="$1"
    shift
    RUSTFLAGS="--cfg fuzzing" cargo run -q --manifest-path fuzz/Cargo.toml --example seeds \
      --target-dir fuzz/target/seeds \
      && cargo fuzz run --sanitizer none "$target" -- -max_total_time=60 -max_len=66000 "$@"
  '';

  # Symbols and frame pointers so BENCH_PERF=dir gives readable profiles.
  scripts.bench-netns.exec = ''
    RUSTFLAGS="-C force-frame-pointers=yes" cargo build --profile profiling -p starmole-cli --target-dir target/prof \
      && scripts/bench-netns.sh target/prof/profiling/starmole
  '';

  git-hooks.hooks = {
    rustfmt.enable = true;
    clippy.enable = true;
  };
}
