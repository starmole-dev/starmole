#!/usr/bin/env bash
# Single-host throughput comparison in unprivileged network namespaces: two namespaces
# joined by a veth pair, and iperf3 across it raw, through kernel WireGuard, through
# wireguard-go (the userspace WireGuard Tailscale and NetBird build on) and through
# starmole's tun. Each run prints throughput and the CPU the whole machine spent on it.
#
# Needs unshare/nsenter, ip, iperf3, and wg (wireguard-tools). wireguard-go is
# optional. BENCH_PERF=dir also records a perf profile of both starmole daemons into dir
# (user space only, which works with kernel.perf_event_paranoid=2).
#
#   scripts/bench-netns.sh path/to/starmole
#
# BENCH_SECS (default 10) sets the length of each run, BENCH_ONLY a space-separated
# subset of: veth wg wg1280 wggo starmole.
set -euo pipefail

if [[ "${BENCH_INSIDE:-}" != 1 ]]; then
  starmole=$(realpath "${1:-target/release/starmole}")
  if [[ -n "${BENCH_PERF:-}" ]]; then
    mkdir -p "$BENCH_PERF"
    BENCH_PERF=$(realpath "$BENCH_PERF")
  fi
  exec env BENCH_INSIDE=1 BENCH_PERF="${BENCH_PERF:-}" \
    unshare --user --map-root-user --net --mount bash "$0" "$starmole"
fi
starmole=$1
secs=${BENCH_SECS:-10}
only=${BENCH_ONLY:-veth wg wg1280 wggo starmole}
wants() { [[ " $only " == *" $1 "* ]]; }

tmp=$(mktemp -d)
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
wait_until() {
  local what=$1; shift
  for _ in $(seq 100); do "$@" >/dev/null 2>&1 && return 0; sleep 0.1; done
  fail "timed out waiting for $what"
}

ip link set lo up
unshare --net sleep infinity &
b_ns=$!
pids+=("$b_ns")
sleep 0.2
in_b() { nsenter --target "$b_ns" --net -- "$@"; }
ip link add va type veth peer name vb
ip link set vb netns "$b_ns"
ip addr add 10.200.0.1/24 dev va
ip link set va up
in_b ip link set lo up
in_b ip addr add 10.200.0.2/24 dev vb
in_b ip link set vb up

# Busy jiffies of the whole machine, from /proc/stat: everything but idle and iowait.
busy() { awk '/^cpu / {print $2 + $3 + $4 + $7 + $8 + $9}' /proc/stat; }
hz=$(getconf CLK_TCK)
# CPU cores used over a run, from a jiffies delta.
cores() { awk -v d="$1" -v hz="$hz" -v s="$secs" 'BEGIN {printf "%.2f", d / hz / s}'; }
mbps() { awk '/receiver/ {print $(NF-2), $(NF-1)}' | tail -1; }

# iperf3 from A to B's address $2, printing throughput and machine-wide CPU cores used.
run() {
  local label=$1 dst=$2; shift 2
  in_b iperf3 -s -D -1 -B "$dst" >/dev/null
  wait_until "iperf3 on $dst" in_b sh -c "ss -ltn | grep -q :5201"
  local b0 result
  b0=$(busy)
  result=$(iperf3 -c "$dst" -t "$secs" "$@" | mbps)
  printf 'bench: %-22s %-16s cpu %s cores\n' "$label" "$result" "$(cores $(( $(busy) - b0 )))"
}

wants veth && run "veth" 10.200.0.2

# Kernel WireGuard and wireguard-go share the keys and wg_conf, with a on 10.99.0.1.
wg_keys() {
  umask 077
  wg genkey > "$tmp/a.key"; wg pubkey < "$tmp/a.key" > "$tmp/a.pub"
  wg genkey > "$tmp/b.key"; wg pubkey < "$tmp/b.key" > "$tmp/b.pub"
}
wg_conf() {
  local dev_a=$1 dev_b=$2 mtu=$3
  wg set "$dev_a" private-key "$tmp/a.key" listen-port 51820 \
    peer "$(cat "$tmp/b.pub")" allowed-ips 10.99.0.2/32 endpoint 10.200.0.2:51821
  in_b wg set "$dev_b" private-key "$tmp/b.key" listen-port 51821 \
    peer "$(cat "$tmp/a.pub")" allowed-ips 10.99.0.1/32 endpoint 10.200.0.1:51820
  ip addr add 10.99.0.1/24 dev "$dev_a"
  in_b ip addr add 10.99.0.2/24 dev "$dev_b"
  ip link set "$dev_a" mtu "$mtu" up
  in_b ip link set "$dev_b" mtu "$mtu" up
  wait_until "wireguard handshake" ping -c 1 -W 1 10.99.0.2
}
wg_down() { ip link del "$1" 2>/dev/null || true; in_b ip link del "$2" 2>/dev/null || true; }

if wants wg || wants wg1280; then
  wg_keys
  for mtu in 1420 1280; do
    label=wg; [[ $mtu == 1280 ]] && label=wg1280
    wants "$label" || continue
    ip link add wga type wireguard
    in_b ip link add wgb type wireguard
    wg_conf wga wgb "$mtu"
    run "kernel wireguard $mtu" 10.99.0.2
    wg_down wga wgb
  done
fi

if wants wggo; then
  if command -v wireguard-go >/dev/null; then
    [[ -f "$tmp/a.key" ]] || wg_keys
    # wireguard-go keeps its control sockets in /run/wireguard; give it a private /run.
    system=$(readlink -f /run/current-system 2>/dev/null || true)
    # ln may be a coreutils multi-call binary reached through /run.
    ln=("$(readlink -f "$(command -v ln)")")
    [[ ${ln[0]} == */coreutils ]] && ln+=(--coreutils-prog=ln)
    mount -t tmpfs tmpfs /run
    [[ -n "$system" ]] && "${ln[@]}" -s "$system" /run/current-system
    WG_PROCESS_FOREGROUND=1 wireguard-go wgga > "$tmp/wgga.log" 2>&1 &
    pids+=($!)
    WG_PROCESS_FOREGROUND=1 in_b wireguard-go wggb > "$tmp/wggb.log" 2>&1 &
    pids+=($!)
    wait_until "wgga on a" ip link show wgga
    wait_until "wggb on b" in_b ip link show wggb
    wg_conf wgga wggb 1280
    run "wireguard-go 1280" 10.99.0.2
    run "wireguard-go 1280 x4" 10.99.0.2 -P 4
    wg_down wgga wggb
  else
    echo "skip: wireguard-go not on PATH"
  fi
fi

if wants starmole; then
  xa() { "$starmole" --config-dir "$tmp/a" --socket "$tmp/a.sock" "$@"; }
  xb() { in_b "$starmole" --config-dir "$tmp/b" --socket "$tmp/b.sock" "$@"; }
  a_id=$(xa init 2>/dev/null)
  b_id=$(xb init 2>/dev/null)
  net=$(xa net init --no-passphrase 2>/dev/null)
  for side in a b; do
    if [[ $side == a ]]; then me=1 peer=b peer_id=$b_id peer_ip=10.200.0.2
    else me=2 peer=a peer_id=$a_id peer_ip=10.200.0.1; fi
    cat > "$tmp/$side/config.toml" <<EOT
[network]
id = "$net"
relays = []
address_lookup = false
port = 4433

[tun]
congestion = "${TUN_CONGESTION:-fixed}"
enable = true
ipv4 = "100.64.0.$me"

[[peer]]
name = "$peer"
node = "$peer_id"
caps = ["tun"]
ipv4 = "100.64.0.$((3 - me))"
addrs = ["$peer_ip:4433"]
EOT
  done
  RUST_LOG=warn xa daemon > "$tmp/a.log" 2>&1 &
  pids+=($!)
  RUST_LOG=warn xb daemon > "$tmp/b.log" 2>&1 &
  pids+=($!)
  wait_until "starmole0 on a" ip link show starmole0
  wait_until "starmole0 on b" in_b ip link show starmole0
  wait_until "tun ping" ping -c 1 -W 1 100.64.0.2
  a_pid=$(pgrep -f -- "$tmp/a.sock daemon")
  b_pid=$(pgrep -f -- "$tmp/b.sock daemon")

  # CPU seconds per thread of a process, as "tid:name seconds" pairs. Keyed by tid too,
  # as all tokio workers share a name.
  threads() {
    for t in /proc/"$1"/task/*; do
      awk -v hz="$hz" '{gsub(/[()]/, "", $2); printf "%s:%s %.2f\n", $1, $2, ($14 + $15) / hz}' "$t/stat"
    done | tr '\n' ' '
  }
  # User and system CPU jiffies of a process, and their rate in cores since an earlier reading.
  usersys() { awk '{print $14, $15}' "/proc/$1/stat"; }
  usersys_delta() {
    local before after
    read -ra before <<< "$1"
    read -ra after <<< "$(usersys "$2")"
    echo "$(cores $(( after[0] - before[0] )))/$(cores $(( after[1] - before[1] )))"
  }
  # Thread CPU across a run, as "tid:name delta" pairs, busiest first.
  thread_delta() {
    join <(echo "$1" | xargs -n2 | sort) <(echo "$2" | xargs -n2 | sort) |
      awk '{printf "%s %.2f\n", $1, $3 - $2}' | sort -k2 -rn | head -4 | tr '\n' ' '
  }
  # Runs iperf3 over the tun. With BENCH_PERF, profiles the daemon named by $2 (a sends,
  # b receives); one perf at a time, as two can exceed the locked-memory limit.
  starmole_run() {
    local label=$1 side=$2; shift 2
    local ta tb ua ub perf_pid=
    ta=$(threads "$a_pid"); tb=$(threads "$b_pid")
    ua=$(usersys "$a_pid"); ub=$(usersys "$b_pid")
    if [[ -n "$BENCH_PERF" && -n "$side" ]]; then
      local pid=$a_pid; [[ $side == b ]] && pid=$b_pid
      perf record -q -e cycles:u -F 1999 -g --user-callchains -p "$pid" \
        -o "$BENCH_PERF/$label-$side.data" -- sleep "$secs" 2>/dev/null &
      perf_pid=$!
    fi
    run "$label" 100.64.0.2 "$@"
    if [[ -n "$perf_pid" ]]; then wait "$perf_pid" || echo "perf on $side failed"; fi
    echo "       user/sys cores: sender $(usersys_delta "$ua" "$a_pid")  receiver $(usersys_delta "$ub" "$b_pid")"
    echo "       sender threads:   $(thread_delta "$ta" "$(threads "$a_pid")")"
    echo "       receiver threads: $(thread_delta "$tb" "$(threads "$b_pid")")"
  }
  starmole_run "starmole" a
  [[ -n "$BENCH_PERF" ]] && starmole_run "starmole" b
  starmole_run "starmole-x4" "" -P 4
  xa status | sed -n '/^tun/,$p'
fi
