#!/usr/bin/env bash
# End-to-end test of the tun device in unprivileged network namespaces: two daemons
# with real starmole0 devices, an overlay ping, an IPv4 ping, a subnet route and its removal,
# then a third node that joins by invite and gets tun from its certificate alone.
#
# Needs unshare/nsenter (util-linux), ip (iproute2) and ping. No root required. With a
# subuid range for your user, it also checks sessions run as another local user.
# TUN_CONGESTION picks the tun congestion controller (fixed, cubic or bbr). TUN_BENCH=1
# adds iperf3 throughput and latency-under-load runs.
#
#   scripts/tun-netns-test.sh [path/to/starmole]
set -euo pipefail

if [[ "${TUN_TEST_INSIDE:-}" != 1 ]]; then
  starmole=$(realpath "${1:-target/debug/starmole}")
  users=()
  if grep -q "^$(id -un):" /etc/subuid 2>/dev/null && command -v newuidmap >/dev/null; then
    users=(--map-users=1:$(awk -F: -v u="$(id -un)" '$1 == u {print $2; exit}' /etc/subuid):65535
           --map-groups=1:$(awk -F: -v u="$(id -un)" '$1 == u {print $2; exit}' /etc/subgid):65535)
  fi
  exec env TUN_TEST_INSIDE=1 TUN_TEST_USERS=$((${#users[@]} > 0)) \
    unshare --user --map-root-user "${users[@]}" --net --mount bash "$0" "$starmole"
fi
starmole=$1

tmp=$(mktemp -d)
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

# A made-up local user for sessions on a daemon running as root (which they all are in
# here). The empty nscd directory keeps glibc from asking the host's nscd instead.
if [[ $TUN_TEST_USERS == 1 ]]; then
  cp /etc/passwd "$tmp/passwd"
  cp /etc/group "$tmp/group"
  echo "tester:x:1500:1500::$tmp/tester:/bin/sh" >> "$tmp/passwd"
  echo "tester:x:1500:" >> "$tmp/group"
  mkdir "$tmp/tester" "$tmp/no-nscd"
  chown 1500:1500 "$tmp/tester"
  chmod 711 "$tmp"
  mount --bind "$tmp/passwd" /etc/passwd
  mount --bind "$tmp/group" /etc/group
  if [[ -d /var/run/nscd ]]; then mount --bind "$tmp/no-nscd" /var/run/nscd; fi
  # tester's logind runtime directory, as if they were logged in.
  mkdir -p "$tmp/run-user/1500"
  chown 1500:1500 "$tmp/run-user/1500"
  mount --bind "$tmp/run-user" /run/user
fi

fail() { echo "FAIL: $*" >&2; for n in a b c; do echo "--- $n.log" >&2; cat "$tmp/$n.log" >&2 || true; done; exit 1; }
pass() { echo "ok: $*"; }

# Node A lives in this namespace, node B in a nested one, joined by a veth pair.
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
# A stand-in for a LAN behind B.
in_b ip link add lan0 type dummy
in_b ip addr add 192.168.77.1/24 dev lan0
in_b ip link set lan0 up
# Node C, which joins later by invite, behind its own veth to A.
unshare --net sleep infinity &
c_ns=$!
pids+=("$c_ns")
sleep 0.2
in_c() { nsenter --target "$c_ns" --net -- "$@"; }
ip link add va2 type veth peer name vc
ip link set vc netns "$c_ns"
ip addr add 10.201.0.1/24 dev va2
ip link set va2 up
in_c ip link set lo up
in_c ip addr add 10.201.0.2/24 dev vc
in_c ip link set vc up

xa() { "$starmole" --config-dir "$tmp/a" --socket "$tmp/a.sock" "$@"; }
xb() { in_b "$starmole" --config-dir "$tmp/b" --socket "$tmp/b.sock" "$@"; }

a_id=$(xa init 2>/dev/null)
b_id=$(xb init 2>/dev/null)
net=$(xa net init --no-passphrase 2>/dev/null)

common="[network]
id = \"$net\"
relays = []
address_lookup = false
port = 4433
"
cat > "$tmp/a/config.toml" <<EOT
$common
[tun]
congestion = "${TUN_CONGESTION:-fixed}"
enable = true
accept_routes = true
ipv4 = "100.64.0.1"

[[peer]]
name = "b"
node = "$b_id"
caps = ["tun"]
ipv4 = "100.64.0.2"
routes = ["192.168.77.0/24"]
addrs = ["10.200.0.2:4433"]
EOT
cat > "$tmp/b/config.toml" <<EOT
$common
[tun]
congestion = "${TUN_CONGESTION:-fixed}"
enable = true
ipv4 = "100.64.0.2"

[expose]
routes = ["192.168.77.0/24"]

[[peer]]
name = "a"
node = "$a_id"
caps = ["tun"]
ipv4 = "100.64.0.1"
addrs = ["10.200.0.1:4433"]
EOT

RUST_LOG=info xa daemon > "$tmp/a.log" 2>&1 &
pids+=($!)
RUST_LOG=info xb daemon > "$tmp/b.log" 2>&1 &
pids+=($!)

wait_until() {
  local what=$1; shift
  for _ in $(seq 50); do "$@" >/dev/null 2>&1 && return 0; sleep 0.1; done
  fail "timed out waiting for $what"
}
wait_until "starmole0 on a" ip link show starmole0
wait_until "starmole0 on b" in_b ip link show starmole0

b_overlay=$(xb id | awk '/^overlay/ {print $2}')
[[ $(ip -br link show starmole0 | awk '{print $1}') == starmole0 ]] || fail "no starmole0"
ip -6 addr show dev starmole0 | grep -q "$(xa id | awk '/^overlay/ {print $2}')" || fail "overlay address not on starmole0"
pass "starmole0 up on both nodes, overlay address assigned"

ping -6 -c 3 -W 2 "$b_overlay" >/dev/null || fail "ping6 $b_overlay"
pass "ping6 to b's overlay address $b_overlay"

ping -c 3 -W 2 100.64.0.2 >/dev/null || fail "ping 100.64.0.2"
pass "ping to b's tun ipv4 100.64.0.2"

wait_until "route to 192.168.77.0/24" sh -c 'ip route show 192.168.77.0/24 | grep -q "dev starmole0"'
ip route show 192.168.77.0/24 | grep -q "src 100.64.0.1" || fail "subnet route lacks src"
pass "subnet route installed: $(ip route show 192.168.77.0/24)"

ping -c 3 -W 2 192.168.77.1 >/dev/null || fail "ping 192.168.77.1"
pass "ping to 192.168.77.1 on b's LAN through the subnet route"

xa status | grep -q "192.168.77.0/24 -> b" || fail "status lacks the route"
pass "status lists the route"

if command -v socat >/dev/null; then
  head -c 20000000 /dev/urandom > "$tmp/blob"
  in_b socat -u "TCP6-LISTEN:5000,bind=[$b_overlay]" "OPEN:$tmp/received,creat,trunc" &
  pids+=($!)
  wait_until "listener on b" in_b sh -c "ss -ltn | grep -q :5000"
  start=$(date +%s%N)
  socat -u "OPEN:$tmp/blob" "TCP6:[$b_overlay]:5000" || fail "tcp transfer"
  wait_until "transfer to finish" cmp -s "$tmp/blob" "$tmp/received"
  ms=$(( ($(date +%s%N) - start) / 1000000 ))
  pass "20 MB over TCP across the overlay, intact (${ms} ms)"
else
  echo "skip: tcp transfer (no socat)"
fi

if [[ "${TUN_BENCH:-}" == 1 ]]; then
  command -v iperf3 >/dev/null || fail "TUN_BENCH=1 needs iperf3"
  secs=${TUN_BENCH_SECS:-5}
  # Total user+system CPU seconds of a process, from /proc/PID/stat.
  cpu() { awk -v hz="$(getconf CLK_TCK)" '{printf "%.2f", ($14 + $15) / hz}' "/proc/$1/stat"; }
  mbps() { awk '/receiver/ {print $(NF-2), $(NF-1)}' | tail -1; }
  # $! is the backgrounding subshell; find the daemons themselves.
  a_pid=$(pgrep -f -- "$tmp/a.sock daemon")
  b_pid=$(pgrep -f -- "$tmp/b.sock daemon")
  # A WAN-like link, e.g. TUN_BENCH_NETEM="delay 5ms loss 0.1%", applied on both ends.
  if [[ -n "${TUN_BENCH_NETEM:-}" ]]; then
    # shellcheck disable=SC2086
    tc qdisc add dev va root netem $TUN_BENCH_NETEM
    # shellcheck disable=SC2086
    in_b tc qdisc add dev vb root netem $TUN_BENCH_NETEM
    echo "bench: netem $TUN_BENCH_NETEM on each veth end"
  fi

  in_b iperf3 -s -D -1 -B 10.200.0.2 >/dev/null
  wait_until "iperf3 on the veth" in_b sh -c "ss -ltn | grep -q :5201"
  echo "bench: veth baseline      $(iperf3 -c 10.200.0.2 -t "$secs" | mbps)"

  # Average RTT in ms of pings to the overlay address, from ping's summary line.
  rtt() { awk -F/ '/^rtt/ {print $5}'; }
  echo "bench: overlay idle rtt   $(ping -6 -q -c 5 -i 0.2 "$b_overlay" | rtt) ms"

  # Prints throughput, latency under load (pings alongside the transfer) and CPU.
  run() {
    local label=$1; shift
    in_b iperf3 -s -D -1 -B "$b_overlay" >/dev/null
    wait_until "iperf3 on the overlay" in_b sh -c "ss -ltn | grep -q :5201"
    local a0 b0 result
    ping -6 -q -i 0.2 -w "$secs" "$b_overlay" > "$tmp/ping" 2>&1 &
    local ping_pid=$!
    a0=$(cpu "$a_pid"); b0=$(cpu "$b_pid")
    result=$(iperf3 -6 -c "$b_overlay" -t "$secs" "$@" | mbps)
    wait "$ping_pid" || true
    printf 'bench: %-18s %s  rtt %s ms  (cpu a %ss b %ss over %ss)\n' "$label" "$result" \
      "$(rtt < "$tmp/ping")" \
      "$(awk "BEGIN {print $(cpu "$a_pid") - $a0}")" \
      "$(awk "BEGIN {print $(cpu "$b_pid") - $b0}")" "$secs"
  }
  run "overlay a->b"
  run "overlay b->a" -R
  run "overlay a->b x4" -P 4
  xa status | sed -n '/^tun/,$p'
fi

xb down 2>/dev/null
wait_until "route removal" sh -c '! ip route show 192.168.77.0/24 | grep -q starmole0'
pass "route removed when b goes down"

if ping -6 -c 1 -W 1 "$b_overlay" >/dev/null 2>&1; then fail "ping6 still works with b down"; fi
pass "overlay unreachable with b down"

xb up 2>/dev/null
wait_until "starmole0 on b again" in_b ip link show starmole0
ping -6 -c 2 -W 2 "$b_overlay" >/dev/null || fail "ping6 after b came back"
pass "ping6 works again after starmole up"

# Node C joins by invite and gets tun through certificates alone: no [[peer]] entries.
xc() { in_c "$starmole" --config-dir "$tmp/c" --socket "$tmp/c.sock" "$@"; }

xc init >/dev/null 2>&1
printf '[network]\nrelays = []\naddress_lookup = false\n' > "$tmp/c/config.toml"
RUST_LOG=info xc daemon > "$tmp/c.log" 2>&1 &
pids+=($!)
wait_until "daemon on c" xc status

# A holds the network key: it certifies itself and lets members tagged node use tun.
xa net sign --name a --tags admin --ipv4 100.64.0.1 2>/dev/null | xa cert install - >/dev/null 2>&1
xa net sign-issuer --any 2>/dev/null | xa cert install - >/dev/null 2>&1
printf '\n[[allow]]\nfrom = ["tag:node"]\ncaps = ["tun"]\n' >> "$tmp/a/config.toml"
xa reload >/dev/null 2>&1
token=$(xa invite --name c --tags node --ipv4 100.64.0.3 2>/dev/null)
out=$(xc join "$token" 2>&1) || fail "c join: $out"
printf '\n[tun]\nenable = true\n\n[[allow]]\nfrom = ["tag:admin"]\ncaps = ["tun"]\n' >> "$tmp/c/config.toml"
xc reload >/dev/null 2>&1 || fail "c reload"
wait_until "starmole0 on c" in_c ip link show starmole0
pass "c joined by invite and brought starmole0 up"

c_overlay=$(xc id | awk '/^overlay/ {print $2}')
wait_until "ping6 c from a" ping -6 -c 1 -W 1 "$c_overlay"
pass "ping6 a -> c's overlay address $c_overlay, no [[peer]] entries"
in_c ping -6 -c 2 -W 2 "$(xa id | awk '/^overlay/ {print $2}')" >/dev/null || fail "ping6 c -> a"
pass "ping6 c -> a"
wait_until "ping c's cert ipv4" ping -c 1 -W 1 100.64.0.3
pass "ping to c's ipv4 100.64.0.3 from its certificate"
xa status | grep -q "100.64.0.3/32 -> c" || fail "status lacks c's route by name"
pass "status names c from its certificate"

if [[ $TUN_TEST_USERS == 1 ]]; then
  printf '\n[[allow]]\nfrom = ["tag:admin"]\ncaps = ["shell"]\nas = ["tester"]\n' >> "$tmp/c/config.toml"
  xc reload >/dev/null 2>&1 || fail "c reload with as"
  out=$(xa exec c 'id -un; pwd; echo "$HOME"; echo "$XDG_RUNTIME_DIR"' 2>&1) || fail "exec as tester: $out"
  [[ $out == "tester"$'\n'"$tmp/tester"$'\n'"$tmp/tester"$'\n/run/user/1500' ]] || fail "exec ran as: $out"
  pass "c, running as root, runs commands as the user in as"
  if out=$(xa exec root@c id -un 2>&1); then fail "exec as root allowed: $out"; fi
  [[ $out == *"may not run as root"* ]] || fail "exec as root: $out"
  pass "root refused unless listed"
  sed -i 's/^as = \["tester"\]$/as = ["tester", "root"]/' "$tmp/c/config.toml"
  xc reload >/dev/null 2>&1 || fail "c reload with root in as"
  out=$(xa exec root@c id -u 2>&1) || fail "exec as listed root: $out"
  [[ $out == 0 ]] || fail "exec as listed root ran as: $out"
  out=$(xa exec c id -un 2>&1) || fail "exec as default: $out"
  [[ $out == tester ]] || fail "default user changed to: $out"
  pass "root allowed once listed, first entry stays the default"
  out=$(xa shell tester@c -- id -un </dev/null 2>&1) || fail "shell as tester: $out"
  [[ $out == tester* ]] || fail "shell ran as: $out"
  pass "shell sessions run as tester too"
  out=$(SSH_AUTH_SOCK=/nonexistent xa exec -A c 'stat -c %u "${SSH_AUTH_SOCK%/*}" "$SSH_AUTH_SOCK"' 2>&1) ||
    fail "agent: $out"
  [[ $out == $'1500\n1500' ]] || fail "agent socket owner: $out"
  pass "forwarded agent socket belongs to tester"

  cp "$starmole" "$tmp/starmole-for-tester" # tester can't reach the build directory
  as_tester() { setpriv --reuid=1500 --regid=1500 --clear-groups "$tmp/starmole-for-tester" --socket "$tmp/a.sock" "$@"; }
  as_tester status >/dev/null 2>&1 || fail "status as tester"
  if out=$(as_tester reload 2>&1); then fail "tester could reload a"; fi
  [[ $out == *"only root"* ]] || fail "reload as tester: $out"
  pass "other local users may look at a root daemon but not change it"
fi

# From here c only lets a use tun by a signed rule with a time limit.
sed -i 's/^caps = \["tun"\]$/caps = ["exec"]/' "$tmp/c/config.toml"
printf '\n[policy]\nsigned_rules = true\n' >> "$tmp/c/config.toml"
xc reload >/dev/null 2>&1 || fail "c reload with signed rules"
c_routes_a() { xc status | grep -q -- "-> a$"; }
if c_routes_a; then fail "c still routes to a without a rule"; fi
xa net rules add --on name:c --from tag:admin --caps tun --for 8s >/dev/null 2>&1 || fail "signing a tun rule"
wait_until "c's route to a by the signed rule" c_routes_a
in_c ping -6 -c 1 -W 2 "$(xa id | awk '/^overlay/ {print $2}')" >/dev/null || fail "ping6 c -> a by the signed rule"
sleep 9
if c_routes_a; then fail "c's route to a outlived the rule for it"; fi
if in_c ping -6 -c 1 -W 1 "$(xa id | awk '/^overlay/ {print $2}')" >/dev/null 2>&1; then fail "the tunnel outlived the rule for it"; fi
if ping -6 -c 1 -W 1 "$c_overlay" >/dev/null 2>&1; then fail "ping6 c still works after its rule ended"; fi
pass "a signed rule with a time limit takes the tunnel with it when it ends"
sed -i 's/^caps = \["exec"\]$/caps = ["tun"]/' "$tmp/c/config.toml"
xc reload >/dev/null 2>&1 || fail "c reload with tun again"
wait_until "ping6 c again" ping -6 -c 1 -W 1 "$c_overlay"

xa revoke c >/dev/null 2>&1 || fail "revoke c"
if ping -6 -c 1 -W 1 "$c_overlay" >/dev/null 2>&1; then fail "ping6 c still works after revoking it"; fi
pass "c unreachable once revoked"

echo "all tun checks passed"
