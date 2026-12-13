#!/usr/bin/env bash
# CI-only disposable namespaces. Never run on a live VPN interface.
set -euo pipefail
umask 077
[[ "$(id -u)" == 0 ]] || { echo 'Requires isolated CI runner root'; exit 1; }
[[ $# == 1 && -x "$1" ]] || exit 2
NODE="$1"
ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
# WireGuard tool profiles may restrict key file paths. Keep private files in
# a unique root-only directory under its conventional configuration directory.
test -d /etc/wireguard && test ! -L /etc/wireguard
tmp="$(mktemp -d /etc/wireguard/abysscore-ci.XXXXXXXX)"
suffix="$(od -An -N4 -tx4 /dev/urandom | tr -d ' ')"
s="ac-s-$suffix"; c="ac-c-$suffix"
cleanup(){ ip netns del "$c" 2>/dev/null || true; ip netns del "$s" 2>/dev/null || true; rm -rf -- "$tmp"; }
trap cleanup EXIT
echo "Stage: isolated namespaces"
ip netns add "$s"; ip netns add "$c"
ip -n "$s" link add underlay type veth peer name underlay netns "$c"
ip -n "$s" addr add 192.0.2.1/30 dev underlay
ip -n "$c" addr add 192.0.2.2/30 dev underlay
for ns in "$s" "$c"; do ip -n "$ns" link set lo up; ip -n "$ns" link set underlay up; done
echo "Stage: ephemeral keys"
wg genkey > "$tmp/server.key"; wg genkey > "$tmp/client.key"
wg pubkey < "$tmp/server.key" > "$tmp/server.pub"; wg pubkey < "$tmp/client.key" > "$tmp/client.pub"
echo "Stage: kernel interfaces"
ip -n "$s" link add abyss0 type wireguard
ip -n "$c" link add abyss0 type wireguard
echo "Stage: server key configuration"
ip netns exec "$s" wg set abyss0 private-key "$tmp/server.key" listen-port 51820
echo "Stage: client key configuration"
ip netns exec "$c" wg set abyss0 private-key "$tmp/client.key" peer "$(cat "$tmp/server.pub")" endpoint 192.0.2.1:51820 allowed-ips 10.93.7.1/32
ip -n "$s" addr add 10.93.7.1/24 dev abyss0
ip -n "$c" addr add 10.93.7.2/24 dev abyss0
ip -n "$s" link set abyss0 up; ip -n "$c" link set abyss0 up
echo "Stage: peer reconciliation and traffic"
# Actual project reconciler adds/removes the kernel peer. Only public keys passed.
ip netns exec "$s" "$NODE" "$ROOT/ops/kernel-peer.mjs" "$(cat "$tmp/server.pub")" "$(cat "$tmp/client.pub")" present
ip netns exec "$c" ping -c 3 -W 2 10.93.7.1
ip netns exec "$c" wg show abyss0 latest-handshakes | awk '$2>0{ok=1} END{exit !ok}'
ip netns exec "$s" "$NODE" "$ROOT/ops/kernel-peer.mjs" "$(cat "$tmp/server.pub")" "$(cat "$tmp/client.pub")" absent
test -z "$(ip netns exec "$s" wg show abyss0 peers)"
if ip netns exec "$c" ping -c 2 -W 1 10.93.7.1; then echo 'Traffic unexpectedly survived peer removal'; exit 1; fi
echo 'Kernel WireGuard handshake, packet exchange and peer removal verified in isolated namespaces'
