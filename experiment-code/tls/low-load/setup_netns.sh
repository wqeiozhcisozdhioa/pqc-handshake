#!/usr/bin/env bash
set -euo pipefail

CLIENT_NS=${CLIENT_NS:-tlsc}
SERVER_NS=${SERVER_NS:-tlss}
CLIENT_IF=${CLIENT_IF:-veth-c}
SERVER_IF=${SERVER_IF:-veth-s}
CLIENT_CIDR=${CLIENT_CIDR:-198.18.0.1/24}
SERVER_CIDR=${SERVER_CIDR:-198.18.0.2/24}
MTU=${MTU:-1500}

if [[ ${EUID} -ne 0 ]]; then
  echo "run as root" >&2
  exit 1
fi

ip netns del "$CLIENT_NS" 2>/dev/null || true
ip netns del "$SERVER_NS" 2>/dev/null || true
ip netns add "$CLIENT_NS"
ip netns add "$SERVER_NS"
ip link add "$CLIENT_IF" type veth peer name "$SERVER_IF"
ip link set "$CLIENT_IF" netns "$CLIENT_NS"
ip link set "$SERVER_IF" netns "$SERVER_NS"

ip -n "$CLIENT_NS" link set lo up
ip -n "$SERVER_NS" link set lo up
ip -n "$CLIENT_NS" addr add "$CLIENT_CIDR" dev "$CLIENT_IF"
ip -n "$SERVER_NS" addr add "$SERVER_CIDR" dev "$SERVER_IF"
ip -n "$CLIENT_NS" link set "$CLIENT_IF" mtu "$MTU" up
ip -n "$SERVER_NS" link set "$SERVER_IF" mtu "$MTU" up

ip netns exec "$CLIENT_NS" tc qdisc del dev "$CLIENT_IF" root 2>/dev/null || true
ip netns exec "$SERVER_NS" tc qdisc del dev "$SERVER_IF" root 2>/dev/null || true
ip netns exec "$CLIENT_NS" ping -c 1 -W 1 "${SERVER_CIDR%/*}" >/dev/null

ip -n "$CLIENT_NS" -brief address show "$CLIENT_IF"
ip -n "$SERVER_NS" -brief address show "$SERVER_IF"
