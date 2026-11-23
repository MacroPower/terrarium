#!/bin/sh
# Builds a network namespace that stands for another host. The driver
# runs the remote services of a case in this namespace, and it runs
# this script in the VM as root.
#
# Usage: remote_host.sh up|down
#
#   up    Builds the network.
#   down  Stops each process of the namespace and removes the network.
#
# The network holds one veth link between the VM and the network
# namespace tremote. The link is outside the subnets of the container
# networks and of the networks that the other scripts of the suite
# build. So the VM reaches the namespace only over the link. The link
# has these addresses:
#
#   - 10.213.0.1 is the address of the VM.
#   - 10.213.0.2 is the first address of the namespace.
#   - 10.213.0.3 is the second address of the namespace. With it, the
#     names of two remote services resolve to different addresses.
#
# The firewall of the VM does not redirect TCP to an address of the VM
# to the CIDR catch-all listener of Envoy. So the services of a case
# whose TCP must reach that listener run in the namespace.
set -eu

NAMESPACE=tremote
LINK=tremote-s0
PEER=tremote-s1

# The addresses of the link. remoteHostAddress and
# remoteHostSecondAddress in remotehost.go hold the addresses of the
# namespace.
VM_ADDRESS=10.213.0.1
REMOTE_ADDRESS=10.213.0.2
REMOTE_SECOND_ADDRESS=10.213.0.3

down() {
	# The kernel keeps a namespace while a process runs in it.
	for pid in $(ip netns pids "$NAMESPACE" 2>/dev/null); do
		kill -KILL "$pid" 2>/dev/null || true
	done

	ip link del "$LINK" 2>/dev/null || true
	ip netns del "$NAMESPACE" 2>/dev/null || true
}

up() {
	down

	ip netns add "$NAMESPACE"

	ip link add "$LINK" type veth peer name "$PEER" netns "$NAMESPACE"
	ip addr add "$VM_ADDRESS/24" dev "$LINK"
	ip link set "$LINK" up

	ip netns exec "$NAMESPACE" sh -c "
		set -e
		ip link set lo up
		ip addr add $REMOTE_ADDRESS/24 dev $PEER
		ip addr add $REMOTE_SECOND_ADDRESS/24 dev $PEER
		ip link set $PEER up
		ip route add default via $VM_ADDRESS
	"
}

case "${1:-}" in
up | down) "$1" ;;
*)
	echo "usage: $0 up|down" >&2
	exit 2
	;;
esac
