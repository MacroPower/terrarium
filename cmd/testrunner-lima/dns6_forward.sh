#!/bin/sh
# Gives the VM a bridge client and a resolver address for forwarded
# IPv6 DNS, and counts the DNS packets that arrive at the resolver
# address. The vm-container-ipv6-dns case runs this script in the VM
# as root.
#
# Usage: dns6_forward.sh up|report|down
#        dns6_forward.sh client COMMAND [ARGUMENT]...
#
#   up      Builds the network, adds the counters, starts the
#           listener, and turns on IPv6 forwarding.
#   client  Runs the command in the client namespace.
#   report  Prints the counters.
#   down    Stops the listener, removes the network, and restores
#           IPv6 forwarding.
#
# The network holds one bridge, tdns6-br, and two network namespaces:
#
#   - tdns6-client stands in for a container of the bridge. It is on
#     the veth port tdns6-c0, the kind of port that a container
#     runtime creates. Its address is fd00:d4::2.
#   - tdns6-dns holds the resolver address, fd00:d5::2. It is on a
#     link of its own, outside the subnet of the bridge. The VM
#     therefore routes each packet that the client sends to the
#     address.
#
# The client sends its DNS to the resolver address. No DNS server
# runs there, so each answer to a query of the client comes from the
# DNS proxy of terrarium.
#
# socat listens on TCP port 53 of the resolver address and accepts
# each connection. A connection that the VM forwards to the address
# therefore opens, and only the VM can refuse a connection of the
# client.
#
# The VM forwards only IPv4 by default, so "up" turns on IPv6
# forwarding and "down" restores the setting that "up" found. With
# IPv6 forwarding on, only the rules of terrarium keep the DNS of the
# client from the resolver address.
#
# One nftables rule with a counter and a comment counts the packets
# of each protocol that arrive in tdns6-dns from the VM for port 53.
# The comment is the name of the counter:
#
#   resolver_udp  Datagrams to UDP port 53.
#   resolver_tcp  Packets to TCP port 53.
set -eu

BRIDGE=tdns6-br
BRIDGE_MAC=02:74:64:6e:36:01
CLIENT_NAMESPACE=tdns6-client
CLIENT_PORT=tdns6-c0
CLIENT_PEER=tdns6-c1
CLIENT_MAC=02:74:64:6e:36:02
RESOLVER_NAMESPACE=tdns6-dns
RESOLVER_LINK=tdns6-r0
RESOLVER_PEER=tdns6-r1
RESOLVER_MAC=02:74:64:6e:36:03

# Holds the IPv6 forwarding setting that "up" found.
IPV6_FORWARDING=/run/tdns6-ipv6-forwarding

# The addresses of the bridge subnet and of the resolver subnet. The
# policy of the vm-container-ipv6-dns case allows port 53 of the
# resolver subnet.
BRIDGE_ADDRESS=fd00:d4::1
CLIENT_ADDRESS=fd00:d4::2
VM_ADDRESS=fd00:d5::1
RESOLVER_ADDRESS=fd00:d5::2

down() {
	# The kernel keeps a namespace while a process runs in it.
	for ns in "$CLIENT_NAMESPACE" "$RESOLVER_NAMESPACE"; do
		for pid in $(ip netns pids "$ns" 2>/dev/null); do
			kill -KILL "$pid" 2>/dev/null || true
		done
	done

	for link in "$CLIENT_PORT" "$RESOLVER_LINK" "$BRIDGE"; do
		ip link del "$link" 2>/dev/null || true
	done

	for ns in "$CLIENT_NAMESPACE" "$RESOLVER_NAMESPACE"; do
		ip netns del "$ns" 2>/dev/null || true
	done

	if [ -f "$IPV6_FORWARDING" ]; then
		if sysctl -qw net.ipv6.conf.all.forwarding="$(cat "$IPV6_FORWARDING")"; then
			rm -f "$IPV6_FORWARDING"
		fi
	fi
}

# address NAMESPACE DEVICE ADDRESS GATEWAY gives the device of the
# namespace the address. It routes every other destination through
# the gateway.
address() {
	ip netns exec "$1" sh -c "
		set -e
		ip link set lo up
		ip -6 addr add $3/64 dev $2 nodad
		ip link set $2 up
		ip -6 route add default via $4
	"
}

up() {
	down

	ip netns add "$CLIENT_NAMESPACE"
	ip netns add "$RESOLVER_NAMESPACE"

	# A bridge takes the lowest MAC address of its ports unless it
	# has an address of its own. A fixed address keeps the neighbor
	# entry of the client valid when a port joins the bridge.
	ip link add "$BRIDGE" address "$BRIDGE_MAC" type bridge stp_state 0 mcast_snooping 0
	ip -6 addr add "$BRIDGE_ADDRESS/64" dev "$BRIDGE" nodad
	ip link set "$BRIDGE" up

	ip link add "$CLIENT_PORT" type veth \
		peer name "$CLIENT_PEER" address "$CLIENT_MAC" netns "$CLIENT_NAMESPACE"
	ip link set "$CLIENT_PORT" master "$BRIDGE" up
	address "$CLIENT_NAMESPACE" "$CLIENT_PEER" "$CLIENT_ADDRESS" "$BRIDGE_ADDRESS"

	# The kernel drops each forwarded IPv6 packet while IPv6
	# forwarding is off. When "down" did not restore the setting, the
	# file still holds the setting that the first "up" found.
	if [ ! -f "$IPV6_FORWARDING" ]; then
		sysctl -n net.ipv6.conf.all.forwarding >"$IPV6_FORWARDING"
	fi

	sysctl -qw net.ipv6.conf.all.forwarding=1

	ip link add "$RESOLVER_LINK" type veth \
		peer name "$RESOLVER_PEER" address "$RESOLVER_MAC" netns "$RESOLVER_NAMESPACE"
	ip -6 addr add "$VM_ADDRESS/64" dev "$RESOLVER_LINK" nodad
	ip link set "$RESOLVER_LINK" up
	address "$RESOLVER_NAMESPACE" "$RESOLVER_PEER" "$RESOLVER_ADDRESS" "$VM_ADDRESS"

	# Without these neighbor entries, a packet waits until neighbor
	# discovery finds its next hop. The checks of the case then
	# depend on the rules that the firewall has for neighbor
	# discovery.
	ip -6 neigh replace "$CLIENT_ADDRESS" lladdr "$CLIENT_MAC" dev "$BRIDGE" nud permanent
	ip -6 neigh replace "$RESOLVER_ADDRESS" lladdr "$RESOLVER_MAC" dev "$RESOLVER_LINK" nud permanent
	ip netns exec "$CLIENT_NAMESPACE" \
		ip -6 neigh replace "$BRIDGE_ADDRESS" lladdr "$BRIDGE_MAC" dev "$CLIENT_PEER" nud permanent

	# The rules match only packets from the link, so they do not
	# count the connections that "up" opens inside the namespace.
	{
		echo "table inet tdns6 {"
		echo "chain resolver { type filter hook prerouting priority filter; policy accept;"
		echo "iifname \"$RESOLVER_PEER\" udp dport 53 counter comment \"resolver_udp\""
		echo "iifname \"$RESOLVER_PEER\" tcp dport 53 counter comment \"resolver_tcp\""
		echo "}"
		echo "}"
	} | ip netns exec "$RESOLVER_NAMESPACE" nft -f -

	# The listener reads each connection until the client closes it.
	nohup ip netns exec "$RESOLVER_NAMESPACE" \
		socat -u "TCP6-LISTEN:53,bind=[$RESOLVER_ADDRESS],fork,reuseaddr" /dev/null \
		>/dev/null 2>&1 </dev/null &

	tries=0

	until ip netns exec "$RESOLVER_NAMESPACE" \
		socat -u /dev/null "TCP6:[$RESOLVER_ADDRESS]:53" 2>/dev/null; do
		tries=$((tries + 1))

		if [ "$tries" -ge 50 ]; then
			echo "socat does not listen on port 53 of $RESOLVER_ADDRESS" >&2
			exit 1
		fi

		sleep 0.1
	done
}

report() {
	ip netns exec "$RESOLVER_NAMESPACE" nft list table inet tdns6
}

case "${1:-}" in
up | report | down) "$1" ;;
client)
	shift
	exec ip netns exec "$CLIENT_NAMESPACE" "$@"
	;;
*)
	echo "usage: $0 up|report|down" >&2
	echo "       $0 client COMMAND [ARGUMENT]..." >&2
	exit 2
	;;
esac
