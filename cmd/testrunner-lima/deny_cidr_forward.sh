#!/bin/sh
# Serves HTTP on addresses inside an egressDeny CIDR. A container of
# the VM can then send forwarded TCP to the CIDR and to its except
# range. The vm-container-deny-cidr case runs this script in the VM as
# root.
#
# Usage: deny_cidr_forward.sh up|report|down
#
#   up      Builds the network, adds the counters, and starts the
#           server.
#   report  Prints the counters.
#   down    Stops the server and removes the network.
#
# The network holds one veth link between the VM and the network
# namespace tdeny-svc. The link is outside the subnets of the
# container networks, so the VM routes each packet of a container.
# The egressDeny rule of the case denies the subnet of the link,
# 10.212.0.0/24, and its except range is 10.212.0.128/25. The link
# has these addresses:
#
#   - 10.212.0.1 is the address of the VM. It is inside the denied
#     CIDR and outside the except range.
#   - 10.212.0.2 is the denied address of the namespace.
#   - 10.212.0.130 is the except address of the namespace.
#
# nginx listens on port 80 of the namespace. Each response names the
# address that received the request.
#
# One nftables rule with a counter and a comment counts the TCP
# packets that arrive in the namespace from the VM for port 80 of
# each address. The comment is the name of the counter:
#
#   service_denied  Packets to the denied address.
#   service_except  Packets to the except address.
set -eu

NAMESPACE=tdeny-svc
LINK=tdeny-s0
PEER=tdeny-s1
NGINX_CONF=/tmp/tdeny-nginx.conf
NGINX_PID=/tmp/tdeny-nginx.pid
NGINX_LOG=/tmp/tdeny-nginx-error.log

# The addresses of the link. The policy of the vm-container-deny-cidr
# case names their subnet and its except range.
VM_ADDRESS=10.212.0.1
DENIED_ADDRESS=10.212.0.2
EXCEPT_ADDRESS=10.212.0.130

down() {
	# The kernel keeps a namespace while a process runs in it.
	for pid in $(ip netns pids "$NAMESPACE" 2>/dev/null); do
		kill -KILL "$pid" 2>/dev/null || true
	done

	ip link del "$LINK" 2>/dev/null || true
	ip netns del "$NAMESPACE" 2>/dev/null || true
	rm -f "$NGINX_CONF" "$NGINX_PID" "$NGINX_LOG"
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
		ip addr add $DENIED_ADDRESS/24 dev $PEER
		ip addr add $EXCEPT_ADDRESS/24 dev $PEER
		ip link set $PEER up
		ip route add default via $VM_ADDRESS
	"

	# The rules match only packets from the link, so they do not
	# count the requests that "up" sends inside the namespace.
	{
		echo "table inet tdeny {"
		echo "chain service { type filter hook prerouting priority filter; policy accept;"
		echo "iifname \"$PEER\" ip daddr $DENIED_ADDRESS tcp dport 80 counter comment \"service_denied\""
		echo "iifname \"$PEER\" ip daddr $EXCEPT_ADDRESS tcp dport 80 counter comment \"service_except\""
		echo "}"
		echo "}"
	} | ip netns exec "$NAMESPACE" nft -f -

	cat >"$NGINX_CONF" <<-'EOF'
		events {}
		http {
			access_log off;
			server {
				listen 80;
				location / {
					return 200 "served-by $server_addr\n";
				}
			}
		}
	EOF

	ip netns exec "$NAMESPACE" nginx -c "$NGINX_CONF" \
		-g "daemon on; pid $NGINX_PID; error_log $NGINX_LOG;"

	for address in "$DENIED_ADDRESS" "$EXCEPT_ADDRESS"; do
		tries=0

		until ip netns exec "$NAMESPACE" \
			curl -sf --max-time 1 -o /dev/null "http://$address/"; do
			tries=$((tries + 1))

			if [ "$tries" -ge 50 ]; then
				echo "nginx does not answer on $address" >&2
				exit 1
			fi

			sleep 0.1
		done
	done
}

report() {
	ip netns exec "$NAMESPACE" nft list table inet tdeny
}

case "${1:-}" in
up | report | down) "$1" ;;
*)
	echo "usage: $0 up|report|down" >&2
	exit 2
	;;
esac
