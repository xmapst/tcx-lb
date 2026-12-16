#!/bin/sh
# Run only in a fresh network namespace, via make test-kernel.
set -eu
if [ "${2:-}" != --isolated ]; then
    exec unshare --net sh "$0" "$1" --isolated
fi
ip link set lo up
for dev in front back; do
    ip link add "$dev" type dummy
    ip link set "$dev" up
done
ip link set back mtu 1280
ip address add 198.51.100.1/24 dev front
ip address add 192.0.2.1/24 dev back
ip -6 address add 2001:db8:1::1/64 dev front nodad
ip -6 address add 2001:db8:2::1/64 dev back nodad
echo 1 > /proc/sys/net/ipv4/ip_forward
echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
XVS_KERNEL_TEST=1 exec "$1" -test.v -test.run '^TestKernel'
