#!/bin/busybox sh
set -eu
[ "$$" = 1 ] || exit 1
export PATH=/bin
/bin/busybox --install -s /bin
trap 'poweroff -f' EXIT
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
uname -r
while read -r mod; do insmod "$mod"; done < /modules
printf '%s socks.test resolver.test\n' 2001:db8::1 127.0.0.1 > /etc/hosts
ip link set lo up
ip link add lan type dummy
ip link set lan up

clean() {
    if ip link show engwiz-host 2>/dev/null; then exit 1; fi
    links=$(bpftool link show)
    [ -z "$links" ]
}

shutdown_test() {
    engwiz "$1" > /ready 2>&1 &
    pid=$!
    exec 3< /ready
    while :; do
        if ! IFS= read -r line <&3; then
            wait "$pid"
            exit 1
        fi
        printf '%s\n' "$line"
        case "$line" in *'TCX active'*) break ;; esac
    done
    kill "-$2" "$pid"
    wait "$pid"
    exec 3<&-
    clean
}

# LAN-only startup must not require a cgroup mount, even with a process rule.
mkfifo /ready
echo '{"gateway":{"lan":["lan"]},"route":{"rules":["PROCESS-NAME,foo,direct","MATCH,block"]}}' > /lan.json
shutdown_test /lan.json INT

mount -t cgroup2 cgroup2 /sys/fs/cgroup
echo '{"gateway":{"lan":["lan"],"wan":["lan"]},"dns":{"listen":["127.0.0.1:5353"],"upstream":"resolver.test:5354"},"outbounds":{"p":{"type":"socks5","server":"socks.test","port":1080}},"route":{"rules":["MATCH,p"]}}' > /both.json
shutdown_test /both.json INT
shutdown_test /both.json TERM
ip link del lan

read -r filter < /filter
if [ -n "$filter" ]; then
    engwiz-integration --filter "$filter"
else
    engwiz-integration
fi
clean
echo ENGWIZ_TEST_OK
