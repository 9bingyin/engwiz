#!/usr/bin/env bash
set -euo pipefail

selection=${1:-all}
filter=${2:-}
modes=(debug)
cpus=(1)
if [[ ${3:-false} == true ]]; then modes+=(safe); cpus+=(4); fi
[[ $filter != *[[:space:]]* ]] || { echo "invalid VM filter" >&2; exit 2; }
[[ -w /dev/kvm ]] || { echo "VM tests require access to /dev/kvm" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
root=$tmp/root
mkdir -p "$root"/{bin,dev,proc,sys,etc,tmp,run}
install -m755 tests/vm/init.sh "$root/init"
cp "$BUSYBOX" "$IP" "$BPFTOOL" "$root/bin/"
printf '%s\n' "$filter" > "$root/filter"

run_vm() {
    local cpu=$1 link=$2 args="console=ttyS0 panic=1 quiet"
    echo "Testing $name (${modules##*/}), $mode, $cpu vCPU, $link"
    # The netkit initcall was renamed between the LTS and latest kernels.
    if [[ $link == veth ]]; then args+=" initcall_blacklist=netkit_init,netkit_mod_init"; fi
    timeout 125 qemu-system-x86_64 -nodefaults -no-reboot -display none -serial stdio \
        -enable-kvm -cpu host -m 1536 -smp "$cpu" -kernel "$kernel" \
        -initrd "$tmp/initrd" -append "$args" | tr -d '\r' | tee "$tmp/log"
    grep -q "TCX active: .* link=$link " "$tmp/log"
    grep -qx 'ENGWIZ_TEST_OK' "$tmp/log"
    if [[ update == *"$filter"* ]]; then
        for dst in 192.168.9.2 192.168.9.4; do
            grep -Fq " -> $dst:444 local proc=engwiz-integration block" "$tmp/log"
        done
    fi
}

for mode in "${modes[@]}"; do
    zig build install integration-bin -fsys=libbpf -fsys=pcre2 -Doptimize="$mode" -p "$tmp/out"
    cp "$tmp/out/bin/"engwiz{,-integration} "$root/bin/"
    ldd "$root"/bin/* | grep -oE '/nix/store/[^ ]+\.so(\.[0-9]+)*' | sort -u |
        while read -r lib; do install -Dm755 "$lib" "$root$lib"; done

    matched=false
    while read -r aliases kernel modules; do
        [[ $selection == all || ( $selection != *,* && ,$aliases, == *,"$selection",* ) ]] || continue
        name=${aliases%%,*}
        matched=true
        for mod in drivers/net/{dummy,veth} net/ipv4/{gre,ip_tunnel,ip_gre}; do
            file=${mod##*/}.ko
            xz -dc "$modules/kernel/$mod.ko.xz" > "$root/$file"
            echo "/$file"
        done > "$root/modules"
        (cd "$root"; find . | cpio -o -H newc --quiet) > "$tmp/initrd"
        for cpu in "${cpus[@]}"; do
            for link in netkit veth; do run_vm "$cpu" "$link" </dev/null; done
        done
    done <<< "$KERNELS"
    $matched || { echo "unknown kernel: $selection" >&2; exit 2; }
done
