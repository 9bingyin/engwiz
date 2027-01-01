#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo 'usage: nix run .#test-vm -- [--list] [--filter NAME] [--kernel linux|linux_latest|linux_testing|all] [--full]'
}

modes=(debug)
cpus=(1)
links=(netkit)
filter=
selection=
while (($#)); do
    case "$1" in
        --list) zig build integration-bin; exec zig-out/bin/engwiz-integration --list ;;
        --filter)
            filter=${2:?missing filter}
            [[ $filter != *[[:space:]]* ]] || { usage >&2; exit 2; }
            shift ;;
        --kernel) selection=${2:?missing kernel}; shift ;;
        --full) modes=(debug safe); cpus=(1 4); links=(netkit veth) ;;
        --help) usage; exit ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done
if [[ -z $selection ]]; then
    selection=linux_latest
    if ((${#modes[@]} > 1)); then selection=all; fi
fi
[[ -w /dev/kvm ]] || { echo "test-vm requires access to /dev/kvm" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
root=$tmp/root
mkdir -p "$root"/{bin,dev,proc,sys,etc,tmp,run}
install -m755 tests/init.sh "$root/init"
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
}

for mode in "${modes[@]}"; do
    zig build install integration-bin -Doptimize="$mode" -p "$tmp/out"
    cp "$tmp/out/bin/"engwiz{,-integration} "$root/bin/"
    ldd "$root"/bin/* | grep -oE '/nix/store/[^ ]+\.so(\.[0-9]+)*' | sort -u |
        while read -r lib; do install -Dm755 "$lib" "$root$lib"; done

    declare -A seen=()
    while read -r name kernel modules; do
        [[ $selection == all || $selection == "$name" ]] || continue
        if [[ -n ${seen[$kernel]:-} ]]; then
            echo "$name shares its kernel with ${seen[$kernel]}"
            continue
        fi
        seen[$kernel]=$name
        for mod in drivers/net/{dummy,veth} net/ipv4/{gre,ip_tunnel,ip_gre}; do
            file=${mod##*/}.ko
            xz -dc "$modules/kernel/$mod.ko.xz" > "$root/$file"
            echo "/$file"
        done > "$root/modules"
        (cd "$root"; find . | cpio -o -H newc --quiet) > "$tmp/initrd"
        for cpu in "${cpus[@]}"; do
            for link in "${links[@]}"; do run_vm "$cpu" "$link" </dev/null; done
        done
    done <<< "$KERNELS"
    ((${#seen[@]})) || { usage >&2; exit 2; }
done
