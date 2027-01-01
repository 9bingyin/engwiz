#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: nix run .#test -- [STAGES] [OPTIONS]
Default: --unit --vm --e2e. Stages can be combined.
  --unit          Zig unit tests (debug and safe)
  --vm            Isolated integration suites (all kernels, debug, 1 vCPU, netkit and veth)
  --e2e           Multi-node NixOS tests on all kernels
  --load          NixOS load tests on all kernels
  --all           All four stages
  --list          List VM suites and exit
  --filter NAME   Select VM suites by substring, or unit tests with --unit
  --kernel NAME   VM kernel: linux, linux_latest, linux_testing or all
  --full          Extend VM matrix to debug/safe and 1/4 vCPUs
  --help          Show this help
EOF
}

unit=false vm=false e2e=false load=false
kernel=all filter='' full=false
while (($#)); do
    case "$1" in
        --unit) unit=true ;;
        --vm) vm=true ;;
        --e2e) e2e=true ;;
        --load) load=true ;;
        --all) unit=true vm=true e2e=true load=true ;;
        --list) zig build integration-bin -fsys=libbpf -fsys=pcre2; exec zig-out/bin/engwiz-integration --list ;;
        --filter) filter=${2:?missing filter}; shift ;;
        --kernel) kernel=${2:?missing kernel}; vm=true; shift ;;
        --full) full=true; vm=true ;;
        --help) usage; exit ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done
if ! $unit && ! $vm && ! $e2e && ! $load; then
    vm=true
    if [[ -z $filter ]]; then unit=true e2e=true; fi
fi
if [[ -n $filter ]] && ! $vm && ! $unit; then usage >&2; exit 2; fi

if $unit; then
    args=(-fsys=libbpf -fsys=pcre2 --summary all)
    if [[ -n $filter ]]; then args+=("-Dtest-filter=$filter"); fi
    for mode in debug safe; do
        echo "Unit tests: $mode"
        zig build test -Doptimize="$mode" "${args[@]}"
    done
fi
if $vm; then bash tests/vm/run.sh "$kernel" "$filter" "$full"; fi
if $e2e; then nix build --no-link .#engwiz.tests.e2e; fi
if $load; then nix build --no-link .#engwiz.tests.load; fi
