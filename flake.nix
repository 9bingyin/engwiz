{
  description = "Engwiz: an eBPF proxy gateway written in Zig";

  inputs = {
    nixpkgs.url = "https://channels.nixos.org/nixpkgs-unstable/nixexprs.tar.zst";
    flake-parts = {
      url = "github:hercules-ci/flake-parts";
      inputs.nixpkgs-lib.follows = "nixpkgs";
    };
    treefmt-nix = {
      url = "github:numtide/treefmt-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    inputs:
    inputs.flake-parts.lib.mkFlake { inherit inputs; } {
      imports = [ inputs.treefmt-nix.flakeModule ];
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      perSystem =
        { pkgs, ... }:
        let
          kernels = {
            inherit (pkgs) linux linux_latest linux_testing;
          };
          e2e = kernel: import ./tests/e2e.nix { inherit pkgs kernel; };
          load =
            kernel:
            import ./tests/e2e.nix {
              inherit pkgs kernel;
              load = true;
            };
        in
        {
          treefmt = {
            projectRootFile = "flake.nix";
            programs = {
              nixfmt.enable = true;
              zig.enable = true;
            };
          };

          packages = pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isx86_64 {
            e2e = e2e kernels.linux_latest;
            e2e-linux = e2e kernels.linux;
            e2e-linux_latest = e2e kernels.linux_latest;
            e2e-linux_testing = e2e kernels.linux_testing;
            load = load kernels.linux_latest;
            load-linux = load kernels.linux;
            load-linux_latest = load kernels.linux_latest;
            load-linux_testing = load kernels.linux_testing;

            test-vm = pkgs.writeShellApplication {
              name = "test-vm";
              runtimeInputs = with pkgs; [
                zig
                pkg-config
                qemu_test
                cpio
                xz
                glibc.bin
                coreutils
                findutils
                gnugrep
                bash
              ];
              runtimeEnv = {
                PKG_CONFIG_PATH = pkgs.lib.makeSearchPathOutput "dev" "lib/pkgconfig" [
                  pkgs.libbpf
                  pkgs.pcre2
                ];
                KERNELS = pkgs.lib.concatStringsSep "\n" (
                  pkgs.lib.mapAttrsToList (
                    name: kernel: "${name} ${kernel}/bzImage ${kernel.modules}/lib/modules/${kernel.modDirVersion}"
                  ) kernels
                );
                BUSYBOX = "${pkgs.busybox}/bin/busybox";
                IP = "${pkgs.iproute2}/bin/ip";
                BPFTOOL = "${pkgs.bpftools}/bin/bpftool";
              };
              text = ''exec bash tests/vm.sh "$@"'';
            };
          };

          devShells.default = pkgs.mkShell {
            packages = with pkgs; [
              zig
              zls
              pkg-config
              libbpf
              pcre2
              bpftools
              iproute2
            ];
          };
        };
    };
}
