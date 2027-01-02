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
          kernels = import ./nix/kernels.nix { inherit pkgs; };
          engwiz = import ./nix/package.nix { inherit pkgs kernels; };
          runner = pkgs.writeShellApplication {
            name = "engwiz-test";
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
                map (
                  { aliases, kernel, ... }:
                  "${pkgs.lib.concatStringsSep "," aliases} ${kernel}/bzImage ${kernel.modules}/lib/modules/${kernel.modDirVersion}"
                ) kernels
              );
              BUSYBOX = "${pkgs.busybox}/bin/busybox";
              IP = "${pkgs.iproute2}/bin/ip";
              BPFTOOL = "${pkgs.bpftools}/bin/bpftool";
            };
            text = ''exec bash tests/run.sh "$@"'';
          };
        in
        {
          treefmt = {
            projectRootFile = "flake.nix";
            settings.global.excludes = [ "zig-pkg/**" ];
            programs = {
              clang-format.enable = true;
              nixfmt.enable = true;
              ruff-format.enable = true;
              shfmt.enable = true;
              zig.enable = true;
            };
          };

          packages = {
            inherit engwiz;
            default = engwiz;
          };

          apps = pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isx86_64 {
            test = {
              program = pkgs.lib.getExe runner;
              meta.description = "Run Engwiz test suites";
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
