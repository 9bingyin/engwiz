{ inputs, ... }:
{
  imports = [ inputs.treefmt-nix.flakeModule ];

  perSystem =
    { config, pkgs, ... }:
    {
      treefmt = {
        projectRootFile = "flake.nix";
        settings.global.excludes = [
          "zig-pkg/**"
          ".direnv/**"
          "result/**"
          "flake.lock"
          "nix/dev/flake.lock"
        ];
        programs = {
          clang-format.enable = true;
          nixfmt.enable = true;
          ruff-format.enable = true;
          shfmt.enable = true;
          zig.enable = true;
        };
      };

      apps = pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isx86_64 {
        test = {
          type = "app";
          meta.description = "Run Engwiz test suites";
          program = pkgs.lib.getExe (
            pkgs.writeShellApplication {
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
                  ) (import ../kernels.nix { inherit pkgs; })
                );
                BUSYBOX = "${pkgs.busybox}/bin/busybox";
                IP = "${pkgs.iproute2}/bin/ip";
                BPFTOOL = "${pkgs.bpftools}/bin/bpftool";
              };
              text = ''exec bash tests/run.sh "$@"'';
            }
          );
        };
      };

      devShells.default = pkgs.mkShell {
        inputsFrom = [ config.packages.engwiz ];
        packages = [
          pkgs.zls
          pkgs.bpftools
          pkgs.iproute2
          config.treefmt.build.wrapper
        ];
      };
    };
}
