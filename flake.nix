{
  description = "eBPF Network Gateway Written in Zig";

  inputs = {
    nixpkgs.url = "https://channels.nixos.org/nixpkgs-unstable/nixexprs.tar.zst";
    flake-parts = {
      url = "github:hercules-ci/flake-parts";
      inputs.nixpkgs-lib.follows = "nixpkgs";
    };
  };

  outputs =
    inputs@{ flake-parts, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      imports = [
        flake-parts.flakeModules.easyOverlay
        flake-parts.flakeModules.partitions
      ];

      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      partitionedAttrs = {
        apps = "dev";
        checks = "dev";
        devShells = "dev";
        formatter = "dev";
      };

      partitions.dev = {
        extraInputsFlake = ./nix/dev;
        module.imports = [ ./nix/dev/flake-module.nix ];
      };

      perSystem =
        { config, pkgs, ... }:
        {
          packages = {
            engwiz = pkgs.callPackage ./nix/package.nix {
              kernels = import ./nix/kernels.nix { inherit pkgs; };
            };
            default = config.packages.engwiz;
          };

          overlayAttrs = {
            inherit (config.packages) engwiz;
          };
        };
    };
}
