{ pkgs, kernels }:
pkgs.stdenv.mkDerivation (finalAttrs: {
  name = "engwiz";
  src = pkgs.lib.fileset.toSource {
    root = ../.;
    fileset = pkgs.lib.fileset.unions [
      ../build.zig
      ../build.zig.zon
      ../build
      ../src
    ];
  };
  nativeBuildInputs = [
    pkgs.zig.hook
    pkgs.pkg-config
  ];
  buildInputs = [
    pkgs.libbpf
    pkgs.pcre2
  ];
  dontSetZigDefaultFlags = true;
  zigBuildFlags = [
    "--system"
    "."
    "-Doptimize=safe"
    "-Dcpu=baseline"
  ];

  passthru = pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isx86_64 {
    tests = pkgs.lib.genAttrs [ "e2e" "load" ] (
      suite:
      pkgs.linkFarm "engwiz-${suite}" (
        map ({ name, kernel, ... }: {
          inherit name;
          path = import ../tests/nixos/e2e.nix {
            inherit pkgs kernel;
            engwiz = finalAttrs.finalPackage;
            load = suite == "load";
          };
        }) kernels
      )
    );
  };
})
