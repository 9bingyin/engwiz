{
  lib,
  stdenv,
  pkgs,
  zig,
  pkg-config,
  libbpf,
  pcre2,
  kernels,
}:
stdenv.mkDerivation (finalAttrs: {
  name = "engwiz";

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../build.zig
      ../build.zig.zon
      ../build
      ../src
    ];
  };

  nativeBuildInputs = [
    zig.hook
    pkg-config
  ];

  buildInputs = [
    libbpf
    pcre2
  ];

  dontSetZigDefaultFlags = true;
  zigBuildFlags = [
    "--system"
    "."
    "-Doptimize=safe"
    "-Dcpu=baseline"
  ];

  passthru.tests = lib.optionalAttrs stdenv.hostPlatform.isx86_64 (
    lib.genAttrs [ "e2e" "load" ] (
      suite:
      pkgs.linkFarm "engwiz-${suite}" (
        map (
          { name, kernel, ... }:
          {
            inherit name;
            path = import ../tests/nixos/e2e.nix {
              inherit pkgs kernel;
              engwiz = finalAttrs.finalPackage;
              load = suite == "load";
            };
          }
        ) kernels
      )
    )
  );

  meta = {
    description = "eBPF Network Gateway Written in Zig";
    license = lib.licenses.gpl3Plus;
    mainProgram = "engwiz";
    platforms = lib.platforms.linux;
  };
})
