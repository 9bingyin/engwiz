{ pkgs }:
let
  names = [
    "linux"
    "linux_latest"
    "linux_testing"
  ];
  add =
    groups: name:
    let
      kernel = pkgs.${name};
      same = group: group.kernel.outPath == kernel.outPath || group.kernel.version == kernel.version;
    in
    if builtins.any same groups then
      map (group: if same group then group // { aliases = group.aliases ++ [ name ]; } else group) groups
    else
      groups
      ++ [
        {
          inherit name kernel;
          aliases = [ name ];
        }
      ];
in
builtins.foldl' add [ ] names
