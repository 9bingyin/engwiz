{ pkgs, ... }:
let
  generator = {
    environment.systemPackages = [ pkgs.curl ];
    virtualisation.cores = 2;
  };
  caddyfile = pkgs.writeText "Caddyfile" ''
    {
      admin off
      auto_https off
    }
    :9443 {
      tls /run/ca.pem /run/key.pem
      header X-Peer {remote_host}
      root * /run/depot
      file_server
    }
  '';
in
{
  defaults.environment.etc."load.py".source = ./load.py;
  nodes.client = generator;
  nodes.station = {
    imports = [ generator ];
    virtualisation.vlans = [ 1 ];
  };
  nodes.witness.virtualisation.vlans = [ 3 ];
  nodes.router.environment.systemPackages = [ pkgs.nftables ];
  # The default soft limit (1024) caps Engwiz at 169 sessions before the memory budget.
  nodes.gateway = {
    imports = [ generator ];
    systemd.services.engwiz.serviceConfig.LimitNOFILE = 8192;
  };
  nodes.server = {
    virtualisation.cores = 2;
    systemd.services.origin.serviceConfig.LimitNOFILE = 8192;
    systemd.services.depot = {
      wantedBy = [ "multi-user.target" ];
      after = [ "rules.service" ];
      requires = [ "rules.service" ];
      preStart = ''
        mkdir -p /run/depot
        ${pkgs.python3}/bin/python ${./load.py} generate > /run/depot/content
      '';
      serviceConfig.ExecStart = "${pkgs.caddy}/bin/caddy run --adapter caddyfile --config ${caddyfile}";
    };
  };
}
