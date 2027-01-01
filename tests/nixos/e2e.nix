{
  pkgs,
  kernel,
  engwiz,
  load ? false,
}:
let
  mihomo = pkgs.writeText "mihomo.yaml" ''
    socks-port: 1080
    allow-lan: true
    ipv6: true
    mode: direct
    authentication: ["test:pass"]
    hosts:
      v4.origin.test: 192.168.3.4
      v6.origin.test: 2001:db8:3::4
  '';
  singBox = pkgs.writeText "sing-box.json" (
    builtins.toJSON {
      inbounds = [
        {
          type = "socks";
          listen = "::";
          listen_port = 1080;
        }
      ];
      outbounds = [ { type = "direct"; } ];
    }
  );
  appCaddyfile = pkgs.writeText "apps.Caddyfile" ''
    {
      admin off
      auto_https off
      servers {
        protocols h1 h2 h2c h3
      }
    }
    http://:9080 {
      header X-Peer {remote_host}
      respond "engwiz-frames"
    }
    https://:9443 {
      tls /run/ca.pem /run/key.pem
      header X-ALPN {http.request.tls.proto}
      header X-Peer {remote_host}
      respond "engwiz-frames"
    }
  '';
  forwarding = {
    "net.ipv4.ip_forward" = 1;
    "net.ipv6.conf.all.forwarding" = 1;
    "net.ipv4.conf.all.send_redirects" = 0;
    "net.ipv4.conf.default.send_redirects" = 0;
  };
in
pkgs.testers.runNixOSTest {
  imports = pkgs.lib.optional load ./load.nix;
  name = "engwiz-${pkgs.lib.optionalString load "load-"}${kernel.version}";
  globalTimeout = if load then 600 else 300;
  defaults = {
    boot.kernelPackages = pkgs.linuxPackagesFor kernel;
    networking.firewall.enable = false;
    networking.useDHCP = false;
    environment.systemPackages = [ pkgs.python3 ];
    environment.etc."probe.py".source = ./probe.py;
    environment.etc."initial.hex".source = ./initial.hex;
  };

  # client -- LAN -- gateway -- transit -- router -- origin network -- server
  # The router's extra LAN interface is brought up only for the one-armed case.
  nodes.client = {
    virtualisation.vlans = [ 1 ];
    environment.systemPackages = [
      pkgs.dnsutils
    ]
    ++ pkgs.lib.optionals (!load) [
      pkgs.curl
      pkgs.openssh
    ];
    boot.kernelModules = [ "sch_netem" ];
    boot.kernel.sysctl = {
      "net.ipv4.conf.all.accept_redirects" = 0;
      "net.ipv4.conf.default.accept_redirects" = 0;
      "net.ipv6.conf.all.accept_redirects" = 0;
      "net.ipv6.conf.default.accept_redirects" = 0;
    };
  };
  nodes.gateway = {
    virtualisation.vlans = [
      1
      2
    ];
    boot.kernel.sysctl = forwarding;
    environment.systemPackages = pkgs.lib.optional (!load) pkgs.dnsutils;
    environment.etc."names.mrs".source = ../fixtures/domain.mrs;
    systemd.services.engwiz.path = [ pkgs.iproute2 ];
    systemd.services.engwiz.serviceConfig = {
      Type = "notify-reload";
      ExecStart = "${engwiz}/bin/engwiz /run/engwiz.json";
    };
  };
  nodes.router = {
    virtualisation.vlans = [
      2
      3
    ];
    virtualisation.interfaces.side.vlan = 1;
    boot.kernel.sysctl = forwarding;
    systemd.services.mihomo = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = "${pkgs.mihomo}/bin/mihomo -d /run/mihomo -f ${mihomo}";
    };
  };
  nodes.server = {
    virtualisation.vlans = [ 3 ];
    services.openssh = {
      enable = !load;
      settings.PasswordAuthentication = false;
    };
    networking.hosts = {
      "192.168.3.4" = [ "v4.origin.test" ];
      "2001:db8:3::4" = [ "v6.origin.test" ];
    };
    services.dnsmasq = {
      enable = true;
      settings = {
        no-resolv = true;
        local-ttl = 300;
        host-record = [
          "short.test,192.168.3.4,2001:db8:3::4,5"
          "zero.test,192.168.3.4,2001:db8:3::4,0"
          "163.test,192.168.3.4,2001:db8:3::4,60"
          "12-courier.push.apple.com,192.168.3.4,2001:db8:3::4,60"
          "real.test,192.168.3.4,2001:db8:3::4,60"
          "secret.ech.test,192.168.3.4,2001:db8:3::4,60"
        ];
        txt-record = [
          "big.test,${builtins.concatStringsSep "" (builtins.genList (_: "abcdefghij") 20)}"
          "big.test,${builtins.concatStringsSep "" (builtins.genList (_: "0123456789") 20)}"
          "big.test,${builtins.concatStringsSep "" (builtins.genList (_: "klmnopqrst") 20)}"
        ];
        address = [
          "/cdn.test/192.168.3.4"
          "/cdn.test/2001:db8:3::4"
        ];
      };
    };
    systemd.services.rules = {
      wantedBy = [ "multi-user.target" ];
      preStart = ''
        mkdir -p /run/rules
        ${pkgs.openssl}/bin/openssl req -x509 -newkey rsa:2048 -nodes \
          -subj /CN=rules.test -addext 'subjectAltName=IP:192.168.3.4,IP:2001:db8:3::4,DNS:rules.test,DNS:*.cdn.test,DNS:*.origin.test' \
          -keyout /run/key.pem -out /run/ca.pem
      '';
      serviceConfig.ExecStart = "${pkgs.python3}/bin/python -m http.server 8443 --bind :: --directory /run/rules --tls-cert /run/ca.pem --tls-key /run/key.pem";
    };
    systemd.services.apps = pkgs.lib.mkIf (!load) {
      wantedBy = [ "multi-user.target" ];
      after = [ "rules.service" ];
      requires = [ "rules.service" ];
      serviceConfig.ExecStart = "${pkgs.caddy}/bin/caddy run --adapter caddyfile --config ${appCaddyfile}";
    };
    systemd.services.origin = {
      wantedBy = [ "multi-user.target" ];
      after = [ "rules.service" ];
      requires = [ "rules.service" ];
      serviceConfig = {
        ExecStart = "${pkgs.python3}/bin/python ${./origin.py} ${pkgs.lib.optionalString (!load) "--apps"}";
        StandardOutput = "append:/run/peers";
        StandardError = "journal";
      };
    };
    systemd.services.sing-box = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = "${pkgs.sing-box}/bin/sing-box run -c ${singBox}";
    };
  };
  testScript =
    builtins.readFile ./topology.py + "\n" + builtins.readFile (if load then ./stress.py else ./e2e.py);
}
