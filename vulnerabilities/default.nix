{ config, lib, pkgs, ... }:

with lib;

let
  cfg = config.services.smarthome;
  scanner = pkgs.callPackage ./vulnerabilities.nix { };
in
{
  options = {
    services.smarthome.vulnerabilities = {
      enable = mkOption {
        type = types.bool;
        default = false;
        description = "Enable the vulnerability scanner service.";
      };

      databasePath = mkOption {
        type = types.str;
        default = cfg.database;
        description = "Path to the SQLite database.";
      };

      bindAddress = mkOption {
        type = types.str;
        default = "127.0.0.1:8000";
        description = "Bind address for the web server.";
      };

      federationOrigins = mkOption {
        type = types.listOf types.str;
        default = [];
        description = ''
          Origins whose pages may read this host's endpoints, e.g.
          ["http://aggregator:8001", "http://localhost:8001"]. The match is exact:
          scheme, host and port must all appear as the browser sends them, so every
          spelling a peer page is reached by has to be listed. Without them a peer's
          web UI is refused by the browser; an empty list means the page is only read
          on this host.
        '';
      };
    };
  };

  config = mkIf cfg.vulnerabilities.enable {
    systemd.services.vulnerability-web = {
      description = "Vulnerability Scanner Web API";
      after = [ "network.target" ];
      wantedBy = [ "multi-user.target" ];

      serviceConfig = {
        ExecStart = "${scanner}/bin/vuln-web";
        User = "smarthome";
        Group = "smarthome";
      };

      environment = {
        DATABASE_PATH = cfg.vulnerabilities.databasePath;
        BIND_ADDRESS = cfg.vulnerabilities.bindAddress;
        # Joined by hand: systemd's environment block takes strings, and a
        # list would be rendered as a Nix list literal.
        FEDERATION_ORIGINS = lib.concatStringsSep "," cfg.vulnerabilities.federationOrigins;
      };
    };

    # The scan is a service: a timer only schedules it, it has no
    # serviceConfig of its own.
    systemd.services.vulnerability-scan = {
      description = "Vulnerability Scanner";
      after = [ "network.target" "systemd-tmpfiles-setup.service" ];

      serviceConfig = {
        ExecStart = "${scanner}/bin/vuln-scanner";
        User = "smarthome";
        Group = "smarthome";
      };

      environment = {
        DATABASE_PATH = cfg.vulnerabilities.databasePath;
        VULNIX_PATH = "${pkgs.vulnix}/bin/vulnix";
      };
    };

    systemd.timers.vulnerability-scan = {
      description = "Vulnerability Scanner Timer";
      wantedBy = [ "timers.target" ];

      timerConfig = {
        Unit = "vulnerability-scan.service";
        OnBootSec = "5min";
        OnUnitActiveSec = "1h";
      };
    };
  };
}
