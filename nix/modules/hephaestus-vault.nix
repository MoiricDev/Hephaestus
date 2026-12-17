{ config, lib, pkgs, ... }:

let
  cfg = config.services.hephaestusVault;

  resolvedVaultDir =
    if cfg.vaultDir != null then
      cfg.vaultDir
    else
      "${config.users.users.${cfg.user}.home}/${cfg.vaultSubdir}";

  resolvedReplicaDir =
    if cfg.replicaDir != null then
      cfg.replicaDir
    else
      "${cfg.stateDir}/replicas";

  resolvedRealmsDb =
    if cfg.realmsDbPath != null then
      cfg.realmsDbPath
    else
      "${resolvedVaultDir}/realms/private.sqlite3";

  cliBin = "${lib.getExe' cfg.package "hephaestus"}";
in
{
  options.services.hephaestusVault = {
    enable = lib.mkEnableOption "Hephaestus private vault VCS and Realms LTX1 SQLite WAL replication";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.hephaestus-cli or pkgs.hephaestus-server;
      defaultText = lib.literalExpression "pkgs.hephaestus-cli";
      description = "Hephaestus package providing the `hephaestus` CLI binary.";
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "hexagent";
      description = "System user owning the private knowledge vault and SQLite ledgers.";
    };

    group = lib.mkOption {
      type = lib.types.str;
      default = "hexagent";
      description = "Primary group for the private vault replication service.";
    };

    vaultSubdir = lib.mkOption {
      type = lib.types.str;
      default = "vault";
      description = "Subdirectory under the configured user's home directory used when vaultDir is null.";
    };

    vaultDir = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional explicit runtime path to the private knowledge and code vault repository.";
    };

    stateDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/hephaestus-vault";
      description = "Directory holding LTX1 replicas and lineage verification state.";
    };

    replicaDir = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional explicit output directory for Realms LTX1 Zstd replicas.";
    };

    realmsDbPath = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Path to the Realms private.sqlite3 database replicated via Litestream LTX1.";
    };

    lineageStorePath = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional path to the Clotho/Lachesis/Atropos lineage DAG ledger verified on schedule.";
    };

    replicateInterval = lib.mkOption {
      type = lib.types.str;
      default = "5m";
      description = "Systemd timer interval for LTX1 SQLite replication and integrity verification.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.vaultDir == null || !(lib.hasPrefix "/nix/store/" cfg.vaultDir);
        message = "services.hephaestusVault.vaultDir must be a writable runtime path outside /nix/store.";
      }
      {
        assertion = cfg.realmsDbPath == null || !(lib.hasPrefix "/nix/store/" cfg.realmsDbPath);
        message = "services.hephaestusVault.realmsDbPath must be a runtime path outside /nix/store.";
      }
    ];

    systemd.tmpfiles.rules = [
      "d ${cfg.stateDir} 0750 ${cfg.user} ${cfg.group} -"
      "d ${resolvedReplicaDir} 0750 ${cfg.user} ${cfg.group} -"
    ];

    systemd.services.hephaestus-vault-replicate = {
      description = "Hephaestus Private Vault LTX1 Replication and Integrity Gate";
      after = [ "local-fs.target" ];

      serviceConfig = {
        Type = "oneshot";
        User = cfg.user;
        Group = cfg.group;
        NoNewPrivileges = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        CapabilityBoundingSet = "";
        SystemCallArchitectures = "native";
        SystemCallFilter = [ "@system-service" "~@privileged" ];
      };

      script = ''
        set -euo pipefail
        if [ -f ${lib.escapeShellArg resolvedRealmsDb} ]; then
          ${cliBin} db replicate \
            --db ${lib.escapeShellArg resolvedRealmsDb} \
            --replica-dir ${lib.escapeShellArg resolvedReplicaDir}
        fi
        ${lib.optionalString (cfg.lineageStorePath != null) ''
          if [ -f ${lib.escapeShellArg cfg.lineageStorePath} ]; then
            ${cliBin} lineage verify --store ${lib.escapeShellArg cfg.lineageStorePath}
          fi
        ''}
      '';
    };

    systemd.timers.hephaestus-vault-replicate = {
      description = "Periodic Hephaestus Realms LTX1 Replication Timer";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "2m";
        OnUnitActiveSec = cfg.replicateInterval;
        Persistent = true;
      };
    };
  };
}
