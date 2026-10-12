{ self }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.tee-fprintd;
in
{
  options.services.tee-fprintd = {
    enable = lib.mkEnableOption "tee-fprintd, which serves fprintd's D-Bus API for fingerprint sensors behind a TEE";
    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "tee-fprintd.packages.\${system}.default";
      description = "The tee-fprintd package to use.";
    };
  };

  config = lib.mkIf cfg.enable {
    # Stand in for fprintd's package, so the PAM and GDM integration keyed on
    # services.fprintd finds this daemon. pam_fprintd and the fprintd-*
    # clients only speak D-Bus, so fprintd's own builds of them work as-is.
    # Forced: device modules commonly set their own fprintd package.
    services.fprintd = {
      enable = true;
      package = lib.mkForce (
        pkgs.symlinkJoin {
          name = "tee-fprintd-with-fprintd-clients";
          paths = [ cfg.package ];
          postBuild = ''
            mkdir -p $out/lib/security
            ln -s ${pkgs.fprintd}/lib/security/pam_fprintd.so $out/lib/security/
            for client in ${pkgs.fprintd}/bin/fprintd-*; do
              ln -s "$client" $out/bin/
            done
          '';
        }
      );
    };
    security.polkit.enable = true;
  };
}
