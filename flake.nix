{
  description = "tee-fprintd — fprintd-compatible daemon for match-on-chip sensors behind a TEE";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  outputs =
    { self, nixpkgs }:
    let
      forAllSystems = nixpkgs.lib.genAttrs [
        "aarch64-linux"
        "x86_64-linux"
      ];
      overlay = final: _prev: {
        tee-fprintd = final.rustPlatform.buildRustPackage {
          pname = "tee-fprintd";
          version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package.version;
          src = final.lib.fileset.toSource {
            root = ./.;
            fileset = final.lib.fileset.unions [
              ./Cargo.toml
              ./Cargo.lock
              ./src
            ];
          };
          cargoLock.lockFile = ./Cargo.lock;
          nativeBuildInputs = [ final.pkg-config ];
          buildInputs = [ final.dbus ];
          # dbus-daemon for the tests' private bus.
          nativeCheckInputs = [ final.dbus ];
          meta = {
            description = "fprintd-compatible daemon for match-on-chip sensors behind a TEE";
            license = final.lib.licenses.lgpl21Plus;
            platforms = final.lib.platforms.linux;
            mainProgram = "tee-fprintd";
          };
        };
      };
      pkgsFor =
        system:
        import nixpkgs {
          inherit system;
          overlays = [ overlay ];
        };
    in
    {
      overlays.default = overlay;

      packages = forAllSystems (system: rec {
        tee-fprintd = (pkgsFor system).tee-fprintd;
        default = tee-fprintd;
      });

      checks = forAllSystems (system: {
        build = self.packages.${system}.default;
      });

      devShells = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
        in
        {
          default = pkgs.mkShell {
            inputsFrom = [ pkgs.tee-fprintd ];
            packages = with pkgs; [
              clippy
              rustfmt
              rust-analyzer
            ];
            RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
            # ~/.cargo/bin rustup shims can land ahead in PATH; make nixpkgs' toolchain win.
            shellHook = ''
              export PATH="${pkgs.cargo}/bin:${pkgs.rustc}/bin:$PATH"
            '';
          };
        }
      );

      formatter = forAllSystems (system: (pkgsFor system).nixfmt);
    };
}
