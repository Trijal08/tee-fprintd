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
              ./data
            ];
          };
          cargoLock.lockFile = ./Cargo.lock;
          nativeBuildInputs = [ final.pkg-config ];
          buildInputs = [ final.dbus ];
          # dbus-daemon for the tests' private bus.
          nativeCheckInputs = [ final.dbus ];
          postInstall = ''
            install_data() {
              install -Dm644 "data/$1" "$out/$2/$1"
              substituteInPlace "$out/$2/$1" --replace-quiet @bindir@ "$out/bin"
            }
            install_data net.reactivated.Fprint.conf share/dbus-1/system.d
            install_data net.reactivated.Fprint.service share/dbus-1/system-services
            install_data net.reactivated.fprint.device.policy share/polkit-1/actions
            install_data tee-fprintd.service lib/systemd/system
          '';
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

      nixosModules.default = import ./nix/module.nix { inherit self; };

      packages = forAllSystems (system: rec {
        tee-fprintd = (pkgsFor system).tee-fprintd;
        default = tee-fprintd;
      });

      checks = forAllSystems (system: {
        build = self.packages.${system}.default;
        vm = import ./nix/vm-test.nix {
          inherit self;
          pkgs = pkgsFor system;
        };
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
