{
  description = "starmole: peer-to-peer connectivity addressed by public key";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      pkgsFor =
        system:
        import nixpkgs {
          inherit system;
          config = { };
          overlays = [ ];
        };
      forSystems = f: lib.genAttrs systems (system: f (pkgsFor system));
      package = ./nix/package.nix;
    in
    {
      packages = forSystems (
        pkgs:
        {
          default = pkgs.callPackage package { };
        }
        # Static musl builds, for copying to any Linux machine of that architecture.
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          static-x86_64 = pkgs.pkgsCross.musl64.pkgsStatic.callPackage package { };
          static-aarch64 = pkgs.pkgsCross.aarch64-multiplatform-musl.pkgsStatic.callPackage package { };
        }
      );

      overlays.default = final: _prev: { starmole = final.callPackage package { }; };

      nixosModules.default = import ./nix/nixos.nix self;
      homeManagerModules.default = import ./nix/home-manager.nix self;
      darwinModules.default = import ./nix/darwin.nix self;

      checks = lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (system: {
        nixos = import ./nix/test.nix {
          inherit self;
          pkgs = pkgsFor system;
        };
      });

      formatter = forSystems (pkgs: pkgs.nixfmt);
    };
}
