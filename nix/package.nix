{ lib, rustPlatform }:

let
  workspace = (lib.importTOML ../Cargo.toml).workspace.package;
in
rustPlatform.buildRustPackage {
  pname = "meshknit";
  inherit (workspace) version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../crates
    ];
  };
  cargoLock.lockFile = ../Cargo.lock;
  cargoBuildFlags = [
    "-p"
    "meshknit-cli"
  ];

  # The tests need network namespaces, ptys and local accounts the build sandbox doesn't have.
  doCheck = false;

  # Symbols too, not just debug info: about a third of the binary.
  stripAllList = [ "bin" ];

  postInstall = ''
    ln -s knit $out/bin/knit-ssh
  '';

  meta = {
    description = "Peer-to-peer connectivity addressed by public key";
    homepage = "https://meshknit.com";
    mainProgram = "knit";
    platforms = lib.platforms.linux ++ lib.platforms.darwin;
  };
}
