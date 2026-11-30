{ lib, rustPlatform }:

let
  workspace = (lib.importTOML ../Cargo.toml).workspace.package;
in
rustPlatform.buildRustPackage {
  pname = "starmole";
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
    "starmole-cli"
    "-p"
    "starmole-verify-ssh"
    "-p"
    "starmole-oidc"
  ];

  # The tests need network namespaces, ptys and local accounts the build sandbox doesn't have.
  doCheck = false;

  # Symbols too, not just debug info: about a third of the binary.
  stripAllList = [ "bin" ];

  postInstall = ''
    ln -s starmole $out/bin/starmole-ssh
  '';

  meta = {
    description = "Peer-to-peer connectivity addressed by public key";
    homepage = "https://starmole.com";
    license = lib.licenses.asl20;
    mainProgram = "starmole";
    platforms = lib.platforms.linux ++ lib.platforms.darwin;
  };
}
