{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
    rust-overlay.url = "github:oxalica/rust-overlay";
    crane.url = "github:ipetkov/crane";
  };

  outputs =
    inputs@{ flake-parts, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } (
      # top@{ config, ... }:
      let
        pname = "enm";
        description = "Ephemeral Node Manager";
      in
      {
        imports = [
          inputs.flake-parts.flakeModules.easyOverlay
        ];
        systems = [
          "x86_64-linux"
          "aarch64-darwin"
        ];
        perSystem =
          {
            # config,
            pkgs,
            ...
          }:
          let
            toolchain-file = (fromTOML (builtins.readFile ./rust-toolchain.toml)).toolchain;
            toolchain-settings = toolchain-file // {
              components = [
                "rust-src"
                "rust-analyzer"
                "clippy"
                "rustfmt"
              ]
              ++ (toolchain-file.components or [ ]);
            };
            rust-bin = inputs.rust-overlay.lib.mkRustBin { } pkgs;
            toolchain = rust-bin.fromRustupToolchain toolchain-settings;
            craneLib = (inputs.crane.mkLib pkgs).overrideToolchain toolchain;

            commonArgs = {
              src = craneLib.cleanCargoSource ./.;
              strictDeps = true;
              buildInputs = [
                # extra packages needed for building
              ];
              env = {
                # environment variables needed during building
              };
            };

            package = craneLib.buildPackage commonArgs // {
              cargoArtifacts = craneLib.buildDepsOnly commonArgs;
              meta = {
                mainProgram = pname;
                inherit description;
              };
            };
          in
          {
            packages.default = package;
            overlayAttrs.${pname} = package;

            devShells.default = craneLib.devShell {
              inputsFrom = [ package ];
              env = commonArgs.env // {
                # extra environment variables for the development shell
              };
              packages = [
                # extra packages for the development shell
                pkgs.nil
                pkgs.nixd
              ];
            };
          };
      }
    );
}
