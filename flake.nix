{
  description = "Record packets dropped by nftables, with Prometheus metrics and SQLite storage";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      eachSystem =
        f:
        nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (
          system: f nixpkgs.legacyPackages.${system}
        );
    in
    {
      packages = eachSystem (pkgs: {
        default = pkgs.callPackage ./nix/package.nix { };
        # Prints the throughput of a flood. It is not a check, because the result
        # depends on the machine.
        flood = pkgs.callPackage ./nix/flood.nix { };
      });
      nixosModules.default = ./nix/module.nix;
      checks = eachSystem (pkgs: {
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        nixos = pkgs.callPackage ./nix/test.nix { module = self.nixosModules.default; };
      });
      formatter = eachSystem (pkgs: pkgs.nixfmt);
    };
}
