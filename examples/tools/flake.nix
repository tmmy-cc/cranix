# Packages of an old release with known vulnerabilities, whose SBOM the
# workflow .github/workflows/example-sbom.yml has read by the tools of others.
# The lock file stays as it is, so that the expected findings do.
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-23.11";

  outputs =
    { nixpkgs, ... }:
    let
      pkgs = nixpkgs.legacyPackages.x86_64-linux;
    in
    {
      packages.x86_64-linux.default = pkgs.buildEnv {
        name = "tools-example-1.0";
        paths = [
          pkgs.curl.bin
          pkgs.git-lfs
          pkgs.jq.bin
          pkgs.openssl.bin
          pkgs.ripgrep
          pkgs.unzip
          (pkgs.python3.withPackages (p: [
            p.jinja2
            p.requests
          ]))
        ];
      };
    };
}
