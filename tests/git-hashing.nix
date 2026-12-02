# Git-hashed derivations for tests/git-hashing.py.
{ system, treeHash }:
let
  script = ''
    /bin/mkdir -p $out/d/empty
    echo hi > $out/f
    echo x > $out/d/x
    /bin/chmod +x $out/d/x
    /bin/ln -s f $out/l
  '';
  drv =
    name: extra:
    derivation (
      {
        inherit name system;
        builder = "/bin/sh";
        args = [
          "-c"
          script
        ];
        outputHashMode = "git";
        outputHashAlgo = "sha1";
      }
      // extra
    );
in
{
  # Fixed-output, with the tree's Git SHA-1.
  fixed = drv "fixed" { outputHash = treeHash; };

  # Floating content-addressed.
  floating = drv "floating" { __contentAddressed = true; };

  # A single file hashes as a Git blob.
  blob = derivation {
    name = "blob";
    inherit system;
    builder = "/bin/sh";
    args = [
      "-c"
      "echo hi > $out"
    ];
    outputHashMode = "git";
    outputHashAlgo = "sha1";
    __contentAddressed = true;
  };

  # An input-addressed derivation depending on a git-hashed one.
  user = derivation {
    name = "user";
    inherit system;
    builder = "/bin/sh";
    args = [
      "-c"
      "echo ${(drv "floating" { __contentAddressed = true; })} > $out"
    ];
  };
}
