# Switches a real home-manager configuration on NixOS with cranix as its
# Nix: home-manager's own activation script, run by an unprivileged user
# through the daemon, with the Nix names of cranix first on PATH. It
# installs the packages into the user's profile, links the files, adds a
# generation and its GC root, then switches to a second generation and
# back to the first.
{
  pkgs,
  # The home-manager source: its modules evaluate without a build.
  home-manager,
  nixosModule,
}:

let
  # A home-manager generation, built on the host: the VM has no network
  # to evaluate nixpkgs with.
  generation =
    greeting:
    (import "${home-manager}/modules" {
      inherit pkgs;
      configuration = {
        home.username = "alice";
        home.homeDirectory = "/home/alice";
        home.stateVersion = pkgs.lib.trivial.release;
        home.packages = [ pkgs.hello ];
        home.file.greeting.text = greeting;
        manual.manpages.enable = false;
        news.display = "silent";
      };
    }).activationPackage;

  first = generation "first\n";
  second = generation "second\n";
in
pkgs.testers.runNixOSTest {
  name = "cranix-home-manager";

  nodes.machine = {
    imports = [ nixosModule ];
    services.cranix.enable = true;
    # The VM has no network.
    nix.settings.substituters = pkgs.lib.mkForce [ ];
    users.users.alice.isNormalUser = true;
    virtualisation.writableStore = true;
    virtualisation.additionalPaths = [
      first
      second
    ];
  };

  testScript = ''
    import shlex

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("sockets.target")
    hm = "/home/alice/.local/state/nix/profiles/home-manager"

    def alice(cmd):
        # With stderr in the output, which a failure shows.
        status, out = machine.execute(f"su - alice -c {shlex.quote(cmd)} 2>&1")
        assert status == 0, f"{cmd} exited with {status}:\n{out}"
        return out

    def switch(generation, number, greeting):
        alice(f"{generation}/activate")
        assert alice("cat ~/greeting") == greeting
        assert alice(f"readlink {hm}").strip() == f"home-manager-{number}-link"
        assert alice(f"readlink -f {hm}").strip() == generation
        gcroot = alice("readlink -f ~/.local/state/home-manager/gcroots/current-home").strip()
        assert gcroot == generation, gcroot
        assert "Hello, world!" in alice("hello")

    with subtest("the Nix names are cranix's"):
        assert "cranix" in alice("nix --version")
        assert "cranix" in alice("nix-env --version")
        assert "cranix" in alice("nix-store --version")

    with subtest("home-manager switches with cranix"):
        switch("${first}", 1, "first\n")
        switch("${second}", 2, "second\n")
        switch("${first}", 3, "first\n")
        alice(f"nix-env --profile {hm} --list-generations | grep -q '3.*current'")

    with subtest("garbage collection keeps the generation"):
        machine.succeed("nix-collect-garbage")
        machine.succeed("test -e ${first}/activate")
        alice("cat ~/greeting")
  '';
}
