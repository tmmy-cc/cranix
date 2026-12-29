# Where `<name>` is looked up, by the variable, the setting and the options.
P='map (x: "${x.prefix}=${x.path}") builtins.nixPath'
r nix config show nix-path
r nix-instantiate --eval -E 'map (x: x.prefix) builtins.nixPath'
r nix-instantiate --eval --option nix-path '' -E 'builtins.nixPath'
export NIX_PATH=a=/x:b=https://h/y.tar.gz:/tmp
r nix config show nix-path
r nix-instantiate --eval --strict -E "$P" -I c=/q
r nix-instantiate --eval --strict --nix-path k=/k -E "$P"
r nix-instantiate --eval --strict --option extra-nix-path k=/k -E "$P"
export NIX_CONFIG="$NIX_CONFIG
nix-path = z=flake:foo"
r nix-instantiate --eval --strict -E "$P"
unset NIX_PATH
r nix-instantiate --eval --strict -E "$P"
r nix eval --expr "$P"
