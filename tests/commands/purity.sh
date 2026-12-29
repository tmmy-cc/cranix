# What a pure evaluation may see.
echo 'builtins ? currentTime' > x.nix
r nix eval --expr 'builtins ? currentTime'
r nix eval --impure --expr 'builtins ? currentTime'
r nix eval --expr 'builtins.nixPath'
r nix eval --expr 'builtins.getEnv "HOME" == ""'
s 'nix eval --expr "builtins.readFile /etc/shells" 2>&1 | tail -1'
r nix eval --expr ./.
s 'nix eval --expr "<nixpkgs>" 2>&1 | tail -1'
r nix eval -f x.nix
s 'nix eval --pure-eval -f x.nix 2>&1 | head -1'
r nix-instantiate --eval --pure-eval $T/x.nix
s 'nix build --dry-run --expr "throw (toString (builtins ? currentTime))" 2>&1 | tail -1'
s 'nix shell -f x.nix -c echo --expr 2>&1 | tail -1'
r nix eval --no-pure-eval --expr 'builtins ? currentTime'
r nix eval --option pure-eval false --expr 'builtins ? currentTime'
r nix eval --option pure-eval true --expr 'builtins ? currentTime'
