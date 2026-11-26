The six stock x86_64-linux inputs are selected in `inputs.nix`. The independent
`analysis-nixpkgs` flake input pins their packages; the default development shell
continues to select its tools from IFRL. To change the analysis revision, edit
only that input URL, update its lock entry and verify the file selectors.

On Abraxas, in a child of `fleet-build.slice`, prepare one input at a time:

```sh
name=gforth
output=$(nix eval --raw ".#analysisInputs.x86_64-linux.$name.output")
nix copy --from https://cache.nixos.org "$output"
nix develop .#stock -c bazel build "@stock_$name//:inputs"
```

Each repository exports `:elf`. Gforth also exports `:dictionary`, its packaged
default image. The repository rule imports only the declared files. Preparation
uses binary substitution and fails independently for an unavailable package.

At analysis revision `0dc498bfe49baeb18b0f9891e800b53bb2603193`, all six stock outputs
are available from the NixOS binary cache, including MicroPython 1.27.0
and the Gforth 0.7.9_20260610 engine and dictionary.
