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

At analysis revision `e79d204daf01f8a877f7b2ce7324874ce9c84676`, Lua,
QuickJS, TinyCC, WABT and Gforth were available from the NixOS binary cache.
All five selected binaries were x86-64 ELF files without a GNU build ID.
None of the six package derivations declared a separate debug output.
MicroPython's Unix install recipe specifies `bin/micropython`; its exact
output was unavailable from the NixOS and IFRL caches during verification.
