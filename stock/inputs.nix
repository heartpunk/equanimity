# Published x86_64-linux outputs from the analysis pin. Paths are relative to out.
pkgs:
let
  input = pkg: files: {
    output = pkg.out.outPath;
    inherit files;
  };
in {
  lua = input pkgs.lua5_5 { elf = "lib/liblua.so.5.5.1"; };
  quickjs = input pkgs.quickjs { elf = "bin/qjs"; };
  tinycc = input pkgs.tinycc { elf = "bin/tcc"; };
  wabt = input pkgs.wabt { elf = "bin/wasm-interp"; };
  gforth = input pkgs.gforth {
    elf = "bin/gforth-${pkgs.gforth.version}-amd64";
    dictionary = "lib/gforth/${pkgs.gforth.version}/gforth.fi";
  };
  micropython = input pkgs.micropython { elf = "bin/micropython"; };
}
