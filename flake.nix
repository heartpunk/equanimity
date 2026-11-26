{
  description = "Equanimity L0 AMD64 instruction semantics";
  inputs = {
    ifrl.url = "github:heartpunk/ifrl/main";
    ayxg = {
      url = "github:heartpunk/ayxg/ac79cf22a6812507d4f9b5da893238e6815e9dca";
      inputs.ifrl.follows = "ifrl";
    };
    nixpkgs.follows = "ifrl/nixpkgs";
  };
  outputs = { nixpkgs, ifrl, ayxg, ... }: {
    devShells = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-darwin" ] (system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ ifrl.overlays.angr (import ./nix/vex-cmpxchg-overlay.nix) ];
        };
        python = pkgs.python312.withPackages (ps: [
          ps.angr ps.aspectlib ps.pytest ps.hypothesis ps.z3-solver
        ]);
      in {
        default = pkgs.mkShell {
          packages = [ python pkgs.jdk21_headless pkgs.bazel_9 ];
          EQUANIMITY_PYTHON = "${python}/bin/python3.12";
          EQUANIMITY_AYXG = "${ayxg}/python";
          JAVA_HOME = pkgs.jdk21_headless.home;
          PYTHONNOUSERSITE = "1";
        };
      });
  };
}
