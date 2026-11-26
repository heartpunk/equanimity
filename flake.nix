{
  description = "Equanimity L0 AMD64 instruction semantics";
  nixConfig = {
    extra-substituters = [ "https://ifrl.cachix.org" ];
    extra-trusted-public-keys = [ "ifrl.cachix.org-1:CUs05oz05D/PBvVUZickmMvIrjHPI88Y83+kAG7e8qE=" ];
  };
  inputs = {
    analysis-nixpkgs.url = "github:NixOS/nixpkgs/0dc498bfe49baeb18b0f9891e800b53bb2603193";
    ifrl.url = "github:heartpunk/ifrl/828fb149432916f8830e6e2b45d06691ae16ceea";
    ayxg = {
      url = "github:heartpunk/ayxg/ac79cf22a6812507d4f9b5da893238e6815e9dca";
      inputs.ifrl.follows = "ifrl";
    };
    nixpkgs.follows = "ifrl/nixpkgs";
  };
  outputs = { self, nixpkgs, analysis-nixpkgs, ifrl, ayxg, ... }: {
    analysisInputs.x86_64-linux = import ./stock/inputs.nix analysis-nixpkgs.legacyPackages.x86_64-linux;
    devShells = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-darwin" ] (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        python = ifrl.packages.${system}.angr-python;
        aspectlib = pkgs.python312Packages.aspectlib;
        baseShell = pkgs.mkShell {
          packages = [ python pkgs.jdk21_headless pkgs.bazel_9 ];
          IFRL_ANGR_ENVIRONMENT = "${python}";
          PYTHONPATH = "${pkgs.python312.pkgs.makePythonPath [ aspectlib ]}:${ayxg}/python";
          EQUANIMITY_PYTHON = "${python}/bin/python3.12";
          EQUANIMITY_AYXG = "${ayxg}/python";
          EQUANIMITY_MYPY = "${pkgs.python312Packages.mypy}/bin/mypy";
          JAVA_HOME = pkgs.jdk21_headless.home;
          PYTHONNOUSERSITE = "1";
        };
      in {
        default = baseShell;
      } // pkgs.lib.optionalAttrs (system == "x86_64-linux") {
        stock = baseShell.overrideAttrs (_: {
          # Evaluate the selectors without realizing packages when entering the shell.
          EQUANIMITY_STOCK_INPUTS = builtins.unsafeDiscardStringContext (builtins.toJSON self.analysisInputs.x86_64-linux);
        });
      } // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        debuginfod = baseShell.overrideAttrs (_: {
          EQUANIMITY_LIBDEBUGINFOD = "${pkgs.elfutils.out}/lib/libdebuginfod.so.1";
        });
      });
  };
}
