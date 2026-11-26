{
  description = "Equanimity L0 AMD64 instruction semantics";
  nixConfig = {
    extra-substituters = [ "https://ifrl.cachix.org" ];
    extra-trusted-public-keys = [ "ifrl.cachix.org-1:CUs05oz05D/PBvVUZickmMvIrjHPI88Y83+kAG7e8qE=" ];
  };
  inputs = {
    ifrl.url = "github:heartpunk/ifrl/828fb149432916f8830e6e2b45d06691ae16ceea";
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
          overlays = [ ifrl.overlays.angr ifrl.overlays.cosmic-ray ];
        };
        # Keep Hypothesis out of IFRL's shared interpreter for Bazel consumers.
        python = pkgs.python312.withPackages (ps: [
          ps.angr
          ps.cosmic-ray
          ps.coverage
          ps.ipython
          ps.pytest
          ps.z3-solver
        ]);
        aspectlib = pkgs.python312Packages.aspectlib;
        baseShell = pkgs.mkShell {
          packages = [ python pkgs.jdk21_headless pkgs.bazel_9 ];
          IFRL_ANGR_ENVIRONMENT = "${python}";
          PYTHONPATH = "${pkgs.python312.pkgs.makePythonPath [ aspectlib ]}:${ayxg}/python";
          EQUANIMITY_TEST_PYTHONPATH = pkgs.python312.pkgs.makePythonPath [ pkgs.python312Packages.hypothesis ];
          EQUANIMITY_PYTHON = "${python}/bin/python3.12";
          EQUANIMITY_AYXG = "${ayxg}/python";
          EQUANIMITY_MYPY = "${pkgs.python312Packages.mypy}/bin/mypy";
          JAVA_HOME = pkgs.jdk21_headless.home;
          PYTHONNOUSERSITE = "1";
        };
      in {
        default = baseShell;
      } // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        debuginfod = baseShell.overrideAttrs (_: {
          EQUANIMITY_LIBDEBUGINFOD = "${pkgs.elfutils.out}/lib/libdebuginfod.so.1";
        });
      });
  };
}
