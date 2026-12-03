{
  description = "Equanimity L0 AMD64 instruction semantics";
  nixConfig = {
    extra-substituters = [ "https://ifrl.cachix.org" ];
    extra-trusted-public-keys = [ "ifrl.cachix.org-1:CUs05oz05D/PBvVUZickmMvIrjHPI88Y83+kAG7e8qE=" ];
  };
  inputs = {
    ifrl.url = "github:heartpunk/ifrl/e10a0b57a5d5b636c221bb5b912dc1d37839e2f8";
    ayxg = {
      url = "github:heartpunk/ayxg/main";
      inputs.ifrl.follows = "ifrl";
    };
    nixpkgs.follows = "ifrl/nixpkgs";
  };
  outputs = { nixpkgs, ifrl, ayxg, ... }: {
    devShells = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-darwin" ] (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        aspectlib = pkgs.python312Packages.aspectlib;
        stockPython = ifrl.packages.${system}.angr-python;
        bazelPython = ifrl.packages.${system}.angr-bazel-runtime-python.override (old: {
          extraLibs = old.extraLibs ++ [ pkgs.python312Packages.pytest ];
        });
        angrTools = ifrl.devShells.${system}.angr;
        shell = python: mode: extra: pkgs.mkShell ({
          packages = [ python pkgs.jdk21_headless pkgs.bazel_9 pkgs.ruff ];
          EQUANIMITY_ANGR_MODE = mode;
          PYTHONPATH = "${pkgs.python312.pkgs.makePythonPath [ aspectlib ]}:${ayxg}/python";
          EQUANIMITY_PYTHON = "${python}/bin/python3.12";
          EQUANIMITY_AYXG = "${ayxg}/python";
          EQUANIMITY_MYPY = "${pkgs.python312Packages.mypy}/bin/mypy";
          JAVA_HOME = pkgs.jdk21_headless.home;
          PYTHONNOUSERSITE = "1";
        } // extra);
        stock = shell stockPython "stock" {
          IFRL_ANGR_ENVIRONMENT = "${stockPython}";
        };
      in {
        inherit stock;
        default = stock;
      } // pkgs.lib.optionalAttrs (system == "x86_64-linux") {
        angr-bazel = shell bazelPython "bazel" {
          nativeBuildInputs = [ pkgs.stdenv.cc pkgs.git ];
          inherit (angrTools)
            IFRL_ANGR_BAZEL_CFFI_PYTHON
            IFRL_ANGR_BAZEL_CPP
            IFRL_ANGR_BAZEL_NANOBIND
            IFRL_ANGR_BAZEL_PROTOBUF_PYTHON
            IFRL_ANGR_BAZEL_PYTHON_INCLUDE
            IFRL_ANGR_CARGO
            IFRL_ANGR_RUSTC
            IFRL_ANGR_Z3_LIB;
        };
      });
  };
}
