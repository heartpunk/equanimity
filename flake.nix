{
  description = "Equanimity L0 AMD64 instruction semantics";
  nixConfig = {
    extra-substituters = [ "https://ifrl.cachix.org" ];
    extra-trusted-public-keys = [ "ifrl.cachix.org-1:CUs05oz05D/PBvVUZickmMvIrjHPI88Y83+kAG7e8qE=" ];
  };
  inputs = {
    ifrl.url = "github:heartpunk/ifrl/57aec6a76653d65a8ed8c3ef67a7551950e2fc01";
    ayxg = {
      url = "github:heartpunk/ayxg/f1a79439b1c8467c126bb0eded94c03d7c9c2d7f";
      inputs.ifrl.follows = "ifrl";
    };
    nixpkgs.follows = "ifrl/nixpkgs";
  };
  outputs = { nixpkgs, ifrl, ayxg, ... }: {
    devShells = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-darwin" ] (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        python = ifrl.packages.${system}.angr-python;
        aspectlib = pkgs.python312Packages.aspectlib;
      in {
        default = pkgs.mkShell {
          packages = [ python pkgs.jdk21_headless pkgs.bazel_9 ];
          IFRL_ANGR_ENVIRONMENT = "${python}";
          PYTHONPATH = "${pkgs.python312.pkgs.makePythonPath [ aspectlib ]}:${ayxg}/python";
          EQUANIMITY_PYTHON = "${python}/bin/python3.12";
          EQUANIMITY_AYXG = "${ayxg}/python";
          EQUANIMITY_MYPY = "${pkgs.python312Packages.mypy}/bin/mypy";
          JAVA_HOME = pkgs.jdk21_headless.home;
          PYTHONNOUSERSITE = "1";
        };
      });
  };
}
