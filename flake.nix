{
  description = "Equanimity L0 AMD64 instruction semantics";
  nixConfig = {
    extra-substituters = [ "https://ifrl.cachix.org" ];
    extra-trusted-public-keys = [ "ifrl.cachix.org-1:CUs05oz05D/PBvVUZickmMvIrjHPI88Y83+kAG7e8qE=" ];
  };
  inputs = {
    ifrl.url = "github:heartpunk/ifrl/e9ae63cdc6972346f0c145e4c70724e01017462e";
    ayxg = {
      url = "github:heartpunk/ayxg/7a766517f5fbcbc486f09b0d610f0dc6919feff5";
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
