# Equanimity

Equanimity gives the UFDA suite a way to load an AMD64 image and ask what one instruction does. L0 is built for that use. If you use it elsewhere, you take responsibility for validating its behavior on your workload. We may revisit broader symbolic-execution support and versioning at L1 or L2.

CFG recovery is not a focus of this project. We don’t have a new approach to contribute there, and you know better than we do what your analysis needs. If you need a CFG, generate it separately with a purpose-built tool such as angr and collate the results yourself.

## Load and step

On x86-64 Linux, use the `angr-bazel` shell to run Equanimity with the
native and Python angr packages built by Bazel.

```sh
nix develop .#angr-bazel --command bazel run --config=angr //:load-step -- IMAGE ADDRESS
nix develop .#angr-bazel --command bazel test --config=angr //:smoke //:conformance
```

The launcher reads an image and prints the step relation as JSON. Pass a linked
virtual address, such as `0x401000`. On macOS or for comparison with the Nix
angr build, use the stock shell with a separate Bazel output directory for this
checkout. This keeps Bazel's configuration for the two runtimes independent.

```sh
nix develop .#stock --command bazel --output_base=/absolute/path/to/stock-output run //:load-step -- IMAGE ADDRESS
```

The default Nix shell also uses the stock runtime so direct Python callers can
continue to import Equanimity.

For local IFRL patch iteration, add `--override_module=ifrl=/absolute/path/to/ifrl`
after the Bazel subcommand. Keep the sibling checkout on the pinned IFRL
revision plus your source edits so it uses the shell's matching tools. For a
sibling with different Nix tools, also pass
`--override-input ifrl path:/absolute/path/to/ifrl` to `nix develop`.

When using the pinned IFRL BuildBuddy profile on an authorized executor, load
its `bazel/buildbuddy.bazelrc` with `--bazelrc` and build with
`--config=angr --config=buildbuddy`. Use the same inputs as the IFRL angr build:

```text
--remote_default_exec_properties=container-image=docker://ghcr.io/heartpunk/ifrl-buildbuddy-worker@sha256:88a4fcdbf79f1954f3ad51ac9e69b29e0f86e8866ddba60ea3cf758d7963cb7d
--shell_executable=/bin/bash
--action_env=PATH=/bin:/usr/bin
```
