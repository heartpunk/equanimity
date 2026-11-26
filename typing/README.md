Run `bazel test //:typecheck` in the pinned build environment. The target passes
the repository's Python sources to mypy, including the fixture generators, tests
and checker launcher. The flake selects the checker from its locked nixpkgs and
Bazel supplies the same Python interpreter and dependencies as the runtime tests.

The stubs here describe the subset of Z3Py and Aspectlib used by Equanimity.
Z3 comparison operators return symbolic formulas, so the two comparison
declarations override Python's ordinary boolean return type. Aspectlib preserves
the wrapped call signature. Its generator control protocol and replacement
values also receive runtime coverage in the stage tests.

The mypy configuration permits calls to unannotated functions in the named
binary-analysis dependencies. It reads Capstone's installed source and AYXG's
annotations and skips a single unused angr database serializer that the checker
cannot parse. The SimState globals plugin and inherited VEX callback are typed
at the adapter. Stage registration checks the advice signature before the
heterogeneous engine registry erases its stage-specific types. Lookup uses
the stage class to recover the request and result types.
