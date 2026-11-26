"""Bind Bazel to the Python interpreter and extras selected by the flake."""

def _runtime(ctx):
    interpreter = ctx.getenv("EQUANIMITY_PYTHON")
    if not interpreter or not interpreter.startswith("/nix/store/") or not ctx.path(interpreter).exists:
        fail("Run Bazel in the Equanimity dev shell")
    ctx.symlink(ctx.getenv("EQUANIMITY_MYPY"), "mypy")
    imports = _dependency_imports(ctx, "PYTHONPATH", "site")
    test_imports = _dependency_imports(ctx, "EQUANIMITY_TEST_PYTHONPATH", "testsite")
    ctx.file("BUILD.bazel", """\
load("@rules_python//python:defs.bzl", "py_library", "py_runtime", "py_runtime_pair")
package(default_visibility = ["//visibility:public"])
exports_files(["mypy"])
py_runtime(name = "python", interpreter_path = %s, python_version = "PY3")
py_runtime_pair(name = "pair", py3_runtime = ":python")
toolchain(name = "toolchain", toolchain = ":pair", toolchain_type = "@bazel_tools//tools/python:toolchain_type")
py_library(name = "extras", srcs = glob(["site*/**/*.py"]), imports = %s)
py_library(
    name = "test_extras",
    testonly = True,
    srcs = glob(["testsite*/**/*.py"]),
    data = glob(["testsite*/**"], exclude = ["testsite*/**/*.py"]),
    imports = %s,
)
""" % (repr(interpreter), repr(imports), repr(test_imports)))

def _dependency_imports(ctx, variable, prefix):
    imports = []
    for index, path in enumerate(ctx.getenv(variable, "").split(":")):
        if not path.startswith("/nix/store/"):
            fail("Expected flake-provided dependency paths in " + variable)
        directory = "{}{}".format(prefix, index)
        ctx.symlink(path, directory)
        imports.append(directory)
    return imports

runtime_repository = repository_rule(implementation = _runtime, local = True, configure = True)
