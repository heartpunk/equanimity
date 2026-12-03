"""Bind Bazel to the Python interpreter and extras selected by the flake."""

def _runtime(ctx):
    interpreter = ctx.getenv("EQUANIMITY_PYTHON")
    if not interpreter or not interpreter.startswith("/nix/store/") or not ctx.path(interpreter).exists:
        fail("Run Bazel in the Equanimity dev shell")
    mode = ctx.getenv("EQUANIMITY_ANGR_MODE")
    if mode not in ["bazel", "stock"]:
        fail("Enter the Equanimity angr-bazel or stock Nix shell")
    deps = [str(ctx.attr.bazel_angr)] if mode == "bazel" else []
    ctx.symlink(ctx.getenv("EQUANIMITY_MYPY"), "mypy")
    imports = []
    for index, path in enumerate(ctx.getenv("PYTHONPATH", "").split(":")):
        if not path.startswith("/nix/store/"):
            fail("Expected flake-provided dependency paths in PYTHONPATH")
        directory = "site{}".format(index)
        ctx.symlink(path, directory)
        imports.append(directory)
    ctx.file("BUILD.bazel", """\
load("@rules_python//python:defs.bzl", "py_library", "py_runtime", "py_runtime_pair")
package(default_visibility = ["//visibility:public"])
exports_files(["mypy"])
py_runtime(name = "python", interpreter_path = %s, python_version = "PY3")
py_runtime_pair(name = "pair", py3_runtime = ":python")
toolchain(name = "toolchain", toolchain = ":pair", toolchain_type = "@bazel_tools//tools/python:toolchain_type")
py_library(name = "extras", srcs = glob(["site*/**/*.py"]), imports = %s, deps = %s)
""" % (repr(interpreter), repr(imports), repr(deps)))

runtime_repository = repository_rule(
    implementation = _runtime,
    attrs = {"bazel_angr": attr.label(mandatory = True)},
    local = True,
    configure = True,
)
