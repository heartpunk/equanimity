"""Import the files of one independently substituted stock package."""

def _stock_input(ctx):
    descriptors = ctx.getenv("EQUANIMITY_STOCK_INPUTS")
    if not descriptors:
        fail("Use the Equanimity stock shell to import @" + ctx.attr.name)
    descriptor = json.decode(descriptors)[ctx.attr.artifact]
    output = descriptor["output"]
    declarations = []
    for role, relative in descriptor["files"].items():
        source = ctx.path(output + "/" + relative)
        if not source.exists:
            fail("Missing stock input %s; substitute %s before importing %s" % (source, output, ctx.attr.artifact))
        ctx.symlink(source, role)
        declarations.append(role)
    ctx.file("BUILD.bazel", """\
package(default_visibility = ["//visibility:public"])
exports_files(%s)
filegroup(name = "inputs", srcs = %s)
""" % (repr(declarations), repr(declarations)))

stock_input = repository_rule(
    implementation = _stock_input,
    attrs = {"artifact": attr.string(mandatory = True)},
    local = True,
    configure = True,
)
