# AArch64 Darwin alpha

This change adds thin little-endian Mach-O 64 executables, libraries and bundles to the same one-instruction interface as AMD64. Use `Equanimity.load(LoadRequest(path, runtime_files=()))` to restrict loading to the artifact. An explicit runtime file set and bindings are supported. Check `loaded_image["dependencies"]` and each object's `undefined_bytes`. An absent provider is an open dependency. The load digest covers the actual relocated snapshot and the gaps.

## What a step covers

* `equanimity-l0-aarch64-el0-v1` uses the architecture register layout, PC, XSP, little-endian memory and four architectural NZCV bits. Conditional compares preserve both cases of the lazy flag operation. The source address, branch guards, symbolic targets and updates remain explicit.
* Instruction selection uses marked sections, with data-in-code regions excluded. Page permissions remain part of the memory snapshot. A bundle has a relative layout without an invented host entry point.
* For instructions that consult FPCR, partition on bits 23 and 22. The other bits remain symbolic. A rounding temporary can be replaced only after a singleton check. The synthetic conversion test distinguishes directed rounding at the first integer above 2^53. Unsupported vector operations, FP exceptions and full hardware fidelity are still open.
* A decoded UDF word with the architectural fixed bits records an illegal instruction at its PC. A word selected from a literal pool or jump table may have this encoding. Selection does not imply execution.
* BRK records a trap at the faulting PC. System calls and unsupported system operations stay open. Authenticated pointers remain undefined. No model of the key state, the kernel or resumed execution is claimed.

## Limits and checks

The loader handles the observed user-space arm64e chained layouts and preserves the order of dependency commands. This is an offline model. It does not load a dyld shared cache as a process, resolve all dynamic interposition, choose a runtime slide on behalf of the host or model the host test runner. A successful decode does not guarantee a supported transition. Full ARM architectural conformance and the execution of a complete application remain open.

Run `bazel test //:conformance` in the environment described in [the alpha base](UFDA-ALPHA.md). Synthetic tests use no platform SDK or distributed application image. They check both compare paths, arithmetic flags, register preservation, stack stores and loads, indirect return, trap and unsupported operations, instruction ranges and chained fixup uncertainty. The strict type checker can run with `bazel test //:typecheck --strategy=TestRunner=local` when its pinned wrapper is installed on the build host.
