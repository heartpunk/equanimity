# Equanimity

Equanimity gives the UFDA suite a way to load an AMD64 image and ask what one instruction does. L0 is built for that use. If you use it elsewhere, you take responsibility for validating its behavior on your workload. We may revisit broader symbolic-execution support and versioning at L1 or L2.

CFG recovery is not a focus of this project. We don’t have a new approach to contribute there, and you know better than we do what your analysis needs. If you need a CFG, generate it separately with a purpose-built tool such as angr and collate the results yourself.
