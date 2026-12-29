# UFDA renormalization alpha

This source-only integration base adds explicit runtime inputs, transitive ELF dependency discovery, and an identity for the resolved load. Identity includes relocated bytes, open relocations and provider choices. It does not certify a runtime loader or prove that every dependency has a provider. The existing license applies.

The prerequisite is the linked-image interface consumed by WRUH. This branch excludes experimental monitors, generated catalogues, executable inputs, debug material and model output. The Darwin port has its own review. Existing public history is unchanged.

With the pinned Python 3.12 and angr environment, set `EQUANIMITY_PYTHON`, `EQUANIMITY_MYPY`, `EQUANIMITY_BAZEL_EXTRAS` and `IFRL_ANGR_ENVIRONMENT`. Run `bazel test //:conformance`. The module uses the public AYXG Z3 target. The Python backend used by the extractor is `//equanimity:backend_sources`. The smoke and conformance targets use explicit package initialization.
