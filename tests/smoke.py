from __future__ import annotations

import unittest

import angr
import aspectlib
import pyvex
from ayxg.codec import typed_expr_roots_dag


class SharedRuntime(unittest.TestCase):
    def test_pinned_runtime_and_nop(self) -> None:
        self.assertEqual((angr.__version__, pyvex.__version__), ("10.0.7", "10.0.7"))
        self.assertEqual(aspectlib.__version__, "2.0.0")
        self.assertTrue(callable(typed_expr_roots_dag))
        project = angr.load_shellcode(b"\x90", arch="amd64")
        self.assertEqual(project.factory.block(0, num_inst=1).capstone.insns[0].mnemonic, "nop")


if __name__ == "__main__":
    unittest.main()
