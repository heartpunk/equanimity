from __future__ import annotations

import ctypes
import mmap
import random
import tempfile
import unittest
from pathlib import Path

import z3
from ayxg.z3 import expr_to_z3
from test_interface import fixture


class PsadbwNativeTest(unittest.TestCase):
    def test_two_sums_against_native_x86(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            _, _, _, step, variables, ctx = fixture(Path(directory)/"psadbw", "660ff6c1c3")
        expression = expr_to_z3(step.outcomes[0].updates["zmm0"], variables, ctx)

        # movdqu xmm0,[rdi]; movdqu xmm1,[rsi]; psadbw xmm0,xmm1;
        # movdqu [rdx],xmm0; ret.  The instruction under test is identical.
        wrapper = bytes.fromhex("f30f6f07f30f6f0e660ff6c1f30f7f02c3")
        with mmap.mmap(-1, len(wrapper), prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC) as page:
            page.write(wrapper)
            invoke = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)(
                ctypes.addressof(ctypes.c_char.from_buffer(page))
            )
            rng = random.Random(0x5AD8)
            cases = [(0, 0), ((1 << 128) - 1, 0), (0, (1 << 128) - 1)]
            cases.extend((rng.getrandbits(128), rng.getrandbits(128)) for _ in range(32))
            for left, right in cases:
                with self.subTest(left=hex(left), right=hex(right)):
                    x = (ctypes.c_ubyte * 16).from_buffer_copy(left.to_bytes(16, "little"))
                    y = (ctypes.c_ubyte * 16).from_buffer_copy(right.to_bytes(16, "little"))
                    observed = (ctypes.c_ubyte * 16)()
                    invoke(x, y, observed)
                    native = int.from_bytes(bytes(observed), "little")
                    actual = z3.simplify(z3.substitute(
                        expression,
                        (variables.bv("zmm0"), z3.BitVecVal(left, 512, ctx=ctx)),
                        (variables.bv("zmm1"), z3.BitVecVal(right, 512, ctx=ctx)),
                    ))
                    assert z3.is_bv_value(actual), str(actual)
                    self.assertEqual(actual.as_long() & ((1 << 128) - 1), native)


if __name__ == "__main__":
    unittest.main()


def test_avx_psadbw_uses_same_scoped_helper(tmp_path: Path) -> None:
    # VPSADBW ymm0, ymm1, ymm2. Four independent eight-byte sums.
    _, _, _, step, v, ctx = fixture(tmp_path/"vpsadbw", "c5f5f6c2c3")
    post = expr_to_z3(step.outcomes[0].updates["zmm0"], v, ctx)
    result = z3.simplify(z3.substitute(post,
        (v.bv("zmm1"), z3.BitVecVal(0, 512, ctx)),
        (v.bv("zmm2"), z3.BitVecVal(2**256-1, 512, ctx))))
    assert z3.is_bv_value(result)
    assert result.as_long() == sum(2040 << (64*i) for i in range(4))
