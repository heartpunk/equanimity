"""Legacy register SHA1RNDS4 semantics for the AMD64 L0 profile."""

import z3

from ._state import (
    LTS_EXTRACTION_CONTEXT,
    InstructionOutcome,
    InstructionOutcomeFamily,
    canonical_register,
    source_rip_guard,
)

_ROUND_CONSTANTS = (0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6)


def is_register_sha1rnds4(raw: bytes) -> bool:
    return (
        (len(raw) == 5 or (len(raw) == 6 and 0x40 <= raw[0] <= 0x4f))
        and raw[-5:-2] == b"\x0f\x3a\xcc"
        and raw[-2] >= 0xc0
    )


def _dwords(xmm: z3.BitVecRef) -> tuple[z3.BitVecRef, z3.BitVecRef, z3.BitVecRef, z3.BitVecRef]:
    return (z3.Extract(127, 96, xmm), z3.Extract(95, 64, xmm),
            z3.Extract(63, 32, xmm), z3.Extract(31, 0, xmm))


def _rotate_left(word: z3.BitVecRef, count: int) -> z3.BitVecRef:
    return z3.Concat(z3.Extract(31 - count, 0, word), z3.Extract(31, 32 - count, word))


def _round_function(selector: int, b: z3.BitVecRef, c: z3.BitVecRef, d: z3.BitVecRef) -> z3.BitVecRef:
    if selector == 0:
        return (b & c) | (~b & d)
    if selector == 2:
        return (b & c) | (b & d) | (c & d)
    return b ^ c ^ d


def sha1rnds4_outcomes(pc: int, raw: bytes) -> InstructionOutcomeFamily:
    rex = raw[0] if len(raw) == 6 else 0
    modrm, immediate = raw[-2:]
    # REX.R and REX.B extend the ModRM register numbers.
    destination = f"zmm{((modrm >> 3) & 7) | ((rex & 4) << 1)}"
    source = f"zmm{(modrm & 7) | ((rex & 1) << 3)}"
    selector = immediate & 3
    constant = _ROUND_CONSTANTS[selector]

    old_destination = canonical_register(destination)
    a, b, c, d = _dwords(old_destination)
    # The high source dword already includes the initial E.
    e: z3.BitVecRef = z3.BitVecVal(0, 32, ctx=LTS_EXTRACTION_CONTEXT)
    for word in _dwords(canonical_register(source)):
        next_a = _rotate_left(a, 5) + _round_function(selector, b, c, d) + e + word + constant
        a, b, c, d, e = next_a, a, _rotate_left(b, 30), c, d

    successor = pc + len(raw)
    target = z3.BitVecVal(successor, 64, ctx=LTS_EXTRACTION_CONTEXT)
    updates = {
        destination: z3.Concat(z3.Extract(511, 128, old_destination), a, b, c, d),
        "rip": target,
    }
    return InstructionOutcomeFamily(pc, source_rip_guard(pc), (
        InstructionOutcome(0, z3.BoolVal(True, ctx=LTS_EXTRACTION_CONTEXT),
                           updates, target, successor, "Ijk_Boring"),
    ))
