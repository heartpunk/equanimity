"""One AMD64 FPREM step on VEX's binary64 x87 register representation."""

import z3

from ._state import (
    LTS_EXTRACTION_CONTEXT, InstructionOutcome, InstructionOutcomeFamily,
    canonical_register, source_rip_guard,
)


def _bv(value: int, width: int) -> z3.BitVecRef:
    return z3.BitVecVal(value, width, ctx=LTS_EXTRACTION_CONTEXT)


def _normalize(significand: z3.BitVecRef) -> tuple[z3.BitVecRef, z3.BitVecRef]:
    """Move the highest set bit to bit 52 and report the left shift."""
    shift = _bv(0, 13)
    for amount in (32, 16, 8, 4, 2, 1):
        low = z3.ULT(significand, _bv(1 << (53 - amount), 53))
        significand = z3.If(low, significand << amount, significand)
        shift = z3.If(low, shift + amount, shift)
    return significand, shift


def _parts(bits: z3.BitVecRef) -> tuple[z3.BitVecRef, z3.BitVecRef, z3.BitVecRef]:
    """Return raw exponent, normalized significand, and adjusted biased exponent."""
    exp = z3.Extract(62, 52, bits)
    hidden = z3.If(exp == 0, _bv(0, 1), _bv(1, 1))
    significand, shift = _normalize(z3.Concat(hidden, z3.Extract(51, 0, bits)))
    return exp, significand, z3.If(exp == 0, _bv(1, 13) - shift, z3.ZeroExt(2, exp))


def _pack(sign: z3.BitVecRef, significand: z3.BitVecRef, exp: z3.BitVecRef) -> z3.BitVecRef:
    normalized, shift = _normalize(significand)
    biased = exp - shift
    # A subnormal remainder is an exact multiple of the minimum subnormal.
    subnormal = z3.LShR(normalized, z3.ZeroExt(40, _bv(1, 13) - biased))
    magnitude = z3.If(significand == 0, _bv(0, 63), z3.If(
        _bv(0, 13) < biased, z3.Concat(z3.Extract(10, 0, biased), z3.Extract(51, 0, normalized)),
        z3.ZeroExt(10, subnormal),
    ))
    return z3.Concat(sign, magnitude)


def _reduce(
    dividend: z3.BitVecRef, divisor: z3.BitVecRef,
) -> tuple[z3.BoolRef, z3.BitVecRef, z3.BitVecRef]:
    raw_a, a, ea = _parts(dividend)
    raw_b, b, eb = _parts(divisor)
    abs_a = z3.Extract(62, 0, dividend)
    abs_b = z3.Extract(62, 0, divisor)
    # Invalid operands and NaN propagation are outside this relation.
    # VEX's x87 representation does not expose exception state.
    supported = z3.And(raw_a != 0x7ff, abs_b != 0,
                       z3.Or(raw_b != 0x7ff, z3.Extract(51, 0, divisor) == 0))
    small = z3.ULT(abs_a, abs_b)
    delta = ea - eb
    partial = _bv(64, 13) <= delta
    # AMD APM FPREM and QEMU use N = 32 + (ExpDiff mod 32).
    # Intel leaves N implementation dependent. The complete path uses delta.
    count = z3.If(partial, z3.ZeroExt(1, z3.Extract(4, 0, delta)) | 32,
                  z3.Extract(5, 0, delta))
    # A 53-bit significand shifted by up to 63 bits needs 116 bits.
    numerator = z3.ZeroExt(63, a) << z3.ZeroExt(110, count)
    modulus = z3.ZeroExt(63, b)
    remainder = z3.Extract(52, 0, z3.URem(numerator, modulus))
    quotient = z3.UDiv(numerator, modulus)
    # C0/C3/C1 report bits 2/1/0 of the quotient magnitude.
    c0 = z3.ZeroExt(63, z3.Extract(2, 2, quotient)) << 8
    c3 = z3.ZeroExt(63, z3.Extract(1, 1, quotient)) << 14
    c1 = z3.ZeroExt(63, z3.Extract(0, 0, quotient)) << 9
    result = _pack(z3.Extract(63, 63, dividend), remainder, ea - z3.ZeroExt(7, count))
    status = z3.If(small, _bv(0, 64), z3.If(partial, _bv(0x400, 64), c0 | c3 | c1))
    return supported, z3.If(small, dividend, result), status


def fprem_outcomes(source: int, successor: int) -> InstructionOutcomeFamily:
    fpreg = canonical_register("fpreg")
    fptag = canonical_register("fptag")
    top = z3.Extract(2, 0, canonical_register("ftop"))
    second = top + 1
    first_offset = z3.ZeroExt(509, top) << 6
    second_offset = z3.ZeroExt(509, second) << 6
    dividend = z3.Extract(63, 0, z3.LShR(fpreg, first_offset))
    divisor = z3.Extract(63, 0, z3.LShR(fpreg, second_offset))
    first_tag = z3.Extract(7, 0, z3.LShR(fptag, z3.ZeroExt(61, top) << 3))
    second_tag = z3.Extract(7, 0, z3.LShR(fptag, z3.ZeroExt(61, second) << 3))
    supported, result, status = _reduce(dividend, divisor)
    guard = z3.And(supported, first_tag == 1, second_tag == 1)
    lane_mask = z3.ZeroExt(448, _bv((1 << 64) - 1, 64)) << first_offset
    target = _bv(successor, 64)
    updates = {
        "fpreg": (fpreg & ~lane_mask) | (z3.ZeroExt(448, result) << first_offset),
        "fc3210": status,
        "rip": target,
    }
    return InstructionOutcomeFamily(source, source_rip_guard(source), (
        InstructionOutcome(0, guard, updates, target, successor, "Ijk_Boring"),
    ))
