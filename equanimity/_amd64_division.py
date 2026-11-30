"""Correct the pinned PyVEX fault guard for AMD64 unsigned DIV."""
from __future__ import annotations

from pyvex import IRSB, IRTypeEnv, expr, stmt

from ._state import Amd64AdapterError


def unsigned_division_block(block: IRSB, size: int) -> IRSB:
    """Preserve VEX's operand fetch and result writes around its existing #DE exit."""
    high_register = {1: "ah", 2: "dx", 4: "edx", 8: "rdx"}.get(size)
    if high_register is None:
        raise Amd64AdapterError(f"unexpected DIV operand size {size} at {block.addr:#x}")

    bits = size * 8
    # VEX widens byte and word DIV to the same DivModU64to32 used for dwords.
    vex_bits = max(32, bits)
    statements = block.statements
    fault_exits = [i for i, s in enumerate(statements)
                   if isinstance(s, stmt.Exit) and s.jumpkind == "Ijk_SigFPE_IntDiv"]
    error = Amd64AdapterError(f"unrecognized unsigned DIV fault guard at {block.addr:#x}")
    if len(fault_exits) != 1:
        raise error
    i = fault_exits[0]
    if i == 0 or i + 1 >= len(statements):
        raise error
    compare, fault, divide = statements[i - 1:i + 2]
    if not (isinstance(compare, stmt.WrTmp) and isinstance(compare.data, expr.Binop)
            and compare.data.op == f"Iop_CmpEQ{vex_bits}"
            and isinstance(compare.data.args[1], expr.Const) and compare.data.args[1].con.value == 0
            and isinstance(fault, stmt.Exit) and fault.dst.value == block.addr
            and isinstance(fault.guard, expr.RdTmp) and fault.guard.tmp == compare.tmp
            and isinstance(divide, stmt.WrTmp) and isinstance(divide.data, expr.Binop)
            and divide.data.op == f"Iop_DivModU{2 * vex_bits}to{vex_bits}"
            and divide.data.args[1] == compare.data.args[0]):
        raise error

    # For dividend high:low and a w-bit divisor d, the quotient fits iff high < d.
    # Reuse the already evaluated divisor, including for a memory operand.
    tyenv = IRTypeEnv(block.arch, list(block.tyenv.types))
    high_type = f"Ity_I{bits}"
    high = tyenv.add(high_type)
    offset, _ = block.arch.registers[high_register]
    guard = [stmt.WrTmp(high, expr.Get(offset, high_type))]
    if bits < vex_bits:
        widened = tyenv.add(f"Ity_I{vex_bits}")
        guard.append(stmt.WrTmp(widened, expr.Unop(f"Iop_{bits}Uto{vex_bits}", [expr.RdTmp(high)])))
        high = widened
    guard.append(stmt.WrTmp(compare.tmp, expr.Binop(
        f"Iop_CmpLE{vex_bits}U", [compare.data.args[0], expr.RdTmp(high)],
    )))
    return IRSB.from_py(tyenv, [*statements[:i - 1], *guard, *statements[i:]],
                        block.next, block.jumpkind, block.addr, block.arch)
