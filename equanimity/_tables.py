"""Partial AMD64 indirect targets from sized, mapped ELF data symbols."""
from collections.abc import Callable
import angr
import capstone
from cle.backends.backend import Backend


def sized_table_targets(project: angr.Project, obj: Backend, instructions: list[capstone.CsInsn],
                        accept: Callable[[int], bool]) -> dict[int, list[int]]:
    objects: dict[int, set[int]] = {}
    for symbol in obj.symbols:
        if (symbol.size > 0 and not symbol.is_import
                and getattr(symbol.type, "name", "") == "TYPE_OBJECT"):
            objects.setdefault(symbol.rebased_addr, set()).add(symbol.size)
    result = {}
    reg, mem = capstone.x86.X86_OP_REG, capstone.x86.X86_OP_MEM
    invalid = capstone.x86.X86_REG_INVALID
    for index, lea in enumerate(instructions):
        if (lea.mnemonic != "lea" or len(lea.operands) != 2
                or lea.operands[0].type != reg or lea.operands[0].size != 8
                or lea.operands[1].type != mem
                or lea.operands[1].mem.base != capstone.x86.X86_REG_RIP
                or lea.operands[1].mem.index != invalid):
            continue
        base_register = lea.operands[0].reg
        table = lea.address + lea.size + lea.operands[1].mem.disp
        sizes = objects.get(table, set())
        if len(sizes) != 1:
            continue
        table_size = next(iter(sizes))
        following = instructions[index + 1:index + 4]
        # Do not recognize an idiom across separate recovered code regions.
        cursor = lea.address + lea.size
        contiguous = []
        for item in following:
            if item.address != cursor:
                break
            contiguous.append(item)
            cursor += item.size
        following = contiguous
        if not following:
            continue
        jump = following[0]
        width = None
        relative = False
        if (jump.mnemonic == "jmp" and len(jump.operands) == 1
                and jump.operands[0].type == mem):
            operand = jump.operands[0]
            if (operand.size == 8 and operand.mem.base == base_register
                    and operand.mem.index not in (invalid, base_register) and operand.mem.scale == 8
                    and operand.mem.disp == 0 and operand.mem.segment == invalid):
                width = 8
        elif len(following) == 3:
            load, add, jump = following
            if (load.mnemonic == "movsxd" and add.mnemonic == "add"
                    and jump.mnemonic == "jmp" and len(load.operands) == 2
                    and len(add.operands) == 2 and len(jump.operands) == 1
                    and load.operands[0].type == reg and load.operands[0].size == 8
                    and load.operands[1].type == mem and load.operands[1].size == 4
                    and add.operands[0].type == reg and add.operands[1].type == reg
                    and jump.operands[0].type == reg
                    and load.operands[0].reg == add.operands[0].reg == jump.operands[0].reg
                    and load.operands[0].reg != base_register
                    and add.operands[1].reg == base_register
                    and load.operands[1].mem.base == base_register
                    and load.operands[1].mem.index not in (invalid, base_register)
                    and load.operands[1].mem.scale == 4
                    and load.operands[1].mem.disp == 0
                    and load.operands[1].mem.segment == invalid):
                width, relative = 4, True
        if width is None or table_size % width:
            continue
        # A named object must actually lie in this loaded object's memory.
        if not (obj.contains_addr(table) and obj.contains_addr(table + table_size - 1)):
            continue
        try:
            table_bytes = project.loader.memory.load(table, table_size)
        except KeyError:
            # Optional discovery hints may span unmapped loader-memory gaps.
            # Preserve the symbolic jump and report it unresolved instead.
            continue
        if len(table_bytes) != table_size:
            continue
        targets = set()
        for offset in range(0, table_size, width):
            raw = table_bytes[offset:offset + width]
            value = int.from_bytes(raw, "little", signed=relative)
            target = (table + value) & ((1 << 64) - 1) if relative else value
            if accept(target):
                targets.add(target)
        result[jump.address] = sorted(targets)
    return result
