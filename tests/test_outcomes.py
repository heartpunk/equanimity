from __future__ import annotations

import itertools
import tempfile
import unittest
from pathlib import Path

import z3
from ayxg.z3 import expr_to_z3

from collections.abc import Collection, Mapping, Sequence
from ayxg.expr import TypedExpr
from equanimity import Image, StepResult
from test_interface import Symbols, boolean, fixture, prove

PC = 0x401000


class InstructionOutcomesTest(unittest.TestCase):
    def extract(self, code: str, offsets: list[int]) -> tuple[Image, StepResult, Symbols, z3.Context]:
        with tempfile.TemporaryDirectory() as directory:
            _, image, cfg, step, variables, ctx = fixture(Path(directory)/"input", code)
        self.assertEqual([o.canonical_address - PC for o in cfg.occurrences], offsets)
        return image, step, variables, ctx

    def assert_state_contract(self, variables: Symbols, ctx: z3.Context) -> None:
        # Frozen AMD64 backing-state contract, independently of the extractor's
        # declaration builder. A missing untouched register must not shrink both
        # the emitted assignments and this test's expected state unnoticed.
        bv64 = [
            "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9",
            "r10", "r11", "r12", "r13", "r14", "r15", "d", "rip", "ac", "id", "fs",
            "sseround", "cr0", "cr2", "cr3", "cr4", "cr8", "k0", "k1", "k2", "k3",
            "k4", "k5", "k6", "k7", "fptag", "fpround", "fc3210", "cmstart", "cmlen",
            "nraddr", "gs", "ip_at_syscall",
        ]
        expected: dict[str, z3.SortRef] = {name: z3.BitVecSort(64, ctx) for name in bv64}
        expected.update({f"zmm{index}": z3.BitVecSort(512, ctx) for index in range(32)})
        expected["fpreg"] = z3.BitVecSort(512, ctx)
        expected.update({name: z3.BitVecSort(32, ctx) for name in ("ftop", "emnote")})
        expected.update({name: z3.BitVecSort(16, ctx) for name in
                         ("cs_seg", "ds_seg", "es_seg", "fs_seg", "gs_seg", "ss_seg")})
        expected.update({f"rflags_{name}": z3.BitVecSort(1, ctx) for name in
                         ("CF", "ZF", "SF", "OF", "PF", "AF")})
        expected["mem"] = z3.ArraySort(z3.BitVecSort(64, ctx), z3.BitVecSort(8, ctx))
        self.assertEqual({name: value.sort() for name, value in variables.items()},
                         expected, "state declaration contract")

    def check_relation(self, image: Image, step: StepResult, variables: Symbols, ctx: z3.Context,
                       expected: Sequence[tuple[z3.BoolRef, int | str, Mapping[str, z3.ExprRef | int]]],
                       *, domain: z3.BoolRef | None=None, ignored: Collection[str]=()) -> None:
        self.assert_state_contract(variables, ctx)
        domain = z3.BoolVal(True, ctx) if domain is None else domain
        def convert(expr: TypedExpr) -> z3.ExprRef:
            return expr_to_z3(expr, variables, ctx)

        def sat(predicate: z3.BoolRef) -> bool:
            solver = z3.Solver(ctx=ctx)
            solver.set(timeout=5000)
            solver.add(predicate)
            result = solver.check()
            self.assertNotEqual(result, z3.unknown)
            return result == z3.sat

        cases = [(item, z3.And(boolean(convert(step.source_guard)), boolean(convert(item.guard)))) for item in step.outcomes]
        cases = [(item, g) for item, g in cases if sat(z3.And(domain, g))]
        self.assertEqual(len(cases), len(expected))
        for guard, target, changes in expected:
            self.assertTrue(sat(z3.And(domain, guard)))
            item, = [item for item, g in cases if not sat(z3.And(domain, z3.Xor(g, guard)))]
            self.assertEqual(item.target_value, PC if target == "error" else target)
            if target == "error":
                self.assertEqual(item.fault_kind, "integer_division")
            desired = {**variables, **changes, "rip": item.target_value}
            self.assertEqual(set(item.updates), set(desired))
            prove(z3.Implies(z3.And(domain, guard), z3.And(*[
                convert(expr) == desired[name] for name, expr in item.updates.items() if name not in ignored
            ])))

    def test_pause_preserves_state_and_continues_to_the_next_instruction(self) -> None:
        # PAUSE; NOP; RET.  Test the serialized production extraction, not
        # just VEX's direct representation of PAUSE.
        function, edges, v, ctx = self.extract("f39090c3", [0, 2, 3])
        self.check_relation(function, edges, v, ctx,
                            [(v.bv("rip") == PC, PC + 2, {})])

    def test_eax_write_zero_extends_and_preserves_other_state(self) -> None:
        function, edges, v, ctx = self.extract("b878563412c3", [0, 5])
        self.check_relation(function, edges, v, ctx,
                            [(v.bv("rip") == PC, PC + 5, {"rax": 0x12345678})])

    def test_partial_register_write_preserves_other_bits(self) -> None:
        function, edges, v, ctx = self.extract("b47fc3", [0, 2])
        expected_rax = (v.bv("rax") & 0xffffffffffff00ff) | 0x7f00
        self.check_relation(function, edges, v, ctx,
                            [(v.bv("rip") == PC, PC + 2, {"rax": expected_rax})])

    def test_conditional_branch_retains_both_feasible_targets(self) -> None:
        # JE +2; NOP; NOP; RET: both arms have real decoded instructions.
        function, edges, v, ctx = self.extract("74029090c3", [0, 2, 3, 4])
        self.check_relation(function, edges, v, ctx, [
            (z3.And(v.bv("rip") == PC, v.bv("rflags_ZF") == 1), PC + 4, {}),
            (z3.And(v.bv("rip") == PC, v.bv("rflags_ZF") == 0), PC + 2, {}),
        ])

    def test_division_retains_normal_and_zero_divisor_fault(self) -> None:
        function, edges, v, ctx = self.extract("f7f1c3", [0, 2])  # DIV ECX
        eax, edx, ecx = (z3.Extract(31, 0, v.bv(name)) for name in ("rax", "rdx", "rcx"))
        # EDX=0 excludes quotient overflow, which this provider does not model.
        # DIV's arithmetic flags are undefined and have no preservation oracle.
        ignored = frozenset(f"rflags_{name}" for name in ("CF", "PF", "AF", "ZF", "SF", "OF"))
        numerator = z3.Concat(edx, eax)
        divisor = z3.ZeroExt(32, ecx)
        self.check_relation(function, edges, v, ctx, [
            (z3.And(v.bv("rip") == PC, ecx == 0), "error", {}),
            (z3.And(v.bv("rip") == PC, ecx != 0), PC + 2, {
                "rax": z3.ZeroExt(32, z3.Extract(31, 0, z3.UDiv(numerator, divisor))),
                "rdx": z3.ZeroExt(32, z3.Extract(31, 0, z3.URem(numerator, divisor))),
            }),
        ], domain=edx == 0, ignored=ignored)

    def test_movsb_retains_both_directions_and_exact_memory_store(self) -> None:
        function, edges, v, ctx = self.extract("a4c3", [0, 1])
        memory = z3.Store(v.memory, v.bv("rdi"), z3.Select(v.memory, v.bv("rsi")))
        self.check_relation(function, edges, v, ctx, [
            (z3.And(v.bv("rip") == PC, v.bv("d") == direction), PC + 1,
             {"rsi": v.bv("rsi") + direction, "rdi": v.bv("rdi") + direction, "mem": memory})
            for direction in (1, -1)
        ])

    def check_rounding_store(self, code: str, length: int, selector: str, shift: int, fixed_bits: int, size: int) -> None:
        function, edges, v, ctx = self.extract(code + "c3", [0, length])
        cases = []
        for mode in range(4):
            # VEX's supported control-word representation: masked exceptions,
            # with only the rounding selector varying. Compare the entire array,
            # including untouched neighboring bytes, not just the stored value.
            value = fixed_bits | (mode << shift)
            memory = v.memory
            for offset in range(size):
                memory = z3.Store(memory, v.bv("rdi") + offset,
                                  z3.BitVecVal((value >> (8 * offset)) & 0xff, 8, ctx=ctx))
            cases.append((z3.And(v.bv("rip") == PC, v[selector] == mode), PC + length,
                          {"mem": memory}))
        self.check_relation(function, edges, v, ctx, cases)

    def test_stmxcsr_retains_all_four_rounding_selectors(self) -> None:
        self.check_rounding_store("0fae1f", 3, "sseround", 13, 0x1f80, 4)

    def test_fnstcw_retains_all_four_rounding_selectors(self) -> None:
        self.check_rounding_store("d93f", 2, "fpround", 10, 0x037f, 2)

    def test_fincstp_partitions_low_bits_without_losing_high_bits(self) -> None:
        function, edges, v, ctx = self.extract("d9f7c3", [0, 2])
        self.check_relation(function, edges, v, ctx, [
            (z3.And(v.bv("rip") == PC, (v.bv("ftop") & 7) == slot), PC + 2,
             {"ftop": v.bv("ftop") + 1})
            for slot in range(8)
        ])


