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
from equanimity._architecture import ArchitectureLayout, NORMALIZED_AMD64_FLAGS
from test_interface import Symbols, boolean, fixture, prove

PC = 0x401000


class InstructionOutcomesTest(unittest.TestCase):
    def extract(self, code: str) -> tuple[Image, StepResult, Symbols, z3.Context]:
        with tempfile.TemporaryDirectory() as directory:
            _, image, _, step, variables, ctx = fixture(Path(directory)/"input", code)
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
        function, edges, v, ctx = self.extract("f39090c3")
        self.check_relation(function, edges, v, ctx,
                            [(v.bv("rip") == PC, PC + 2, {})])

    def test_eax_write_zero_extends_and_preserves_other_state(self) -> None:
        function, edges, v, ctx = self.extract("b878563412c3")
        self.check_relation(function, edges, v, ctx,
                            [(v.bv("rip") == PC, PC + 5, {"rax": 0x12345678})])

    def test_partial_register_write_preserves_other_bits(self) -> None:
        function, edges, v, ctx = self.extract("b47fc3")
        expected_rax = (v.bv("rax") & 0xffffffffffff00ff) | 0x7f00
        self.check_relation(function, edges, v, ctx,
                            [(v.bv("rip") == PC, PC + 2, {"rax": expected_rax})])

    def test_exported_register_views_match_backing_storage(self) -> None:
        image, _, variables, _ = self.extract("90")
        layout = ArchitectureLayout.from_data(image.architecture)
        storage = {item.name for item in layout.storage}
        flags = {f"rflags_{name}" for name in ("CF", "ZF", "SF", "OF", "PF", "AF")}
        self.assertEqual(set(variables), (storage - NORMALIZED_AMD64_FLAGS) | flags | {"mem"})
        for view in layout.views:
            self.assertGreaterEqual(view.byte_offset, 0)
            self.assertLessEqual(view.byte_offset + view.size_bytes, layout.register(view.storage_name).size_bytes)
        for alias, backing, offset, size in (("eax", "rax", 0, 4), ("ah", "rax", 1, 1), ("pc", "rip", 0, 8)):
            view = layout.view(alias)
            self.assertEqual((view.storage_name, view.byte_offset, view.size_bytes), (backing, offset, size))
        self.assertEqual(ArchitectureLayout.from_data(layout.to_data()), layout)

    def test_legacy_pxor_preserves_upper_vector_lanes(self) -> None:
        image, step, v, ctx = self.extract("660fefc0")
        backing = ArchitectureLayout.from_data(image.architecture).view("xmm0").storage_name
        old = v.bv(backing)
        result = z3.Concat(z3.Extract(old.size() - 1, 128, old), z3.BitVecVal(0, 128, ctx))
        self.check_relation(image, step, v, ctx, [(v.bv("rip") == PC, PC + 4, {backing: result})])

    def test_segment_base_loads(self) -> None:
        for prefix, segment in (("64", "fs"), ("65", "gs")):
            with self.subTest(segment=segment):
                image, step, v, ctx = self.extract(prefix + "488b042500000000")
                result = z3.Concat(*(v.memory[v.bv(segment) + i] for i in reversed(range(8))))
                self.check_relation(image, step, v, ctx, [(v.bv("rip") == PC, PC + 9, {"rax": result})])

    def test_clc_changes_only_carry(self) -> None:
        image, step, v, ctx = self.extract("f8")
        self.check_relation(image, step, v, ctx, [(v.bv("rip") == PC, PC + 1, {"rflags_CF": 0})])

    def test_conditional_branch_retains_both_feasible_targets(self) -> None:
        # JE +2; NOP; NOP; RET: both arms have real decoded instructions.
        function, edges, v, ctx = self.extract("74029090c3")
        self.check_relation(function, edges, v, ctx, [
            (z3.And(v.bv("rip") == PC, v.bv("rflags_ZF") == 1), PC + 4, {}),
            (z3.And(v.bv("rip") == PC, v.bv("rflags_ZF") == 0), PC + 2, {}),
        ])

    def test_unsigned_division_faults_exactly_when_quotient_does_not_fit_or_divisor_is_zero(self) -> None:
        for code, width, operand in (
            ("f6f1", 8, "cl"), ("66f7f1", 16, "cx"), ("f7f1", 32, "ecx"),
            ("48f7f1", 64, "rcx"), ("f6f4", 8, "ah"),
            ("f67208", 8, "[rdx + 8]"), ("66f77208", 16, "[rdx + 8]"),
            ("f77208", 32, "[rdx + 8]"), ("48f77208", 64, "[rdx + 8]"),
        ):
            with self.subTest(operand=operand):
                self.check_unsigned_division(code, width, operand)

    def check_unsigned_division(self, code: str, width: int, operand: str) -> None:
        size = len(bytes.fromhex(code))
        _, step, v, ctx = self.extract(code + "c3")
        self.assert_state_contract(v, ctx)
        rax, rdx = v.bv("rax"), v.bv("rdx")
        high = z3.Extract(15, 8, rax) if width == 8 else z3.Extract(width - 1, 0, rdx)
        low = z3.Extract(width - 1, 0, rax)
        if operand == "[rdx + 8]":
            data = [v.memory[rdx + 8 + i] for i in reversed(range(width // 8))]
            divisor = z3.Concat(*data) if len(data) > 1 else data[0]
        elif operand == "ah":
            divisor = high
        else:
            divisor = z3.Extract(width - 1, 0, v.bv("rcx"))

        # high * 2^width + low < divisor * 2^width exactly when high < divisor.
        # This also rules out success on divisor zero and on the alias DIV AH.
        fits = z3.ULT(high, divisor)
        # Zero extension preserves unsigned div/rem and avoids expensive solver
        # comparisons between equivalent division circuits of different sizes.
        arithmetic_width = max(64, 2 * width)
        dividend = z3.ZeroExt(arithmetic_width - 2 * width, z3.Concat(high, low))
        extended = z3.ZeroExt(arithmetic_width - width, divisor)
        quotient = z3.Extract(width - 1, 0, z3.UDiv(dividend, extended))
        remainder = z3.Extract(width - 1, 0, z3.URem(dividend, extended))
        writes: dict[str, z3.ExprRef] = {}
        if width == 8:
            writes["rax"] = z3.Concat(z3.Extract(63, 16, rax), remainder, quotient)
        elif width == 16:
            writes["rax"] = z3.Concat(z3.Extract(63, 16, rax), quotient)
            writes["rdx"] = z3.Concat(z3.Extract(63, 16, rdx), remainder)
        else:
            writes["rax"] = z3.ZeroExt(64 - width, quotient)
            writes["rdx"] = z3.ZeroExt(64 - width, remainder)

        normal: list[z3.BoolRef] = []
        faults: list[z3.BoolRef] = []
        flags = {f"rflags_{name}" for name in ("CF", "PF", "AF", "ZF", "SF", "OF")}
        source = boolean(expr_to_z3(step.source_guard, v, ctx))
        for outcome in step.outcomes:
            guard = z3.And(source, boolean(expr_to_z3(outcome.guard, v, ctx)))
            fault = outcome.fault_kind is not None
            if fault:
                self.assertEqual((outcome.fault_kind, outcome.jumpkind),
                                 ("integer_division", "Ijk_SigFPE_IntDiv"))
                faults.append(guard)
            else:
                self.assertEqual(outcome.jumpkind, "Ijk_Boring")
                normal.append(guard)
            target = PC if fault else PC + size
            expected = dict(v)
            if not fault:
                expected.update(writes)
                expected["rip"] = z3.BitVecVal(target, 64, ctx)
            self.assertEqual(outcome.target_value, target)
            self.assertEqual(set(outcome.updates), set(expected))
            prove(z3.Implies(guard, z3.And(
                expr_to_z3(outcome.target, v, ctx) == target,
                *(expr_to_z3(expr, v, ctx) == expected[name] for name, expr in outcome.updates.items()
                  if fault or name not in flags),
            )))
        at = v.bv("rip") == PC
        prove(z3.Or(z3.BoolVal(False, ctx), *normal) == z3.And(at, fits))
        prove(z3.Or(z3.BoolVal(False, ctx), *faults) == z3.And(at, ~fits))


    def test_movsb_retains_both_directions_and_exact_memory_store(self) -> None:
        function, edges, v, ctx = self.extract("a4c3")
        memory = z3.Store(v.memory, v.bv("rdi"), z3.Select(v.memory, v.bv("rsi")))
        self.check_relation(function, edges, v, ctx, [
            (z3.And(v.bv("rip") == PC, v.bv("d") == direction), PC + 1,
             {"rsi": v.bv("rsi") + direction, "rdi": v.bv("rdi") + direction, "mem": memory})
            for direction in (1, -1)
        ])

    def check_rounding_store(self, code: str, length: int, selector: str, shift: int, fixed_bits: int, size: int) -> None:
        function, edges, v, ctx = self.extract(code + "c3")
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
        function, edges, v, ctx = self.extract("d9f7c3")
        self.check_relation(function, edges, v, ctx, [
            (z3.And(v.bv("rip") == PC, (v.bv("ftop") & 7) == slot), PC + 2,
             {"ftop": v.bv("ftop") + 1})
            for slot in range(8)
        ])


