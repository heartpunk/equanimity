"""Step original Apache and QEMU instruction bytes at their recorded addresses."""

import hashlib
import json
from pathlib import Path

import pytest
from ayxg.expr import TermSort, TypedExpr

from elf import TEXT_OFFSET, write_fixture
from equanimity import Equanimity, LoadRequest, StepResult


FIXTURES = Path(__file__).parent / "fixtures"


def step_last_instruction(path: Path, symbol: str, entry: int, code: bytes, suffix: bytes) -> StepResult:
    assert code.endswith(suffix)
    offset = entry % TEXT_OFFSET
    write_fixture(path, [(symbol, offset, code)], base=entry - offset - TEXT_OFFSET)
    api = Equanimity()
    image = api.load(LoadRequest(path))
    return api.step(image, entry + len(code) - len(suffix))


@pytest.mark.parametrize("symbol", ["ap_expr_yyrestart.cold", "ap_expr_yylex.cold"])
def test_apache_ud2(tmp_path: Path, symbol: str) -> None:
    directory = FIXTURES / "apache-httpd-2.4.69"
    record = json.loads((directory / f"{symbol}.json").read_text())
    code = (directory / record["fixture_file"]).read_bytes()
    assert hashlib.sha256(code).hexdigest() == record["fixture_sha256"]
    step = step_last_instruction(tmp_path / "apache", symbol, record["address"], code, bytes.fromhex("0f0b"))
    fault, = step.outcomes
    assert (fault.fault_kind, fault.jumpkind, fault.target_value) == ("invalid_opcode", "Ijk_SigILL", step.address)


def test_qemu_indirect_jump(tmp_path: Path) -> None:
    record = json.loads((FIXTURES / "qemu-11.1.2-relative-dispatch" / "fixture.json").read_text())
    code = bytes.fromhex(record["code_hex"])
    step = step_last_instruction(tmp_path / "qemu", record["symbol"], record["entry"], code, bytes.fromhex("ffe0"))
    jump, = step.outcomes
    assert jump.fault_kind is None
    assert jump.target_value is None
    assert jump.target == TypedExpr.var("rax", TermSort.bv(64))
