import angr
from angr import claripy
from angr.errors import SimUnsatError
from hypothesis import example, given, strategies as st
import pytest

from equanimity._state import (
    Amd64AdapterError,
    _concretize_unique_register_read_offset,
)


@given(possible_values=st.lists(
    st.integers(0, 31), unique=True, max_size=5,
).map(tuple))
# No answer: reject an unsatisfiable state.
@example(possible_values=())
# One answer: resolve, even if several values produce it.
@example(possible_values=(1,))      # offset 1
@example(possible_values=(1, 9))    # offset 1; keep both values possible
@example(possible_values=(0, 8))    # offset 0 is a valid answer
@example(possible_values=(7, 15))   # offset 7, at the edge of the mask
# More than one answer: reject, even if the first two values agree.
@example(possible_values=(1, 9, 2))     # offsets 1 and 2
@example(possible_values=(0, 8, 1, 7))  # offsets 0, 1, and 7
def test_resolve_only_a_unique_offset(possible_values: tuple[int, ...]) -> None:
    project = angr.load_shellcode(b"\x90", arch="amd64", load_address=0x400000)
    state = project.factory.blank_state(addr=0x400000)
    state.globals["_eq_capture_selectors"] = True

    x = claripy.BVS("x", 32)
    original_offset = x & 7
    state.inspect.attrs.reg_read_offset = original_offset
    state.add_constraints(
        claripy.Or(*(x == value for value in possible_values))
        if possible_values else claripy.BoolV(False)
    )

    expected_offsets = {value & 7 for value in possible_values}
    before = tuple(state.solver.constraints)

    if len(expected_offsets) == 1:
        _concretize_unique_register_read_offset(state)
        (expected,) = expected_offsets
        actual = state.inspect.attrs.reg_read_offset
        assert type(actual) is int and actual == expected
    else:
        error = Amd64AdapterError if expected_offsets else SimUnsatError
        with pytest.raises(error):
            _concretize_unique_register_read_offset(state)
        assert state.inspect.attrs.reg_read_offset is original_offset

    after = tuple(state.solver.constraints)
    assert len(after) == len(before)
    assert all(old is new for old, new in zip(before, after, strict=True))
    for value in possible_values:
        assert state.solver.satisfiable(extra_constraints=(x == value,))
