"""Aspectlib 2.0 generator advice wraps callables with the same call signature."""
from collections.abc import Callable, Generator
from typing import Any

__version__: str
class Proceed: ...
class Return:
    def __init__(self, value: object) -> None: ...

# The send type is the advised callable's result or unused (replacement advice).
def Aspect[**P, S](advisor: Callable[P, Generator[object, S, None]]) -> Callable[[Callable[P, Any]], Callable[P, Any]]: ...
