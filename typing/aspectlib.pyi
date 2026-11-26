"""Aspectlib 2.0 generator advice wraps callables with the same call signature."""
from collections.abc import Callable, Generator

__version__: str
class Proceed: ...
class Return[R]:
    def __init__(self, value: R) -> None: ...

# Equanimity advises two-argument stages and invokes them positionally.
def Aspect[E, Q, R](advisor: Callable[[E, Q], Generator[type[Proceed] | Return[R], R, None]]) -> Callable[[Callable[[E, Q], R]], Callable[[E, Q], R]]: ...
