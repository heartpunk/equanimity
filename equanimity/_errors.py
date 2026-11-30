"""Public failures of the single-instruction modeling service."""


class UnsupportedInstructionError(RuntimeError):
    """The requested instruction has no model in this backend."""
