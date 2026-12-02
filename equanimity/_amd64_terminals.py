"""Narrowly recognized architectural terminal instructions."""

from __future__ import annotations

from typing import TypedDict


class Encoding(TypedDict):
    mnemonic: str
    bytes: str
    size: int


def is_ud2_instruction(instruction: Encoding) -> bool:
    """Return true only for the exact AMD64 UD2 instruction encoding."""

    return (
        instruction.get("mnemonic", "").lower() == "ud2"
        and instruction.get("bytes", "").lower() == "0f0b"
        and instruction.get("size") == 2
    )
