from __future__ import annotations

from collections.abc import Sequence
from equanimity._records import LoadedImage, ObjectRecord
import hashlib
import json
import struct
import tempfile
import unittest
from pathlib import Path

from equanimity import Equanimity, LoadRequest


def load(path: Path, specification: Path | None=None) -> LoadedImage:
    snapshot = Equanimity().load(LoadRequest(path, specification)).loaded_image
    assert snapshot is not None
    return snapshot


def elf_fixture(path: Path, relocations: Sequence[tuple[int, int, int, int]]=()) -> None:
    """ET_DYN with one load segment, explicit sections, and dynamic relocations.

    Relocations are (offset within data, ELF type, symbol index, addend).
    Symbol 1 is undefined; symbol 2 names the RET instruction at 0x200.
    """
    raw = bytearray(0x1000)
    raw[:64] = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + bytes(9),
        3,
        62,
        1,
        0x200,
        64,
        0x800,
        0,
        64,
        56,
        2,
        64,
        8,
        7,
    )
    raw[64:120] = struct.pack("<IIQQQQQQ", 1, 7, 0, 0, 0, len(raw), len(raw), 0x1000)
    raw[120:176] = struct.pack("<IIQQQQQQ", 2, 6, 0x600, 0x600, 0x600, 144, 144, 8)
    raw[0x200] = 0xC3
    raw[0x300:0x340] = bytes(range(0x80, 0xC0))
    for index, (offset, kind, symbol, addend) in enumerate(relocations):
        struct.pack_into(
            "<QQq",
            raw,
            0x400 + index * 24,
            0x300 + offset,
            (symbol << 32) | kind,
            addend,
        )
    strings = b"\0external\0fixture\0"
    raw[0x580 : 0x580 + len(strings)] = strings
    struct.pack_into("<IBBHQQ", raw, 0x518, 1, 0x11, 0, 0, 0, 8)
    struct.pack_into("<IBBHQQ", raw, 0x530, 10, 0x12, 0, 1, 0x200, 1)
    dynamic = (
        (5, 0x580),
        (6, 0x500),
        (7, 0x400),
        (8, len(relocations) * 24),
        (9, 24),
        (10, len(strings)),
        (11, 24),
        (0, 0),
        (0, 0),
    )
    for index, pair in enumerate(dynamic):
        struct.pack_into("<qQ", raw, 0x600 + index * 16, *pair)
    names = b"\0.text\0.data\0.rela.dyn\0.dynsym\0.dynstr\0.dynamic\0.shstrtab\0"
    raw[0x700 : 0x700 + len(names)] = names
    sections = (
        (".text", 1, 6, 0x200, 1, 0, 0, 1, 0),
        (".data", 1, 3, 0x300, 64, 0, 0, 8, 0),
        (".rela.dyn", 4, 2, 0x400, len(relocations) * 24, 4, 0, 8, 24),
        (".dynsym", 11, 2, 0x500, 72, 5, 1, 8, 24),
        (".dynstr", 3, 2, 0x580, len(strings), 0, 0, 1, 0),
        (".dynamic", 6, 3, 0x600, 144, 5, 0, 8, 16),
        (".shstrtab", 3, 0, 0x700, len(names), 0, 0, 1, 0),
    )
    for index, (name, kind, flags, offset, size, link, info, align, entry) in enumerate(
        sections, 1
    ):
        struct.pack_into(
            "<IIQQQQIIQQ",
            raw,
            0x800 + index * 64,
            names.index(name.encode()),
            kind,
            flags,
            offset if flags else 0,
            offset,
            size,
            link,
            info,
            align,
            entry,
        )
    path.write_bytes(raw)


class LoadedImageSemantics(unittest.TestCase):
    def check_masks(self, image: LoadedImage, base: int, expected: list[tuple[int, int, str]]) -> ObjectRecord:
        self.assertTrue(image["undefined_bytes_override_segment_bytes"])
        self.assertTrue(image["unresolved_relocations_are_open"])
        self.assertTrue(image["initialization_only"])
        self.assertEqual(len(image["objects"]), 1)
        obj = image["objects"][0]
        actual = [
            (r["address"] - base, r["size"], r["reason"])
            for r in obj["undefined_bytes"]
        ]
        self.assertEqual(sorted(actual), sorted(expected), "exact unknown extents")
        unknown = {
            r["address"] + i for r in obj["undefined_bytes"] for i in range(r["size"])
        }
        wanted = {
            base + offset + i for offset, size, _ in expected for i in range(size)
        }
        self.assertEqual(unknown, wanted, "exact byte mask")
        return obj

    def test_real_elf_unresolved_and_pending_extents(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "relocations.so"
            # PC32=4, absolute=8, IRELATIVE pending resolver=8, TLSDESC=16.
            elf_fixture(
                path, ((0, 2, 1, 0), (8, 1, 1, 0), (24, 37, 0, 0x200), (40, 36, 1, 0))
            )
            self.assertEqual(
                [
                    struct.unpack_from("<qQ", path.read_bytes(), 0x600 + index * 16)
                    for index in range(9)
                ],
                [
                    (5, 0x580),
                    (6, 0x500),
                    (7, 0x400),
                    (8, 96),
                    (9, 24),
                    (10, 18),
                    (11, 24),
                    (0, 0),
                    (0, 0),
                ],
                "fixture dynamic inventory must be present even when CLE can use sections",
            )
            image = load(path)
            base = image["objects"][0]["mapped_base"]
            expected = [
                (0x300, 4, "unresolved-relocation"),
                (0x308, 8, "unresolved-relocation"),
                (0x318, 8, "pending-resolver"),
                (0x328, 16, "unsupported-tls-descriptor"),
            ]
            obj = self.check_masks(image, base, expected)
            self.assertEqual(
                sorted(
                    (r["address"] - base, r["resolved"]) for r in obj["relocations"]
                ),
                [(0x300, False), (0x308, False), (0x318, False)],
                "unresolved and pending records remain open",
            )
            self.assertEqual(
                obj["sha256"], hashlib.sha256(path.read_bytes()).hexdigest()
            )
            self.assertEqual(Path(obj["path"]).resolve(), path.resolve())
            self.assertEqual(obj["linked_base"], 0)
            # Unknown metadata overlays bytes; it must not erase the raw snapshot.
            segment = next(
                s
                for s in obj["segments"]
                if s["address"] <= base + 0x328 < s["address"] + s["size"]
            )
            raw = bytes.fromhex(segment["bytes"])
            offset = base + 0x328 - segment["address"]
            self.assertEqual(raw[offset : offset + 16], bytes(range(0xA8, 0xB8)))
            self.assertEqual(raw[base + 0x304 - segment["address"]], 0x84)
            self.assertEqual(raw[base + 0x338 - segment["address"]], 0xB8)
            rejected_masks = 0
            for corrupt in (
                [],
                [dict(r, size=r["size"] + 1) for r in obj["undefined_bytes"]],
            ):
                damaged = json.loads(json.dumps(image))
                damaged["objects"][0]["undefined_bytes"] = corrupt
                with self.assertRaisesRegex(AssertionError, "exact unknown extents"):
                    self.check_masks(damaged, base, expected)
                rejected_masks += 1
            self.assertEqual(rejected_masks, 2, "all mask corruption controls ran")

    def test_public_function_symbol_annotations(self) -> None:
        from elf import write_fixture

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "symbols"
            write_fixture(path, [("zed", 0, b"\x90\xc3"), ("alpha", 0, b"\x90\xc3"),
                                 ("short", 0, b"\x90"), ("zero", 1, b"")])
            image = Equanimity().load(LoadRequest(path))
            obj, = image.loaded_image["objects"]
            self.assertEqual(obj["function_symbols"], [
                {"offset": 0x1000, "size": 1, "names": ["short"]},
                {"offset": 0x1000, "size": 2, "names": ["alpha", "zed"]},
                {"offset": 0x1001, "size": 0, "names": ["zero"]},
            ])

    def test_function_symbols_use_loader_symbols_and_filter_imports(self) -> None:
        from types import SimpleNamespace
        from typing import cast
        from cle.backends.backend import Backend
        from equanimity._loaded_image import function_symbols

        def symbol(name: str, address: int, size: int, *, imported: bool = False,
                   kind: str = "TYPE_FUNCTION") -> SimpleNamespace:
            return SimpleNamespace(name=name, rebased_addr=address, size=size,
                                   is_import=imported, type=SimpleNamespace(name=kind))

        obj = cast(Backend, SimpleNamespace(mapped_base=0x500000, symbols=[
            symbol("loader_recovered", 0x501004, 0), symbol("z", 0x501000, 3),
            symbol("a", 0x501000, 3), symbol("z", 0x501000, 3),
            symbol("overlap", 0x501001, 4), symbol("imported", 0x501000, 3, imported=True),
            symbol("data", 0x501000, 3, kind="TYPE_OBJECT"), symbol("", 0x501000, 3),
            symbol("invalid", 0x501000, -1),
        ]))
        self.assertEqual(function_symbols(obj), [
            {"offset": 0x1000, "size": 3, "names": ["a", "z"]},
            {"offset": 0x1001, "size": 4, "names": ["overlap"]},
            {"offset": 0x1004, "size": 0, "names": ["loader_recovered"]},
        ])

    def test_explicit_artifact_hash(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "image.so"
            elf_fixture(path)
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            Equanimity().load(LoadRequest(path, sha256=digest))
            with self.assertRaisesRegex(ValueError, "artifact hash mismatch"):
                Equanimity().load(LoadRequest(path, sha256="0" * 64))

    def test_changed_artifact_is_rejected(self) -> None:
        from unittest.mock import patch
        from equanimity._profile import Load, ResolvedLoad
        from equanimity.stages import Engine
        import angr

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "image.so"
            elf_fixture(path)
            original = Load.perform

            def replace_after_load(stage: Load, engine: Engine, request: ResolvedLoad) -> angr.Project:
                project = original(stage, engine, request)
                data = bytearray(path.read_bytes())
                data[0x200] = 0x90
                path.write_bytes(data)
                return project

            with patch.object(Load, "perform", replace_after_load):
                with self.assertRaisesRegex(ValueError, "artifact changed while loading"):
                    Equanimity().load(LoadRequest(path))

    def test_exact_objects_and_hash_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry, library, spec = (
                root / "entry.so",
                root / "library.so",
                root / "objects.json",
            )
            elf_fixture(entry)
            elf_fixture(library)
            record = {
                "path": str(library),
                "base_addr": 0x900000,
                "sha256": hashlib.sha256(library.read_bytes()).hexdigest(),
            }
            spec.write_text(json.dumps([record]))
            image = load(entry, spec)
            self.assertEqual(
                {Path(o["path"]).resolve() for o in image["objects"]},
                {entry.resolve(), library.resolve()},
            )
            self.assertEqual(
                next(
                    o["mapped_base"]
                    for o in image["objects"]
                    if Path(o["path"]) == library
                ),
                0x900000,
            )
            record["sha256"] = "0" * 64
            spec.write_text(json.dumps([record]))
            with self.assertRaisesRegex(ValueError, "object hash mismatch"):
                load(entry, spec)

    def test_unknown_elf_relocation_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "unsupported.so"
            elf_fixture(path, ((0, 999, 1, 0),))
            with self.assertRaisesRegex(
                ValueError, "unsupported skipped ELF relocation 999"
            ):
                load(path)


if __name__ == "__main__":
    unittest.main()


def test_relocation_provider_write_extents() -> None:
    from types import SimpleNamespace
    from typing import cast
    import pytest
    from cle.backends.backend import Backend
    from cle.backends.symbol import Symbol
    from cle.backends.elf.relocation.amd64 import R_X86_64_64, R_X86_64_COPY, R_X86_64_PC32
    from cle.backends.elf.relocation.generic import GenericTLSDescriptorReloc
    from cle.backends.relocation import Relocation
    from equanimity._loaded_image import relocation_write_size

    owner = cast(Backend, SimpleNamespace(arch=SimpleNamespace(bytes=8), imports={}))
    def symbol(size: object) -> Symbol:
        return cast(Symbol, SimpleNamespace(name="copy", size=size, is_import=False))

    destination = symbol(24)
    assert relocation_write_size(R_X86_64_PC32(owner, destination, 0, addend=0)) == 4
    assert relocation_write_size(R_X86_64_64(owner, destination, 0, addend=0)) == 8
    assert relocation_write_size(GenericTLSDescriptorReloc(owner, destination, 0, addend=0)) == 16
    copy = R_X86_64_COPY(owner, destination, 0, addend=0)
    for source in (None, symbol(24), symbol(0)):
        copy.resolvedby = source
        assert relocation_write_size(copy) == 24
    copy.resolvedby = symbol(16)
    with pytest.raises(ValueError, match="size mismatch"):
        relocation_write_size(copy)
    for size in (None, 0, -1, True, "24"):
        with pytest.raises(ValueError, match="positive extent"):
            relocation_write_size(R_X86_64_COPY(owner, symbol(size), 0, addend=0))

    class UnknownRelocation(Relocation):
        def relocate(self) -> bool:
            return True

    with pytest.raises(ValueError, match="unsupported relocation write extent"):
        relocation_write_size(UnknownRelocation(owner, destination, 0))
