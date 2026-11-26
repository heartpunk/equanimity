"""Explicit CLE image loading and separate relocated initial-memory data."""
from __future__ import annotations
from collections.abc import Iterable
from typing import Protocol, cast
import hashlib
import json
from io import BytesIO
from pathlib import Path
from . import _debuginfod
from ._debuginfod import Debuginfod
from ._records import LoadedImage, ObjectRecord, RelocationRecord, Segment, SkippedRelocation, UndefinedBytes
from cle.backends.backend import Backend
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import NoteSection
from elftools.elf.segments import NoteSegment
from elftools.elf.relocation import RelocationSection
from cle.backends.elf.relocation import ALL_RELOCATIONS
import angr
from cle.backends.relocation import Relocation
from cle.backends.elf.relocation.generic import (
    RelocTruncate32Mixin, GenericCopyReloc, GenericIRelativeReloc,
    GenericTLSOffsetReloc, GenericTLSModIdReloc, GenericTLSDescriptorReloc,
)


def relocation_write_size(reloc: Relocation) -> int:
    """Match CLE's implemented write, rather than assume the machine word."""
    method: object = type(reloc).relocate
    if method is RelocTruncate32Mixin.relocate:
        return 4
    if method is GenericCopyReloc.relocate:
        destination = getattr(reloc.symbol, 'size', None)
        source = getattr(reloc.resolvedby, 'size', None)
        if source and destination != source:
            raise ValueError('COPY relocation source/destination size mismatch')
        size = source or destination
        if type(size) is not int or size <= 0:
            raise ValueError('COPY relocation has no known positive extent')
        return size
    if method is GenericTLSDescriptorReloc.relocate:
        return 2 * reloc.owner.arch.bytes
    if method in (Relocation.relocate, GenericTLSOffsetReloc.relocate,
                  GenericTLSModIdReloc.relocate, GenericIRelativeReloc.relocate):
        return reloc.owner.arch.bytes
    raise ValueError(f'unsupported relocation write extent: {type(reloc).__name__}')


class _ElfNote(Protocol):
    n_name: str
    n_type: str
    n_descdata: bytes


class _NoteRegion(Protocol):
    def iter_notes(self) -> Iterable[_ElfNote]: ...


def _build_id(path: Path) -> str | None:
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        for region in (*elf.iter_sections(), *elf.iter_segments()):
            if isinstance(region, (NoteSection, NoteSegment)):
                for note in cast(_NoteRegion, region).iter_notes():
                    if note.n_name == "GNU" and note.n_type == "NT_GNU_BUILD_ID":
                        return bytes(note.n_descdata).hex()
    return None


def _debug_companion(artifact: Path, explicit: Path | None, store: Path | None,
                     lookup: Debuginfod) -> Path | None:
    local = store / ".build-id" if store is not None else None
    if explicit is None and lookup == Debuginfod.OFF and (local is None or not local.is_dir()):
        return None
    identity = _build_id(artifact)
    candidate = explicit
    if candidate is None:
        if not identity:
            return None
        if local is not None:
            cached = local / identity[:2] / (identity[2:] + ".debug")
            if cached.is_file():
                candidate = cached
        if candidate is None:
            url = _debuginfod.endpoint(lookup)
            if url is None:
                return None
            candidate = _debuginfod.resolve(identity, url)
            if candidate is None:
                return None
    if _build_id(candidate) != identity or not identity:
        raise ValueError(f"debug companion build ID mismatch: {candidate}")
    return candidate


def load_object_set(artifact: Path, specification: Path | None = None, *,
                    debug_symbols: Path | None = None, debug_store: Path | None = None,
                    debuginfod: Debuginfod = Debuginfod.OFF) -> angr.Project:
    """No dependency searching or SimProcedure substitution; exact object set."""
    objects = json.loads(specification.read_text()) if specification else []
    expected_hashes: dict[str, str] = {}
    options: dict[str, dict[str, int]] = {}
    for record in objects:
        path = Path(record['path']).resolve()
        if str(path) in options or path == artifact.resolve():
            raise ValueError(f"duplicate object in specification: {path}")
        expected_hashes[str(path)] = record["sha256"]
        options[str(path)] = {'base_addr': record['base_addr']}
    companion = _debug_companion(artifact, debug_symbols, debug_store, debuginfod)
    project = angr.Project(str(artifact), auto_load_libs=False,
        use_sim_procedures=False, load_options={'force_load_libs': list(expected_hashes), 'lib_opts': options,
            'main_opts': {'debug_symbols': str(companion)} if companion else {}, 'load_debug_info': False})
    actual = {str(Path(obj.binary).resolve()) for obj in project.loader.all_elf_objects}
    expected = {str(artifact.resolve()), *expected_hashes}
    if actual != expected:
        raise ValueError(f"loaded object set differs: expected={expected}, actual={actual}")
    for elf in project.loader.all_elf_objects:
        object_path = str(Path(elf.binary).resolve())
        if object_path not in expected_hashes:
            continue
        if elf.cached_content is None or hashlib.sha256(elf.cached_content).hexdigest() != expected_hashes[object_path]:
            raise ValueError(f"object hash mismatch: {object_path}")
        if elf.mapped_base != options[object_path]["base_addr"]:
            raise ValueError(f"loaded object base differs for {object_path}")
    hook_candidates = {project.entry}
    for obj in project.loader.all_objects:
        hook_candidates.update(symbol.rebased_addr for symbol in obj.symbols)
        hook_candidates.update(getattr(obj, "plt", {}).values())
    for address in hook_candidates:
        if project.is_hooked(address):
            project.unhook(address)
    if project.is_hooked(project.entry):
        raise ValueError('entry unexpectedly hooked')
    return project


def skipped_elf_relocations(obj: Backend, content: bytes) -> list[SkippedRelocation]:
    """CLE discards unimplemented ELF relocation entries; retain them explicitly."""
    table = ALL_RELOCATIONS.get(obj.arch.name)
    if table is None:
        raise ValueError(f"unsupported ELF relocation architecture: {obj.arch.name}")
    result: list[SkippedRelocation] = []
    with BytesIO(content) as stream:
        elf = ELFFile(stream)
        if elf.num_sections() == 0:
            raise ValueError(f"ELF has no section-based relocation inventory: {obj.binary}")
        for section in elf.iter_sections():
            if not isinstance(section, RelocationSection):
                continue
            for reloc in section.iter_relocations():
                kind = reloc['r_info_type']
                if kind == 0 or kind in table:
                    continue
                if obj.arch.name != 'AMD64' or kind != 36:
                    raise ValueError(f"unsupported skipped ELF relocation {kind} in {obj.binary}")
                result.append({'address': obj.mapped_base + reloc['r_offset'] - obj.linked_base,
                    'linked_address': reloc['r_offset'], 'elf_type': kind,
                    'size': 16, 'name': 'R_X86_64_TLSDESC',
                    'section': section.name, 'symbol_index': reloc['r_info_sym'],
                    'resolved': False, 'reason': 'unsupported-tls-descriptor'})
    return result


def loaded_image_data(project: angr.Project) -> LoadedImage:
    """Snapshot is an initialization artifact, never instruction semantics."""
    objects: list[ObjectRecord] = []
    mapped_objects = project.loader.all_elf_objects
    for obj in mapped_objects:
        # Pinned CLE retains the original stream contents before relocation.
        content = obj.cached_content
        if content is None:
            raise ValueError(f"missing loaded ELF content: {obj.binary}")
        segments: list[Segment] = []
        for segment in obj.segments:
            size = segment.memsize
            segments.append({'address': segment.min_addr, 'size': size,
                'readable': bool(segment.is_readable), 'writable': bool(segment.is_writable),
                'executable': bool(segment.is_executable),
                'bytes': project.loader.memory.load(segment.min_addr, size).hex()})
        relocations: list[RelocationRecord] = []
        skipped = skipped_elf_relocations(obj, content)
        undefined_bytes: list[UndefinedBytes] = [
            {"address": record["address"], "size": record["size"], "reason": record["reason"]}
            for record in skipped
        ]
        for reloc in obj.relocs:
            symbol = getattr(reloc, 'symbol', None)
            resolved = getattr(reloc, 'resolvedby', None)
            real_target = resolved is not None and resolved.owner in mapped_objects
            pending_resolver = isinstance(reloc, GenericIRelativeReloc)
            if not reloc.resolved or (resolved is not None and not real_target) or pending_resolver:
                undefined_bytes.append({'address': reloc.rebased_addr,
                    'size': relocation_write_size(reloc), 'reason': 'pending-resolver' if pending_resolver else 'unresolved-relocation'})
            relocations.append({'address': reloc.rebased_addr,
                'symbol': symbol.name if symbol else None,
                'resolved': bool(reloc.resolved and (resolved is None or real_target) and not pending_resolver),
                'target': resolved.rebased_addr if resolved else None})
        objects.append({'path': str(obj.binary), 'sha256': hashlib.sha256(content).hexdigest(),
            'mapped_base': obj.mapped_base, 'linked_base': obj.linked_base,
            'segments': segments, 'relocations': relocations,
            'undefined_bytes': undefined_bytes, 'skipped_relocations': skipped})
    return {'schema': 'wruh-loaded-image-v1', 'objects': objects,
        'initialization_only': True, 'unresolved_relocations_are_open': True,
        'undefined_bytes_override_segment_bytes': True}
