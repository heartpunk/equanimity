"""Explicit CLE image loading and separate relocated initial-memory data."""
from __future__ import annotations

import hashlib
from pathlib import Path

import angr
from cle.backends.backend import Backend
from cle.backends.elf.relocation import ALL_RELOCATIONS
from cle.backends.elf.relocation.generic import (
    GenericCopyReloc,
    GenericIRelativeReloc,
    GenericTLSDescriptorReloc,
    GenericTLSModIdReloc,
    GenericTLSOffsetReloc,
    RelocTruncate32Mixin,
)
from cle.backends.relocation import Relocation
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from . import _macho
from ._dependencies import Closure, resolve
from ._records import (
    FunctionSymbol,
    LoadedImage,
    ObjectRecord,
    RelocationRecord,
    Segment,
    SkippedRelocation,
    UndefinedBytes,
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


def load_object_set(artifact: Path, specification: Path | None = None, *,
                    closure: Closure | None = None) -> angr.Project:
    """Load the entire declared closure as one relocation context."""
    closure = closure or resolve(artifact, specification)
    # An explicit Path asks CLE to open that file directly. String requests
    # use basename aliases and can lose all but one packaged 'qemu.elf'.
    paths = [path for path in closure.files if path != artifact.resolve()]
    options: dict[str, dict[str, object]] = {
        str(path): {"base_addr": base} for path, base in closure.bases.items()
    }
    for path in paths:
        if _macho.is_macho(path):
            options.setdefault(str(path), {})["backend"] = _macho.DarwinImage
    main_opts = {"backend": _macho.DarwinImage} if _macho.is_macho(artifact) else {}
    project = angr.Project(str(artifact), auto_load_libs=False, main_opts=main_opts,
        use_sim_procedures=False, load_options={'force_load_libs': paths, 'lib_opts': options})
    actual = {str(Path(obj.binary).resolve()) for obj in project.loader.all_objects
              if getattr(obj, 'binary', None) and Path(obj.binary).is_file()}
    expected = {str(artifact.resolve()), *(str(path) for path in paths)}
    if actual != expected:
        raise ValueError(f"loaded object set differs: expected={expected}, actual={actual}")
    for obj in project.loader.all_objects:
        if not getattr(obj, "binary", None):
            continue
        object_path = str(Path(obj.binary).resolve())
        if "base_addr" in options.get(object_path, {}) and obj.mapped_base != options[object_path]["base_addr"]:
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


def skipped_elf_relocations(obj: Backend) -> list[SkippedRelocation]:
    """CLE discards unimplemented ELF relocation entries; retain them explicitly."""
    table = ALL_RELOCATIONS.get(obj.arch.name)
    if table is None:
        raise ValueError(f"unsupported ELF relocation architecture: {obj.arch.name}")
    result: list[SkippedRelocation] = []
    with open(obj.binary, 'rb') as stream:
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


def function_symbols(obj: Backend) -> list[FunctionSymbol]:
    """Describe defined functions as object-relative, nonexclusive annotations."""
    grouped: dict[tuple[int, int], set[str]] = {}
    for symbol in getattr(obj, "symbols", ()):
        name = getattr(symbol, "name", "")
        size = getattr(symbol, "size", None)
        if (not name or getattr(symbol, "is_import", False)
                or getattr(getattr(symbol, "type", None), "name", "") != "TYPE_FUNCTION"
                or type(size) is not int or size < 0):
            continue
        offset = int(symbol.rebased_addr) - int(obj.mapped_base)
        grouped.setdefault((offset, size), set()).add(name)
    return [{"offset": offset, "size": size, "names": sorted(names)}
            for (offset, size), names in sorted(grouped.items())]


def loaded_image_data(project: angr.Project) -> LoadedImage:
    """Snapshot is an initialization artifact, never instruction semantics."""
    objects: list[ObjectRecord] = []
    for obj in project.loader.all_objects:
        path = Path(obj.binary) if getattr(obj, 'binary', None) else None
        if path is None or not path.is_file():
            continue
        segments: list[Segment] = []
        for segment in obj.segments:
            if getattr(segment, "segname", None) == "__PAGEZERO":
                continue
            size = segment.memsize
            segments.append({'address': segment.min_addr, 'size': size,
                'readable': bool(segment.is_readable), 'writable': bool(segment.is_writable),
                'executable': bool(segment.is_executable),
                'bytes': project.loader.memory.load(segment.min_addr, size).hex()})
        relocations: list[RelocationRecord] = []
        skipped = [] if isinstance(obj, _macho.MachO) else skipped_elf_relocations(obj)
        undefined_bytes: list[UndefinedBytes] = [
            {"address": record["address"], "size": record["size"], "reason": record["reason"]}
            for record in skipped
        ]
        for reloc in obj.relocs:
            symbol = getattr(reloc, 'symbol', None)
            resolved = getattr(reloc, 'resolvedby', None)
            resolved_path = getattr(getattr(resolved, 'owner', None), 'binary', None)
            real_target = bool(resolved_path and Path(resolved_path).is_file())
            pending_resolver = isinstance(reloc, GenericIRelativeReloc)
            gap = (obj.open_pointers.get(reloc.relative_addr) if isinstance(obj, _macho.DarwinImage)
                   else None)
            if gap or not reloc.resolved or (resolved is not None and not real_target) or pending_resolver:
                undefined_bytes.append({'address': reloc.rebased_addr,
                    'size': relocation_write_size(reloc), 'reason': gap or ('pending-resolver' if pending_resolver else 'unresolved-relocation')})
            relocations.append({'address': reloc.rebased_addr,
                'symbol': symbol.name if symbol else None,
                'resolved': bool(not gap and reloc.resolved and (resolved is None or real_target) and not pending_resolver),
                'target': resolved.rebased_addr if resolved else None})
        objects.append({'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
            'mapped_base': obj.mapped_base, 'linked_base': obj.linked_base,
            'function_symbols': function_symbols(obj),
            'segments': segments, 'relocations': relocations,
            'undefined_bytes': undefined_bytes, 'skipped_relocations': skipped})
        if isinstance(obj, _macho.MachO):
            objects[-1]["instruction_ranges"] = [[lo, hi] for lo, hi in _macho.code_ranges(obj)]
    return {'schema': 'wruh-loaded-image-v1', 'objects': objects,
        'initialization_only': True, 'unresolved_relocations_are_open': True,
        'undefined_bytes_override_segment_bytes': True}
