"""Resolve ELF and Mach-O file dependencies before CLE assigns addresses.

The runtime search universe can be closed explicitly (e.g. Bazel inputs).
Never execute the artifact or substitute host libraries for missing declared files.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile

from . import _macho
from ._records import Dependency, LoadedImage


@dataclass(frozen=True)
class Metadata:
    soname: str | None
    names: tuple[str, ...]
    interpreter: str | None
    runpath: str | None
    rpath: str | None


def metadata(path: Path) -> Metadata:
    names = []
    soname = interpreter = runpath = rpath = None
    with path.open("rb") as stream:
        if stream.read(4) == _macho.MAGIC:
            return Metadata(*_macho.dependencies(path), None, None)
        stream.seek(0)
        elf = ELFFile(stream)
        for segment in elf.iter_segments():
            if segment["p_type"] == "PT_INTERP":
                interpreter = segment.get_interp_name()
            if segment["p_type"] != "PT_DYNAMIC":
                continue
            for tag in segment.iter_tags():
                kind = tag.entry.d_tag
                if kind == "DT_NEEDED":
                    names.append(tag.needed)
                elif kind == "DT_SONAME":
                    soname = tag.soname
                elif kind == "DT_RUNPATH":
                    runpath = tag.runpath
                elif kind == "DT_RPATH":
                    rpath = tag.rpath
                elif kind in ("DT_FILTER", "DT_AUXILIARY", "DT_AUDIT", "DT_DEPAUDIT",
                              0x7fffffff, 0x7ffffffd, 0x6ffffefc, 0x6ffffefb):
                    names.extend(segment._get_stringtable().get_string(tag.entry.d_val).split(":"))
    return Metadata(soname, tuple(names), interpreter, runpath, rpath)


@dataclass(frozen=True)
class Closure:
    files: dict[Path, str]
    bases: dict[Path, int]
    dependencies: list[Dependency]

    def bind(self, snapshot: LoadedImage, artifact: Path) -> None:
        actual = {Path(obj["path"]).resolve(): obj["sha256"] for obj in snapshot["objects"]}
        if actual != self.files:
            raise ValueError("loaded files changed during dependency resolution")
        snapshot["dependencies"] = self.dependencies
        snapshot["root_sha256"] = self.files[artifact.resolve()]
        # Stable across sandbox paths. Include relocated bytes, layout, open
        # relocations, provider choices and every dependency, including gaps.
        normalized = [{k: v for k, v in obj.items() if k != "path"}
                      for obj in snapshot["objects"]]
        digest = sha256()
        encoder = json.JSONEncoder(sort_keys=True, separators=(",", ":"))
        for piece in encoder.iterencode({**snapshot, "objects": normalized}):
            digest.update(piece.encode())
        snapshot["load_sha256"] = digest.hexdigest()


def resolve(artifact: Path, specification: Path | None = None, *,
            runtime_files: tuple[Path, ...] | None = None,
            library_dirs: tuple[Path, ...] = (), strict: bool = False,
            runtime_bindings: tuple[tuple[str, str], ...] = ()) -> Closure:
    root = artifact.resolve()
    files = {root: sha256(root.read_bytes()).hexdigest()}
    bases: dict[Path, int] = {}
    dependencies: list[Dependency] = []
    descriptions: dict[Path, Metadata] = {}
    providers: dict[str, Path] = {}

    def register(path: Path) -> None:
        info = metadata(path)
        descriptions[path] = info
        name = info.soname or path.name
        if name in providers and providers[name] != path:
            raise ValueError(f"ambiguous runtime provider: {name}")
        providers[name] = path

    register(root)
    for record in json.loads(specification.read_text()) if specification else ():
        path = Path(record["path"]).resolve()
        if path in files:
            raise ValueError(f"duplicate object in specification: {path}")
        files[path] = sha256(path.read_bytes()).hexdigest()
        if files[path] != record["sha256"]:
            raise ValueError(f"object hash mismatch: {path}")
        bases[path] = record["base_addr"]
        register(path)
    if runtime_files is not None and library_dirs:
        raise ValueError("a closed runtime file set cannot search directories")
    for candidate in runtime_files or ():
        path = candidate.resolve()
        if path not in descriptions:
            register(path)

    # A pathname requirement is stronger than a SONAME. In a hermetic
    # action a manifest may relocate *files* by digest into the sandbox.
    bindings: dict[str, Path] = {}
    if runtime_bindings:
        if runtime_files is None:
            raise ValueError("runtime bindings require a closed runtime file set")
        by_digest = {sha256(p.read_bytes()).hexdigest(): p for p in descriptions}
        for name, digest in runtime_bindings:
            if name in bindings or digest not in by_digest:
                raise ValueError(f"duplicate or mismatched runtime binding: {name}")
            bindings[name] = by_digest[digest]
    work: deque[tuple[Path, tuple[Path, ...]]] = deque((path, ()) for path in files)
    while work:
        path, inherited = work.popleft()
        info = descriptions[path]

        def expand(value: str) -> Path:
            return Path(value.replace("${ORIGIN}", str(path.parent)).replace("$ORIGIN", str(path.parent)))

        local = tuple(expand(d) for d in (info.runpath or info.rpath or "").split(":") if d)
        passed = inherited if info.runpath is not None else local + inherited
        search = (inherited + library_dirs + local if info.runpath is not None
                  else passed + library_dirs)
        requests = [("library", name) for name in info.names]
        if path == root and info.interpreter:
            requests.append(("interpreter", info.interpreter))
        for kind, name in requests:
            if "/" in name:
                target = bindings.get(name)
                explicit = expand(name)
                if target is None and explicit.is_absolute() and explicit in descriptions:
                    target = explicit
            else:
                target = bindings.get(name, providers.get(name))
            if target is None and runtime_files is None:
                options = [expand(name)] if "/" in name else [d / name for d in search]
                target = next((p.resolve() for p in options if p.is_absolute() and p.is_file()), None)
            if target is None:
                if strict:
                    raise ValueError(f"missing runtime dependency {name} required by {path}")
            elif target not in files:
                if target not in descriptions:
                    register(target)
                files[target] = sha256(target.read_bytes()).hexdigest()
                work.append((target, passed))
            if target is not None and target in descriptions:
                providers[name] = target
            dependencies.append({"requester": files[path], "kind": kind, "name": name,
                                 "provider": None if target is None else files[target]})
    return Closure(files, bases, dependencies)
