from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess

import pytest

from equanimity import Debuginfod, Equanimity, MapRequest, _debuginfod
from equanimity._loaded_image import _build_id
from elf import write_fixture


def fixture(name: str) -> Path:
    return Path(os.environ["TEST_SRCDIR"]) / os.environ["TEST_WORKSPACE"] / "tests/split_debug" / name


def test_precedence_and_remote_verification(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runtime, debug, wrong = (fixture(name) for name in ("fixture.runtime", "fixture.debug", "fixture.other"))
    identity = _build_id(runtime)
    assert identity and _build_id(debug) == identity
    answer = debug
    calls: list[tuple[str, str]] = []
    def fake(identity: str, url: str) -> Path | None:
        calls.append((identity, url))
        return answer
    monkeypatch.setattr(_debuginfod, "resolve", fake)
    api = Equanimity.for_backend("cfgfast")
    def discovered(explicit: Path | None = None, choice: Debuginfod = Debuginfod.DEBIAN) -> bool:
        image = api.load(MapRequest(runtime, debug_symbols=explicit, debug_store=tmp_path, debuginfod=choice))
        flow = api.cfg(image)
        assert flow.root is not None
        return flow.root.mapped + 16 in {f.entry.mapped for f in flow.functions}

    assert not discovered(choice=Debuginfod.OFF)
    cached = tmp_path / ".build-id" / identity[:2] / (identity[2:] + ".debug")
    cached.parent.mkdir(parents=True)
    shutil.copyfile(wrong, cached)
    assert discovered(debug)
    with pytest.raises(ValueError, match="build ID mismatch"):
        discovered()
    shutil.copyfile(debug, cached)
    with pytest.raises(FileNotFoundError):
        discovered(tmp_path / "missing")
    with pytest.raises(ValueError, match="build ID mismatch"):
        discovered(wrong)
    assert discovered()
    assert calls == []
    cached.unlink()
    assert discovered()
    assert calls == [(identity, "https://debuginfod.debian.net/")]
    answer = wrong
    with pytest.raises(ValueError, match="build ID mismatch"):
        discovered()
    path = tmp_path / "no-id"
    write_fixture(path, [("entry", 0, b"\xc3")])
    count = len(calls)
    api.load(MapRequest(path, debug_store=tmp_path, debuginfod=Debuginfod.ARCH))
    assert len(calls) == count


@pytest.mark.parametrize("choice,expected", [
    (Debuginfod.OFF, None), (Debuginfod.DEBIAN, "https://debuginfod.debian.net/"),
    (Debuginfod.UBUNTU, "https://debuginfod.ubuntu.com/"),
    (Debuginfod.FEDORA, "https://debuginfod.fedoraproject.org/"),
    (Debuginfod.ARCH, "https://debuginfod.archlinux.org/"),
    (Debuginfod.NIXPKGS, "http://127.0.0.1:1949"),
    (Debuginfod.ENVIRONMENT, "https://first.invalid/ https://second.invalid/"),
])
def test_endpoint(choice: Debuginfod, expected: str | None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DEBUGINFOD_URLS", "https://first.invalid/ https://second.invalid/")
    assert _debuginfod.endpoint(choice) == expected
    monkeypatch.delenv("DEBUGINFOD_URLS")
    assert _debuginfod.endpoint(Debuginfod.ENVIRONMENT) is None


@pytest.mark.parametrize("case,diagnostic", [
    ("miss", "no debuginfo found"), ("outage", "lookup unavailable"), ("timeout", "lookup timed out"),
])
def test_lookup_failure_preserves_cfg(case: str, diagnostic: str, tmp_path: Path,
                                      monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    url = "https://debuginfod.ubuntu.com/"
    monkeypatch.setenv("DEBUGINFOD_URLS", "https://parent.invalid/")
    def run(command: list[str], *, env: dict[str, str], capture_output: bool,
            timeout: int, check: bool) -> subprocess.CompletedProcess[bytes]:
        assert env["DEBUGINFOD_URLS"] == url
        assert timeout > 0 and capture_output and not check
        if case == "timeout":
            raise subprocess.TimeoutExpired(command, timeout)
        return subprocess.CompletedProcess(command, 2 if case == "miss" else 1, b"", b"offline")
    monkeypatch.setattr(subprocess, "run", run)
    api = Equanimity.for_backend("cfgfast")
    image = api.load(MapRequest(fixture("fixture.runtime"), debug_store=tmp_path, debuginfod=Debuginfod.UBUNTU))
    assert diagnostic in caplog.text
    assert os.environ["DEBUGINFOD_URLS"] == "https://parent.invalid/"
    assert api.cfg(image).root is not None


def test_bare_flag_before_artifact_uses_no_guessed_endpoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cli = Path(os.environ["TEST_SRCDIR"]) / os.environ["TEST_WORKSPACE"] / "cfg"
    monkeypatch.delenv("DEBUGINFOD_URLS", raising=False)
    result = subprocess.run([cli, "--cfg-backend=cfgfast", "--debug-store", tmp_path, "--debuginfod", fixture("fixture.runtime")],
                            capture_output=True, text=True, check=True)
    assert '"backend": "cfgfast"' in result.stdout
    assert "unset or empty" in result.stderr


@pytest.mark.parametrize("status,miss", [(404, True), (410, True), (403, False), (503, False)])
def test_elfutils_ambiguous_enoent(status: int, miss: bool) -> None:
    import errno
    from equanimity._debuginfod_client import ConfirmedMiss, _lookup_error
    trace = f"url 0 The requested URL returned error: {status}\n".encode()
    error = _lookup_error(errno.ENOENT, trace, 1)
    assert isinstance(error, ConfirmedMiss) is miss
    assert str(status) in str(error)
    assert not isinstance(_lookup_error(errno.ENOENT, b"", 1), ConfirmedMiss)

@pytest.mark.parametrize("second,miss", [
    (b"The requested URL returned error: 410", True),
    (b"The requested URL returned error: 503", False),
    (b"Failed to connect", False),
    (b"", False),
])
def test_all_servers_must_confirm_a_miss(second: bytes, miss: bool) -> None:
    import errno
    from equanimity._debuginfod_client import ConfirmedMiss, _lookup_error
    trace = b"url 0 The requested URL returned error: 404\nurl 1 " + second + b"\n"
    assert isinstance(_lookup_error(errno.ENOENT, trace, 2), ConfirmedMiss) is miss


def test_environment_list_reaches_helper(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    urls = "https://first.invalid/  https://second.invalid/"
    monkeypatch.setenv("DEBUGINFOD_URLS", urls)
    calls = []
    def run(command: list[str], *, env: dict[str, str], capture_output: bool,
            timeout: int, check: bool) -> subprocess.CompletedProcess[bytes]:
        calls.append(env["DEBUGINFOD_URLS"])
        return subprocess.CompletedProcess(command, 0, os.fsencode(fixture("fixture.debug")), b"")
    monkeypatch.setattr(subprocess, "run", run)
    api = Equanimity.for_backend("cfgfast")
    image = api.load(MapRequest(fixture("fixture.runtime"), debug_store=tmp_path,
                                debuginfod=Debuginfod.ENVIRONMENT))
    flow = api.cfg(image)
    assert flow.root is not None and flow.root.mapped + 16 in {f.entry.mapped for f in flow.functions}
    assert calls == [urls]
