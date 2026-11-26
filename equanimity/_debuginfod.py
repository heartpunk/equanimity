"""Opt-in, single-origin debuginfod lookup with a process-wide deadline per request."""
from enum import StrEnum
import logging
import os
from pathlib import Path
import subprocess
import sys

log = logging.getLogger(__name__)


class Debuginfod(StrEnum):
    OFF = "off"
    ENVIRONMENT = "environment"
    DEBIAN = "debian"
    UBUNTU = "ubuntu"
    FEDORA = "fedora"
    ARCH = "arch"
    NIXPKGS = "nixpkgs"


_PRESETS = {
    Debuginfod.DEBIAN: "https://debuginfod.debian.net/",
    Debuginfod.UBUNTU: "https://debuginfod.ubuntu.com/",
    Debuginfod.FEDORA: "https://debuginfod.fedoraproject.org/",
    Debuginfod.ARCH: "https://debuginfod.archlinux.org/",
    Debuginfod.NIXPKGS: "http://127.0.0.1:1949",
}


def endpoint(choice: Debuginfod) -> str | None:
    if choice == Debuginfod.OFF:
        return None
    if choice == Debuginfod.ENVIRONMENT:
        urls = os.environ.get("DEBUGINFOD_URLS", "").split()
        if not urls:
            log.warning("debuginfod: DEBUGINFOD_URLS is unset or empty")
            return None
        # The library queries a list concurrently. Send the ID to one origin.
        return urls[0]
    return _PRESETS[choice]


def resolve(identity: str, url: str) -> Path | None:
    helper = Path(__file__).with_name("_debuginfod_client.py")
    try:
        result = subprocess.run(
            [sys.executable, str(helper), identity],
            env={**os.environ, "DEBUGINFOD_URLS": url, "DEBUGINFOD_MAXTIME": "12",
                 "DEBUGINFOD_RETRY_LIMIT": "0"},
            capture_output=True, timeout=15, check=False,
        )
    except subprocess.TimeoutExpired:
        log.warning("debuginfod: lookup timed out")
        return None
    except OSError as error:
        log.warning("debuginfod: client unavailable: %s", error)
        return None
    if result.returncode == 2:
        log.warning("debuginfod: no debuginfo found for %s", identity)
        return None
    if result.returncode or not result.stdout:
        log.warning("debuginfod: lookup unavailable: %s", os.fsdecode(result.stderr).strip())
        return None
    return Path(os.fsdecode(result.stdout))
