"""Run the locked checker on every declared project source in Bazel runfiles."""
import os
from pathlib import Path
import subprocess
import sys


def main() -> int:
    runfiles = Path(os.environ["TEST_SRCDIR"])
    project = runfiles / os.environ["TEST_WORKSPACE"]
    checker, = runfiles.glob("*equanimity_runtime/mypy")
    sources = sorted(
        str(path.relative_to(project))
        for directory in ("equanimity", "tests", "tools")
        for path in (project / directory).rglob("*.py")
        if path.is_symlink() or path.stat().st_size
    )
    return subprocess.run(
        [str(checker), "--config-file=mypy.ini", "--python-executable", sys.executable,
         "--cache-dir", os.environ["TEST_TMPDIR"], *sources],
        cwd=project,
        check=False,
    ).returncode


if __name__ == "__main__":
    sys.exit(main())
