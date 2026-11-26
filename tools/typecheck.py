"""Run the locked checker on every declared project source in Bazel runfiles."""
import os
from pathlib import Path
import subprocess
import sys


def main() -> int:
    runfiles = Path(os.environ["TEST_SRCDIR"])
    project = runfiles / os.environ["TEST_WORKSPACE"]
    checker, = runfiles.glob("*equanimity_runtime/mypy")
    # These Bazel imports sit outside the interpreter's installed site-packages.
    extras = [str(path) for path in checker.parent.glob("site*") if (path / "ayxg").is_dir()]
    extras.extend(str(path) for path in checker.parent.glob("testsite*") if (path / "hypothesis").is_dir())
    sources = sys.argv[1:]
    subprocess.run([str(checker), "--version"], check=True)
    return subprocess.run(
        [str(checker), "--config-file=mypy.ini", "--python-executable", sys.executable,
         "--cache-dir", os.environ["TEST_TMPDIR"], *sources],
        env={**os.environ, "MYPYPATH": os.pathsep.join(extras)},
        cwd=project,
        check=False,
    ).returncode


if __name__ == "__main__":
    sys.exit(main())
