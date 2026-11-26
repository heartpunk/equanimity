from __future__ import annotations

import os
import sys
from pathlib import Path
import pytest

if __name__ == "__main__":
    sys.exit(pytest.main(["-q", str(Path(os.environ["TEST_SRCDIR"]) / os.environ["TEST_WORKSPACE"] / "tests"), *sys.argv[1:]]))
