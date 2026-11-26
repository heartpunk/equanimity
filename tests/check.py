import sys
from pathlib import Path
import pytest

if __name__ == "__main__":
    sys.exit(pytest.main(["-q", str(Path(__file__).resolve().parent), *sys.argv[1:]]))
