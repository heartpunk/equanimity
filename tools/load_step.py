"""Load an image and emit Equanimity's step relation for one linked address."""

import argparse
import json
import os
from pathlib import Path

from equanimity import Equanimity, LoadRequest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("address", type=lambda value: int(value, 0))
    args = parser.parse_args()
    path = Path(os.environ.get("BUILD_WORKING_DIRECTORY", ".")) / args.image
    api = Equanimity()
    image = api.load(LoadRequest(path))
    print(json.dumps(api.step(image, args.address).to_data()))


if __name__ == "__main__":
    main()
