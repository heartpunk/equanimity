"""Print a small summary of the selected CFG backend's result."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from equanimity import Equanimity, LoadRequest, MapRequest, exact_symbol_inventory_policy


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--cfg-backend", required=True, choices=("bullshit", "cfgfast"))
    parser.add_argument("--comparison-symbol", action="append", help="symbol for the comparison inventory")
    parser.add_argument("--debug-symbols", type=Path)
    args = parser.parse_args()
    summary: dict[str, object]
    if args.cfg_backend == "cfgfast":
        if args.comparison_symbol:
            parser.error("--comparison-symbol requires --cfg-backend=bullshit")
        fast = Equanimity.for_backend("cfgfast")
        flow = fast.cfg(fast.load(MapRequest(args.artifact, debug_symbols=args.debug_symbols)))
        summary = {"backend": "cfgfast", "root": flow.root, "nodes": len(flow.graph.graph)}
    else:
        if not args.comparison_symbol or args.debug_symbols:
            parser.error("the comparison backend requires --comparison-symbol and accepts no debug companion")
        comparison = Equanimity.for_backend("bullshit")
        policy = exact_symbol_inventory_policy(tuple(args.comparison_symbol), open_transfers=True)
        catalog = comparison.cfg(comparison.load(LoadRequest(args.artifact, policy)))
        summary = {"backend": "bullshit", "roots": list(catalog.graph["roots"]),
                   "occurrences": len(catalog.occurrences)}
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
