"""Print a small summary of the selected CFG backend's result."""
from __future__ import annotations

import argparse
import sys
import json
from pathlib import Path

from equanimity import Debuginfod, Equanimity, LoadRequest, MapRequest, exact_symbol_inventory_policy


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--cfg-backend", required=True, choices=("bullshit", "cfgfast"))
    parser.add_argument("--comparison-symbol", action="append", help="symbol for the comparison inventory")
    parser.add_argument("--debug-symbols", type=Path)
    parser.add_argument("--debug-store", type=Path, help="local directory containing .build-id")
    parser.add_argument("--debuginfod", type=Debuginfod, choices=list(Debuginfod), default=Debuginfod.OFF,
                        help="bare flag uses all configured DEBUGINFOD_URLS endpoints; =PRESET selects the binary origin")
    args = parser.parse_args(["--debuginfod=environment" if arg == "--debuginfod" else arg
                              for arg in sys.argv[1:]])
    summary: dict[str, object]
    if args.cfg_backend == "cfgfast":
        if args.comparison_symbol:
            parser.error("--comparison-symbol requires --cfg-backend=bullshit")
        fast = Equanimity.for_backend("cfgfast")
        request = MapRequest(args.artifact, debug_symbols=args.debug_symbols,
                             debug_store=args.debug_store or Path("/usr/lib/debug"), debuginfod=args.debuginfod)
        flow = fast.cfg(fast.load(request))
        summary = {"backend": "cfgfast", "root": flow.root.mapped if flow.root else None, "functions": len(flow.functions)}
    else:
        if not args.comparison_symbol or args.debug_symbols or args.debug_store or args.debuginfod != Debuginfod.OFF:
            parser.error("the comparison backend requires --comparison-symbol and accepts no debug companion")
        comparison = Equanimity.for_backend("bullshit")
        policy = exact_symbol_inventory_policy(tuple(args.comparison_symbol), open_transfers=True)
        catalog = comparison.cfg(comparison.load(LoadRequest(args.artifact, policy)))
        summary = {"backend": "bullshit", "roots": list(catalog.graph["roots"]),
                   "occurrences": len(catalog.occurrences)}
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
