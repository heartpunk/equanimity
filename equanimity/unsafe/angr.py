"""Explicit access to the live analysis for inspection outside the supported API."""
from angr.analyses.cfg.cfg_fast import CFGFast

from .._cfgfast import _backing
from ..discovery import Discovery


def raw_cfgfast(discovery: Discovery) -> CFGFast:
    """Return the live analysis. Mutating it makes subsequent behavior undefined."""
    try:
        return _backing[discovery]
    except KeyError:
        raise ValueError("this Discovery has no live CFGFast backing") from None
