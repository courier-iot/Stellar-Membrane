"""Stellar Membrane - home network security monitor hub."""
import os

_here = os.path.dirname(os.path.abspath(__file__))


def _read_version():
    for p in (os.path.join(_here, "..", "..", "VERSION"), os.path.join(_here, "VERSION")):
        try:
            with open(p, "r", encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            continue
    return "1.0.0"


__version__ = _read_version()
