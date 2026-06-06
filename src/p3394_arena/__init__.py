"""P3394 Arena runtime package.

This package hosts the standalone ``arena`` service entry point.  The durable
Arena manager/model/store implementation is intentionally separate from this
runtime surface and may be supplied later by ``p3394.arena``.
"""

from __future__ import annotations

from p3394 import __version__ as __version__

__all__ = ["__version__"]
