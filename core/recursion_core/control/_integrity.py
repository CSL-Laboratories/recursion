"""Strict JSON for the control plane's readers. Standard library only.

``loads`` is JSON as RFC 8259 and I-JSON (RFC 7493) keep it: a repeated key in one object, a non-finite
number (``NaN``, ``Infinity``, ``1e999``) and a lone surrogate are each refused with ValueError, never
repaired by keeping the last key or the nearest float. Last-key-wins would let two readers of one frame see
two different requests. ``control/operator_reads_socket.py`` keeps its own copy of these rules, since that
module imports nothing outside the standard library and its own package's reads modules. Its parser works
on decoded ``str`` text. Here, ``loads()`` also decodes ``bytes`` and ``bytearray`` inputs as UTF-8.

The control package's four lazily read modules (``api``, ``codex_config``, ``mcp_tools``, ``registry``) do not
import this one, so reading the package's names leaves the same module attributes as before
(``control/tests/test_lazy_package_imports.py``).
"""

from __future__ import annotations

import json
import math
import re

__all__ = ["loads"]

# A JSON escape in the range \uD800-\uDFFF, or such a code point itself: the only ways a lone surrogate gets in.
_SURROGATE = re.compile("\\\\u[dD][89a-fA-F]|[\ud800-\udfff]")


def _pairs(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate_key")
    return out


def _constant(name):
    raise ValueError(f"non_finite: {name}")


def _float(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("non_finite")
    return value


def loads(text):
    """One JSON text, strictly: a repeated key, a non-finite number or a lone surrogate raises ValueError."""
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8")
    value = json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant, parse_float=_float)
    if (not text.isascii() or "\\u" in text) and _SURROGATE.search(text):
        json.dumps(value, ensure_ascii=False).encode("utf-8")  # a lone surrogate raises UnicodeEncodeError here
    return value
