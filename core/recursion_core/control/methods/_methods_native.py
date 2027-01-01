"""Optional encoding of wide control payloads. Python defines every refusal."""

import os
import re


# The wheel accepts integral floats outside the control profile. In RFC
# 8785 text these have either a positive exponent or at least 16 integer
# digits. In an array or object a number follows '[', ',' or ':' directly.
# Inspect the actual bytes, avoiding a separate walk of mutable input.
# A matching string or safe 16-digit integer just takes the Python path.
_LONG_INTEGER = re.compile(br'[\[,:]-?[0-9]{16}')


def try_native(value):
    """Return text for a supported top-level container, otherwise None."""
    if os.environ.get('RECURSION_NATIVE') == '0':
        return None

    # Use the shared, cached _native.probe() admission, including the build,
    # fork, free-threading and shadow checks. Never cache the operation here.
    from recursion_core.plugin_security import _native_dispatch as dispatch

    encode = dispatch.impl('jcs_canonicalize')
    if encode is dispatch._canonicalize:
        return None
    try:
        raw = encode(value, profile=dispatch.RFC)
        if type(raw) is not bytes or b'e+' in raw or _LONG_INTEGER.search(raw):
            return None
        return raw.decode('utf-8')
    except ValueError:
        # Native size limits, subclasses and invalid input all need the
        # original validation order and NoCanonicalText reason.
        return None
