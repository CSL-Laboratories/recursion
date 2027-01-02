"""One rule for every string a settings file gives the record or the output.

``observe`` copies a model name, an approval mode, a sandbox mode, MCP server names and
the program name of an MCP command. Each passes this rule first:

* a model name has the model-name shape (letters, digits and ``. _ : / -``, 64
  characters at most) and is not equal to, and does not contain, another string value of
  4 characters or more anywhere in the same file;
* an approval or sandbox mode is kept only when it is a word of the lists below, else
  ``unknown``;
* a server name or a program name has the shape letters, digits, ``. _ -``, 64
  characters at most;
* a value is withheld whatever its field when it is key-shaped (``credential_shaped``):
  it starts with a known credential prefix, or a part of it between ``/ : @ ? # & = ,``
  or a space is 20 characters or more and starts with one, or it holds an AWS access key
  id (``AKIA`` or ``ASIA`` and 16 capitals or digits, compared with case, anywhere in the
  value), or it holds a random run.

A random run: inside a token of 20 or more characters drawn from letters, digits and
``- _ . + / =``, an unbroken run of 10 or more letters and digits whose class runs (a
lowercase word with an optional capital, an uppercase run, a digit run) are on average
shorter than 4 characters. Words, camel case, dates and version numbers have long class
runs; hex and base64 keys change class every two characters or so. A long harmless value
that looks random (a git hash, a UUID-like id, a run such as ``OpenAIGPT4xyz`` in a
long token) is withheld too: that is the rule's cost. A key of one class only (all
lowercase letters, or all digits) is not caught by the shape, only by its prefix.

The Codex ``[profiles.*]`` tables may repeat the top-level model; such a copy is not
counted as another value (``model_others``).

A withheld value is replaced by the plain word ``withheld``; no part of it is kept.

A value outside ASCII is also read as it looks: compatibility letters folded (NFKC), invisible characters taken
out, compared without case. So no zero-width character or full-width letter hides a credential prefix. A value that
is not an exact ``str`` is withheld: a subclass can answer the checks with another text than it prints.

``toml_keys_bounded`` is asked before a settings file is given to ``tomllib``, whose work grows with the square of
the parts in one dotted key and which has no limit of its own on the older supported interpreters.
"""

from __future__ import annotations

import math
import re
import unicodedata

WITHHELD = "withheld"
UNKNOWN = "unknown"

# Value prefixes of common keys and tokens, compared without case.
CREDENTIAL_PREFIXES = (
    "sk-", "sk_", "pk_", "rk_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
    "glpat-", "xoxa-", "xoxb-", "xoxp-", "xoxs-", "aiza", "hf_", "npm_",
    "pypi-", "eyj", "xai-", "gsk_", "r8_", "pplx-", "nvapi-", "sg.", "ya29.", "glsa_", "dop_v1_",
    "shpat_", "whsec_", "xapp-", "xoxe",
)
# An AWS access key id: AKIA (a long-term key) or ASIA (a temporary one), then 16 capitals or digits, compared WITH
# case, wherever it stands in the value (after a separator, in quotes, inside an address, or glued to other text).
# Compared without case at the start only, "akia" and "asia" withheld every word that starts that way (asia-east1,
# Asiago) and missed a key id after a "-", "_" or "." (CSL-952). The cost: a run of capitals that holds AKIA or ASIA
# and 16 more capitals or digits is withheld too.
_AWS_KEY_ID = re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")
APPROVAL_WORDS = frozenset({"untrusted", "on-failure", "on-request", "never"})
SANDBOX_WORDS = frozenset({"read-only", "workspace-write", "danger-full-access"})

_MODEL_SHAPE = re.compile(r"[A-Za-z0-9._:/-]{1,64}")
_NAME_SHAPE = re.compile(r"[A-Za-z0-9._-]{1,64}")
_MIN_SHARED = 4
_PARTS = re.compile(r"[/:@?#&=,\s]+")
_MIN_PART = 20
_TOKEN = re.compile(r"[A-Za-z0-9_.+/=-]{20,}")
_RUN = re.compile(r"[A-Za-z0-9]{10,}")
_CLASS_RUN = re.compile(r"[A-Z]?[a-z]+|[A-Z]+|[0-9]+")
_WORD_MEAN = 4
_PLAIN_CAP = 4096  # characters outside ASCII are folded up to this length; a longer value is withheld unread
# Shown as nothing, but not in the category Cf: grapheme joiner, Hangul fillers, Khmer and Mongolian marks, selectors.
_BLANK = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u3164\ufe00-\ufe0f\uffa0\U000e0100-\U000e01ef]")
MAX_KEY_PARTS = 64
# Strings and comments, each read once from its first mark to its end or, when it has none, as far as it could go.
_TOML_TEXT = re.compile(
    r'"""(?:[^"\\]|\\.|"(?!""))*+(?:"{3,5})?'
    r"|'''(?:[^']|'(?!''))*+(?:'{3,5})?"
    r'|"(?:[^"\\\n]|\\[^\n])*+"?'
    r"|'[^'\n]*+'?"
    r"|#[^\n]*+", re.DOTALL)
_TOML_LONG_KEY = re.compile(r"(?<![A-Za-z0-9_-])(?:[A-Za-z0-9_-]++[ \t]*+\.[ \t]*+){%d}" % MAX_KEY_PARTS)


def finite_float(text: str) -> float:
    """Reject both nonstandard JSON constants and exponents that overflow a float."""
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("nonfinite number")
    return value


def toml_keys_bounded(text: str) -> bool:
    """True when no dotted key or table name in ``text`` has more than ``MAX_KEY_PARTS`` parts. One pass."""

    bare = _TOML_TEXT.sub(lambda found: "" if found.group()[0] == "#" else "s", text)
    return _TOML_LONG_KEY.search(bare) is None


def _as_it_looks(value: str) -> str:
    folded = unicodedata.normalize("NFKC", value)
    return "".join(char for char in _BLANK.sub("", folded) if unicodedata.category(char) != "Cf")


def credential_shaped(value: str) -> bool:
    """True when ``value`` looks like a key, as written or as it looks, or is not an exact ``str``."""

    if type(value) is not str:
        return True
    if _shaped(value):
        return True
    if value.isascii():
        return False
    return len(value) > _PLAIN_CAP or _shaped(_as_it_looks(value))


def _shaped(value: str) -> bool:
    folded = value.casefold()
    if folded.startswith(CREDENTIAL_PREFIXES) or _AWS_KEY_ID.search(value):
        return True
    for part in _PARTS.split(folded):
        if len(part) >= _MIN_PART and part.startswith(CREDENTIAL_PREFIXES):
            return True
    return random_shaped(value)


def random_shaped(value: str) -> bool:
    """True when a token of 20 or more characters holds a run whose class runs average under 4."""

    for token in _TOKEN.finditer(value):
        for run in _RUN.finditer(token.group()):
            text = run.group()
            if len(text) < _WORD_MEAN * len(_CLASS_RUN.findall(text)):
                return True
    return False


def _strings(values):
    """Return an iterator or None for a scalar or a buffer masquerading as a collection."""
    if isinstance(values, (str, bytes, bytearray, memoryview)):
        return None
    try:
        return iter(values)
    except TypeError:
        return None


def model_allowed(value: str, others) -> bool:
    """True when ``value`` is an allowed model name (distinct from ``WITHHELD``).

    ``others`` is a collection of strings. One string is not: read as its letters, it would hide what it holds.
    """

    if credential_shaped(value) or not _MODEL_SHAPE.fullmatch(value):
        return False
    others = _strings(others)
    if others is None:
        return False
    for other in others:
        if type(other) is not str:
            return False
        if len(other) >= _MIN_SHARED and other in value:
            return False
    return True


def model_value(value: str, others) -> str:
    """The model name, or ``withheld``. ``others`` are the file's other string values."""

    return value if model_allowed(value, others) else WITHHELD


def mode_value(value: str, words) -> str:
    """An approval or sandbox mode from ``words``, a collection of whole words, else ``unknown``."""

    if credential_shaped(value):
        return UNKNOWN
    words = _strings(words)
    if words is None:
        return UNKNOWN
    matched = False
    for word in words:
        if type(word) is not str:
            return UNKNOWN
        if value == word:
            matched = True
    return value if matched else UNKNOWN


def name_value(value: str) -> str:
    """A server name or a program name, or ``withheld``."""

    if credential_shaped(value) or not _NAME_SHAPE.fullmatch(value):
        return WITHHELD
    return value


def model_others(parsed: dict, model: str) -> list:
    """The file's other string values for ``model_value``, without a profile's copy of the model."""

    others = string_values(parsed, skip="model")
    profiles = parsed.get("profiles")
    if type(profiles) is not dict:
        return others
    copies = sum(1 for profile in profiles.values()
                 if type(profile) is dict and profile.get("model") == model)
    if not copies:
        return others
    kept = []
    for value in others:
        if copies and value == model:
            copies -= 1
        else:
            kept.append(value)
    return kept


def string_values(data, skip=None) -> list:
    """Every string value in ``data`` (not the keys), except the one object ``skip`` at the top."""

    found = []
    stack = [data]
    first = True
    while stack:
        item = stack.pop()
        if type(item) is dict:
            for key, value in item.items():
                if first and key == skip:
                    continue
                stack.append(value)
        elif type(item) is list:
            stack.extend(item)
        elif type(item) is str:
            found.append(item)
        first = False
    return found
