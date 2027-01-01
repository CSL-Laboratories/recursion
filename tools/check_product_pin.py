#!/usr/bin/env python3
"""Product-contract pin check: contract/PRODUCT.pin.json names exact csl-research bytes.

The product contract lives in csl-research; this repository only links to it by
repository, full commit, path and SHA-256 (D-044, CSL-585). Deterministic and
provider-free. Run from the repository root:

    python -X utf8 -B tools/check_product_pin.py
    python -X utf8 -B tools/check_product_pin.py --vault ../csl-research

The default run checks only the pin's shape. --vault reads the pinned blob from a
local csl-research clone and compares its SHA-256; it never touches the network.
A pass does not accept, admit or bind the contract.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import stat
import subprocess
import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PIN = ROOT / "contract" / "PRODUCT.pin.json"

FORMAT = "csl-product-pin/v1"
REPOSITORY = "CSL-Laboratories/csl-research"
KEYS = {"format", "status", "repository", "path", "commit", "sha256", "claim", "limitations"}
PINNED_FIELDS = ("path", "commit", "sha256", "claim")
COMMIT = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
GIT_TIMEOUT_SECONDS = 60
MAX_PIN_BYTES = 1 << 20
# With these set, git would read a repository other than the --vault clone, or edited history.
GIT_REPO_ENV = frozenset({
    "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR", "GIT_NAMESPACE",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_GRAFT_FILE", "GIT_SHALLOW_FILE", "GIT_REPLACE_REF_BASE",
})


def _unsafe_text(text: str) -> bool:
    """True when text holds a control character (NUL included) or a lone surrogate."""
    return any(unicodedata.category(char) in ("Cc", "Cs") for char in text)


def _printable(text: object) -> str:
    """One line of printable ASCII: every console can encode it and no value can forge a line."""
    return "".join(char if " " <= char <= "~" else ascii(char)[1:-1] for char in str(text))


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("a JSON object repeats a key")
    return result


def _finite(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"{token} is not a finite JSON number")
    return value


def read_pin(path: Path) -> object:
    """Decode the pin from one bounded regular file; raise OSError or ValueError for anything else."""
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise OSError("the pin is not a regular file")
    with path.open("rb") as stream:
        data = stream.read(MAX_PIN_BYTES + 1)
    if len(data) > MAX_PIN_BYTES:
        raise ValueError(f"the pin is larger than {MAX_PIN_BYTES} bytes")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_unique,
                          parse_constant=_finite, parse_float=_finite)
    except RecursionError:
        raise ValueError("the pin is nested too deeply") from None


def errors(pin: object) -> list[str]:
    """Return every reason the pin is malformed; empty means the shape is valid."""
    # json.loads makes exact types only; a subclass could compare equal to whatever is expected.
    if type(pin) is not dict:
        return ["pin must be a JSON object"]
    if any(type(key) is not str for key in pin):
        return ["pin keys must be strings"]
    out = []
    missing = sorted(KEYS - pin.keys())
    extra = sorted(pin.keys() - KEYS)
    if missing:
        out.append(f"missing keys: {', '.join(missing)}")
    if extra:
        out.append(f"unknown keys: {', '.join(extra)}")
    if type(pin.get("format")) is not str or pin["format"] != FORMAT:
        out.append(f"format must be {FORMAT!r}")
    if type(pin.get("repository")) is not str or pin["repository"] != REPOSITORY:
        out.append(f"repository must be {REPOSITORY!r}")
    limitations = pin.get("limitations")
    if type(limitations) is not str or not limitations.strip():
        out.append("limitations must be a non-empty string")

    status = pin.get("status") if type(pin.get("status")) is str else None
    if status == "awaiting":
        for key in PINNED_FIELDS:
            if pin.get(key) is not None:
                out.append(f"{key} must be null while status is awaiting")
    elif status == "pinned":
        path = pin.get("path")
        if type(path) is not str or not path:
            out.append("path must be a non-empty string")
        else:
            parts = path.split("/")
            if path.startswith("/") or "\\" in path or {"", ".", ".."} & set(parts):
                out.append("path must be a relative posix path inside the repository")
            if _unsafe_text(path):
                out.append("path must not contain control characters or lone surrogates")
        if type(pin.get("commit")) is not str or not COMMIT.fullmatch(pin["commit"]):
            out.append("commit must be a full 40-hex lowercase SHA")
        if type(pin.get("sha256")) is not str or not SHA256.fullmatch(pin["sha256"]):
            out.append("sha256 must be 64 lowercase hex characters")
        claim = pin.get("claim")
        if type(claim) is not str or not claim.strip():
            out.append("claim must be a non-empty string")
    else:
        out.append("status must be 'awaiting' or 'pinned'")
    return out


def vault_errors(pin: dict, vault: Path) -> list[str]:
    """Compare the pinned blob in a local csl-research clone with the pinned SHA-256."""
    if pin.get("status") != "pinned":
        return []
    spec = f"{pin['commit']}:{pin['path']}"
    env = {key: value for key, value in os.environ.items() if key.upper() not in GIT_REPO_ENV}
    env["GIT_NO_LAZY_FETCH"] = "1"  # a partial clone must not fetch the blob it lacks
    try:
        blob = subprocess.run(
            ["git", "--no-replace-objects", "-C", str(vault), "cat-file", "blob", spec],
            check=True,
            env=env,
            capture_output=True,
            timeout=GIT_TIMEOUT_SECONDS,
        ).stdout
    except subprocess.TimeoutExpired:
        return [f"cannot read {spec!a} from {str(vault)!a}: git timed out after {GIT_TIMEOUT_SECONDS} seconds"]
    except ValueError as exc:
        # A NUL byte or a lone surrogate in the path or the vault cannot be passed to git.
        return [f"cannot read {spec!a} from {str(vault)!a}: {_printable(exc)}"]
    except (OSError, subprocess.CalledProcessError) as exc:
        detail = exc.stderr.decode("utf-8", "replace").strip() if hasattr(exc, "stderr") else exc
        # Windows hands a lone surrogate to git instead of raising ValueError, so escape here too.
        return [_printable(f"cannot read {spec} from {vault}: {detail}")]
    digest = hashlib.sha256(blob).hexdigest()
    if digest != pin["sha256"]:
        return [f"sha256 mismatch for {spec}: pinned {pin['sha256']}, vault has {digest}"]
    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pin", type=Path, default=PIN)
    parser.add_argument("--vault", type=Path, help="local csl-research clone to verify bytes")
    args = parser.parse_args(argv)

    try:
        pin = read_pin(args.pin)
    except (OSError, ValueError) as exc:
        print(_printable(f"FAIL: cannot read {args.pin}: {exc}"))
        return 1
    problems = errors(pin)
    if not problems and args.vault is not None:
        problems = vault_errors(pin, args.vault)
    if problems:
        for problem in problems:
            print(_printable(f"FAIL: {problem}"))
        return 1
    print(f"PASS: product pin is {pin['status']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
