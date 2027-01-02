"""Private journal persistence, snapshot, and validation guards for ``cua_escrow``.

Also names the secrets of an accessibility tree for ``computer_use`` (``key_holds_secret``, ``is_secret_marker``).
"""
from __future__ import annotations

import contextlib
import hmac
import json
import os
import re
import stat
from collections.abc import Mapping
from itertools import islice
from pathlib import Path

from recursion_core.hostos import _read_bounded_fd

_ORIG_PATH_READ_BYTES = Path.read_bytes

_SECRET_ROLES = frozenset({
    "password", "passwordtext", "passwordfield", "securetext", "secureinput", "axsecuretextfield",
    "pin", "passcode", "secret",
})
_SECRET_SUBSTR = ("password", "passwd", "passphrase", "passcode", "secure", "secret", "credential", "token")
_SECRET_WORDS = frozenset({"pin", "secret", "password", "passcode", "secure", "credential", "token"})
_SECRET_STATE_WORDS = _SECRET_WORDS | frozenset({"sensitive", "protected"})
_SECRET_KEY_RE = re.compile(r"_bearer_|_(?:user)?pin(?:code|number)?s?_|(?:otp|ssn|cvv|cvc)(?:code|number)?s?_")
_SECRET_KEY_SUBSTR = _SECRET_SUBSTR + ("pwd", "apikey", "privatekey", "cookie")
# An identifier or a label that names one of these holds it. Not "cookie": that is nearly always a consent banner.
_SECRET_ID_SUBSTR = ("pwd", "apikey", "privatekey")
_SECRET_LABEL_RE = re.compile(r"\b(?:(?:api|private)[ _-]?keys?|t?otps?|cvv2?|cvc2?|ssn|pwd|pins)\b")
_MAX_SNAPSHOT_ITEMS = 100_000  # over a whole snapshot: shared containers would otherwise be walked 2**depth times
_MAX_TRUSTED_ISSUERS = 1024
_DICT_ITEMS = type({}.items())
# Words that only contain a secret one. They are left out of a key; its other words are still judged.
_ORDINARY_WORD_RE = re.compile(r"(?:de|pre)?tokeni[sz](?:e|ed|er|ers|es|ing|ation)|secretar(?:y|ies|ial|iat)|insecure")
# Each form below describes a WHOLE key, word by word and in order. A key with any other word, or with these words in
# another order ("session_tokens_in_cache", "user_tokens_used_for_sign_in"), has no form and stays secret.
_MEASURE = (
    r"(?:count|counter|type|kind|limit|length|len|size|budget|usage|used|total|index|offset|rate|ttl"
    r"|expiry|expires|expiration)s?_"
)
_MEASURES = r"_?" + _MEASURE + r"(?:" + _MEASURE + r")*(?:at_)?"
_PER = r"per_(?:second|minute|min|hour|day|month|request|turn|session|run)_"
_USAGE = (
    r"(?:reasoning|thinking|cached?|input|output|prompt|completion|prediction|total|max|min|num|counts?|used|remaining"
    r"|budget|billable|billed|audio|image|video|text|context)_"
)
_USAGE_DETAIL = r"(?:read|write|creation|accepted|rejected|new|estimated|average|avg|daily|monthly)_"
_COUNTED = r"(?:candidates|thoughts|content|tool_use)_"  # only before "token_count"
# A session, a request and so on may own a counter, but only if a usage word follows ("session_input_tokens").
_OWNER = r"(?:(?:session|turn|run|request|model|response)_(?=" + _USAGE + r"))?"
_ORDINARY_TOKEN_RE = re.compile(
    r"_" + _OWNER + r"(?:" + _USAGE_DETAIL + r")*" + _USAGE + r"(?:" + _USAGE_DETAIL + r"|" + _USAGE + r")*"
    r"tokens_(?:details?_|to_sample_|remaining_|in_|out_|" + _PER + r")?"
    r"|_" + _OWNER + r"(?:" + _USAGE_DETAIL + r"|" + _USAGE + r"|" + _COUNTED + r")*"
    r"tokens?" + _MEASURES + r"(?:" + _PER + r")?"
    r"|_tokens_(?:in|out|input|output|prompt|completion|reasoning|remaining|billed|cache_read|cache_write)_"
    r"|_tokens?_" + _PER + r"|_(?:in|out)_tokens_"
)
_ORDINARY_COOKIE_RE = re.compile(
    r"_(?:cookie|otp|cvv)s?" + _MEASURES
    + r"|_(?:(?:is|has|show|hide|data|aria)_)?cookies?_?(?:(?:consent|policy|banner|notice|settings|enabled)_)+"
)
# "pin_to_taskbar" and "pin_tab" are the verb of a window or tab, "pin_length" measures, and "map_pins" are markers.
_PIN_TARGET = (
    r"(?:task|taskbar|bar|top|bottom|left|right|tabs?|windows?|panels?|side|sidebar|toolbar|dock|menu|shelf|items?"
    r"|icons?|tiles?|buttons?|columns?|rows?|apps?|desktop|state|position)_"
)
_ORDINARY_PIN_RE = re.compile(
    r"_(?:(?:aria|btn|button|can|data|is|menu|should|toggle)_)*pins?_(?=[a-z])"
    r"(?:" + _PIN_TARGET + r")*(?:to_(?:" + _PIN_TARGET + r"|(?:start|home)_)+)?"
    r"|_pins?_?(?:count|counter|length|len|size|limit|type|kind|index|total|ttl|expiry|expires|expiration)s?_(?:at_)?"
    r"|_map_pins_"
)


def _plain(text: str) -> str:
    """``text`` as it is read on screen: full-width letters folded, soft hyphens and zero-width characters removed."""
    if text.isascii():
        return text
    import unicodedata

    return "".join(ch for ch in unicodedata.normalize("NFKC", text) if unicodedata.category(ch) != "Cf")


def _key_words(key: str) -> str:
    """The words of ``key`` as "_a_b_" ("userPIN" -> "_user_pin_"), or "_" when the whole key is an ordinary one."""
    key = _plain(key)
    snake = re.sub(r"([a-z0-9])([A-Z])|([A-Z])(?=[A-Z][a-z])", r"\1\3_\2", key)
    words = [w for w in re.split(r"[^a-z]+", snake.lower()) if w]
    whole = "_" + "_".join(words) + "_"
    split = re.sub(r"(?<=[a-z])tokens_", "_tokens_", whole)  # "reasoningtokens" is judged like "reasoning_tokens"
    if key.isascii() and (
        _ORDINARY_TOKEN_RE.fullmatch(split) or _ORDINARY_COOKIE_RE.fullmatch(whole) or _ORDINARY_PIN_RE.fullmatch(whole)
    ):
        return "_"
    words = [w for w in words if not _ORDINARY_WORD_RE.fullmatch(w)]
    return "_" + "_".join(words) + "_" if words else "_"


def is_secret_marker(val: str, *, include_states: bool = False) -> bool:
    """True when ``val``, a role, an identifier or a label, names a secret."""
    val = _plain(val)
    low = val.strip().lower()
    compact = re.sub(r"[^a-z0-9]+", "", low)
    if re.fullmatch(r"[a-z0-9_.-]+", low):  # an identifier is judged like a key; a label ("PIN, length 4") is not
        val = _key_words(val)
        low = compact = val.replace("_", "")
        if _SECRET_KEY_RE.search(val) or any(tok in low for tok in _SECRET_ID_SUBSTR):
            return True
    elif _SECRET_LABEL_RE.search(low):
        return True
    if compact in _SECRET_ROLES or any(tok in low for tok in _SECRET_SUBSTR):
        return True
    words = {w.lower() for w in re.split(r"[^a-zA-Z0-9]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", val)) if w}
    return bool(words & (_SECRET_STATE_WORDS if include_states else _SECRET_WORDS))


def key_holds_secret(key: str, val: object) -> bool:
    """True when ``key`` names a secret and ``val`` is neither empty nor an explicit "false" flag."""
    words = _key_words(key)
    if not (_SECRET_KEY_RE.search(words) or any(tok in words.replace("_", "") for tok in _SECRET_KEY_SUBSTR)):
        return False
    kind = type(val)
    if val is None or kind is bool or kind is int or kind is float:
        return bool(val)
    if kind is str:
        return val != "" and val.strip().lower() not in ("false", "0", "no")
    if isinstance(val, (Mapping, list, tuple)):
        return len(val) > 0
    return True


def _read_flags() -> int:
    """Read-only, never through a link, and never waiting for the writer of a FIFO put there after the check."""
    return (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0))


def journal_bytes_match(path: Path, expected: bytes) -> bool | None:
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size != len(expected):
            return False
        fd = os.open(path, _read_flags())
        try:
            opened = os.fstat(fd)
            if (not stat.S_ISREG(opened.st_mode) or not os.path.samestat(st, opened)
                    or opened.st_size != len(expected)):
                return False
            return _read_bounded_fd(fd, len(expected)) == expected
        finally:
            os.close(fd)
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        return None


def no_dup_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key")
        out[k] = v
    return out


def atomic_replace_journal(
    path: Path,
    data: bytes,
    latch,
    *,
    committed: list[bool] | None = None,
    replace_with_retry,
    bytes_match,
    error_cls,
    taint_errnos: frozenset[int],
) -> None:
    import tempfile
    from importlib import import_module

    latch.check()
    try:
        dio = import_module("recursion_core.workspace._durable_io")
    except ModuleNotFoundError as exc:
        if exc.name != "recursion_core.workspace._durable_io":
            raise
        dio = None
    errors = (OSError, dio.DurableIOError) if dio is not None else (OSError,)
    tmp = None
    replaced = False
    dio_latch = dio.TaintLatch() if dio is not None else None
    try:
        stream = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
        tmp = Path(stream.name)
        with stream:
            if stream.write(data) != len(data):
                latch.tainted = True
                raise error_cls("E_CUA_JOURNAL_TAINTED")
            stream.flush()
            if dio is not None:
                dio.fsync_or_taint(stream.fileno(), latch=dio_latch)
            else:
                os.fsync(stream.fileno())
        if dio is not None:
            dio.replace_atomic(tmp, path, latch=dio_latch)
        else:
            replace_with_retry(tmp, path)
        replaced = True
        if committed is not None:
            committed[0] = True
        if dio is None and os.name == "posix":
            dir_fd = -1
            try:
                dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                os.fsync(dir_fd)
            finally:
                if dir_fd >= 0:
                    os.close(dir_fd)
    except BaseException as exc:
        if dio_latch is not None and isinstance(getattr(dio_latch, "taint_error", None), BaseException):
            latch.tainted = True
        if not replaced and tmp is not None:
            try:
                os.lstat(tmp)
            except OSError:
                # A missing or unstatable source leaves the rename outcome
                # uncertain. Latch first, even if reconciliation itself fails.
                latch.tainted = True
                if bytes_match(path, data) is True:
                    replaced = True
                    if committed is not None:
                        committed[0] = True
        elif replaced:
            latch.tainted = True
        if isinstance(exc, errors):
            if dio is not None and isinstance(exc, dio.DurableIOError):
                taint = getattr(exc, "code", None) == "E_DIO_TAINTED_EIO" or latch.tainted
            else:
                taint = exc.errno in taint_errnos or getattr(exc, "winerror", None) == 1117 or latch.tainted
            if taint:
                latch.tainted = True
                raise error_cls("E_CUA_JOURNAL_TAINTED") from exc
        raise
    finally:
        if tmp and not replaced:
            with contextlib.suppress(OSError):
                tmp.unlink(missing_ok=True)


def read_journal_payload(path: Path, latch, *, max_bytes: int, error_cls) -> bytes | None:
    try:
        if type(max_bytes) is not int or max_bytes < 0:
            raise ValueError("invalid journal size limit")
        try:
            st = path.stat(follow_symlinks=False)
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            raise ValueError("invalid journal file")
        # Preserve the class-level read fault hook. An individual path
        # subclass cannot redirect normal reads away from the checked fd.
        if Path.read_bytes is not _ORIG_PATH_READ_BYTES:
            try:
                raw = Path.read_bytes(path)
            except FileNotFoundError:
                return None
        else:
            fd = os.open(path, _read_flags())
            try:
                opened = os.fstat(fd)
                if (not stat.S_ISREG(opened.st_mode) or not os.path.samestat(st, opened)
                        or opened.st_size > max_bytes):
                    raise ValueError("invalid opened journal")
                raw = _read_bounded_fd(fd, max_bytes)
            finally:
                os.close(fd)
        if len(raw) > max_bytes:
            raise ValueError("oversized journal")
        return raw
    except (OSError, ValueError) as exc:
        latch.tainted = True
        raise error_cls("E_CUA_JOURNAL_TAINTED") from exc


def parse_journal_data(raw: bytes, expected_keys, state_enum, check_snapshot, latch, error_cls):
    try:
        data = json.loads(raw, object_pairs_hook=no_dup_pairs)
        if (not isinstance(data, dict) or data.keys() != {"counts", "states"}
                or not isinstance(data.get("counts"), dict)
                or not isinstance(data.get("states"), dict)
                or expected_keys != data["counts"].keys()):
            raise ValueError
        states = {}
        for k, v in data["states"].items():
            if type(k) is not str or not k:
                raise ValueError
            states[k] = state_enum(v)
        counts = dict(data["counts"])
        check_snapshot(counts, states)
        return counts, states
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, error_cls) as exc:
        latch.tainted = True
        raise error_cls("E_CUA_JOURNAL_TAINTED") from exc


def _snapshot_name(key, error_cls):
    """``(key, folded name)``. A str subclass is read as the text it stores, not as what its ``__str__`` answers."""
    if issubclass(type(key), str):
        key = str.__str__(key)
        return key, key.casefold()
    try:
        return key, str.casefold(str(key))
    except Exception as exc:  # noqa: BLE001 - a key that cannot be named cannot be judged
        raise error_cls("E_CUA_SCHEMA_INVALID") from exc


def _snapshot_items(mapping, budget, error_cls):
    """The pairs of ``mapping``, charged to ``budget``; an endless or malformed ``items()`` is refused."""
    try:
        view = mapping.items()
        # A dict's own view is copied in one step, so another thread cannot tear it.
        items = list(view) if type(view) is _DICT_ITEMS else list(islice(view, budget[0] + 1))
    except Exception as exc:  # noqa: BLE001 - a foreign mapping may raise anything
        raise error_cls("E_CUA_SCHEMA_INVALID") from exc
    budget[0] -= len(items)
    if budget[0] < 0 or any(type(pair) is not tuple or len(pair) != 2 for pair in items):
        raise error_cls("E_CUA_SCHEMA_INVALID")
    return items


def snapshot_value(value, *, token_types, blocked, error_cls, depth=0, proof=False, budget=None):
    if budget is None:
        budget = [_MAX_SNAPSHOT_ITEMS]
    if depth > 40:
        raise error_cls("E_CUA_SCHEMA_INVALID")

    def copied(item, inner_proof):
        return snapshot_value(item, token_types=token_types, blocked=blocked, error_cls=error_cls,
                              depth=depth + 1, proof=inner_proof, budget=budget)

    def checked(mapping):
        for key, item in _snapshot_items(mapping, budget, error_cls):
            key, name = _snapshot_name(key, error_cls)
            if any(word in name for word in blocked):
                raise error_cls("E_CUA_PERCEPTUAL_ONLY" if proof else "E_CUA_CLIENT_HASH")
            yield key, copied(item, proof or name in ("crop_digest", "identity"))

    if isinstance(value, token_types):
        value = vars(value)
    if not isinstance(value, Mapping) and hasattr(value, "__dict__"):
        for _ in checked(vars(value)):
            pass
        if not isinstance(value, (list, tuple)):
            return value  # a sequence subclass also has items, which are checked and copied below
    if isinstance(value, Mapping):
        out = {}
        for key, item in checked(value):
            try:
                if key in out:  # two keys that hold the same text
                    raise ValueError("duplicate snapshot key")
                out[key] = item
            except Exception as exc:  # a foreign key can fail to hash or compare
                raise error_cls("E_CUA_SCHEMA_INVALID") from exc
        return out
    if isinstance(value, (list, tuple)):
        base = tuple if isinstance(value, tuple) else list
        try:
            # The stored items: a subclass's own __iter__ or copy could hide some. ``list.copy`` holds the
            # list's lock, so without a GIL a concurrent ``value[:] = ...`` cannot tear the snapshot.
            seq = list.copy(value) if base is list else list(tuple.__iter__(value))
        except (RuntimeError, TypeError) as exc:
            raise error_cls("E_CUA_SCHEMA_INVALID") from exc
        budget[0] -= len(seq)
        if budget[0] < 0:
            raise error_cls("E_CUA_SCHEMA_INVALID")
        return base([copied(item, proof) for item in seq])
    return value


def normalize_trusted_issuers(trusted_issuer_pubkeys, *, public_key_re, error_cls) -> frozenset[str]:
    if trusted_issuer_pubkeys is None:
        return frozenset()
    try:
        # A mapping is refused: its keys alone would pin an issuer whatever its value says ({key: False}).
        if isinstance(trusted_issuer_pubkeys, (str, bytes, bytearray, memoryview, Mapping)):
            raise TypeError
        listed = list(islice(trusted_issuer_pubkeys, _MAX_TRUSTED_ISSUERS + 1))
    except Exception as exc:  # noqa: BLE001 - a foreign iterable may raise anything
        raise error_cls("E_CUA_UNTRUSTED_ISSUER", "trusted issuers must be an iterable of keys") from exc
    if len(listed) > _MAX_TRUSTED_ISSUERS:
        raise error_cls("E_CUA_UNTRUSTED_ISSUER", "too many trusted issuers")
    for key in listed:
        if type(key) is not str or not (public_key_re.fullmatch(key) or re.fullmatch(r"ed25519:[0-9a-f]{32}", key)):
            raise error_cls("E_CUA_UNTRUSTED_ISSUER", "invalid issuer key")
    return frozenset(listed)


def norm_box(box):
    if isinstance(box, Mapping) and set(box) == {"x", "y", "width", "height"}:
        return {"x": box["x"], "y": box["y"], "w": box["width"], "h": box["height"]}
    return box


def check_box_match(expected, dpi, actual, scale, *, max_px_delta: int, error_cls) -> None:
    def scaled(value):
        # Round to nearest, ties to even, without losing the low bits of
        # a 62-bit product at a half-pixel boundary.
        whole, rem = divmod(value * dpi, scale)
        return whole + int(2 * rem > scale or (2 * rem == scale and whole % 2))

    expected, actual = norm_box(expected), norm_box(actual)
    if (not all(type(s) is int and 0 < s < 2**31 for s in (dpi, scale))
            or not all(isinstance(b, Mapping) and set(b) == {"x", "y", "w", "h"}
                       and all(type(v) is int and abs(v) < 2**31 for v in b.values())
                       and b["w"] > 0 and b["h"] > 0 for b in (actual, expected))
            or any(abs(scaled(actual[k]) - v) > max_px_delta for k, v in expected.items())):
        raise error_cls("E_CUA_L4_BBOX", layer=4)


def _is_num(value) -> bool:
    # Identity, never ``in``: a forged metaclass answers ``==`` as it likes. bool is not a number here.
    kind = type(value)
    return kind is int or kind is float


def check_pixels(target, live, *, hex64_re, blocked, canonical_fn, min_ssim, max_change, error_cls) -> None:
    expected, actual = target.crop_digest, live.get("crop_digest")
    norm_proofs = []
    for proof in (expected, actual):
        if not isinstance(proof, Mapping):
            raise error_cls("E_CUA_L5_PIXELS", layer=5)
        alg = proof.get("alg")
        if type(alg) is not str or alg not in ("blake3", "sha256"):
            alg = alg.casefold() if type(alg) is str else ""
            code = "E_CUA_PERCEPTUAL_ONLY" if any(word in alg for word in blocked) else "E_CUA_L5_PIXELS"
            raise error_cls(code, layer=5)
        present = [k for k in ("hex", "digest", "value") if k in proof]
        if not present or not all(type(proof[k]) is str and hex64_re.fullmatch(proof[k]) is not None for k in present):
            raise error_cls("E_CUA_L5_PIXELS", layer=5)
        norm = dict(proof)
        for k in present:
            norm[k] = norm[k].lower()
        if any(norm[k] != norm[present[0]] for k in present[1:]):
            raise error_cls("E_CUA_L5_PIXELS", layer=5)
        norm_proofs.append(norm)
    if hmac.compare_digest(canonical_fn(norm_proofs[0]), canonical_fn(norm_proofs[1])):
        return
    score, change = live.get("masked_ssim"), live.get("global_changed_fraction")
    if not (_is_num(score) and min_ssim <= score <= 1
            and _is_num(change) and 0 <= change < max_change
            and type(target.ssim_mask_ref) is str and target.ssim_mask_ref
            and type(live.get("ssim_mask_ref")) is str and target.ssim_mask_ref == live["ssim_mask_ref"]):
        raise error_cls("E_CUA_L5_PIXELS", layer=5)


def downscale_box_gray_impl(pixels: bytes, width: int, height: int, dst_w: int, dst_h: int, *, error_cls) -> bytes:
    if (not isinstance(pixels, (bytes, bytearray, memoryview))
            or not all(type(v) is int for v in (width, height, dst_w, dst_h))
            or not (0 < dst_w <= width and 0 < dst_h <= height)):
        raise error_cls("E_CUA_SCHEMA_INVALID")
    try:
        with memoryview(pixels) as view:
            if view.format != "B" or view.ndim != 1 or view.nbytes != width * height:
                raise ValueError
            pixels = bytes(view)  # copy the stored bytes before releasing the export
    except ValueError as exc:
        raise error_cls("E_CUA_SCHEMA_INVALID") from exc

    def spans(size, dest):
        for i in range(dest):
            lo, hi = i * size, (i + 1) * size
            yield [(n, min(hi, (n + 1) * dest) - max(lo, n * dest))
                   for n in range(lo // dest, (hi - 1) // dest + 1)]

    columns = list(spans(width, dst_w))
    area = width * height
    out = bytearray()
    for rows in spans(height, dst_h):
        for column in columns:
            total = sum(pixels[y * width + x] * dy * dx for y, dy in rows for x, dx in column)
            out.append((total + area // 2) // area)
    return bytes(out)
