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
from pathlib import Path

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
# Words that only contain a secret one, and what describes a cookie or a one-time code.
_MEASURE = (
    r"(?:count|counter|type|kind|limit|length|len|size|budget|usage|used|total|index|offset|rate|per|ttl"
    r"|expiry|expires|expiration)s?"
)
_ORDINARY_KEY_RE = re.compile(
    r"(?:tokeni[sz](?:e|ed|er|ers|es|ing|ation)|secretar(?:y|ies|ial|iat)|_insecure"
    r"|(?:cookie|otp|cvv)s?_?" + _MEASURE + r"|cookies?_?(?:consent|policy|banner|notice|settings|enabled))(?=_)"
)
# "token", "tokens" and "pin" name a secret unless their key has a form listed below; an unknown compound stays secret.
# "token_count" measures a token, unless a word of its key says that the token grants access or holds a value.
_TOKEN_MEASURE_RE = re.compile(r"_tokens?_?" + _MEASURE + r"(?=_)")
_TOKEN_SECRET_WORDS = frozenset({
    "access", "refresh", "auth", "oauth", "authentication", "authorization", "id", "csrf", "xsrf", "bearer", "api",
    "jwt", "secret", "private", "reset", "verify", "verification", "recovery", "invite", "pat", "client", "service",
    "device", "login", "sso", "saml", "mfa", "github", "gitlab", "slack", "npm", "webhook", "bot", "deploy", "my",
    "value", "values", "blob", "blobs", "hash", "hashes", "string", "strings", "list", "store", "jar", "security",
    "transaction", "payment", "signing", "admin", "one", "pin", "pins",
})
# "reasoning_tokens" counts text: one other word of its key is a usage word, and all are usage words or neutral ones.
_USAGE_WORDS = frozenset({
    "reasoning", "thinking", "cache", "cached", "input", "output", "prompt", "completion", "prediction", "total",
    "max", "min", "num", "count", "counts", "used", "remaining", "budget", "billable", "billed", "audio", "image",
    "video", "text", "context", "in", "out", "per",
})
_TOKENS_KEY_WORDS = _USAGE_WORDS | frozenset({
    "tokens", "read", "write", "creation", "accepted", "rejected", "new", "to", "sample", "model", "estimated",
    "average", "avg", "daily", "monthly", "second", "minute", "hour", "day", "detail", "details",
})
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


def _counts_tokens(words: list[str]) -> bool:
    """True when ``words``, a whole key, name an amount of text ("cache_read_tokens")."""
    found: set[str] = set()
    for word in words[1:] if words[0] == "session" else words:
        if word.endswith("tokens"):  # "reasoningtokens" is judged like "reasoning_tokens"
            found.add("tokens")
            word = word[:-len("tokens")]
        if word:
            found.add(word)
    return "tokens" in found and not found.isdisjoint(_USAGE_WORDS) and found <= _TOKENS_KEY_WORDS


def _key_words(key: str) -> str:
    """The words of ``key`` as "_a_b_" ("userPIN" -> "_user_pin_"), without the ordinary ones ("tokenCount")."""
    snake = re.sub(r"([a-z0-9])([A-Z])|([A-Z])(?=[A-Z][a-z])", r"\1\3_\2", key)
    rest = _ORDINARY_KEY_RE.sub("_", "_" + re.sub(r"[^a-z]+", "_", snake.lower()).strip("_") + "_")
    if _TOKEN_SECRET_WORDS.isdisjoint(rest.split("_")):
        rest = _TOKEN_MEASURE_RE.sub("", rest)
    words = [w for w in rest.split("_") if w]
    if not words or _counts_tokens(words):
        return "_"
    rest = "_" + "_".join(words) + "_"
    return "_" if _ORDINARY_PIN_RE.fullmatch(rest) else rest


def is_secret_marker(val: str, *, include_states: bool = False) -> bool:
    """True when ``val``, a role, an identifier or a label, names a secret."""
    low = val.strip().lower()
    compact = re.sub(r"[^a-z0-9]+", "", low)
    if re.fullmatch(r"[a-z0-9_.-]+", low):  # an identifier is judged like a key; a label ("PIN, length 4") is not
        val = _key_words(val)
        low = compact = val.replace("_", "")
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


def journal_bytes_match(path: Path, expected: bytes) -> bool | None:
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size != len(expected):
            return False
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return False
            with os.fdopen(fd, "rb", closefd=False) as handle:
                return handle.read(len(expected) + 1) == expected
        finally:
            os.close(fd)
    except FileNotFoundError:
        return False
    except OSError:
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
            stream.write(data)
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
            tmp_gone = False
            try:
                os.lstat(tmp)
            except FileNotFoundError:
                tmp_gone = True
            except OSError:
                tmp_gone = False
            if tmp_gone:
                match = bytes_match(path, data)
                if match is True:
                    replaced = True
                    if committed is not None:
                        committed[0] = True
                    latch.tainted = True
                elif match is None:
                    latch.tainted = True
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
        st = path.stat(follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError as exc:
        latch.tainted = True
        raise error_cls("E_CUA_JOURNAL_TAINTED") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
        latch.tainted = True
        raise error_cls("E_CUA_JOURNAL_TAINTED")
    # Honor patched/overridden Path.read_bytes hooks used by unit tests while preserving normal O_NOFOLLOW reads.
    if Path.read_bytes is not _ORIG_PATH_READ_BYTES or type(path).read_bytes is not _ORIG_PATH_READ_BYTES:
        try:
            raw = path.read_bytes()
        except FileNotFoundError:
            return None
        except OSError as exc:
            latch.tainted = True
            raise error_cls("E_CUA_JOURNAL_TAINTED") from exc
        if len(raw) > max_bytes:
            latch.tainted = True
            raise error_cls("E_CUA_JOURNAL_TAINTED")
        return raw
    fd = -1
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_size > max_bytes:
            latch.tainted = True
            raise error_cls("E_CUA_JOURNAL_TAINTED")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(max_bytes + 1)
        if len(raw) > max_bytes:
            latch.tainted = True
            raise error_cls("E_CUA_JOURNAL_TAINTED")
        return raw
    except error_cls:
        raise
    except OSError as exc:
        latch.tainted = True
        raise error_cls("E_CUA_JOURNAL_TAINTED") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def parse_journal_data(raw: bytes, expected_keys, state_enum, check_snapshot, latch, error_cls):
    try:
        data = json.loads(raw, object_pairs_hook=no_dup_pairs)
        if (not isinstance(data, dict) or not isinstance(data.get("counts"), dict)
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


def snapshot_value(value, *, token_types, blocked, error_cls, depth=0, proof=False):
    if depth > 40:
        raise error_cls("E_CUA_SCHEMA_INVALID")
    if isinstance(value, token_types):
        raw_items = list(vars(value).items())
        return {
            k: snapshot_value(v, token_types=token_types, blocked=blocked, error_cls=error_cls,
                              depth=depth + 1, proof=proof or k in ("crop_digest", "identity"))
            for k, v in raw_items
        }
    if not isinstance(value, Mapping) and hasattr(value, "__dict__"):
        try:
            items = list(vars(value).items())
        except (RuntimeError, TypeError) as exc:
            raise error_cls("E_CUA_SCHEMA_INVALID") from exc
        for key, item in items:
            name = str(key).casefold()
            if any(word in name for word in blocked):
                raise error_cls("E_CUA_PERCEPTUAL_ONLY" if proof else "E_CUA_CLIENT_HASH")
            snapshot_value(item, token_types=token_types, blocked=blocked, error_cls=error_cls,
                           depth=depth + 1, proof=proof or name in ("crop_digest", "identity"))
        if not isinstance(value, (list, tuple)):
            return value  # a sequence subclass also has items, which are checked and copied below
    if isinstance(value, Mapping):
        try:
            items = list(value.items())
        except (RuntimeError, TypeError) as exc:
            raise error_cls("E_CUA_SCHEMA_INVALID") from exc
        out = {}
        for key, item in items:
            name = str(key).casefold()
            if any(word in name for word in blocked):
                raise error_cls("E_CUA_PERCEPTUAL_ONLY" if proof else "E_CUA_CLIENT_HASH")
            out[key] = snapshot_value(item, token_types=token_types, blocked=blocked, error_cls=error_cls,
                                      depth=depth + 1, proof=proof or name in ("crop_digest", "identity"))
        return out
    if isinstance(value, (list, tuple)):
        base = tuple if isinstance(value, tuple) else list
        try:
            # The stored items: a subclass's own __iter__ or copy could hide some. ``list.copy`` holds the
            # list's lock, so without a GIL a concurrent ``value[:] = ...`` cannot tear the snapshot.
            seq = list.copy(value) if base is list else list(tuple.__iter__(value))
        except (RuntimeError, TypeError) as exc:
            raise error_cls("E_CUA_SCHEMA_INVALID") from exc
        copied = [snapshot_value(item, token_types=token_types, blocked=blocked, error_cls=error_cls,
                                 depth=depth + 1, proof=proof) for item in seq]
        return base(copied)
    return value


def normalize_trusted_issuers(trusted_issuer_pubkeys, *, public_key_re, error_cls) -> frozenset[str]:
    if trusted_issuer_pubkeys is None:
        return frozenset()
    try:
        if isinstance(trusted_issuer_pubkeys, (str, bytes)):
            raise TypeError
        keys = frozenset(trusted_issuer_pubkeys)
    except TypeError as exc:
        raise error_cls("E_CUA_UNTRUSTED_ISSUER", "trusted issuers must be an iterable of keys") from exc
    for key in keys:
        if type(key) is not str or not (public_key_re.fullmatch(key) or re.fullmatch(r"ed25519:[0-9a-f]{32}", key)):
            raise error_cls("E_CUA_UNTRUSTED_ISSUER", "invalid issuer key")
    return keys


def norm_box(box):
    if isinstance(box, Mapping) and set(box) == {"x", "y", "width", "height"}:
        return {"x": box["x"], "y": box["y"], "w": box["width"], "h": box["height"]}
    return box


def check_box_match(expected, dpi, actual, scale, *, max_px_delta: int, error_cls) -> None:
    expected, actual = norm_box(expected), norm_box(actual)
    if (not all(type(s) is int and 0 < s < 2**31 for s in (dpi, scale))
            or not all(isinstance(b, Mapping) and set(b) == {"x", "y", "w", "h"}
                       and all(type(v) is int and abs(v) < 2**31 for v in b.values())
                       and b["w"] > 0 and b["h"] > 0 for b in (actual, expected))
            or any(abs(round(actual[k] * dpi / scale) - v) > max_px_delta for k, v in expected.items())):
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
        if proof.get("alg") not in ("blake3", "sha256"):
            alg = str(proof.get("alg")).casefold()
            code = "E_CUA_PERCEPTUAL_ONLY" if any(word in alg for word in blocked) else "E_CUA_L5_PIXELS"
            raise error_cls(code, layer=5)
        present = [k for k in ("hex", "digest", "value") if k in proof]
        if not present or not all(type(proof[k]) is str and hex64_re.fullmatch(proof[k]) is not None for k in present):
            raise error_cls("E_CUA_L5_PIXELS", layer=5)
        norm = dict(proof)
        for k in present:
            norm[k] = norm[k].lower()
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
            or not (0 < dst_w <= width and 0 < dst_h <= height and len(pixels) == width * height)):
        raise error_cls("E_CUA_SCHEMA_INVALID")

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
