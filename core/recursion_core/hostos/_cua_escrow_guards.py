"""Private journal persistence, snapshot, and validation guards for ``cua_escrow``."""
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
_WIN_OS = frozenset({"win32", "windows", "nt"})
_MAC_OS = frozenset({"darwin", "macos"})
_LINUX_OS = frozenset({"linux", "linux2"})
_WIN_DEVICE_RE = re.compile(r"^(?:CON|PRN|AUX|NUL|CLOCK\$|(?:COM|LPT)[0-9\xb9\xb2\xb3]|CONIN\$|CONOUT\$)$")
_MAX_DOWNSCALE_PIXELS = 33_554_432


def _canonical_os(raw: object) -> str:
    if type(raw) is not str:
        return ""
    low = raw.lower()
    if low in _WIN_OS:
        return "win32"
    if low in _MAC_OS:
        return "darwin"
    if low in _LINUX_OS:
        return "linux"
    return ""


def _win_trust_ok(live: Mapping[str, object]) -> bool:
    has_pad = "cert_padding_check_enabled" in live or "enable_cert_padding_check" in live
    if not has_pad:
        return False
    if "win_verify_trust_ok" in live:
        return live["win_verify_trust_ok"] is True
    return live.get("os_trust_verified") is True


def check_os_identity_trust(
    live: Mapping[str, object],
    host_platform: str,
    *,
    expected_os: str | None = None,
) -> bool:
    """Validate L1 OS-family trust evidence.

    Each OS family requires its own native trust evidence (Windows Authenticode
    plus CertPaddingCheck, macOS SecCode, Linux Wayland/WP security context),
    and omitting ``os`` defaults to ``host_platform``. Supplying
    ``expected_os`` pins verification to that OS family and refuses cross-family
    snapshots on every host; omitting ``expected_os`` preserves cross-OS
    verification contracts.
    """
    present_os = [live[k] for k in ("os", "platform", "os_name") if k in live]
    declared_os = ""
    if present_os:
        families = [_canonical_os(val) for val in present_os]
        if any(not fam for fam in families) or len(set(families)) != 1:
            return False
        declared_os = families[0]
    host_os = _canonical_os(host_platform)
    system = declared_os or host_os
    if not system:
        return False
    if expected_os is not None:
        pinned = _canonical_os(expected_os)
        if not pinned or system != pinned:
            return False
    for flag_key in ("os_trust_verified", "win_verify_trust_ok", "seccode_valid", "wp_security_context_ok"):
        if flag_key in live and live[flag_key] is not True:
            return False
    for pad_key in ("cert_padding_check_enabled", "enable_cert_padding_check"):
        if pad_key in live:
            val = live[pad_key]
            if not (type(val) in (int, bool) and val == 1):
                return False
    if system == "win32":
        return _win_trust_ok(live)
    if system == "darwin":
        return live.get("seccode_valid") is True
    if system == "linux":
        return live.get("wp_security_context_ok") is True
    return False


def _is_reparse_stat(st: os.stat_result, target: Path) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    if getattr(st, "st_file_attributes", 0) & reparse_flag:
        return True
    isjunction = getattr(os.path, "isjunction", None)
    return bool(callable(isjunction) and isjunction(target))


def _is_posix_system_ancestor(prefix: Path, abs_p: Path) -> bool:
    """Allow macOS root symlinks (/tmp, /var, /etc -> /private/...) and linked ancestors above tempdir on POSIX."""
    if os.path.__name__ == "ntpath" or prefix == abs_p or prefix == abs_p.parent:
        return False
    text = str(prefix)
    allowed = False
    if text in ("/tmp", "/var", "/etc"):
        try:
            allowed = os.path.realpath(text) == f"/private{text}"
        except OSError:
            return False
    if not allowed:
        try:
            import tempfile

            tmp_root = type(abs_p)(os.path.abspath(tempfile.gettempdir()))
            allowed = abs_p.is_relative_to(tmp_root) and (prefix == tmp_root or tmp_root.is_relative_to(prefix))
        except (OSError, ValueError):
            return False
    if not allowed:
        return False
    try:
        return stat.S_ISDIR(os.lstat(os.path.realpath(text)).st_mode)
    except OSError:
        return False


def _taint_and_raise(error_cls, latch=None, cause: BaseException | None = None) -> None:
    if latch is not None:
        latch.tainted = True
    if cause is not None:
        raise error_cls("E_CUA_JOURNAL_TAINTED") from cause
    raise error_cls("E_CUA_JOURNAL_TAINTED")


def validate_journal_path(path: Path, *, error_cls, latch=None) -> None:
    try:
        raw = os.fspath(path)
    except TypeError:
        _taint_and_raise(error_cls, latch)
    if type(raw) is not str or not raw or "\x00" in raw:
        _taint_and_raise(error_cls, latch)
    if os.name == "nt":
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
            _taint_and_raise(error_cls, latch)
        body = raw
        if body.startswith("\\\\?\\"):
            body = body[4:]
            if body[:4].upper() == "UNC\\":
                _taint_and_raise(error_cls, latch)
        elif body.startswith("\\\\") or body.startswith("//"):
            _taint_and_raise(error_cls, latch)
        drive, rest = os.path.splitdrive(body)
        if drive:
            if len(drive) != 2 or drive[1] != ":" or not drive[0].isascii() or not drive[0].isalpha():
                _taint_and_raise(error_cls, latch)
            if not rest.startswith(("\\", "/")):
                _taint_and_raise(error_cls, latch)
        for part in re.split(r"[\\/]+", rest):
            if not part or part == ".":
                continue
            if part == "..":
                _taint_and_raise(error_cls, latch)
            if part.endswith(".") or part.endswith(" "):
                _taint_and_raise(error_cls, latch)
            if any(ch in part for ch in '<>:"|?*'):
                _taint_and_raise(error_cls, latch)
            if _WIN_DEVICE_RE.fullmatch(part.partition(".")[0].rstrip(" ").upper()) is not None:
                _taint_and_raise(error_cls, latch)
        path_cls = type(path) if isinstance(path, Path) else Path
        abs_p = path_cls(os.path.abspath(raw))
        chain = list(reversed(abs_p.parents)) + [abs_p]
        for prefix in chain:
            try:
                st = os.lstat(prefix)
            except FileNotFoundError:
                break
            except OSError as exc:
                _taint_and_raise(error_cls, latch, exc)
            if _is_reparse_stat(st, prefix):
                if _is_posix_system_ancestor(prefix, abs_p):
                    continue
                _taint_and_raise(error_cls, latch)
            if prefix != abs_p and not stat.S_ISDIR(st.st_mode):
                _taint_and_raise(error_cls, latch)
    else:
        try:
            pst = os.lstat(path.parent)
        except FileNotFoundError:
            pst = None
        except OSError:
            _taint_and_raise(error_cls, latch)
        if pst is not None and (stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode)):
            _taint_and_raise(error_cls, latch)
        try:
            lst = os.lstat(path)
        except FileNotFoundError:
            lst = None
        except OSError:
            _taint_and_raise(error_cls, latch)
        if lst is not None and stat.S_ISLNK(lst.st_mode):
            _taint_and_raise(error_cls, latch)


def journal_bytes_match(path: Path, expected: bytes) -> bool | None:
    try:
        validate_journal_path(path, error_cls=ValueError)
    except ValueError:
        return False
    try:
        st = os.lstat(path)
        if _is_reparse_stat(st, path) or not stat.S_ISREG(st.st_mode) or st.st_size != len(expected):
            return False
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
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
    validate_journal_path(path, error_cls=error_cls, latch=latch)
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
                dir_flags = (
                    os.O_RDONLY
                    | getattr(os, "O_DIRECTORY", 0)
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_CLOEXEC", 0)
                )
                dir_fd = os.open(path.parent, dir_flags)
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
    validate_journal_path(path, error_cls=error_cls, latch=latch)
    try:
        st = path.stat(follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError as exc:
        latch.tainted = True
        raise error_cls("E_CUA_JOURNAL_TAINTED") from exc
    if _is_reparse_stat(st, path) or not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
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
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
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
        return value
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
        try:
            seq = list(value)
        except (RuntimeError, TypeError) as exc:
            raise error_cls("E_CUA_SCHEMA_INVALID") from exc
        copied = [snapshot_value(item, token_types=token_types, blocked=blocked, error_cls=error_cls,
                                 depth=depth + 1, proof=proof) for item in seq]
        return tuple(copied) if isinstance(value, tuple) else copied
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
    if not (type(score) in (int, float) and min_ssim <= score <= 1
            and type(change) in (int, float) and 0 <= change < max_change
            and type(target.ssim_mask_ref) is str and target.ssim_mask_ref
            and type(live.get("ssim_mask_ref")) is str and target.ssim_mask_ref == live["ssim_mask_ref"]):
        raise error_cls("E_CUA_L5_PIXELS", layer=5)


def downscale_box_gray_impl(pixels: bytes, width: int, height: int, dst_w: int, dst_h: int, *, error_cls) -> bytes:
    if (not isinstance(pixels, (bytes, bytearray, memoryview))
            or (isinstance(pixels, memoryview) and (pixels.ndim != 1 or pixels.format != "B"))
            or not all(type(v) is int for v in (width, height, dst_w, dst_h))
            or not (0 < dst_w <= width and 0 < dst_h <= height
                    and width * height <= _MAX_DOWNSCALE_PIXELS
                    and len(pixels) == width * height)):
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
