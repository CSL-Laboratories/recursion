"""Recursion new core package (CSL-716).

``__version__`` is the version of the installed csl-recursion distribution. It is read from the package
metadata only when it is asked for, so importing the package loads nothing more than before. Where no
csl-recursion distribution is installed (a checkout on the path) it is ``0+unknown``.
"""

DISTRIBUTION = "csl-recursion"
UNKNOWN_VERSION = "0+unknown"
_FALLBACK = object()
_STD_PATH_FINDER_MODULES = ("_frozen_importlib_external", "importlib._bootstrap_external")
_CODE_ATTRS = (
    "co_name", "co_qualname", "co_filename", "co_code", "co_linetable", "co_exceptiontable",
    "co_consts", "co_names", "co_varnames", "co_freevars", "co_cellvars",
)


def __getattr__(name: str) -> str:
    if name == "__version__":
        return _installed_version()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _norm_dist_name(name: str) -> str:
    """PEP 503 normalization plus dashes as underscores, matching importlib.metadata.Prepared.normalize."""
    parts, sep = [], False
    for ch in name.lower():
        if ch in "-_.":
            if not sep:
                parts.append("_")
                sep = True
        else:
            parts.append(ch)
            sep = False
    return "".join(parts)


def _same_exact_types(a, b) -> bool:
    if type(a) is not type(b): return False
    return type(a) is not tuple or (len(a) == len(b) and all(_same_exact_types(x, y) for x, y in zip(a, b)))


def _frozen_find_distributions_code(sys_mod):
    get_frozen = getattr(sys_mod.modules.get("_imp"), "get_frozen_object", None)
    if get_frozen is None: return None
    try:
        mod_code = get_frozen("_frozen_importlib_external")
    except (ImportError, OSError, TypeError, ValueError):
        return None
    ct = type(_frozen_find_distributions_code.__code__)
    if type(mod_code) is not ct: return None
    pf_code = next((c for c in mod_code.co_consts if type(c) is ct and type(c.co_name) is str and c.co_name == "PathFinder"), None)
    if pf_code is None: return None
    return next((c for c in pf_code.co_consts if type(c) is ct and type(c.co_name) is str and c.co_name == "find_distributions"), None)


def _is_unmodified_path_finder(pf, ext, sys_mod) -> bool:
    raw = pf.__dict__.get("find_distributions") if type(pf) is type else None
    if type(raw) is not staticmethod: return False
    fn = raw.__func__
    if type(fn) is not type(_is_unmodified_path_finder): return False
    attrs = fn.__dict__
    if type(attrs) is not dict or attrs: return False
    fd_code, code = _frozen_find_distributions_code(sys_mod), fn.__code__
    if fd_code is None or type(code) is not type(fd_code): return False
    if not all(_same_exact_types(getattr(code, a), getattr(fd_code, a)) for a in _CODE_ATTRS): return False
    return (
        code == fd_code
        and type(fn.__qualname__) is str and fn.__qualname__ == "PathFinder.find_distributions"
        and type(fn.__module__) is str and fn.__module__ in _STD_PATH_FINDER_MODULES
        and fn.__globals__ is ext.__dict__ and fn.__closure__ is None
        and fn.__defaults__ is None and fn.__kwdefaults__ is None
    )


def _only_standard_path_finder(sys_mod) -> bool:
    meta_path = getattr(sys_mod, "meta_path", None)
    imp, ext = sys_mod.modules.get("_frozen_importlib"), sys_mod.modules.get("_frozen_importlib_external")
    if type(meta_path) is not list or imp is None or ext is None:
        return False
    bi, fi = getattr(imp, "BuiltinImporter", None), getattr(imp, "FrozenImporter", None)
    pf = getattr(ext, "PathFinder", None)
    if bi is None or fi is None or pf is None or not _is_unmodified_path_finder(pf, ext, sys_mod):
        return False
    for std_no_dist in (bi, fi):
        if type(std_no_dist) is not type or any("find_distributions" in c.__dict__ for c in std_no_dist.__mro__):
            return False
    saw_pf = False
    for finder in list(meta_path):
        if finder is bi or finder is fi:
            continue
        if finder is pf and not saw_pf:
            saw_pf = True
            continue
        return False
    return saw_pf


def _parse_metadata_version(raw: str, target_norm: str) -> object:
    if not raw or raw.startswith(("\ufeff", " ", "\t", "\r", "\n")):
        return _FALLBACK
    found_name = found_version = prev_key = None
    for line in raw.split("\n"):
        if not line:
            break
        if line[0] in (" ", "\t"):
            if prev_key in ("name", "version"):
                return _FALLBACK
            continue
        colon = line.find(":")
        if colon <= 0:
            return _FALLBACK
        key = line[:colon]
        if not key.isascii() or any(ch <= " " or ch == "\x7f" for ch in key):
            return _FALLBACK
        prev_key = key.lower()
        if prev_key == "name" and found_name is None:
            found_name = line[colon + 1:].lstrip(" \t")
        elif prev_key == "version" and found_version is None:
            found_version = line[colon + 1:].lstrip(" \t")
    if (found_name is None or _norm_dist_name(found_name.rstrip(" \t")) != target_norm
            or not found_version or any(ord(ch) < 0x20 or ch == "\x7f" for ch in found_version)):
        return _FALLBACK
    return found_version


def _fast_dist_info_version(dist_name: str) -> object:
    import os
    import sys

    paths = getattr(sys, "path", None)
    if not dist_name.isascii() or type(paths) is not list or not _only_standard_path_finder(sys):
        return _FALLBACK
    target_norm = _norm_dist_name(dist_name)
    for entry in list(paths):
        if type(entry) is not str:
            return _FALLBACK
        root, matches = entry or ".", []
        try:
            if os.path.basename(root.rstrip("/\\")).lower().endswith(".egg"):
                return _FALLBACK
            with os.scandir(root) as entries:
                for item in entries:
                    low = item.name.lower()
                    if not low.endswith((".dist-info", ".egg-info")):
                        continue
                    if _norm_dist_name(low.rpartition(".")[0].partition("-")[0]) != target_norm:
                        continue
                    if low.endswith(".egg-info"):
                        return _FALLBACK
                    matches.append(item)
        except (ValueError, UnicodeError):
            return _FALLBACK
        except FileNotFoundError:
            continue
        except NotADirectoryError:
            try:
                if entry and os.path.isfile(root):
                    return _FALLBACK
            except (OSError, ValueError, UnicodeError):
                return _FALLBACK
            continue
        except OSError:
            return _FALLBACK
        if not matches:
            continue
        if len(matches) > 1:
            return _FALLBACK
        try:
            if not matches[0].is_dir():
                return _FALLBACK
            with open(os.path.join(matches[0].path, "METADATA"), encoding="utf-8") as handle:
                raw = handle.read()
        except (OSError, ValueError, UnicodeError):
            return _FALLBACK
        return _parse_metadata_version(raw, target_norm)
    return UNKNOWN_VERSION


def _installed_version() -> str:
    import sys

    name = DISTRIBUTION
    if "importlib.metadata" not in sys.modules and type(name) is str and name:
        fast = _fast_dist_info_version(name)
        if fast is not _FALLBACK:
            return fast  # type: ignore[return-value]
    import importlib.metadata

    try:
        version = importlib.metadata.version(name)
    except (importlib.metadata.PackageNotFoundError, UnicodeError, OSError, ValueError):
        return UNKNOWN_VERSION
    return version if isinstance(version, str) and version else UNKNOWN_VERSION
