"""Recursion new core package (CSL-716).

``__version__`` is the version of the installed csl-recursion distribution. It is read from the package
metadata only when it is asked for, so importing the package loads nothing more than before. Where no
csl-recursion distribution is installed (a checkout on the path) it is ``0+unknown``.
"""

DISTRIBUTION = "csl-recursion"
UNKNOWN_VERSION = "0+unknown"


def __getattr__(name: str) -> str:
    if name == "__version__":
        return _installed_version()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _installed_version() -> str:
    import importlib.metadata

    try:
        version = importlib.metadata.version(DISTRIBUTION)
    except (importlib.metadata.PackageNotFoundError, UnicodeError, OSError, ValueError):
        return UNKNOWN_VERSION
    return version if isinstance(version, str) and version else UNKNOWN_VERSION
