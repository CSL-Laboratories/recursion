"""Launch boundary for route adapters (CSL-797, candidate). See README.md.

Adapters never start processes themselves. They call an injected ``launcher(argv, *, env, shell=False)``
that returns an ``EngineProcess``. The real launcher (not in this module) places the child in its own
cgroup v2 leaf and holds a pidfd; ``EngineProcess.fence()`` asks that cleanup layer to end the run's
whole tree. Nothing here uses ``PR_SET_PDEATHSIG`` or ``preexec_fn``. Tests use fake doubles only.
"""

from __future__ import annotations

import errno
import sys
from collections.abc import Callable, Iterable, Mapping

from recursion_core.routes import contract as c

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Protocol
else:
    Protocol = object


class ReadTimeout(Exception):
    """``EngineProcess.read_line`` waited ``timeout_s`` and got no line."""


class OutputLimit(OSError):
    """A stream of the run passed ``runs.max_output_bytes`` (D47). The launcher froze the run, recorded
    ``output.limit.json`` and fenced it before ``read_line`` raised this; a route answers ``engine_error`` with the
    detail ``output_limit (<stream>)`` and does not fence a second time."""

    def __init__(self, stream: str, limit: int, size: int) -> None:
        super().__init__(errno.EFBIG, f"output_limit ({stream})")
        self.stream, self.limit, self.size = stream, limit, size


class EngineProcess(Protocol):
    def send(self, line: str) -> None: ...  # write one JSONL line to the child's stdin

    def close_stdin(self) -> None: ...

    def read_line(self, timeout_s: float) -> str | None: ...  # one stdout line, None at EOF, ReadTimeout, OutputLimit

    def fence(self, reason: str) -> None: ...  # ask the cgroup+pidfd cleanup layer to end this run's tree


Launcher = Callable[..., EngineProcess]


class GilBuildRefused(RuntimeError):
    code = "gil_build_refused"


def require_free_threaded(is_gil_enabled: Callable[[], bool] | None = None) -> None:
    """Refuse to run on a GIL build (CSL-706: the core runs on free-threaded CPython 3.14t, ``-X gil=0``).

    The daemon calls this before it starts any process, and again after every plugin load (a C
    extension that is not marked free-threaded switches the GIL back on). ``is_gil_enabled`` is
    injectable so tests run on any interpreter; by default it is ``sys._is_gil_enabled``, and a build
    without that function is a GIL build.
    """

    check = is_gil_enabled if is_gil_enabled is not None else getattr(sys, "_is_gil_enabled", None)
    if not callable(check):
        raise GilBuildRefused("interpreter has no sys._is_gil_enabled: not a free-threaded build")
    if check() is not False:  # only an exact False says the GIL is off
        raise GilBuildRefused("the GIL is enabled: start the core on python3.14t with -X gil=0")


# Names copied from the parent env into an engine child. Everything else is dropped; credentials are
# added only when the route selects them. A deliberately small set: the full child-env rules (values,
# PATH, NO_PROXY; B1, CSL-785) are a separate module, not this one.
BASE_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TZ", "TMPDIR")
# Windows OS runtime essentials matching ``child_env.policy.NT_INHERITED_NAMES`` so spawned Windows
# engines keep Winsock/CRT basics (``SystemRoot`` et al.) before ``build_child_env`` validates them.
NT_BASE_ENV = (
    "SystemRoot",
    "windir",
    "PATHEXT",
    "ComSpec",
    "TEMP",
    "TMP",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
)


_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_MAX_ENV_NAMES = 4096
_LINE_SEPARATORS = frozenset(("\u2028", "\u2029"))


class InvalidEnvError(c.RouteError, ValueError):
    """Raised when ``child_env`` refuses a malformed environment variable name or value."""

    def __init__(self, detail: str) -> None:
        super().__init__(c.LAUNCH_REFUSED, detail)


def _has_forbidden_controls(text: str) -> bool:
    return any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F or ch in _LINE_SEPARATORS for ch in text)


def _check_env_name(name: object, label: str = "env name") -> str:
    if type(name) is not str or not name or "=" in name or _has_forbidden_controls(name):
        raise InvalidEnvError(f"invalid {label}")
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        raise InvalidEnvError(f"invalid {label}") from None
    return name


def _check_name_collection(names: object, label: str) -> tuple[str, ...]:
    if (
        isinstance(names, (str, bytes, bytearray, memoryview, Mapping))
        or not isinstance(names, Iterable)
    ):
        raise InvalidEnvError(f"invalid {label}s")
    try:
        it = iter(names)
    except Exception:
        raise InvalidEnvError(f"invalid {label}s") from None
    out: list[str] = []
    while True:
        try:
            name = next(it)
        except StopIteration:
            break
        except Exception:
            raise InvalidEnvError(f"invalid {label}s") from None
        if len(out) >= _MAX_ENV_NAMES:
            raise InvalidEnvError(f"invalid {label}s")
        out.append(_check_env_name(name, label))
    return tuple(out)


def _check_env_value(name: str, value: object) -> str:
    if type(value) is not str or _has_forbidden_controls(value):
        raise InvalidEnvError(f"invalid env value for {name}")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise InvalidEnvError(f"invalid env value for {name}") from None
    return value


def child_env(
    parent_env: Mapping[str, str],
    *,
    extra_names: tuple[str, ...] = (),
    never: tuple[str, ...] = (),
    credential: tuple[str, str] | None = None,
) -> dict[str, str]:
    """Build an explicit child env: allowlisted names from ``parent_env`` plus the route's one credential.

    ``parent_env`` is passed in by the caller; this never reads or copies ``os.environ`` itself.
    Names in ``never`` are dropped even if allowlisted, unless they are the selected credential.
    Malformed names (empty, ``=``, control chars, surrogates) or values (control chars, surrogates)
    are refused fail-closed with ``InvalidEnvError`` (both ``RouteError`` and ``ValueError``).
    """

    if not isinstance(parent_env, Mapping):
        raise InvalidEnvError("invalid parent_env")
    valid_extra = _check_name_collection(extra_names, "extra env name")
    valid_never = _check_name_collection(never, "never env name")
    cred_pair: tuple[str, str] | None = None
    if credential is not None:
        if type(credential) is not tuple or len(credential) != 2:
            raise InvalidEnvError("invalid credential")
        cred_name = _check_env_name(credential[0], "credential env name")
        cred_value = _check_env_value(cred_name, credential[1])
        cred_pair = (cred_name, cred_value)

    try:
        env = _inherited(parent_env, valid_extra, valid_never, cred_pair)
    except InvalidEnvError:
        raise
    except Exception:
        # A live mapping can lose a key between selection and lookup.
        raise InvalidEnvError("invalid parent_env") from None
    if cred_pair is not None:
        env[cred_pair[0]] = cred_pair[1]
    return env


def _inherited(parent_env: Mapping[str, str], valid_extra: tuple[str, ...], valid_never: tuple[str, ...],
               cred_pair: tuple[str, str] | None) -> dict[str, str]:
    if sys.platform == "win32":
        allowed = {name.translate(_ASCII_LOWER) for name in BASE_ENV + NT_BASE_ENV + valid_extra}
        allowed.difference_update(name.translate(_ASCII_LOWER) for name in valid_never)
        if cred_pair is not None:
            allowed.discard(cred_pair[0].translate(_ASCII_LOWER))
        # Keep only the first spelling in lexical order for each allowed name.
        chosen: dict[str, str] = {}
        for name in parent_env:
            if type(name) is not str:
                continue
            folded = name.translate(_ASCII_LOWER)
            if folded in allowed and (folded not in chosen or name < chosen[folded]):
                chosen[folded] = name
        env = {name: _check_env_value(name, parent_env[name]) for name in sorted(chosen.values())}
    else:
        blocked = frozenset(valid_never)
        cred_name_only = cred_pair[0] if cred_pair is not None else None
        env = {}
        for name in BASE_ENV + valid_extra:
            if name not in blocked and name != cred_name_only and name not in env and name in parent_env:
                env[name] = _check_env_value(name, parent_env[name])
    return env
