"""``python -m recursion_core.control``: the control CLI against this user's running daemon.

The API factory is the daemon's owner-only Unix socket (``$XDG_RUNTIME_DIR/recursion/control.sock``).
With the daemon down, commands that need it answer ``control_api_unavailable`` and exit 1.

``--version`` as the first argument reads only the package version. ``status RUN_ID``, ``stop RUN_ID``
and ``ping`` are answered by ``_lean`` before ``cli`` is imported, so they start without argparse and the
command table (``IMPORT-BUDGET.json``). Other commands run ``cli.run``. ``cli`` and ``SocketAPI`` are
attributes of this module, imported the first time they are read.
"""

import sys


class _PipeClosed(Exception):
    """Keep argparse from swallowing a failed help write as an ordinary OSError."""


def _closed_pipe(stream, exc):
    if isinstance(exc, BrokenPipeError):
        return True
    if sys.platform == "win32":
        import errno
        import os
        import stat

        # The Windows CRT can report EINVAL when the pipe reader has exited.
        if exc.errno == errno.EINVAL:
            try:
                return stat.S_ISFIFO(os.fstat(stream.fileno()).st_mode)
            except (AttributeError, OSError, ValueError):
                pass
    return False


class _Output:
    """Catch pipe errors only at the failing stream, including the final buffered write."""

    def __init__(self, stream):
        self.stream = stream
        self.written = False

    def __getattr__(self, name):
        return getattr(self.stream, name)

    def write(self, text):
        if self.stream is None:
            return 0
        self.written = True
        return self._send(self.stream.write, text)

    def flush(self):
        if self.stream is None:
            return
        if self.written:
            self._send(self.stream.flush)

    def _send(self, operation, *args):
        try:
            return operation(*args)
        except OSError as exc:
            if not _closed_pipe(self.stream, exc):
                raise
            try:
                self.stream.close()  # Prevent another failed flush at interpreter shutdown.
            except OSError:
                pass
            raise _PipeClosed from None


def _is_lean_argv(argv) -> bool:
    if not all(type(arg) is str for arg in argv):
        return True
    if len(argv) == 1 and argv[0] == "ping":
        return True
    return len(argv) == 2 and argv[0] in ("status", "stop") and argv[1] != "" and not argv[1].startswith("-")


def _is_help_argv(argv) -> bool:
    if not all(type(arg) is str for arg in argv):
        return False
    return (list(argv[:1]) in (["-h"], ["--help"])
            or (len(argv) == 2 and argv[1] in ("-h", "--help"))
            or (len(argv) >= 2 and argv[-1] in ("-h", "--help")
                and all(arg != "" and not arg.startswith("-") for arg in argv[:-1])))


def main(argv: list[str] | tuple[str, ...] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    out, err = _Output(sys.stdout), _Output(sys.stderr)
    try:
        if not isinstance(argv, (list, tuple)):
            print("usage error: arguments must be a list or tuple", file=err, flush=True)
            return 2
        if not all(isinstance(arg, str) for arg in argv):
            print("usage error: arguments must be strings", file=err, flush=True)
            return 2
        if argv and argv[0] == "--version":
            import recursion_core

            print(recursion_core.__version__, file=out, flush=True)
            return 0
        code = None
        if _is_lean_argv(argv):
            from recursion_core.control import _lean

            code = _lean.try_run(argv, out=out)
        if code is None:
            from contextlib import redirect_stderr, redirect_stdout

            cli = _attribute("cli")
            socket_api = None if _is_help_argv(argv) else _attribute("SocketAPI")
            with redirect_stdout(out), redirect_stderr(err):
                code = cli.run(argv, socket_api, commands=cli.shipped_commands)
            err.flush()
        out.flush()
        return code
    except _PipeClosed:
        return 1


def _attribute(name):
    """This module's ``name``: a value set on it (a test's stand-in) or else the one ``__getattr__`` imports."""
    value = globals().get(name)
    return value if value is not None else __getattr__(name)


def __getattr__(name):
    if name == "cli":
        from recursion_core.control import cli

        return cli
    if name == "SocketAPI":
        from recursion_core.control.client import SocketAPI

        return SocketAPI
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted(set(globals()) | {"cli", "SocketAPI"})


if __name__ == "__main__":
    sys.exit(main())
