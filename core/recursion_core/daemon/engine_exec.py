"""Exec an engine child with exactly the environment the daemon built (CSL-738).

Runs as the main process of a transient ``recursion-run-*.service`` unit, started with
``python -I -S <this file> <env fifo> -- <executable> <argv...>``. It reads one
length-prefixed JSON object of strings from the FIFO and replaces itself with the
engine through ``execve``. The engine therefore keeps the unit's main pid and cgroup,
and it never sees the user manager's environment: only the names the child-environment
policy (``recursion_core.child_env``, B1) accepted.

The environment is never an argument or a unit property, so a credential in it is not
visible in ``/proc/<pid>/cmdline`` or ``systemctl show``. This file imports only the
standard library and nothing from ``recursion_core``. Any failure exits 127 without
running the engine.
"""
import json
import os
import stat
import sys

MAX_ENV_BYTES = 60000  # under the 64 KiB a Linux FIFO buffers, so the daemon's write never blocks


def _each_name_once(pairs):
    env = dict(pairs)
    if len(env) != len(pairs):
        raise ValueError('environment name given twice')
    return env


def read_env(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISFIFO(info.st_mode) or info.st_uid != os.geteuid():
            raise ValueError('environment source')  # only the FIFO the daemon made for this run
        header = b''
        while not header.endswith(b'\n'):
            byte = os.read(fd, 1)
            if not byte or len(header) > 8:
                raise ValueError('environment header')
            header += byte
        if not header[:-1].isdigit():  # int() also takes signs, spaces and underscores
            raise ValueError('environment header')
        size = int(header)
        if size > MAX_ENV_BYTES:
            raise ValueError('environment size')
        body = bytearray()
        while len(body) < size:
            chunk = os.read(fd, size - len(body))
            if not chunk:
                raise ValueError('environment truncated')
            body.extend(chunk)
    finally:
        os.close(fd)
    try:
        env = json.loads(body.decode('utf-8'), object_pairs_hook=_each_name_once)
    except RecursionError:
        raise ValueError('environment shape') from None
    if not isinstance(env, dict) or not all(
            isinstance(k, str) and isinstance(v, str) and k and '=' not in k and '\0' not in k + v
            for k, v in env.items()):
        raise ValueError('environment shape')
    # execve sees bytes. Surrogate-escaped bytes can alias a different JSON name.
    names = set()
    for key, value in env.items():
        encoded = os.fsencode(key)
        if encoded in names:
            raise ValueError('environment name given twice')
        names.add(encoded)
        os.fsencode(value)
    return env


def main(argv):
    try:
        if not isinstance(argv, (list, tuple)):
            raise ValueError('usage')
        argv = list(argv)
        if (len(argv) < 4 or not all(type(word) is str and '\0' not in word for word in argv)
                or argv[2] != '--' or not os.path.isabs(argv[3])):
            raise ValueError('usage')
        env = read_env(argv[1])
        os.execve(argv[3], argv[3:], env)
    except BaseException as exc:  # noqa: BLE001 - nothing may fall through to a half-built launch
        # The class only: an exception message could quote a value.
        try:
            sys.stderr.write('recursion engine_exec: launch refused: %s\n' % type(exc).__name__)
        finally:  # a stderr that cannot be written (a full disk) must not turn into a traceback and exit 1
            os._exit(127)


if __name__ == '__main__':
    main(sys.argv)
