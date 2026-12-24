"""Defer importing logging until a logger is actually used."""


class LazyLogger(str):
    """Also usable as a logger name, including by unittest.assertLogs."""
    __slots__ = ("_name", "_logger")

    def __init__(self, name: str) -> None:
        self._name = name
        self._logger = None

    def __getattr__(self, name: str):
        if self._logger is None:
            import logging

            self._logger = logging.getLogger(self._name)
        return getattr(self._logger, name)


def lazy_logger(name: str) -> LazyLogger:
    return LazyLogger(name)
