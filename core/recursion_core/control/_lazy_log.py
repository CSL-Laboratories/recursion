"""Defer importing logging until a logger is actually used."""


class LazyLogger(str):
    """Also usable as a logger name, including by unittest.assertLogs."""
    __slots__ = ("_name", "_logger")

    def __new__(cls, name: str):
        if not isinstance(name, str):  # what logging.getLogger says; str(None) would name a logger "None"
            raise TypeError("A logger name must be a string")
        text = str(name)
        self = super().__new__(cls, text)
        object.__setattr__(self, "_name", text)
        object.__setattr__(self, "_logger", None)
        return self

    def _resolve(self):
        try:
            logger = object.__getattribute__(self, "_logger")
        except AttributeError:  # str.__new__ can bypass our slot initialization.
            logger = None
        if logger is None:
            import logging

            # Concurrent first lookups all get the same logger from logging.
            logger = logging.getLogger(str(self))
            object.__setattr__(self, "_logger", logger)
        return logger

    def __getattr__(self, name: str):
        if name in ("_name", "_logger") or (name.startswith("__") and name.endswith("__")):
            raise AttributeError(name)
        return getattr(self._resolve(), name)

    def __setattr__(self, name: str, value) -> None:
        if name in ("_name", "_logger"):
            object.__setattr__(self, name, value)
        else:
            setattr(self._resolve(), name, value)

    def __delattr__(self, name: str) -> None:
        if name in ("_name", "_logger"):
            object.__delattr__(self, name)
        else:
            delattr(self._resolve(), name)

    def __reduce__(self):
        return lazy_logger, (str(self),)


def lazy_logger(name: str) -> LazyLogger:
    return LazyLogger(name)
