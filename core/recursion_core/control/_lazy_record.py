"""Small boot records. Build stdlib reflection metadata only when a reader asks for it."""
import sys
from reprlib import recursive_repr
from threading import Lock

_MISSING = object()


class _Field:
    def __init__(self, options):
        self.options = options


def lazy_field(*, default=_MISSING, default_factory=_MISSING, init=True, repr=True,
               compare=True, hash=None, metadata=None, kw_only=False):
    if default is not _MISSING and default_factory is not _MISSING:
        raise ValueError("cannot specify both default and default_factory")
    return _Field({k: v for k, v in locals().items() if v is not _MISSING})


class _Fields:
    """Publish fields last so even racing readers always see matching params."""

    def __init__(self, cls, frozen, slots):
        self.cls, self.frozen, self.slots = cls, frozen, slots
        self.lock = Lock()

    def __get__(self, instance, owner):
        cls = self.cls
        with self.lock:
            if vars(cls)["__dataclass_fields__"] is self:
                import dataclasses as dc

                def build_schema():
                    ns = {k: dc.field(**opts) for k, opts in cls._record_fields.items()}
                    ns.update(__annotations__=cls.__annotations__, __module__=cls.__module__)
                    return dc.dataclass(frozen=self.frozen, slots=self.slots)(type(cls.__name__, (), ns))

                # dataclasses consults sys.modules directly. Wait for an in-flight
                # import, but keep typing off the cold path when it is absent.
                if "typing" in sys.modules:
                    import typing
                try:
                    schema = build_schema()
                except AttributeError:
                    if "typing" not in sys.modules:
                        raise
                    import typing  # The import may have started during class processing.
                    schema = build_schema()
                cls.__dataclass_params__ = schema.__dataclass_params__
                cls.__dataclass_fields__ = schema.__dataclass_fields__
            return vars(cls)["__dataclass_fields__"]


def replace_record(obj, /, **changes):
    fields = vars(type(obj)).get("_record_fields")
    if fields is None:
        replace_fn = getattr(sys.modules.get("dataclasses"), "replace", None)
        if replace_fn is None:
            raise TypeError("replace() should be called on dataclass instances")
        return replace_fn(obj, **changes)
    for key, opts in fields.items():
        if not opts["init"]:
            if key in changes:
                raise ValueError(f"field {key} is declared with init=False, it cannot be specified with replace()")
        elif key not in changes:
            changes[key] = getattr(obj, key)
    return type(obj)(**changes)


def lazy_dataclass(*, frozen=False, slots=False):
    """Decorate a plain, annotated record without importing the reflection stack."""
    def decorate(cls):
        fields = {}
        for key in cls.__annotations__:
            value = vars(cls).get(key, _MISSING)
            opts = (value if isinstance(value, _Field) else lazy_field(default=value)).options
            fields[key] = opts
            if isinstance(value, _Field):
                if "default" in opts:
                    setattr(cls, key, opts["default"])
                else:
                    delattr(cls, key)
        if slots:
            ns = dict(vars(cls), __slots__=tuple(fields), __annotations__=cls.__annotations__)
            for key in (*fields, "__dict__", "__weakref__"):
                ns.pop(key, None)
            cls = type(cls)(cls.__name__, cls.__bases__, ns)
        inputs = {k for k, f in fields.items() if f["init"]}
        positional = tuple(k for k, f in fields.items() if f["init"] and not f["kw_only"])
        required = {k for k in inputs if "default" not in fields[k] and "default_factory" not in fields[k]}
        for prev, key in zip(positional, positional[1:]):
            if prev not in required and key in required:
                raise TypeError(f"non-default argument {key!r} follows default argument")
        shown = tuple(k for k, f in fields.items() if f["repr"])
        compared = tuple(k for k, f in fields.items() if f["compare"])
        hashed = tuple(k for k, f in fields.items() if (f["compare"] if f["hash"] is None else f["hash"]))
        post_init = hasattr(cls, "__post_init__")

        def init(self, /, *args, **kw):
            if len(args) > len(positional) or not inputs.issuperset(kw):
                raise TypeError(f"invalid arguments for {cls.__qualname__}")
            for k, value in zip(positional, args):
                if k in kw:
                    raise TypeError(f"multiple values for argument {k!r}")
                kw[k] = value
            if not required.issubset(kw):
                raise TypeError(f"missing required argument {next(k for k in fields if k in required and k not in kw)!r}")
            for k, f in fields.items():
                if k in kw:
                    value = kw[k]
                elif "default_factory" in f:
                    value = f["default_factory"]()
                elif "default" in f and (slots or f["init"]):
                    value = f["default"]
                else:
                    continue
                object.__setattr__(self, k, value)
            if post_init:
                self.__post_init__()

        @recursive_repr()
        def show(self):
            body = ", ".join(f"{k}={getattr(self, k)!r}" for k in shown)
            return f"{type(self).__qualname__}({body})"

        def equal(self, other):
            if type(self) is not type(other):
                return NotImplemented
            return self is other or all(getattr(self, k) == getattr(other, k) for k in compared)

        def deny(self, key, *value):
            error = getattr(sys.modules.get("dataclasses"), "FrozenInstanceError", AttributeError)
            action = "assign to" if value else "delete"
            raise error(f"cannot {action} field {key!r}")

        def restore(self, state):
            for k, value in zip(fields, state):
                object.__setattr__(self, k, value)

        cls.__init__, cls.__repr__, cls.__eq__ = init, show, equal
        cls.__hash__ = (lambda self: hash(tuple(getattr(self, k) for k in hashed))) if frozen else None
        if frozen:
            cls.__setattr__ = cls.__delattr__ = deny
            if slots:
                cls.__getstate__ = lambda self: [getattr(self, k) for k in fields]
                cls.__setstate__ = restore
        cls.__match_args__ = positional
        cls.__replace__ = replace_record
        cls._record_fields = fields
        cls.__dataclass_fields__ = _Fields(cls, frozen, slots)
        return cls
    return decorate
