"""The plugin host channel names what a plugin handed back without running any of the plugin's code.

Evidence classes: every test here runs ``host_channel.py`` in this one process with stand-ins only (plain handler
functions and classes made here): no socket, no host program and no other process. ``TABLE`` is data: each row is
one odd kind of class (ODD) met on one road (ROADS) by which a plugin hands a value or an exception to the host's
end. Every method of an odd class that could run records itself in ``RAN``; a method that "starts a thread" starts
one that waits on ``_RELEASE`` and opens a pipe, both ended in ``tearDown``. One road sets a trace function of this
process; the row puts back the one it found before it ends. A new odd kind or a new road is a new row of data, not
a new test. ``CONTAINERS`` is data too: a list, a tuple and a dict subclass, and what a dict subclass's ``items``
returns, each with every method that could run recording itself, on three roads (``CONTAINER_ROADS``).
"""

from __future__ import annotations

import os
import sys
import threading
import unittest

from recursion_core.plugin_security import host_channel as hc

RAN: list[str] = []  # every odd method that runs appends its name: each row ends with this empty
_RELEASE = threading.Event()
_STARTED: list[threading.Thread] = []
_PIPES: list[int] = []
_SLOT_NAME = type.__dict__["__name__"].__get__  # the test names a type as the end must: by the type's own slot
UNNAMED = "a value of an unnamed type"
NOT_JSON = ": the function returned a value that cannot be written as JSON"


def _ran(what: str):
    RAN.append(what)


def _boom(what: str):
    RAN.append(what)
    raise RuntimeError(what + " ran")


def _start(what: str):
    """What an odd method does when it 'starts a thread': a thread that waits, and a pipe left open."""
    RAN.append(what)
    thread = threading.Thread(target=_RELEASE.wait, daemon=True)
    thread.start()
    _STARTED.append(thread)
    _PIPES.extend(os.pipe())


def _threads() -> int:
    task = "/proc/self/task"
    return len(os.listdir(task)) if os.path.isdir(task) else threading.active_count()


def _descriptors() -> int | None:
    fd = "/proc/self/fd"
    return len(os.listdir(fd)) if os.path.isdir(fd) else None


class _FormatRaises:
    def __format__(self, spec):
        return _boom("a name's __format__")

    def __str__(self):
        return _boom("a name's __str__")


class _Text(str):
    """A subclass of text set as a type's own name: every method of it that could run records itself."""

    def __getitem__(self, index):
        _ran("a name's __getitem__")
        return str.__getitem__(self, index)

    def __format__(self, spec):
        _ran("a name's __format__")
        return str.__format__(self, spec)

    def __str__(self):
        _ran("a name's __str__")
        return str.__str__(self)

    def __repr__(self):
        _ran("a name's __repr__")
        return str.__repr__(self)


def _meta_name(get):
    """A metaclass namespace whose ``__name__`` is ``get``, a property: the name read through the metaclass."""
    return {"__name__": property(get)}


# ODD: (label, the metaclass's namespace, the class's namespace, the type's own name, the name the words carry).
ODD = [
    ("metaclass __name__ raises", _meta_name(lambda cls: _boom("metaclass __name__")), {}, "Odd", "Odd"),
    ("metaclass __name__ is not text", _meta_name(lambda cls: (_ran("metaclass __name__"), 5)[1]), {}, "Odd", "Odd"),
    ("metaclass __name__ formats with a raise", _meta_name(lambda cls: (_ran("metaclass __name__"), _FormatRaises())[1]),
     {}, "Odd", "Odd"),
    ("metaclass __name__ is very long text", _meta_name(lambda cls: (_ran("metaclass __name__"), "L" * 1_000_000)[1]),
     {}, "Odd", "Odd"),
    ("metaclass __name__ holds a newline", _meta_name(lambda cls: (_ran("metaclass __name__"), "Odd\nforged line")[1]),
     {}, "Odd", "Odd"),
    ("metaclass __name__ holds a control character",
     _meta_name(lambda cls: (_ran("metaclass __name__"), "Odd\x1b[2J")[1]), {}, "Odd", "Odd"),
    ("metaclass __name__ starts a thread", _meta_name(lambda cls: (_start("metaclass __name__"), "Odd")[1]), {},
     "Odd", "Odd"),
    ("__class__ lies", {}, {"__class__": property(lambda self: (_ran("__class__"), dict)[1])}, "Odd", "Odd"),
    ("__class__ lies an interrupt", {}, {"__class__": property(lambda self: (_ran("__class__"), KeyboardInterrupt)[1])},
     "Odd", "Odd"),
    ("__repr__ raises", {}, {"__repr__": lambda self: _boom("__repr__")}, "Odd", "Odd"),
    ("__repr__ starts a thread", {}, {"__repr__": lambda self: (_start("__repr__"), "odd")[1]}, "Odd", "Odd"),
    ("__str__ raises", {}, {"__str__": lambda self: _boom("__str__")}, "Odd", "Odd"),
    ("__str__ starts a thread", {}, {"__str__": lambda self: (_start("__str__"), "odd")[1]}, "Odd", "Odd"),
    ("__reduce__ raises", {}, {"__reduce__": lambda self: _boom("__reduce__")}, "Odd", "Odd"),
    ("__reduce__ starts a thread", {}, {"__reduce__": lambda self: (_start("__reduce__"), (object, ()))[1]},
     "Odd", "Odd"),
    ("__getattr__ raises", {}, {"__getattr__": lambda self, name: _boom("__getattr__")}, "Odd", "Odd"),
    ("__getattr__ starts a thread", {}, {"__getattr__": lambda self, name: _start("__getattr__") or _boom("__getattr__")},
     "Odd", "Odd"),
    ("__getattribute__ is recorded", {},
     {"__getattribute__": lambda self, name: (_ran("__getattribute__"), object.__getattribute__(self, name))[1]},
     "Odd", "Odd"),
    ("the type's own name holds a newline", {}, {}, "Odd\nforged line", UNNAMED),
    ("the type's own name holds a control character", {}, {}, "Odd\x1b[2J", UNNAMED),
    ("the type's own name is empty", {}, {}, "", UNNAMED),
    ("the type's own name is very long", {}, {}, "N" * 100_000, "N" * 100_000),
    ("the type's own name is a subclass of text", {}, {}, _Text("Odd"), "Odd"),
]


def make(odd, base):
    """The odd class of ``odd`` on ``base``: its metaclass and its namespace as the row says, its own name set last."""
    label, meta_ns, ns, name, _ = odd
    meta = type("OddMeta", (type,), dict(meta_ns)) if meta_ns else type
    made = meta("Odd", (base,), dict(ns))
    if not (type(name) is str and name == "Odd"):
        type.__dict__["__name__"].__set__(made, name)
    return made


def _raising_dict(exc):
    class Raising(dict):
        def items(self):
            raise exc
    return Raising(a=1)


def _raises(exc):
    def handler():
        raise exc
    return handler


def _traced(odd):
    """A handler that returns plain JSON after it set a trace function, which raises a ValueError holding a value of
    the odd type at the first call into the json package (while the value is written), then takes itself away."""
    words = make(odd, object)()

    def tracer(frame, event, arg):
        if event == "call" and os.path.basename(os.path.dirname(frame.f_code.co_filename)) == "json":
            sys.settrace(None)
            raise ValueError(words)
        return None

    def handler():
        sys.settrace(tracer)
        return {"k": 1}
    return handler


# ROADS: (label, the handler made from an odd row, how the words read: "is" the name / "starts" with ...).
ROADS = [
    ("a value returned", lambda odd: (lambda value=make(odd, object)(): value),
     lambda name: ("starts", name + NOT_JSON)),
    ("an exception raised", lambda odd: _raises(make(odd, Exception)()), lambda name: ("is", name)),
    ("an exception raised while the value is written", lambda odd: (lambda value={"k": _raising_dict(
        make(odd, Exception)())}: value), lambda name: ("is", name)),
    ("the words of an exception raised while the value is written", lambda odd: (lambda value={"k": _raising_dict(
        TypeError(make(odd, object)()))}: value), lambda name: ("is", "TypeError")),
    ("a key of the odd type over a value not JSON", lambda odd: (lambda value={make(odd, str)("k"): object()}: value),
     lambda name: ("starts", "object" + NOT_JSON)),
    ("a NaN of the odd type", lambda odd: (lambda value={"k": make(odd, float)("nan")}: value),
     lambda name: ("starts", "float (NaN or infinity)")),
    ("a key of the odd type over a NaN", lambda odd: (lambda value={make(odd, str)("k"): float("nan")}: value),
     lambda name: ("starts", "float (NaN or infinity)")),
    ("an exception a trace function raises while the value is written", _traced, lambda name: ("is", "ValueError")),
]

TABLE = [(odd, road) for odd in ODD for road in ROADS]


def _call(id_):
    return {"type": "call", "id": id_, "name": "registry", "args": {}}


class NamingRunsNoPluginCodeTests(unittest.TestCase):
    """Every row: a typed answer with words, nothing of the plugin's code run, no thread or descriptor more, and
    the host end still serves the next frame."""

    def tearDown(self):
        _RELEASE.set()
        for thread in _STARTED:
            thread.join(5)
        for fd in _PIPES:
            os.close(fd)
        _STARTED.clear()
        _PIPES.clear()
        _RELEASE.clear()
        RAN.clear()

    def test_every_row_of_the_table(self):
        current = [lambda: {"ok": 1}]
        end = hc.HostEnd({"registry": lambda: current[0]()})
        next_id = 0
        for odd, road in TABLE:
            label = f"{odd[0]} / {road[0]}"
            with self.subTest(row=label):
                handler = road[1](odd)
                expect, words = road[2](odd[4])
                RAN.clear()
                threads, descriptors = _threads(), _descriptors()
                current[0] = handler
                escaped, trace = None, sys.gettrace()
                try:
                    answer = end.receive(_call(next_id))
                except BaseException as exc:  # noqa: BLE001 - the row records what escaped, named by the type's slot
                    escaped, answer = _SLOT_NAME(type(exc)), None
                finally:
                    sys.settrace(trace)
                next_id += 1
                ran = list(RAN)
                current[0] = lambda: {"ok": 1}
                after = end.receive(_call(next_id))
                next_id += 1
                self.assertEqual(ran, [], f"{label}: the plugin's code ran to name it")
                self.assertIsNone(escaped, f"{label}: receive raised")
                self.assertEqual((_threads(), _descriptors()), (threads, descriptors), f"{label}: a thread or descriptor more")
                self.assertIs(type(answer), dict)
                self.assertEqual((answer["type"], answer["code"]), ("refusal", "call_failed"), label)
                detail = answer["detail"]
                self.assertIs(type(detail), str, label)
                self.assertTrue(detail and detail.isprintable(), f"{label}: the words are empty or not printed")
                want = words[:1000]
                if expect == "is":
                    self.assertTrue(detail == want, f"{label}: the words are not the type's own name")
                else:
                    self.assertTrue(detail.startswith(want), f"{label}: the words do not begin as they should")
                self.assertEqual(hc.decode(hc.encode(answer)[4:]), answer)  # the sending loop goes on
                self.assertEqual(after, {"type": "result", "id": next_id - 1, "value": {"ok": 1}},
                                 f"{label}: the host end did not serve the next frame")

    def test_the_header_and_the_docstring_say_nothing_is_called_to_name_it(self):
        header = " ".join(hc.__doc__.split())
        self.assertIn("Nothing of a plugin's value or of its type is called to name it", header)
        self.assertIn('the words say "a value of an unnamed type"', header)
        self.assertIn('"a value nested too deep", the same words on every interpreter', header)
        self.assertIn("nothing of the value or of its type is called to name it", " ".join(hc.answer_call.__doc__.split()))


def _nested(kind: str, depth: int):
    value = 0
    for _ in range(depth):
        value = {"a": value} if kind == "dict" else [value]
    return value


class NestedTooDeepTests(unittest.TestCase):
    """A value nested past what the writer follows is "a value nested too deep", the same on every interpreter: at
    the edge, one below it, one above it and far above it, for a list and for a dict."""

    def answer(self, kind, depth):
        return hc.HostEnd({"registry": lambda value=_nested(kind, depth): value}).receive(_call(7))

    def written(self, kind, depth) -> bool:
        answer = self.answer(kind, depth)
        if answer["type"] == "result":
            return True
        self.assertEqual((answer["type"], answer["code"]), ("refusal", "call_failed"))
        self.assertTrue(answer["detail"].startswith("a value nested too deep" + NOT_JSON),
                        f"{kind} nested {depth} deep is named {answer['detail'][:80]}")
        return False

    def deepest_written(self, kind) -> int:
        low, high = 1, 1024
        while self.written(kind, high):
            low, high = high, high * 2
            self.assertLess(high, 1 << 22, "no depth was too deep to write")
        while high - low > 1:
            middle = (low + high) // 2
            if self.written(kind, middle):
                low = middle
            else:
                high = middle
        return low

    def test_at_the_edge_one_below_it_and_far_above_it(self):
        for kind in ("list", "dict"):
            with self.subTest(kind=kind):
                edge = self.deepest_written(kind)
                for depth in (edge - 1, edge):
                    self.assertEqual(self.answer(kind, depth)["type"], "result", f"{kind} {depth}")
                for depth in (edge + 1, edge * 4):
                    self.assertFalse(self.written(kind, depth), f"{kind} {depth}")


# CONTAINERS: what of a container can run while the end copies it (module header). Every watched method of these
# classes records "<owner>.<method>" in RAN, then does what its base does.
_WATCHED = ("__len__", "__length_hint__", "__getitem__", "__contains__", "__bool__", "__eq__", "__hash__", "__repr__",
            "__str__", "__format__", "__iter__", "__getattribute__")


def _recording(owner: str, base: type, names=_WATCHED, extra: dict | None = None) -> type:
    """A subclass of ``base`` whose methods ``names`` each record ``owner.<name>`` and then do what ``base`` does
    (``__hash__`` by identity, ``__bool__`` and ``__length_hint__`` by the base's length)."""
    def watch(name):
        if name == "__hash__":
            own = object.__hash__
        elif name in ("__bool__", "__length_hint__"):
            own = (lambda self: base.__len__(self) != 0) if name == "__bool__" else (lambda self: base.__len__(self))
        else:
            own = getattr(base, name)

        def method(self, *args):
            _ran(f"{owner}.{name}")
            return own(self, *args)
        return method
    namespace = {name: watch(name) for name in names}
    namespace.update(extra or {})
    return type("Recorded", (base,), namespace)


_SEVEN = ("__len__", "__getitem__", "__contains__", "__bool__", "__eq__", "__hash__", "__repr__")
RecList = _recording("list", list)
RecTuple = _recording("tuple", tuple)
RecPair = _recording("pair", tuple)
RecItemsList = _recording("items-result", list)
RecDict = _recording("dict", dict)
RecDictNoLookup = _recording("dict", dict, names=tuple(n for n in _WATCHED if n != "__getattribute__"))


class _Pairs:
    """What a ``dict`` subclass's ``items`` may return: no ``__iter__``; a length and items by index, recorded."""

    def __init__(self, pairs):
        self.pairs = pairs

    def __getitem__(self, index):
        _ran("pairs.__getitem__")
        return self.pairs[index]


for _name in ("__len__", "__contains__", "__bool__", "__eq__", "__hash__", "__repr__", "__length_hint__"):
    setattr(_Pairs, _name, (lambda name: lambda self, *a: (_ran(f"pairs.{name}"), 1)[1])(_name))


class _Iterator:
    """The iterator of ``_Iterable``: its ``__next__`` records; so do its length, its hint and its own ``__iter__``."""

    def __init__(self, pairs):
        self.left = list(pairs)

    def __next__(self):
        _ran("iterator.__next__")
        if not self.left:
            raise StopIteration
        return self.left.pop(0)

    def __iter__(self):
        _ran("iterator.__iter__")
        return self


class _Iterable:
    """What a ``dict`` subclass's ``items`` may return: its own ``__iter__``, and the seven methods, recorded."""

    def __init__(self, pairs):
        self.pairs = pairs

    def __iter__(self):
        _ran("iterable.__iter__")
        return _Iterator(self.pairs)


for _cls, _owner in ((_Iterator, "iterator"), (_Iterable, "iterable")):
    for _name in _SEVEN + ("__length_hint__",):
        setattr(_cls, _name, (lambda tag: lambda self, *a: (_ran(tag), 1)[1])(f"{_owner}.{_name}"))


def _dict_whose_items(make_result):
    """A recording ``dict`` subclass holding ``a: 1`` whose own ``items`` records and returns ``make_result(self)``."""
    return _recording("dict", dict, names=tuple(n for n in _WATCHED if n != "__getattribute__"), extra={
        "items": lambda self: (_ran("dict.items"), make_result(self))[1]})({"a": 1})


# CONTAINERS: (label, the value, its plain copy, the methods the module header names as able to run for it).
CONTAINERS = [
    ("a list subclass", lambda: RecList([1, "a", 2.5]), [1, "a", 2.5], set()),
    ("a tuple subclass", lambda: RecTuple((1, "a")), [1, "a"], set()),
    ("a dict subclass", lambda: RecDictNoLookup({"a": 1}), {"a": 1}, set()),
    ("a dict subclass with its own attribute lookup", lambda: RecDict({"a": 1}), {"a": 1}, {"dict.__getattribute__"}),
    ("a dict subclass whose items returns its own view", lambda: _dict_whose_items(lambda self: dict.items(self)),
     {"a": 1}, {"dict.items"}),
    ("a dict subclass whose items returns a list subclass of tuple subclasses",
     lambda: _dict_whose_items(lambda self: RecItemsList([RecPair(("a", 1))])), {"a": 1},
     {"dict.items", "items-result.__iter__"}),
    ("a dict subclass whose items returns an object with no __iter__", lambda: _dict_whose_items(
        lambda self: _Pairs([("a", 1)])), {"a": 1}, {"dict.items", "pairs.__getitem__"}),
    ("a dict subclass whose items returns an object with its own iterator", lambda: _dict_whose_items(
        lambda self: _Iterable([("a", 1)])), {"a": 1}, {"dict.items", "iterable.__iter__", "iterator.__next__"}),
    ("each inside the other", lambda: RecList([RecDictNoLookup({"a": RecTuple((1, RecList([2])))})]),
     [{"a": [1, [2]]}], set()),
]

# Each named once in the module header runs at most once for one container.
_ONCE = ("dict.items", "dict.__getattribute__", "items-result.__iter__", "iterable.__iter__")

CONTAINER_ROADS = [
    ("returned", lambda value: value, lambda plain: plain),
    ("inside a list", lambda value: [value], lambda plain: [plain]),
    ("a dict's value", lambda value: {"k": value}, lambda plain: {"k": plain}),
]


class ContainersRunOnlyWhatTheHeaderNamesTests(unittest.TestCase):
    """A list, a tuple and a dict subclass, and what a dict subclass's ``items`` returns, each recording every method
    that could run but a finalizer (the finalizers the module header names run when the copy lets go of what
    ``items`` returned, and are not recorded): after the copy and the write, the record holds only methods the module
    header names as able to run, each named once at most once, the answer is the plain copy, and the end serves the
    next frame."""

    def tearDown(self):
        RAN.clear()

    def test_every_container_on_every_road(self):
        current = [lambda: {"ok": 1}]
        end = hc.HostEnd({"registry": lambda: current[0]()})
        next_id = 0
        for label, make_value, plain, able in CONTAINERS:
            for road, wrap, wrap_plain in CONTAINER_ROADS:
                row = f"{label} / {road}"
                with self.subTest(row=row):
                    value = wrap(make_value())
                    RAN.clear()
                    current[0] = lambda value=value: value
                    escaped = None
                    try:
                        answer = end.receive(_call(next_id))
                    except BaseException as exc:  # noqa: BLE001 - the row records what escaped, by the type's slot
                        escaped, answer = _SLOT_NAME(type(exc)), None
                    next_id += 1
                    ran = list(RAN)
                    current[0] = lambda: {"ok": 1}
                    after = end.receive(_call(next_id))
                    next_id += 1
                    self.assertIsNone(escaped, f"{row}: receive raised")
                    self.assertEqual(sorted(set(ran) - able), [], f"{row}: a method the header does not name ran")
                    self.assertEqual([m for m in _ONCE if ran.count(m) > 1], [], f"{row}: ran more than once: {ran}")
                    self.assertEqual(answer, {"type": "result", "id": next_id - 2, "value": wrap_plain(plain)}, row)
                    self.assertEqual(after, {"type": "result", "id": next_id - 1, "value": {"ok": 1}}, row)

    def test_the_header_says_what_of_a_value_can_run(self):
        header = " ".join(hc.__doc__.split())
        self.assertIn("What of a plugin's value can run while it is copied is a ``dict`` subclass's own code, and "
                      "only this", header)
        self.assertIn("a ``list`` or ``tuple`` subclass is read by the interpreter's own iterator of ``list`` or "
                      "``tuple`` (no ``__iter__``, ``__len__`` or ``__getitem__`` of it runs)", header)
        self.assertIn("no ``__len__``, ``__length_hint__``, ``__contains__``, ``__bool__``, ``__eq__``, ``__hash__``, "
                      "``__repr__``, ``__str__`` or ``__format__`` of a value or of what its ``items`` returns runs",
                      header)


if __name__ == "__main__":
    unittest.main()
