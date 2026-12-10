"""CSL-969: the structure scan of ``test_shown_address`` takes a local that holds only shown forms for clean.

A local named for an address (``shown_url``) and bound in its function only to ``shown_address(...)``, a constant,
another such local, or a choice between those shows no address. Every other binding of such a name stays raw.
"""

from __future__ import annotations

import unittest

from recursion_core.shown_address.tests import test_shown_address as structure


class CleanLocalTests(unittest.TestCase):
    def test_a_local_that_holds_only_shown_forms_is_not_a_raw_address(self) -> None:
        cleaned = {
            "the shown form": "def f(url):\n    shown_url = shown_address(url)\n    raise ValueError(shown_url)\n",
            "a choice": ("def f(base_url):\n    safe_endpoint = shown_address(base_url) if base_url else ''\n"
                         "    log.warning(f'at {safe_endpoint}')\n"),
            "passed on": ("def f(url):\n    shown_url = shown_address(url)\n    note_url = shown_url\n"
                          "    raise E(note_url)\n"),
            "set twice": ("def f(proxy, x):\n    shown_proxy = ''\n    if x:\n"
                          "        shown_proxy = shown_address(proxy)\n    return {'proxy': shown_proxy}\n"),
            "annotated": "def f(url):\n    shown_url: str = shown_address(url)\n    print(shown_url)\n",
            "a walrus": "def f(url):\n    if (shown_url := shown_address(url)):\n        raise E(shown_url)\n",
            "in a method": ("class C:\n    def m(self, origin):\n        shown_origin = shown_address(origin)\n"
                            "        raise E(f'{shown_origin!r}')\n"),
            "a comprehension walrus": (
                "def f(urls):\n"
                "    items = [shown_url for u in urls if (shown_url := shown_address(u))]\n"
                "    print(shown_url)\n"
            ),
            "a lambda default walrus": (
                "def f(url):\n"
                "    make = lambda value=(shown_url := shown_address(url)): value\n"
                "    print(shown_url)\n"
            ),
            "an unrelated lambda walrus": (
                "def f(url):\n"
                "    shown_url = shown_address(url)\n"
                "    make = lambda: (other_url := shown_address(url))\n"
                "    print(shown_url)\n"
            ),
        }
        for kind, source in cleaned.items():
            with self.subTest(kind=kind):
                self.assertEqual(structure.scan_source(source, "x.py"), [], source)

    def test_a_name_the_scan_cannot_prove_clean_is_still_seen(self) -> None:
        still = {
            "a parameter given a new value": "def f(url):\n    url = shown_address(url)\n    raise E(url)\n",
            "also the raw value": ("def f(url, x):\n    shown_url = shown_address(url)\n    if x:\n"
                                   "        shown_url = url\n    raise E(shown_url)\n"),
            "a call result": "def f(base_url):\n    conn_url = open_at(base_url)\n    raise E(conn_url)\n",
            "a with target": "def f(base_url):\n    with open_at(base_url) as conn_url:\n        print(conn_url)\n",
            "a loop target": "def f(urls):\n    for shown_url in map(shown_address, urls):\n        print(shown_url)\n",
            "an added part": ("def f(url):\n    shown_url = shown_address(url)\n    shown_url += url\n"
                              "    raise E(shown_url)\n"),
            "a joined part": "def f(url):\n    shown_url = shown_address(url) + url\n    raise E(shown_url)\n",
            "a tuple target": "def f(url):\n    shown_url, other = shown_address(url), url\n    raise E(shown_url)\n",
            "a global": "def f(v):\n    global proxy_url\n    proxy_url = shown_address(v)\n    raise E(proxy_url)\n",
            "a nonlocal": ("def g():\n    proxy_url = ''\n    def f(v):\n        nonlocal proxy_url\n"
                           "        proxy_url = shown_address(v)\n        raise E(proxy_url)\n    return f\n"),
            "an import": ("def f():\n    from cfg import base_url\n    base_url = shown_address(base_url)\n"
                          "    raise E(base_url)\n"),
            "an except name": ("def f(v):\n    try:\n        g(v)\n    except ValueError as url_error:\n"
                               "        raise E(url_error)\n"),
            "a module name": "shown_url = shown_address(X)\nprint(shown_url)\n",
            "a class name": "class C:\n    shown_url = shown_address(X)\n    print(shown_url)\n",
            "a nested def": "def f(v):\n    def base_url():\n        return v\n    raise E(base_url)\n",
            "a lambda parameter": ("def f(url):\n    shown_url = shown_address(url)\n"
                                   "    return lambda shown_url: print(shown_url)\n"),
            "an outer local": ("def f(url):\n    shown_url = shown_address(url)\n    def g():\n"
                               "        raise E(shown_url)\n    return g\n"),
            "a match capture": ("def f(v):\n    match v:\n        case {'u': shown_url}:\n"
                                "            raise E(shown_url)\n    shown_url = shown_address(v)\n"),
            "a lambda walrus": ("def f():\n    make = lambda: (base_url := shown_address('example'))\n"
                                "    print(base_url)\n"),
            "a lambda comprehension walrus": (
                "def f():\n"
                "    make = lambda urls: [base_url for u in urls if (base_url := shown_address(u))]\n"
                "    print(base_url)\n"
            ),
            "a nested lambda walrus": (
                "def f():\n"
                "    make = lambda: (lambda: (base_url := shown_address('example')))\n"
                "    print(base_url)\n"
            ),
            "a lambda walrus shadowing a clean local": (
                "def f(url):\n"
                "    shown_url = shown_address(url)\n"
                "    return lambda: (shown_url := url, print(shown_url))\n"
            ),
        }
        for kind, source in still.items():
            with self.subTest(kind=kind):
                self.assertNotEqual(structure.scan_source(source, "x.py"), [], source)

    def test_a_local_a_nested_scope_rewrites_through_nonlocal_is_still_seen(self) -> None:
        # The nested scope is scanned on its own, so what it assigns through nonlocal is never checked as a
        # binding of the enclosing function: the enclosing local cannot be proven to hold only shown forms.
        rewritten = {
            "a nested function": (
                "def f(url):\n"
                "    shown_url = shown_address(url)\n"
                "    def g():\n"
                "        nonlocal shown_url\n"
                "        shown_url = url\n"
                "    g()\n"
                "    raise E(shown_url)\n"
            ),
            "a nested async function": (
                "def f(url):\n"
                "    shown_url = shown_address(url)\n"
                "    async def g():\n"
                "        nonlocal shown_url\n"
                "        shown_url = url\n"
                "    run(g())\n"
                "    raise E(shown_url)\n"
            ),
            "two functions deep": (
                "def f(url):\n"
                "    shown_url = shown_address(url)\n"
                "    def g():\n"
                "        def h():\n"
                "            nonlocal shown_url\n"
                "            shown_url = url\n"
                "        h()\n"
                "    g()\n"
                "    raise E(shown_url)\n"
            ),
            "a method of a nested class": (
                "def f(url):\n"
                "    shown_url = shown_address(url)\n"
                "    class C:\n"
                "        def m(self):\n"
                "            nonlocal shown_url\n"
                "            shown_url = url\n"
                "    C().m()\n"
                "    log.warning(f'at {shown_url}')\n"
            ),
            "a walrus after nonlocal": (
                "def f(url):\n"
                "    shown_url = shown_address(url)\n"
                "    def g():\n"
                "        nonlocal shown_url\n"
                "        return (shown_url := url)\n"
                "    g()\n"
                "    print(shown_url)\n"
            ),
            "a clean local passed on": (
                "def f(url):\n"
                "    shown_url = shown_address(url)\n"
                "    def g():\n"
                "        nonlocal shown_url\n"
                "        shown_url = url\n"
                "    g()\n"
                "    note_url = shown_url\n"
                "    raise E(note_url)\n"
            ),
        }
        for kind, source in rewritten.items():
            with self.subTest(kind=kind):
                self.assertNotEqual(structure.scan_source(source, "x.py"), [], source)

    def test_a_nested_scope_that_leaves_the_local_alone_keeps_it_clean(self) -> None:
        untouched = {
            "nonlocal of another name": (
                "def f(url):\n"
                "    shown_url = shown_address(url)\n"
                "    count = 0\n"
                "    def g():\n"
                "        nonlocal count\n"
                "        count += 1\n"
                "    g()\n"
                "    raise E(shown_url)\n"
            ),
            "a nested local of the same name": (
                "def f(url):\n"
                "    shown_url = shown_address(url)\n"
                "    def g(value):\n"
                "        shown_url = value\n"
                "        return len(shown_url)\n"
                "    g(url)\n"
                "    raise E(shown_url)\n"
            ),
        }
        for kind, source in untouched.items():
            with self.subTest(kind=kind):
                self.assertEqual(structure.scan_source(source, "x.py"), [], source)

    def test_a_walrus_in_the_head_of_a_nested_definition_rebinds_the_local(self) -> None:
        # Decorators, defaults and keyword defaults of a nested def (its annotations too, before 3.14), and the
        # bases, keywords and decorators of a nested class, run in the enclosing function: a walrus there binds
        # the enclosing local, however deep in the expression it sits.
        head = {
            "a default": "    def g(x=((shown_url := url),)):\n        pass\n",
            "a keyword default": "    def g(*, k=[(shown_url := url)]):\n        pass\n",
            "an async default": "    async def g(x=wrap((shown_url := url))):\n        pass\n",
            "a decorator": "    @register((shown_url := url))\n    def g():\n        pass\n",
            "an annotation": "    def g(x: wrap((shown_url := url))):\n        pass\n",
            "a comprehension in a default": "    def g(x=[(shown_url := u) for u in (url,)]):\n        pass\n",
            "a class base": "    class C(base_for((shown_url := url))):\n        pass\n",
            "a class keyword": "    class C(metaclass=pick((shown_url := url))):\n        pass\n",
            "a class decorator": "    @tag((shown_url := url))\n    class C:\n        pass\n",
        }
        for kind, middle in head.items():
            source = "def f(url):\n    shown_url = shown_address(url)\n" + middle + "    print(shown_url)\n"
            with self.subTest(kind=kind):
                self.assertNotEqual(structure.scan_source(source, "x.py"), [], source)

    def test_a_nested_definition_head_that_keeps_the_local_shown_keeps_it_clean(self) -> None:
        kept = {
            "a shown form in a default": "    def g(x=[(shown_url := shown_address(url))]):\n        pass\n",
            "a shown form in a class base": "    class C(base_for((shown_url := shown_address(url)))):\n        pass\n",
            "another name in a default": "    def g(x=(other := url)):\n        return other\n",
            "a walrus in the nested body": "    def g():\n        return (shown_url := url)\n",
            "a walrus in a nested class body": "    class C:\n        shown_url = url\n",
        }
        for kind, middle in kept.items():
            source = "def f(url):\n    shown_url = shown_address(url)\n" + middle + "    print(shown_url)\n"
            with self.subTest(kind=kind):
                self.assertEqual(structure.scan_source(source, "x.py"), [], source)


if __name__ == "__main__":
    unittest.main()
