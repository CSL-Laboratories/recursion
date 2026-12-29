"""Seeded Markdown extraction properties for the public hygiene checker."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from random import Random
from statistics import median
import subprocess
import sys
from threading import Barrier
from time import perf_counter
import unittest

ROOT = Path(__file__).absolute().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import check_public_hygiene as hygiene


class MarkdownEdgeProperties(unittest.TestCase):
    def assert_links(self, lines: list[str], expected: list[tuple[int, str]]) -> None:
        """Check both line endings against an independent, ordered list of raw targets."""
        self.assertTrue(expected)
        for eol in ("\n", "\r\n"):
            with self.subTest(eol=eol):
                self.assertEqual(hygiene._iter_markdown_links(eol.join(lines) + eol), expected)

    def test_deep_quote_fence_end_rules(self) -> None:
        rng = Random(6101)
        for marker, other in (("`", "~"), ("~", "`")):
            for width in (3, 4, 7, 16, 37):
                depth = rng.randint(80, 240)
                # Give the last marker its own space before measuring fence indentation.
                quote = "".join(rng.choice((">", "> ", "  > ")) for _ in range(depth - 1)) + "> "
                fence = marker * width
                lines = [quote + "[a](start)", quote + fence + " lang"]
                # Probe each invalid end separately so a later fence cannot mask an early exit.
                for i, end in enumerate((fence[:-1], other * (width + 2), "    " + fence, fence + " x")):
                    lines.extend([quote + end, quote + f"[hidden](bad-{i})"])
                for extra in (0, rng.randint(1, 12)):
                    with self.subTest(marker=marker, width=width, depth=depth, extra=extra):
                        end = " " * rng.randrange(4) + fence + marker * extra + "\t"
                        self.assert_links(
                            [*lines, quote + end, quote + "[b](inside)", "", "[c](outside)"],
                            [(1, "start"), (12, "inside"), (14, "outside")],
                        )

    def test_dropping_one_quote_ends_the_fence(self) -> None:
        rng = Random(6102)
        for depth in (32, 129, 1025):
            for marker in ("`", "~"):
                quote = "> " * depth
                fence = marker * rng.randint(3, 20)
                with self.subTest(depth=depth, marker=marker):
                    self.assert_links(
                        [
                            quote + fence,
                            quote + "[x](hidden)",
                            quote[:-2] + "[a](parent)",
                            quote + "[b](new-child)",
                            quote + fence,
                            quote + "[y](also-hidden)",
                            "[c](root)",
                        ],
                        [(3, "parent"), (4, "new-child"), (7, "root")],
                    )

    def test_only_equal_tick_runs_pair_across_lines(self) -> None:
        rng = Random(6103)
        for width in range(1, 26):
            ticks = "`" * width
            middle = "`" * (width + rng.randint(2, 9))
            lines = [f"text {ticks} [a](one) {middle}", "more <file:///two>"]
            for delta in (0, 1):
                with self.subTest(width=width, delta=delta):
                    end = ticks + "`" * delta
                    expected = [(1, "one"), (2, "file:///two")] if delta else []
                    self.assert_links(
                        [*lines, f"end {end} [b](three)"], [*expected, (3, "three")],
                    )

    def test_backslash_parity_changes_inline_delimiters(self) -> None:
        for count in range(10):
            slash = "\\" * count
            with self.subTest(count=count):
                # Odd runs escape one tick, leaving exactly two to start a span.
                lines = [
                    f"text {slash}[a](left) [b{slash}](right) [c]{slash}(paren)",
                    f"text {slash}<file:///angle>",
                    f"text {slash}``` [d](code) `` [e](last)",
                ]
                expected = []
                if count % 2 == 0:
                    expected.extend([(1, "left"), (1, "right"), (2, "file:///angle"), (3, "code")])
                if count == 0:
                    expected.insert(2, (1, "paren"))
                self.assert_links(lines, [*expected, (3, "last")])

    def test_escaped_punctuation_is_raw_until_decoding(self) -> None:
        rng = Random(6104)
        for case in range(40):
            chars = rng.sample("[]()<>", 6)
            raw = "part" + "".join("\\" + ch for ch in chars) + r"\&amp;.md"
            decoded = "part" + "".join(chars) + "&amp;.md"
            with self.subTest(case=case, raw=raw):
                self.assert_links(
                    [
                        rf"[a\]b\[c]({raw}) [d](<{raw}>)",
                        "",
                        f"[ref]: <{raw}>",
                    ],
                    [(1, raw), (1, raw), (3, raw)],
                )
                self.assertEqual(hygiene._decode_md_dest(raw), decoded)

    def test_bare_depth_limit_ignores_escaped_parens(self) -> None:
        for depth in (1, 31, 32, 33, 64):
            raw = "(" * depth + r"x\(y\)" + ")" * depth
            with self.subTest(depth=depth):
                expected = [(1, raw)] if depth <= 32 else []
                self.assert_links(
                    [f"[bare]({raw})", f"[angle](<{raw}>)", "[end](tail)"],
                    [*expected, (2, raw), (3, "tail")],
                )

    def test_parenthesis_map_skips_escapes_and_angle_spans(self) -> None:
        # This helper reports raw character offsets. CRLF changes the offsets
        # even though the same pairs must survive on either side of the break.
        rng = Random(6108)
        atoms = (r"\(", r"\)", r"<a\>)>", r"<b\<(>", r"\[\]")
        for depth in (1, 32, 500):
            middle = "".join(rng.choices(atoms, k=depth))
            for eol in ("\n", "\r\n"):
                with self.subTest(depth=depth, eol=eol):
                    left = "(" * depth + middle + eol
                    text = left + ")" * depth + r"\(x\)()"
                    expected = {i: len(left) + depth - 1 - i for i in range(depth)}
                    expected[len(text) - 2] = len(text) - 1
                    self.assertEqual(hygiene._match_parens(text), expected)

    def test_first_definition_wins_across_blocks_and_forward_uses(self) -> None:
        rng = Random(6105)
        for case in range(20):
            label = f"Key {case}"
            use = rng.choice((f"[text][{label}]", f"[{label}][]", f"[{label}]"))
            usage = [f"[a {use}](outer)", f"[b !{use}](image-parent)"]
            first, second = rng.sample(("a.md", "b.md", "c.md"), 2)
            # A reference link disables the parent. An image leaves it active.
            # The same usage without a definition makes both parents live.
            with self.subTest(case=case, use=use):
                self.assert_links(usage, [(1, "outer"), (2, "image-parent")])
                self.assert_links(
                    [
                        *usage,
                        "",
                        "~~~",
                        f"[{label}]: hidden.md",
                        "~~~",
                        "> [KEY",
                        f">  {case}]:",
                        f">   <{first}>",
                        '>   "title [hidden](title.md)"',
                        "",
                        f"[ key\t {case} ]: {second}",
                        "",
                        *usage,
                    ],
                    [(2, "image-parent"), (9, first), (15, "image-parent")],
                )

    def test_image_chains_preserve_the_parent_until_a_link_intervenes(self) -> None:
        rng = Random(6106)
        for depth in (2, 3, 9, 23):
            targets = [f"pic-{i}.png" for i in range(depth)]
            rng.shuffle(targets)
            for as_link in (None, rng.randrange(depth)):
                with self.subTest(depth=depth, as_link=as_link):
                    markers = ["!["] * depth
                    if as_link is not None:
                        markers[as_link] = "["
                    lines = ["[before ![sibling](one.png) " + "".join(markers) + "alt"]
                    lines.extend(f"]({target})" for target in targets)
                    lines.append("after](parent) [next](tail)")
                    expected = [(1, "one.png"), *enumerate(targets, 2)]
                    if as_link is None:
                        expected.append((depth + 2, "parent"))
                    self.assert_links(lines, [*expected, (depth + 2, "tail")])

    def test_autolinks_in_html_content_and_attributes(self) -> None:
        rng = Random(6107)
        for case in range(12):
            web = f"https://example.invalid/a({case})?z=1&amp;b=2"
            local = f"file:///sample-{case}"
            tag = rng.choice(("span", "abbr", "x-card"))
            q = rng.choice(('"', "'"))
            hidden = f"<{web}> <{local}> [x](hidden)"
            lines = [
                f"text <!-- {hidden}",
                f"more --> <{web}>",
                f"<{tag} data-note={q}{hidden}{q}><{local}></{tag}>",
                f"<div data-note={q}{hidden}{q}>",
                hidden,
                "</div>",
                hidden,
                "",
                f"<{local}> <{web}>",
            ]
            with self.subTest(case=case):
                self.assert_links(lines, [(2, web), (3, local), (9, local), (9, web)])
                # Commit mode keeps validation in memory. Raw CRLF has a separate byte rule.
                for eol in ("\n", "\r\n"):
                    raw = (eol.join(lines) + eol).encode("ascii")
                    issues = hygiene.check_document_bytes("doc.md", raw, ROOT, commit_blobs={})
                    want = [(1, "crlf_or_cr")] if eol == "\r\n" else []
                    self.assertEqual(
                        [(v.line, v.code) for v in issues],
                        [*want, (3, "broken_link"), (9, "broken_link")],
                    )
                    for issue in issues[-2:]:
                        self.assertIn(local, issue.detail)

    def test_parallel_documents_keep_independent_reference_and_span_state(self) -> None:
        workers = 6
        start = Barrier(workers, timeout=5)

        def parse_batch(worker: int) -> list[list[tuple[int, str]]]:
            rng = Random(7200 + worker)
            results = []
            start.wait()
            for turn in range(32):
                key = f"{worker}-{turn}"
                quote = "> " * rng.randint(2, 40)
                ticks = "`" * rng.randint(1, 12)
                lines = [
                    f"[a [shared]](parent-{key})",
                    f"text {ticks} [b](code-{key}) {ticks}",
                    quote + f"![c](image-{key})",
                    "",
                    f"[shared]: ref-{key}" if (worker + turn) % 2 else "",
                ]
                for eol in ("\n", "\r\n"):
                    results.append(hygiene._iter_markdown_links(eol.join(lines)))
            return results

        with ThreadPoolExecutor(max_workers=workers) as pool:
            batches = list(pool.map(parse_batch, range(workers)))
        for worker, batch in enumerate(batches):
            for turn in range(32):
                key = f"{worker}-{turn}"
                expected = [(3, f"image-{key}")]
                if (worker + turn) % 2:
                    expected.append((5, f"ref-{key}"))
                else:
                    expected.insert(0, (1, f"parent-{key}"))
                with self.subTest(worker=worker, turn=turn):
                    self.assertEqual(batch[2 * turn:2 * turn + 2], [expected, expected])

    def test_pathological_inputs_scale_and_recover(self) -> None:
        # A separate interpreter lets the deadline stop even a stuck regex.
        result = subprocess.run(
            [sys.executable, "-B", "-X", f"utf8={sys.flags.utf8_mode}", str(Path(__file__)), "--stress"],
            capture_output=True, timeout=5, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode("ascii", "replace"))
        self.assertEqual(result.stdout.strip(), b"ok")


def _stress_documents(n: int) -> dict[str, str]:
    # Keep an inline link on the same line as each run to force a full scan.
    # Plain text before the ticks and comments prevents block parsing.
    patterns = {
        "brackets": ("", "["),
        "parens": ("[bad]", "("),
        "angles": ("", "<"),
        "ticks": ("text ", "`"),
        "quotes": ("", "> "),
        "comments": ("text ", "<!-- "),
        "uri": ("<https:", "a"),
        "destinations": ("", "[x]("),
    }
    documents = {}
    for name, (lead, token) in patterns.items():
        run = token * (n // len(token))
        if len(run) != n:
            raise AssertionError((name, len(run), n))
        documents[name] = f"[a](head)\n{lead}{run} [b](live)\n[c](tail)\n"
    return documents


def _check_scaling() -> None:
    small = _stress_documents(1_000)
    large = _stress_documents(10_000)
    expected = [(1, "head"), (2, "live"), (3, "tail")]
    for name in large:
        samples = {"small": [], "large": []}
        for eol in ("\n", "\r\n"):
            texts = {"small": small[name].replace("\n", eol), "large": large[name].replace("\n", eol)}
            for _ in range(3):
                for size, text in texts.items():
                    start = perf_counter()
                    links = hygiene._iter_markdown_links(text)
                    samples[size].append(perf_counter() - start)
                    if links != expected:
                        raise AssertionError((name, size, eol, links))
        # Tenfold input growth would cost 100x for quadratic scans. Allow
        # scheduler noise and a timer floor for very cheap single-run cases.
        base = max(median(samples["small"]), 0.0001)
        elapsed = median(samples["large"])
        if elapsed > 45 * base:
            raise AssertionError(f"{name} scaled poorly: {base:.6f}s to {elapsed:.6f}s")


if __name__ == "__main__":
    if sys.argv[1:] == ["--stress"]:
        _check_scaling()
        print("ok")
    else:
        unittest.main()
