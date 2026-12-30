"""Boundary contracts of the shown address and of the plugin host's pure Python wire formats.

Every contract test carries one fault (``@kills``): a realistic wrong behaviour patched into the module in
memory. ``FaultTests`` runs each test again under its fault and requires an assertion failure, never an error,
so a test that would pass whatever the product does cannot stay here. Nothing in this file opens a socket,
starts a process or a thread, or writes a file, and the native extension is held off, so every platform and
both GIL builds run the same Python code.
"""

from __future__ import annotations

import enum
import ipaddress
import itertools
import json
import platform
import posixpath
import random
import re
import struct
import types
import unicodedata
import unittest
from unittest import mock
from urllib.parse import urlsplit

from recursion_core import plugin_host as ph
from recursion_core import shown_address as sa
from recursion_core.plugin_host import polyglot_abi as abi
from recursion_core.plugin_host import shm_ring as r
from recursion_core.plugin_host import wall_linux

HTTP = ("http", "https")
TAIL = "; the address is not shown>"
ODD_INSIDE = "<an address with white space or a character that cannot be printed inside it" + TAIL
ODD_HOST = ("<an address with a host that is neither a name of letters, digits, dots, dashes and underscores "
            "nor an IPv6 address in brackets" + TAIL)
NFKC = ("<an address with a character before the path that NFKC normalization turns into a slash, a question "
        "mark, a number sign, an at sign or a colon" + TAIL)
BAD_PORT = "<an address with a port that is not a number from 0 to 65535" + TAIL
NO_SCHEME = "<an address with no scheme such as http:// before its host" + TAIL
SIZE = r.DATA_OFF + r.MIN_DATA_LEN
# Byte offsets of the live words in a CSLRING2 control block, written by hand from the format.
HEAD, PROD_EPOCH, TAIL_AT, CONS_EPOCH, RUN_STATE = 64, 80, 128, 144, 208
# Values that equal the plain ones and are not of their exact types.
IntLike, TextLike, DictLike = (type(base.__name__ + "_like", (base,), {}) for base in (int, str, dict))
Color = enum.IntEnum("Color", "RED")


def kills(owner, name, value):
    """Name the fault the test must catch: ``owner.name`` replaced by ``value``."""

    def mark(test):
        test.fault = lambda: mock.patch.object(owner, name, value)
        return test
    return mark


def kills_loss_of(*details):
    """The fault is the ring module without its checks of these details."""
    return kills(r, "_require", lambda ok, code, detail, real=r._require: real(ok or detail in details, code, detail))


class Contract(unittest.TestCase):
    def refused(self, codes, call, *args, **kwargs):
        """The typed refusal of ``call``, its code one of ``codes``; any other outcome is a failed assertion."""
        try:
            got = call(*args, **kwargs)
        except (abi.Refused, r.ShmRingError) as refusal:
            self.assertIn(refusal.code, (codes,) if type(codes) is str else codes)
            return refusal
        except Exception as error:
            self.fail(f"an untyped {type(error).__name__} instead of a refusal")
        self.assertFalse(codes, f"accepted, giving a {type(got).__name__}")
        return got

    def accepted(self, call, *args):
        return self.refused((), call, *args)


class ShownAddressContracts(Contract):
    def setUp(self):
        sa._shown_plain_cached.cache_clear()
        self.addCleanup(sa._shown_plain_cached.cache_clear)

    def shows(self, value, want, **options):
        with self.subTest(value=ascii(value), options=ascii(options)):
            self.assertEqual(sa.shown_address(value, **options), want)

    @kills(sa, "_host", lambda hostport: (hostport.partition(":")[0], []))
    def test_a_confusable_host_is_refused_and_never_echoed(self):
        # Cyrillic, three other full stops, fullwidth, circled, mathematical, combining, dotless and Greek letters.
        for host in ("p\u0430ypal.com", "127\u30020\u30020\u30021", "127\uff0e0\uff0e0\uff0e1", "127\uff610.0.1",
                     "\uff45vil.com", "\u2460.com", "\U0001d41a.com", "e\u0301.com", "\u0131.com", "g\u03bfogle.com"):
            for schemes in (None, HTTP):
                self.shows(f"http://{host}/", ODD_HOST, schemes=schemes)
                self.shows(f"http://user:pw@{host}:80", ODD_HOST, schemes=schemes)

    @kills(sa, "urlsplit", lambda text: urlsplit(unicodedata.normalize("NFKC", text)))
    def test_a_character_that_normalizes_to_a_delimiter_is_refused(self):
        for code in (0x2048, 0x2100, 0x2101, 0x2105, 0x2A74, 0xFE55, 0xFE5F, 0xFE6B, 0xFF03, 0xFF0F, 0xFF1A,
                     0xFF1F, 0xFF20):
            self.assertTrue(set(unicodedata.normalize("NFKC", chr(code))) & set("/?#@:"), hex(code))
            self.shows(f"http://good.example{chr(code)}evil.example/", NFKC, schemes=HTTP)

    @kills(sa, "_odd", lambda text: any(ch.isspace() for ch in text))
    def test_bidi_and_invisible_characters_are_refused_in_every_part_and_at_both_ends(self):
        codes = [0x00AD, 0x061C, 0x180E, *range(0x200B, 0x2010), *range(0x202A, 0x202F), *range(0x2060, 0x2065),
                 *range(0x2066, 0x206A), 0xFEFF, 0xFFF9, 0xD800, 0xDFFF, 0xE0001, 0xE0041]
        for ch in map(chr, codes):
            for value in (f"http://ho{ch}st/", f"http://u{ch}:p@host/", f"http://host/a{ch}b", f"ht{ch}tp://host/",
                          f"http://host:8{ch}0/", f"{ch}http://host/", f"http://host/{ch}"):
                self.shows(value, ODD_INSIDE, schemes=HTTP, plain_path=True)

    @kills(sa, "_odd", lambda text: False)
    def test_white_space_is_set_aside_at_the_ends_only(self):
        spaces = [chr(code) for code in (*range(0x09, 0x0E), *range(0x1C, 0x21), 0x85, 0xA0, 0x1680, 0x2003, 0x2028,
                                         0x2029, 0x202F, 0x205F, 0x3000)]
        for ch in spaces:
            self.shows(f"{ch}http://host:80{ch}{ch}", "http://host:80", schemes=HTTP)
            self.shows(f"http://host:80{ch}http://evil", ODD_INSIDE, schemes=HTTP)
            self.shows(f"http://host:80/a{ch}b", ODD_INSIDE, schemes=HTTP, plain_path=True)
        self.shows("".join(spaces), "<an empty address>")

    @kills(sa, "_host", lambda hostport, real=sa._host: (real(hostport)[0].rstrip(".").lower(), []))
    def test_an_unusual_ascii_host_is_shown_as_written_and_never_resolved(self):
        for host in ("2130706433", "0x7f000001", "0177.0.0.1", "0x7F.1", "127.1", "999.999.999.999", "127.0.0.1.",
                     "Example.COM.", "a..b", ".", "-", "_", "xn--pypl-53dc.com", "XN--80AK6AA92E.com"):
            for port in ("", ":8080"):
                self.shows(f"http://{host}{port}", f"http://{host}{port}", schemes=HTTP)
                self.shows(f"//{host}{port}", f"//{host}{port}")

    @kills(sa, "_host", lambda hostport: (f"[{ipaddress.IPv6Address(urlsplit('//' + hostport).hostname)}]", []))
    def test_an_ipv6_host_is_shown_as_written_or_refused_whole(self):
        for host in ("[::1]", "[0:0:0:0:0:0:0:1]", "[::FFFF:7F00:1]", "[::ffff:127.0.0.1]", "[FE80::A]"):
            self.shows(f"http://{host}:443", f"http://{host}:443", schemes=HTTP)
            self.shows(f"http://{host[:-1]}%25zone]", f"http://{host} <zone id not shown>", schemes=HTTP)
        for host in ("[]", "[1.2.3.4]", "[::1::]", "[12345::]", "[::1.]", "[::g]", "[::1", "::1]", "[%25eth0]"):
            with self.subTest(host=host):  # which words are used follows the interpreter's own parser
                self.assertRegex(sa.shown_address(f"http://{host}/", schemes=HTTP),
                                 r"\A<an address with [a-zA-Z0-9 ,\[\]]+; the address is not shown>\Z")

    @kills(sa, "urlsplit", lambda text: urlsplit(re.sub(r":\+?(\d+)\Z", lambda m: f":{int(m[1])}", text)))
    def test_a_port_is_ascii_digits_in_range_and_shown_as_its_number(self):
        for given, shown in (("", ""), (":", ""), (":0", ":0"), (":1", ":1"), (":00080", ":80"), (":65535", ":65535")):
            self.shows(f"http://h{given}", f"http://h{shown}", schemes=HTTP)
            self.shows(f"http://h{given}", f"<scheme not shown>://h{shown}")
        for port in ("65536", "-1", "+80", "8_0", "0x50", "0b1", "80:90", "1e3", "8.0", "\u0668\u0660", "\u00b2",
                     "\uff18\uff10", "9" * 30):
            for schemes in (None, HTTP):
                self.shows(f"http://h:{port}", BAD_PORT, schemes=schemes)

    @kills(sa, "_shown", lambda value, taken, plain, real=sa._shown: real(value, taken and (*taken, "ftp"), plain))
    def test_only_a_scheme_the_caller_takes_is_shown(self):
        for text in ("http", "HTTP", "hTtP"):
            self.shows(f"{text}://h", f"{text}://h", schemes=("http",))
            self.shows(f"{text}://h", "<scheme not shown>://h")
        for text in ("https", "httpx", "ftp", "http+unix", "h", "file"):
            self.shows(f"{text}://h", "<an address with a scheme that is not http" + TAIL, schemes=("http",))
        for value in ("ht\u0442p://h", "\uff48ttp://h", "javascript:alert(1)", "http:/h", "http:h", "1http://h"):
            for schemes in (None, HTTP):
                self.shows(value, NO_SCHEME, schemes=schemes)
        self.shows("http://h", "http://h", schemes=iter(HTTP))
        self.shows("http://h", "<an address with a scheme that is not h, t, t or p" + TAIL, schemes="http")
        self.shows("http://h", "<an address that could not be read" + TAIL, schemes=7)

    @kills(sa, "_PLAIN_PATH", frozenset(map(chr, range(0x21, 0x7F))))
    def test_a_path_is_shown_only_when_plain_and_asked_for_by_true(self):
        self.shows("http://h/v1/a-b_c.d//..", "http://h/v1/a-b_c.d//..", schemes=HTTP, plain_path=True)
        for flag in (False, 1, "yes", [True], None):
            self.shows("http://h/v1", "http://h <path not shown>", schemes=HTTP, plain_path=flag)
        for path in ("/a%2Fb", "/a+b", "/~a", "/a,b", "/a=b", "/a:b", "/a\\b", "/\u0430"):
            self.shows(f"http://h{path}", "http://h <path not shown>", schemes=HTTP, plain_path=True)
        self.shows("http://h/v1;k=v#f", "http://h/v1 <path parameters not shown> <fragment not shown>", schemes=HTTP,
                   plain_path=True)

    @kills(sa, "_cacheable_authority", lambda authority: True)
    def test_the_cache_keeps_no_secret_and_changes_no_answer(self):
        info = sa._shown_plain_cached.cache_info
        for value in ("http://u:TOKEN@h", "http://TOKEN@[::1]:1", "http://h:TOKEN", "http://h%25TOKEN", "ftp://TOKEN",
                      "http://h/TOKEN", "http://h?TOKEN", "http://h/?TOKEN", "http://h#TOKEN", "http://" + "h" * 250):
            with self.subTest(value=value):
                sa.shown_address(value, schemes=HTTP)
                self.assertEqual(info().currsize, 0)
        self.assertEqual(sa.shown_address("http://h/a", schemes=HTTP, plain_path=True), "http://h/a")
        self.assertEqual(sa.shown_address("http://h/a", schemes=HTTP), "http://h <path not shown>")
        self.assertEqual(sa.shown_address("https://h", schemes=HTTP), "https://h")
        self.assertIn("a scheme that is not http;", sa.shown_address("https://h", schemes=("http",)))
        self.assertEqual(sa.shown_address("https://h", schemes=HTTP), "https://h")
        self.assertEqual((info().currsize, info().hits), (2, 1))

    @kills(sa, "_not_shown", lambda what, turn=itertools.count(): f"<{what} {next(turn)}>")
    def test_an_answer_depends_on_nothing_but_its_arguments(self):
        corpus = [front + host + tail for front in ("http://", "ftp://", "//", "", " \u202ehttp://", "http://{0}@")
                  for host in ("h", "[::1]", "[::1%25{0}]", "\u0430{0}", "h:{0}x", "", "h\uff0f{0}")
                  for tail in ("", "/{0}?{0}#{0}", "/v1;{0}", "/a@{0}", "/\n{0}")]
        cases = list(itertools.product(corpus, (None, HTTP), (False, True)))
        first = {case: sa.shown_address(case[0].format("a=b"), schemes=case[1], plain_path=case[2]) for case in cases}
        random.Random(238).shuffle(cases)
        for case in cases:  # another order, and another secret of another length
            got = sa.shown_address(case[0].format("c~d" * 40), schemes=case[1], plain_path=case[2])
            self.assertEqual(got, first[case], ascii(case))
            self.assertTrue(got.isascii() and got.isprintable() and "@" not in got, ascii(got))

    @kills(sa, "_AUTHORITY_START", re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://"))
    def test_a_shown_sign_in_is_one_that_holds_sign_in_reports(self):
        fronts, users = ("http://", "//", "x+y://", " \thttp://"), ("u", "u:", ":p", "u:p", ":@v", "%40", "", ":")
        for front, userinfo, host in itertools.product(fronts, users, ("h", "[::1]:1")):
            value = f"{front}{userinfo}@{host}/p"
            with self.subTest(value=value):
                self.assertIs(sa.holds_sign_in(value), userinfo not in ("", ":"))
                self.assertIn(sa.HIDDEN_SIGN_IN, sa.shown_address(value))
                self.assertIs(sa.holds_sign_in(value.replace("@", "%40")), False)


class PolyglotAbiContracts(Contract):
    def queue(self, cap=8, slots=2, epoch=5):
        buffer = bytearray(abi.queue_bytes(cap, slots))
        producer = abi.Ring(buffer, epoch=epoch, cap=cap, slots=slots, create=True)
        return buffer, producer, abi.Ring(buffer, epoch=epoch, cap=cap, slots=slots)

    @kills(abi, "_whole", lambda value, low, high, what: int(value))
    def test_a_ring_takes_exact_ints_in_range_and_leaves_the_buffer_alone_otherwise(self):
        good, buffer = {"offset": 0, "epoch": 1, "cap": 8, "slots": 2, "create": True}, bytearray(b"\xaa" * 104)
        wrong = {"offset": (-1, True, 0.0, None, IntLike(0), abi.U64 + 1), "create": (1, 0, None, "yes"),
                 "epoch": (0, -1, True, 1.0, "1", IntLike(1), abi.U64 + 1),
                 "cap": (0, True, 8.0, "8", IntLike(8), abi.MAX_FRAME_BYTES + 1),
                 "slots": (0, True, 2.0, Color.RED, abi.MAX_SLOTS + 1)}
        for field, values in wrong.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    self.refused("bad_value", abi.Ring, buffer, **{**good, field: value})
                    self.assertEqual(buffer, b"\xaa" * len(buffer))
        self.assertEqual(abi.Ring(buffer, **{**good, "epoch": abi.U64}).put(b""), 0)

    @kills(abi.Ring, "_expect", lambda ring, write_seq, read_seq: None)
    def test_every_single_bit_of_a_queue_header_is_checked(self):
        for at, bit in itertools.product(range(abi.HEADER.size), range(8)):
            with self.subTest(at=at, bit=bit):
                code = "bad_cursor" if 16 <= at < 32 else "bad_header"
                buffer, producer, consumer = self.queue()
                buffer[at] ^= 1 << bit
                self.refused(code, abi.Ring, buffer, epoch=5, cap=8, slots=2)
                self.refused(code, producer.put, b"x")
                # W with bit 0 set is the very value a reader told of one frame expects; its slot is still empty.
                self.refused("stale_frame" if (at, bit) == (16, 0) else code, consumer.take, 1)
                buffer[at] ^= 1 << bit
                self.refused("retired", producer.put, b"x")
                self.refused("retired", consumer.take, 1)
                self.assertEqual(buffer[abi.HEADER.size:], bytes(len(buffer) - abi.HEADER.size))

    @kills(abi, "_crc32", lambda data: 0)
    def test_every_single_bit_of_a_frame_is_checked(self):
        payload = b"\x00\xffcsl\x80"
        for at, bit in itertools.product(range(abi.SLOT.size + len(payload)), range(8)):
            with self.subTest(at=at, bit=bit):
                buffer, producer, consumer = self.queue()
                producer.put(payload)
                buffer[abi.HEADER.size + at] ^= 1 << bit
                too_long = 16 <= at < 20 and len(payload) ^ 1 << (at - 16) * 8 + bit > consumer.cap
                self.refused("stale_frame" if at < 16 else "bad_length" if too_long else "bad_crc", consumer.take, 1)
                self.assertEqual((consumer.read_seq, buffer[24:32]), (0, bytes(8)))

    @kills(abi, "PEER_FAULTS", abi.PEER_FAULTS | {"full", "bad_value"})
    def test_a_callers_own_mistake_never_retires_an_endpoint(self):
        _, producer, consumer = self.queue()
        self.assertEqual((producer.put(b"a"), producer.put(b"")), (0, 1))
        self.refused("full", producer.put, b"c")
        self.refused("frame_too_large", producer.put, bytes(9))
        self.refused("bad_payload", producer.put, bytearray(1))
        for count in (0, 3, -1, True, 1.0, "1", None, IntLike(1)):
            with self.subTest(count=count):
                self.refused("bad_value", consumer.take, count)
        self.assertEqual(self.accepted(consumer.take, 2), (b"a", b""))
        self.assertEqual((producer.confirm(), producer.put(bytes(8))), (None, 2))
        self.assertEqual(self.accepted(consumer.take, 1), (bytes(8),))

    @kills(abi, "_name", lambda value, what: str(value).lower())
    def test_a_declaration_reads_json_names_of_type_string_only(self):
        def raw(needs, contract='"csl-plugin-host/1"'):
            return f'{{"contract":{contract},"fails":[],"needs":{needs}}}'.encode("ascii")

        self.assertEqual(abi.parse_declaration(raw('["a.b"]')).needs, frozenset({"a.b"}))
        for item in ("null", "true", "1", "-0", "1.5", "[]", '["a"]', "{}", '{"a":1}', '""', '"A"', '"a\\n"',
                     '"a\\u0000"', '"\\u0430"', '"\\ud800"'):
            with self.subTest(item=item):
                self.refused("bad_name", abi.parse_declaration, raw(f"[{item}]"))
        for needs in ("null", "true", "0", '"a"', "{}", "[NaN]", "[Infinity]", "[-Infinity]", '["a",]', "['a']",
                      '[{"a":1,"a":1}]', '["a"]]', '["a"]}{'):
            with self.subTest(needs=needs):
                self.refused("bad_declaration", abi.parse_declaration, raw(needs))
        for contract in ("null", "1", "[]", '"csl-plugin-host/1 "', '"CSL-PLUGIN-HOST/1"', '["csl-plugin-host/1"]'):
            with self.subTest(contract=contract):
                self.refused("bad_contract", abi.parse_declaration, raw("[]", contract))
        self.refused("not_canonical", abi.parse_declaration, raw('["\\u0061"]'))
        self.refused("duplicate_name", abi.parse_declaration, raw('["a","\\u0061"]'))
        self.refused("bad_declaration", abi.parse_declaration, raw("[]").decode())

    @kills(abi, "Admission", lambda capabilities, failures, real=abi.Admission: real(("a", "b", "c.d"), failures))
    def test_admission_is_exact_over_every_declaration_and_grant(self):
        names = ("a", "b", "c.d")
        subsets = [frozenset(some) for size in range(4) for some in itertools.combinations(names, size)]
        for needs, granted in itertools.product(subsets, repeat=2):
            with self.subTest(needs=sorted(needs), granted=sorted(granted)):
                worker, host = abi.Declaration(needs=needs), abi.HostGrant(capabilities=granted)
                failing, handler = abi.Declaration(fails=needs), abi.HostGrant(failures=granted)
                if needs <= granted:
                    admission = abi.admit(worker, host)
                    self.assertEqual((admission.capabilities, admission.failures), (needs, frozenset()))
                    for name in set(names) - needs:
                        self.refused("undeclared_capability", admission.check_use, name)
                    self.assertEqual(abi.admit(failing, handler).failures, needs)
                else:
                    refusal = self.refused("not_granted", abi.admit, worker, host)
                    self.assertTrue(refusal.detail.endswith(" " + ", ".join(sorted(needs - granted))), refusal.detail)
                    self.refused("failure_not_handled", abi.admit, failing, handler)

    @kills(abi, "_names", lambda values, what: values)
    def test_an_allowlist_is_a_snapshot_that_cannot_be_widened(self):
        for kind in (abi.Declaration, abi.HostGrant, abi.Admission):
            field = "needs" if kind is abi.Declaration else "capabilities"
            with self.subTest(kind=kind.__name__):
                source = ["clock.read"]
                row = kind(source)
                source.append("host.approve")
                self.assertEqual(getattr(row, field), frozenset({"clock.read"}))
                self.assertRaises(AttributeError, setattr, row, field, frozenset({"net.fetch"}))
                for values in ({"a"}, {"a": 1}, iter(["a"]), "a", None):
                    self.refused("bad_name", kind, values)


class ShmRingContracts(Contract):
    def setUp(self):
        for patch in (mock.patch.object(r._native, "probe", return_value=None),
                      mock.patch.object(platform, "machine", return_value="AMD64")):
            patch.start()
            self.addCleanup(patch.stop)
        self.buf = bytearray(SIZE)

    def ring(self):
        ring = r.ShmRing.create(self.buf, ring_id=9)
        self.addCleanup(ring.close)
        return ring

    def word(self, at, value):
        struct.pack_into("<Q", self.buf, at, value)

    @kills(r, "_CRC_SLICES", (r._CRC_SLICES[0], *r._CRC_SLICES[:0:-1]))
    def test_crc32c_matches_the_published_vectors_at_every_length_and_split(self):
        for data, want in ((bytes(32), 0x8A9136AA), (b"\xff" * 32, 0x62A8AB43), (bytes(range(32)), 0x46DD794E),
                           (bytes(range(31, -1, -1)), 0x113FDB5C)):  # RFC 3720, appendix B.4
            self.assertEqual(r.crc32c(data), want)
        data = random.Random(238).randbytes(41)
        for size in range(len(data) + 1):
            value = 0xFFFFFFFF
            for byte in data[:size]:
                value ^= byte
                for _ in range(8):
                    value = value >> 1 ^ (0x82F63B78 if value & 1 else 0)
            self.assertEqual(r.crc32c(data[:size]), value ^ 0xFFFFFFFF)
            self.assertEqual(r.crc32c(data[size:], r.crc32c(data[:size])), r.crc32c(data))
            self.assertEqual(r.crc32c(memoryview(data[size::-1])[::-1]), r.crc32c(data[:size + 1]))

    @kills(r, "crc32c", lambda data, crc=0: 0)
    def test_every_single_bit_of_a_fixed_control_byte_is_checked(self):
        r.ShmRing.create(self.buf, ring_id=9).close()
        good = bytes(self.buf[:r.CTRL_LEN])
        for at in (*range(64), *range(96, 128), *range(160, 192), *range(216, 256)):
            codes = ("E_RING_BAD_FLAGS", "E_SHM_BAD_HEADER") if 16 <= at < 20 else "E_SHM_BAD_HEADER"
            for bit in range(8):
                with self.subTest(at=at, bit=bit):
                    self.buf[:r.CTRL_LEN] = good
                    self.buf[at] ^= 1 << bit
                    self.refused(codes, r.ShmRing.attach, self.buf)
        self.buf[:r.CTRL_LEN] = good
        r.ShmRing.attach(self.buf).close()

    @kills_loss_of("invalid control block", "state")
    def test_a_wrong_control_field_is_refused_even_with_a_valid_checksum(self):
        r.ShmRing.create(self.buf, ring_id=9).close()
        good, n = bytes(self.buf[:r.CTRL_LEN]), r.MIN_DATA_LEN
        for at, form, value in ((0, "8s", b"CSLRING1"), (0, "8s", b"CSLIPC01"), (8, "H", 1), (8, "H", 3), (10, "H", 1),
                                (12, "I", 128), (20, "I", 32), (24, "Q", 2048), (32, "Q", n // 2), (32, "Q", n * 2),
                                (32, "Q", n - 64), (32, "Q", 0), (48, "Q", 0), (60, "I", 1), (PROD_EPOCH, "Q", 0),
                                (CONS_EPOCH, "Q", 0), (RUN_STATE, "Q", 3), (RUN_STATE, "Q", 1 << 32)):
            with self.subTest(at=at, value=value):
                struct.pack_into("<" + form, self.buf, at, value)
                struct.pack_into("<I", self.buf, 56, r.crc32c_masked(self.buf[:56]))
                self.refused("E_SHM_BAD_HEADER", r.ShmRing.attach, self.buf)
                self.buf[:r.CTRL_LEN] = good
        self.refused("E_SHM_BAD_HEADER", r.ShmRing.attach, self.buf, role="reader")
        self.refused("E_SHM_BAD_HEADER", r.ShmRing.attach, self.buf + bytes(64))

    @kills(r, "crc32c", lambda data, crc=0: 0)
    def test_every_single_bit_of_a_record_is_checked_and_kills_the_ring(self):
        ring, payload = self.ring(), b"csl\x00\xff" * 8
        ring.push(r.KIND_CONTROL, payload)
        for at, bit in itertools.product(range(32 + len(payload)), range(8)):
            with self.subTest(at=at, bit=bit):
                self.buf[r.DATA_OFF + at] ^= 1 << bit
                self.refused("E_RING_CRC" if at >= 32 else ("E_RING_CRC", "E_RING_OVERSIZE", "E_RING_FRAME_CORRUPT"),
                             ring.pop)
                self.assertEqual((ring.run_state, ring.tail, ring.cons_seq), (r.STATE_DEAD, 0, 0))
                self.refused("E_RING_DEAD", ring.pop)
                self.buf[r.DATA_OFF + at] ^= 1 << bit
                self.word(RUN_STATE, r.STATE_RUN)
        self.assertEqual(self.accepted(ring.pop), r.RingRecord(payload, 0, 1, r.KIND_CONTROL))

    @kills(r, "_aligned", lambda n: (n + r.REC_ALIGN) & -r.REC_ALIGN)
    def test_a_record_fills_whole_lines_with_zeros_and_touches_nothing_after_them(self):
        ring = self.ring()
        self.buf[r.DATA_OFF:] = b"\xaa" * r.MIN_DATA_LEN
        start = r.DATA_OFF
        for seq, size in enumerate((0, 1, 31, 32, 33, 95, 96, 97, 160)):
            with self.subTest(size=size):
                stop = start + (32 + size + 63) // 64 * 64
                self.assertEqual((ring.push(r.KIND_V1_FRAME, b"\x55" * size), ring.head), (seq, stop - r.DATA_OFF))
                self.assertEqual(struct.unpack_from("<IHHQQ", self.buf, start), (size, 1, 0, seq, 1))
                self.assertEqual(self.buf[start + 32:stop], (b"\x55" * size).ljust(stop - start - 32, b"\0"))
                self.assertEqual(self.buf[stop:stop + 256], b"\xaa" * 256)
                self.assertEqual((ring.pop().payload, ring.tail), (b"\x55" * size, ring.head))
                start = stop

    @kills_loss_of("bounds", "unaligned cursor", "cursors")
    def test_a_cursor_the_peer_forged_is_refused_before_anything_moves(self):
        ring = self.ring()
        ring.push(r.KIND_CONTROL, b"first")
        for head, tail in ((r.MIN_DATA_LEN + 64, 0), (32, 0), (65, 0), (64, 32), (0, 64), (64, 1 << 62)):
            with self.subTest(head=head, tail=tail):
                self.word(HEAD, head)
                self.word(TAIL_AT, tail)
                before = self.buf[r.DATA_OFF:r.DATA_OFF + 256]
                self.refused("E_RING_FRAME_CORRUPT", ring.push, r.KIND_CONTROL, b"next")
                self.assertEqual((ring.head, ring.run_state), (head, r.STATE_RUN))
                self.refused("E_RING_FRAME_CORRUPT", ring.pop)
                self.assertEqual((ring.tail, ring.run_state), (tail, r.STATE_DEAD))
                self.assertEqual(self.buf[r.DATA_OFF:r.DATA_OFF + 256], before)
                self.word(RUN_STATE, r.STATE_RUN)

    @kills_loss_of("inactive", "closed or wrong role")
    def test_state_and_role_decide_who_may_push_and_pop(self):
        both = self.ring()
        self.assertEqual(both.push_many([(r.KIND_CONTROL, b"x")] * 2), [0, 1])
        producer, consumer = (r.ShmRing.attach(self.buf, role=role) for role in ("producer", "consumer"))
        self.refused("E_RING_FRAME_CORRUPT", consumer.push, r.KIND_CONTROL, b"")
        self.refused("E_RING_FRAME_CORRUPT", producer.pop)
        self.word(RUN_STATE, r.STATE_DRAIN)
        self.refused("E_RING_FRAME_CORRUPT", producer.push, r.KIND_CONTROL, b"")
        self.assertEqual(self.accepted(consumer.pop), r.RingRecord(b"x", 0, 1, r.KIND_CONTROL))
        self.word(RUN_STATE, r.STATE_DEAD)
        self.refused("E_RING_FRAME_CORRUPT", producer.push, r.KIND_CONTROL, b"")
        self.refused("E_RING_DEAD", consumer.pop)
        self.assertEqual((both.head, both.tail), (128, 64))
        consumer.close()
        self.refused("E_RING_FRAME_CORRUPT", consumer.pop)

    @kills(r, "re", types.SimpleNamespace(fullmatch=re.match))
    def test_a_descriptor_is_exact_in_every_key_type_and_character(self):
        memfd, nonce = r.build_descriptor(1), "0123456789abcdef" * 2
        section = r.build_descriptor(1, transport="win32_section", section_name_nonce=nonce)
        flags, seals = memfd["flags"], memfd["seals"]
        wrong = {"schema": ("csl.causal-ring/v1", None), "transport": ("MEMFD", "", None, "win32_section"),
                 "ring_id": ("1\n", " 1", "+1", "\u0661", "1_0", "", 1, TextLike("1")),
                 "epoch_base": ("1\n", "01", "-1", "1" * 21, 1, None), "data_off": (4096.0, "4096", IntLike(4096)),
                 "rec_align": (64.0, True), "max_frame_bytes": (1048576.0, 1 << 21),
                 "data_len": (4194304.0, "4194304", True, 0, 1 << 21, 1 << 29, (1 << 22) + 64, IntLike(1 << 22)),
                 "seals": (tuple(seals), seals[::-1], seals[:2], seals + seals[:1], None),
                 "flags": (DictLike(flags), {**flags, "mac_blake3": 0}, {**flags, "crc_required": 1},
                           {**flags, "x": True}, {**flags, "v1_frame_payload": False}, None),
                 "producer_principal": ("host:a\n", "host:", "user:a", "host:A", "host:-a", "host:" + "a" * 65),
                 "consumer_principal": ("agent:a b", "agent:\u0430", "agent", b"agent:a", TextLike("agent:a"))}
        self.assertEqual(set(wrong), set(memfd))
        for field, values in wrong.items():
            self.refused("E_RING_DESCRIPTOR", r.validate_descriptor, {k: v for k, v in memfd.items() if k != field})
            for value in values:
                with self.subTest(field=field, value=ascii(value)):
                    self.refused("E_RING_DESCRIPTOR", r.validate_descriptor, {**memfd, field: value})
        for value in (nonce + "\n", nonce.upper(), nonce[:-1], nonce + "0", None):
            self.refused("E_RING_DESCRIPTOR", r.validate_descriptor, {**section, "section_name_nonce": value})
        self.refused("E_RING_DESCRIPTOR", r.validate_descriptor, DictLike(memfd))
        for good in (memfd, section, {**memfd, "ring_id": str(abi.U64), "producer_principal": "host:" + "a" * 64}):
            self.assertIs(r.validate_descriptor(good), good)

    @kills(r, "read_json_strict", json.loads)
    def test_an_offer_is_accepted_by_one_strict_json_answer_only(self):
        def answered(reply):  # the time allowed is far longer than any run, so only the reply decides
            return r.negotiate_v2(lambda offer: None, lambda timeout: reply, offered, timeout_ms=1 << 40)

        offered = r.build_descriptor(1)
        good = b'{"kind":"host.ring.v2.accept"}'
        self.assertEqual(answered(good), (True, offered))
        for reply in (b'{"kind":"no","kind":"host.ring.v2.accept"}', b"\xef\xbb\xbf" + good, good + good, good[:-1],
                      b"\xff" + good, b"[" + good + b"]", b'{"kind":"host.ring.v2.accept","x":NaN}', b"null",
                      b'{"kind":"host.ring.v2.accept","x":1}', b'{"kind":["host.ring.v2.accept"]}', b"", None, True):
            with self.subTest(reply=reply):
                self.assertEqual(answered(reply), (False, None))


class PluginHostContracts(Contract):
    @kills(ph, "_check_json", lambda value: json.dumps(value) and None)
    def test_a_result_is_json_by_exact_type_at_every_depth(self):
        for good in (None, True, 0, -1.5, "", [], {}, [None, {"a": [1, {"b": "c"}]}]):
            self.assertIsNone(ph._check_json(good))
        for bad in ((), (1,), {1: "a"}, {None: 1}, {True: 1}, {TextLike("a"): 1}, IntLike(1), TextLike("a"), Color.RED,
                    DictLike(), b"a", bytearray(), {1}, 1j, object):
            for held in (bad, [bad], {"a": 1, "b": bad}, [{"a": [0, bad]}]):
                with self.subTest(held=repr(held)), self.assertRaisesRegex(TypeError, "^expected a JSON value$"):
                    ph._check_json(held)

    @kills(ph._Package, "read", lambda package, path: package._files.get(posixpath.normpath(path)))
    def test_a_package_reads_only_the_exact_names_it_was_given(self):
        package = ph._Package({"a.py": b"A", "d/b.txt": b"B"})
        self.assertEqual((package.read("a.py"), package.read("d/b.txt")), (b"A", b"B"))
        for path in ("./a.py", "d/../a.py", "A.py", "d//b.txt", "/a.py", "d\\b.txt", "", "d", "a.py "):
            with self.subTest(path=path):
                with self.assertRaises(FileNotFoundError) as caught:
                    package.read(path)
                self.assertEqual((caught.exception.args, caught.exception.__suppress_context__), ((path,), True))

    @kills(ph, "_wall_missing", lambda record, refused: [name for name, value in record.items() if not value])
    def test_a_wall_record_is_proven_by_true_alone(self):
        writes = {kind: ph._refused_by_wall(kind, 6)[0] for kind in wall_linux.WRITE_KINDS}
        record = {**dict.fromkeys(wall_linux.RECORD_CHECKS, True), "proven": True, "landlock_abi": 6,
                  "landlock_scopes": list(wall_linux.EXPECTED_SCOPES_ABI6), "writes": writes}
        self.assertEqual(ph._wall_missing(record, ""), [])
        for name in (*wall_linux.RECORD_CHECKS, "proven"):
            for value in (1, "true", [True], 1.0, None, False):
                with self.subTest(name=name, value=value):
                    self.assertEqual(ph._wall_missing({**record, name: value}, ""), [name])
        for kind in wall_linux.WRITE_KINDS:
            self.assertEqual(ph._wall_missing({**record, "writes": {**writes, kind: True}}, ""), ["writes." + kind])
        for held in (None, [], DictLike(record), json.dumps(record)):
            self.assertEqual(ph._wall_missing(held, "why"), ["why", "no_record"])


class FaultTests(unittest.TestCase):
    def test_every_contract_test_fails_by_assertion_under_its_fault(self):
        for case in (ShownAddressContracts, PolyglotAbiContracts, ShmRingContracts, PluginHostContracts):
            for name in unittest.TestLoader().getTestCaseNames(case):
                with self.subTest(test=name):
                    fault = getattr(getattr(case, name), "fault", None)
                    self.assertIsNotNone(fault, "no fault is named for this test")
                    with fault():
                        result = case(name).run()
                    self.assertEqual([text for _, text in result.errors], [], "the fault broke the test itself")
                    self.assertTrue(result.failures, "the test passes with its fault in place")


if __name__ == "__main__":
    unittest.main()
