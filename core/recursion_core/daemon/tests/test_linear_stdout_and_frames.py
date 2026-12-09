"""Engine stdout lines and host channel frames are read in time linear in what arrives (CSL-238).

``UnitEngineProcess.read_line`` (launcher.py) and ``HostUnit.receive`` (host_units.py) keep what they read in a
``bytearray`` with a read cursor: a line or frame taken moves the cursor instead of copying the rest of the buffer, and
the search for a newline starts at the bytes it has not looked at yet. These tests hold what the readers return to a
plain model of the earlier code (a line is the bytes up to a newline, decoded with ``replace``; a frame is a 4 byte
length and its body) over set and seeded random inputs cut at random points, and they count, through a ``bytearray``
that keeps score, the bytes each reader looks at, copies and moves, so a reader that goes back to rescanning or
copying the whole buffer each time fails here on any host, fast or slow.

Linux only: the launcher's stdout reader needs a pidfd, and the channel is a Unix socket pair.
"""
from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from recursion_core.daemon import launcher
from recursion_core.routes.launch import ReadTimeout

LINUX = sys.platform.startswith('linux')


def _model_lines(data):
    """What read_line returns for ``data``, in sequence, once the engine has ended: the earlier code's answer."""
    *whole, tail = data.split(b'\n')
    lines = [line.decode('utf-8', 'replace') for line in whole]
    if tail:
        lines.append(tail.decode('utf-8', 'replace'))
    return lines


def _scorer():
    """A fresh ``bytearray`` type that adds up the bytes find looks at and the bytes slicing copies or moves."""

    class Scored(bytearray):
        scanned = copied = moved = 0

        def find(self, sub, start=0, *rest):
            found = super().find(sub, start, *rest)
            Scored.scanned += (found + len(sub) if found >= 0 else len(self)) - start
            return found

        def __getitem__(self, key):
            if isinstance(key, slice):
                begin, end, _ = key.indices(len(self))
                Scored.copied += max(0, end - begin)
            return super().__getitem__(key)

        def __delitem__(self, key):
            if isinstance(key, slice):
                _, end, _ = key.indices(len(self))
                Scored.moved += len(self) - end
            return super().__delitem__(key)

    return Scored


@unittest.skipUnless(LINUX and hasattr(os, 'pidfd_open') and shutil.which('cat'),
                     'the engine stdout reader needs Linux (pidfd); the stand in engine is cat')
class StdoutReadLineTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name) / 'stdout.jsonl'
        self.out.write_bytes(b'')

    def engine(self):
        """A reader over ``self.out`` and a function that ends its engine (a cat that exits once its stdin ends)."""
        child = subprocess.Popen(['cat'], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
        pidfd = os.pidfd_open(child.pid)
        process = launcher.UnitEngineProcess(mock.Mock(), 'run-1', None, self.out, pidfd, poll_s=0.01)

        def end():
            if child.stdin and not child.stdin.closed:
                child.stdin.close()
            child.wait(10)

        def cleanup():
            if child.poll() is None:
                child.kill()
            end()
            process.close()

        self.addCleanup(cleanup)
        return process, end

    def append(self, data):
        with open(self.out, 'ab') as handle:
            handle.write(data)

    def drain(self, process):
        """Every line already readable, without waiting: read_line(0) until it times out."""
        lines = []
        while True:
            try:
                lines.append(process.read_line(0))
            except ReadTimeout:
                return lines

    def finish(self, process, end):
        """End the engine, then read to the end: the last part line if any, then None (twice)."""
        end()
        lines = []
        while (line := process.read_line(5)) is not None:
            lines.append(line)
        self.assertIsNone(process.read_line(5))
        return lines

    def test_many_lines_in_one_chunk_come_back_one_by_one_as_str(self):
        process, end = self.engine()
        self.append(b'one\ntwo\nthree\n')
        lines = self.drain(process)
        self.assertEqual(lines, ['one', 'two', 'three'])
        self.assertTrue(all(type(line) is str for line in lines))
        self.assertEqual(self.finish(process, end), [])

    def test_a_line_split_over_reads_waits_for_its_newline_and_keeps_its_first_part(self):
        process, end = self.engine()
        self.append(b'hel')
        with self.assertRaises(ReadTimeout):
            process.read_line(0.05)
        self.append(b'lo\nwor')
        self.assertEqual(process.read_line(0), 'hello')
        with self.assertRaises(ReadTimeout):
            process.read_line(0)
        self.append(b'ld\n')
        self.assertEqual(process.read_line(0), 'world')
        self.assertEqual(self.finish(process, end), [])

    def test_empty_lines_are_empty_strings(self):
        process, end = self.engine()
        self.append(b'\n\nx\n\n')
        self.assertEqual(self.drain(process), ['', '', 'x', ''])
        self.assertEqual(self.finish(process, end), [])

    def test_crlf_keeps_its_carriage_return_and_lf_alone_has_none(self):
        process, end = self.engine()
        self.append(b'a\r\nb\nc\r\r\n')
        self.assertEqual(self.drain(process), ['a\r', 'b', 'c\r\r'])
        self.assertEqual(self.finish(process, end), [])

    def test_the_end_with_a_part_line_returns_it_then_none(self):
        process, end = self.engine()
        self.append(b'whole\ntail')
        self.assertEqual(self.drain(process), ['whole'])
        self.assertEqual(self.finish(process, end), ['tail'])

    def test_the_end_after_a_newline_returns_none_at_once(self):
        process, end = self.engine()
        self.append(b'whole\n')
        self.assertEqual(self.drain(process), ['whole'])
        self.assertEqual(self.finish(process, end), [])

    def test_the_end_with_nothing_written_is_none(self):
        process, end = self.engine()
        self.assertEqual(self.finish(process, end), [])

    def test_bytes_that_are_not_utf8_are_replaced_per_line(self):
        process, end = self.engine()
        self.append(b'\xff\n\xc3')
        self.assertEqual(self.drain(process), ['\ufffd'])
        self.append(b'\xa9\n')  # the two bytes of one character, written apart
        self.assertEqual(self.drain(process), ['\u00e9'])
        self.assertEqual(self.finish(process, end), [])

    def test_a_timeout_waits_its_time_and_loses_nothing(self):
        process, end = self.engine()
        self.append(b'part')
        began = time.monotonic()
        with self.assertRaises(ReadTimeout):
            process.read_line(0.2)
        self.assertGreaterEqual(time.monotonic() - began, 0.15)
        self.append(b' line\n')
        self.assertEqual(process.read_line(1), 'part line')
        self.assertEqual(self.finish(process, end), [])

    def test_the_line_limit_counts_only_bytes_not_yet_returned(self):
        process, end = self.engine()
        with mock.patch.object(launcher, 'MAX_LINE_BYTES', 100):
            self.append(b'a\n' * 60 + b'b' * 90)  # 120 bytes of lines taken, then 90 held: under the limit
            self.assertEqual(self.drain(process), ['a'] * 60)
            self.append(b'b' * 10 + b'\n')  # exactly 100 held, then the newline: one line
            self.assertEqual(process.read_line(0), 'b' * 100)
            self.append(b'c' * 101)
            with self.assertRaises(OSError) as caught:
                process.read_line(0)
            self.assertEqual(caught.exception.errno, errno.EMSGSIZE)
            self.append(b'\n')  # as before: the held bytes are measured before the next read, so it stays refused
            with self.assertRaises(OSError) as caught:
                process.read_line(0)
            self.assertEqual(caught.exception.errno, errno.EMSGSIZE)

    def test_random_inputs_cut_at_random_points_read_as_the_model_says(self):
        pieces = (b'a', b'\n', b'\r', b'\r\n', b'\xc3\xa9', b'\xff', b'z' * 50, b'\n\n', b'y' * 3000)
        for seed in range(12):
            with self.subTest(seed=seed):
                rng = random.Random(seed)
                data = b''.join(rng.choice(pieces) for _ in range(rng.randrange(0, 600)))
                if seed % 4 == 3:  # past the compaction point several times over, through more than one os.read
                    data += b''.join(b'%d\n' % rng.randrange(10 ** rng.randrange(1, 12)) for _ in range(40000))
                self.out.write_bytes(b'')
                process, end = self.engine()
                got, at = [], 0
                while at < len(data):
                    step = rng.choice((1, 2, 7, 64, 1000, 70000, 200000))
                    self.append(data[at:at + step])
                    at += step
                    got += self.drain(process)
                got += self.finish(process, end)
                self.assertEqual(got, _model_lines(data))

    def test_short_lines_and_a_multi_mib_line_read_in_linear_work(self):
        short = b'ok line\n' * 8192  # 64 KiB of 8 byte lines
        data = short + b'x' * (4 * 1024 * 1024) + b'\n' + short
        self.append(data)
        scored = _scorer()
        with mock.patch.object(launcher, 'bytearray', scored, create=True):
            process, end = self.engine()
            began = time.monotonic()
            lines = self.drain(process)
            took = time.monotonic() - began
        self.assertEqual(len(lines), 8192 * 2 + 1)
        self.assertEqual(lines[8192], 'x' * (4 * 1024 * 1024))
        self.assertEqual(set(lines[:8192] + lines[8193:]), {'ok line'})
        # Each byte is looked at by find once and copied out once; a cut front moves at most what it keeps.
        self.assertLessEqual(scored.scanned, 2 * len(data))
        self.assertLessEqual(scored.copied, 2 * len(data))
        self.assertLessEqual(scored.moved, len(data))
        self.assertLess(took, 5.0)  # a few milliseconds on a desktop; the bound is for a slow shared runner
        self.assertEqual(self.finish(process, end), [])

    def test_a_line_of_the_largest_allowed_length_is_read_in_linear_work(self):
        data = b'q' * launcher.MAX_LINE_BYTES + b'\n'
        self.append(data)
        scored = _scorer()
        with mock.patch.object(launcher, 'bytearray', scored, create=True):
            process, end = self.engine()
            line = process.read_line(30)
        self.assertEqual(len(line), launcher.MAX_LINE_BYTES)
        self.assertLessEqual(scored.scanned, 2 * len(data))
        self.assertLessEqual(scored.copied, 2 * len(data))
        self.assertEqual(self.finish(process, end), [])


@unittest.skipUnless(LINUX, 'plugin host units are Linux only')
class HostFrameReceiveTests(unittest.TestCase):
    UNIT = 'recursion-host-0123456789abcdef.service'

    def setUp(self):
        from recursion_core.control_transport.framing import HEADER
        from recursion_core.daemon import host_units
        from recursion_core.plugin_host import START_REFUSED
        from recursion_core.plugin_security import host_channel as hc

        self.HEADER, self.host_units, self.START_REFUSED, self.hc = HEADER, host_units, START_REFUSED, hc

    def channel(self):
        daemon_end, host_end = socket.socketpair()
        self.addCleanup(host_end.close)
        self.addCleanup(daemon_end.close)
        return self.host_units.HostUnit('stand.in', self.UNIT, daemon_end, None, None), host_end

    def frame(self, message):
        body = message if isinstance(message, bytes) else json.dumps(message, separators=(',', ':')).encode()
        return self.HEADER.pack(len(body)) + body

    def write_then_end(self, sock, data, cuts=None):
        """Write ``data`` from a thread (cut at ``cuts`` if given), then end the host's side of the channel."""
        def run():
            at = 0
            for cut in (cuts or []) + [len(data)]:
                sock.sendall(data[at:cut])
                at = cut
            sock.shutdown(socket.SHUT_WR)
        writer = threading.Thread(target=run, daemon=True)
        writer.start()
        self.addCleanup(writer.join, 10)
        return writer

    def receive_all(self, host, deadline_s=None):
        got = []
        while True:
            message = host.receive(None if deadline_s is None else time.monotonic() + deadline_s)
            if message is None:
                return got
            got.append(message)

    def test_many_frames_in_one_write_come_back_in_sequence(self):
        host, peer = self.channel()
        messages = [{'type': 'n', 'i': i} for i in range(500)]
        self.write_then_end(peer, b''.join(self.frame(m) for m in messages))
        self.assertEqual(self.receive_all(host), messages)

    def test_a_frame_cut_in_its_header_and_its_body_is_read_whole(self):
        host, peer = self.channel()
        data = self.frame({'type': 'a', 'pad': 'p' * 1000}) + self.frame({'type': 'b'})
        self.write_then_end(peer, data, cuts=[1, 3, 4, 10, 900])
        self.assertEqual(self.receive_all(host, deadline_s=10), [{'type': 'a', 'pad': 'p' * 1000}, {'type': 'b'}])

    def test_a_deadline_with_a_part_frame_times_out_and_keeps_what_it_read(self):
        host, peer = self.channel()
        data = self.frame({'type': 'late', 'pad': 'q' * 300})
        peer.sendall(data[:50])
        with self.assertRaises(TimeoutError):
            host.receive(time.monotonic() + 0.1)
        self.write_then_end(peer, data[50:])
        self.assertEqual(self.receive_all(host, deadline_s=10), [{'type': 'late', 'pad': 'q' * 300}])

    def test_a_frame_cut_by_the_end_is_truncated_by_the_bytes_not_yet_taken(self):
        host, peer = self.channel()
        whole = [{'type': 'w', 'i': i} for i in range(3)]
        part = self.frame({'type': 'cut', 'pad': 'r' * 20})[:7]
        self.write_then_end(peer, b''.join(self.frame(m) for m in whole) + part)
        got = [host.receive() for _ in whole]
        self.assertEqual(got, whole)
        with self.assertRaises(self.hc.ChannelRefusal) as caught:
            host.receive()
        self.assertIn('frame_truncated: the channel ended 7 bytes into a frame', str(caught.exception))
        self.assertIsNone(host.receive())

    def test_a_too_large_length_is_refused_and_stays_refused(self):
        host, peer = self.channel()
        peer.sendall(self.frame({'type': 'ok'}) + self.HEADER.pack(self.hc.frame_limit('host') + 1))
        self.assertEqual(host.receive(time.monotonic() + 5), {'type': 'ok'})
        for _ in range(2):
            with self.assertRaises(self.hc.ChannelRefusal) as caught:
                host.receive(time.monotonic() + 5)
            self.assertIn('frame_too_large', str(caught.exception))

    def test_a_body_that_is_not_json_is_refused_and_the_next_frame_is_read(self):
        host, peer = self.channel()
        self.write_then_end(peer, self.frame(b'not json') + self.frame({'type': 'next'}))
        with self.assertRaises(self.hc.ChannelRefusal):
            host.receive()
        self.assertEqual(self.receive_all(host), [{'type': 'next'}])

    def test_start_refusal_looks_from_the_cursor_and_keeps_every_frame(self):
        host, peer = self.channel()
        refusal = {'type': 'refusal', 'code': self.START_REFUSED, 'detail': 'no'}
        peer.sendall(b''.join(self.frame(m) for m in ({'type': 'first'}, {'type': 'hello'}, refusal)))
        self.assertEqual(host.receive(time.monotonic() + 5), {'type': 'first'})
        self.assertEqual(host.start_refusal(), refusal)
        self.assertEqual(host.start_refusal(), refusal)
        peer.shutdown(socket.SHUT_WR)
        self.assertEqual(self.receive_all(host), [{'type': 'hello'}, refusal])

    def test_start_refusal_is_none_without_one_and_with_a_part_frame(self):
        host, peer = self.channel()
        peer.sendall(self.frame({'type': 'hello'}) + self.frame({'type': 'refusal'})[:6])
        self.assertIsNone(host.start_refusal())
        self.assertEqual(host.receive(time.monotonic() + 5), {'type': 'hello'})

    def test_random_frames_cut_at_random_points_read_as_written(self):
        for seed in range(8):
            with self.subTest(seed=seed):
                rng = random.Random(seed)
                messages = [{'type': 't', 'i': i, 'pad': 's' * rng.choice((0, 1, 30, 5000, 70000, 300000))}
                            for i in range(rng.randrange(1, 60))]
                data = b''.join(self.frame(m) for m in messages)
                cuts = sorted(rng.sample(range(1, len(data)), min(len(data) - 1, rng.randrange(0, 40))))
                host, peer = self.channel()
                self.write_then_end(peer, data, cuts=cuts)
                self.assertEqual(self.receive_all(host, deadline_s=None if seed % 2 else 10), messages)

    def test_small_frames_and_a_large_frame_are_read_in_linear_work(self):
        small = [{'type': 'x'}] * 4096
        large = {'type': 'x', 'pad': 'y' * (self.hc.MAX_FRAME_BYTES - 64)}
        messages = small + [large] + small
        data = b''.join(self.frame(m) for m in messages)
        scored = _scorer()
        with mock.patch.object(self.host_units, 'bytearray', scored, create=True):
            host, peer = self.channel()
            self.write_then_end(peer, data)
            began = time.monotonic()
            got = self.receive_all(host)
            took = time.monotonic() - began
        self.assertEqual(len(got), len(messages))
        self.assertEqual(got[4096], large)
        # Each body is copied out once; a cut front moves at most what it keeps.
        self.assertLessEqual(scored.copied, len(data))
        self.assertLessEqual(scored.moved, len(data))
        self.assertLess(took, 5.0)


if __name__ == '__main__':
    unittest.main()
