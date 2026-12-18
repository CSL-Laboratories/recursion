"""events/turn_codec.py: the TBW1 frame, its chain, its closed record and the LZ4 block codec."""

from __future__ import annotations

import hashlib
import struct
import unittest
import zlib

from recursion_core.events import turn_codec as C


def record(seq: int, **overrides) -> dict:
    out = {'seq': seq, 'turn_id': f'turn-{seq}', 'kind': 'turn', 'at': '2026-12-14T08:30:00.250Z',
           'payload': {'n': seq, 'note': 'text'}, 'refs': {}}
    out.update(overrides)
    return out


def result(fn):
    try:
        return 'ok', fn()
    except C.TurnFrameError as exc:
        return 'refused', exc.reason
    except Exception as exc:                  # noqa: BLE001 - reported to the assertion as text
        return 'raised', f'{type(exc).__name__}: {exc}'


def hand_frame(data: bytes, prev: bytes, crc=None) -> bytes:
    """A frame built byte by byte, outside the encoder: the decoder must hold its rules on its own."""
    crc = zlib.crc32(data) if crc is None else crc
    return struct.pack('<4sBII32s', b'TBW1', 1, len(data), crc, prev) + zlib.compress(data)


def stream(size: int) -> bytes:
    out, block = bytearray(), b'lz4'
    while len(out) < size:
        block = hashlib.sha256(block).digest()
        out += block
    return bytes(out[:size])


class TurnCodecTests(unittest.TestCase):
    def test_turn_codec_chain(self) -> None:
        first = C.encode_frame(record(1), C.GENESIS)
        second = C.encode_frame(record(2), C.frame_digest(first))
        third = C.encode_frame(record(3), C.frame_digest(second))
        self.assertEqual(first[:4], b'TBW1')
        self.assertEqual(first[4], C.CODEC_ZLIB)
        self.assertEqual(first[13:45], C.GENESIS)
        self.assertEqual(second[13:45], hashlib.sha256(first).digest())
        self.assertEqual(C.HEADER_SIZE, 45)
        self.assertEqual(result(lambda: C.decode_frame(first, C.GENESIS)), ('ok', record(1)))
        self.assertEqual(result(lambda: C.decode_frame(second, C.frame_digest(first))), ('ok', record(2)))

        # CRC-only tamper: the payload is untouched, only the stored CRC changed.
        crc_only = second[:9] + bytes([second[9] ^ 0x01]) + second[10:]
        self.assertEqual(result(lambda: C.decode_frame(crc_only, C.frame_digest(first))),
                         ('refused', 'crc_mismatch'))
        # A payload rewritten together with a matching CRC passes the CRC; the chain refuses it.
        forged = C.encode_frame(record(2, payload={'n': 999}), C.frame_digest(first))
        self.assertEqual(result(lambda: C.decode_frame(forged, C.frame_digest(first)))[0], 'ok')
        self.assertEqual(result(lambda: C.decode_frame(third, C.frame_digest(forged))),
                         ('refused', 'predecessor_mismatch'))
        # Wrong predecessor hash.
        self.assertEqual(result(lambda: C.decode_frame(second, C.GENESIS)), ('refused', 'predecessor_mismatch'))
        self.assertEqual(result(lambda: C.decode_frame(second, C.frame_digest(second))),
                         ('refused', 'predecessor_mismatch'))
        self.assertEqual(result(lambda: C.decode_frame(third, C.frame_digest(first))),
                         ('refused', 'predecessor_mismatch'))
        # Genesis: seq 1 and only seq 1 is chained to the zero digest.
        self.assertEqual(result(lambda: C.encode_frame(record(2), C.GENESIS)), ('refused', 'genesis_mismatch'))
        self.assertEqual(result(lambda: C.encode_frame(record(1), C.frame_digest(first))),
                         ('refused', 'genesis_mismatch'))
        # Truncated and damaged frames.
        self.assertEqual(result(lambda: C.decode_frame(second[:30], C.frame_digest(first))),
                         ('refused', 'frame_truncated'))
        self.assertEqual(result(lambda: C.decode_frame(second[:-3], C.frame_digest(first))),
                         ('refused', 'frame_truncated'))
        self.assertEqual(result(lambda: C.decode_frame(b'TBW2' + second[4:], C.frame_digest(first))),
                         ('refused', 'frame_magic'))

        # The closed schema, through the encoder.
        refusals = [
            (record(1, extra=1), 'unknown_field:extra'),
            ({key: value for key, value in record(1).items() if key != 'refs'}, 'missing_field:refs'),
            (record(True), 'seq_not_an_int'),
            (record(1.0), 'seq_not_an_int'),
            (record(0), 'seq_out_of_range'),
            (record(-5), 'seq_out_of_range'),
            (record(2 ** 63), 'seq_out_of_range'),
            (record(1, turn_id='run-1'), 'turn_id_invalid'),
            (record(1, kind='other'), 'kind_unknown'),
            (record(1, payload={'n': float('nan')}), 'float_not_finite'),
            (record(1, payload={'n': float('inf')}), 'float_not_finite'),
            (record(1, payload={'Bad': 1}), 'field_name_invalid'),
            (record(1, payload={'n': 1}, refs={'n': {'sha256': '0' * 64, 'size': 1}}), 'field_inline_and_ref'),
            (record(1, refs={'doc': {'sha256': '0' * 64, 'size': True}}), 'ref_size_invalid'),
            (record(1, refs={'doc': {'sha256': '0' * 64, 'size': 1, 'x': 1}}), 'ref_not_closed'),
            (record(1, refs={'doc': {'sha256': 'A' * 64, 'size': 1}}), 'ref_digest_invalid'),
            (record(1, payload={'n': object()}), 'not_a_json_value'),
        ]
        for bad, reason in refusals:
            with self.subTest(reason=reason):
                self.assertEqual(result(lambda: C.encode_frame(bad, C.GENESIS)), ('refused', reason))
        self.assertEqual(result(lambda: C.encode_frame(record(C.MAX_SEQ), C.frame_digest(first)))[0], 'ok')

        # The closed schema, through the decoder (frames built by hand, CRC right).
        canon = C.canonical
        decoded = [
            (canon(record(1, extra=1)), 'unknown_field:extra'),
            (canon(dict(record(1), seq=True)), 'seq_not_an_int'),
            (canon(record(1))[:-1] + b',"seq":1}', 'duplicate_key'),
            (canon(record(1)).replace(b'"n":1', b'"n":NaN'), 'json_constant_refused'),
            (canon(record(1)).replace(b',', b', ', 1), 'not_canonical'),
            (b'not json', 'json_malformed'),
        ]
        for data, reason in decoded:
            with self.subTest(decoded=reason):
                self.assertEqual(result(lambda: C.decode_frame(hand_frame(data, C.GENESIS), C.GENESIS)),
                                 ('refused', reason))
        self.assertEqual(result(lambda: C.decode_frame(hand_frame(canon(record(1)), C.GENESIS), C.GENESIS)),
                         ('ok', record(1)))

        # Real Gregorian dates and times only.
        dates = [
            ('2028-02-29T00:00:00.000Z', 'ok'), ('2000-02-29T23:59:59.999Z', 'ok'),
            ('2026-02-29T00:00:00.000Z', 'at_not_a_date'), ('2100-02-29T00:00:00.000Z', 'at_not_a_date'),
            ('2026-04-31T00:00:00.000Z', 'at_not_a_date'), ('2026-13-01T00:00:00.000Z', 'at_not_a_date'),
            ('2026-00-10T00:00:00.000Z', 'at_not_a_date'), ('2026-01-00T00:00:00.000Z', 'at_not_a_date'),
            ('0000-01-01T00:00:00.000Z', 'at_not_a_date'), ('2026-12-14T24:00:00.000Z', 'at_not_a_time'),
            ('2026-12-14T12:60:00.000Z', 'at_not_a_time'), ('2026-12-14T12:00:60.000Z', 'at_not_a_time'),
            ('2026-12-14 12:00:00.000Z', 'at_malformed'), ('2026-12-14T12:00:00Z', 'at_malformed'),
        ]
        for at, expected in dates:
            with self.subTest(at=at):
                got = result(lambda: C.validate_record(record(1, at=at)))
                self.assertEqual(got, ('ok', None) if expected == 'ok' else ('refused', expected))
        self.assertEqual(result(lambda: C.validate_record(record(1, at=20261214))), ('refused', 'at_not_text'))

    def test_turn_codec_lz4_vector(self) -> None:
        # Exact block vectors, worked by hand from the LZ4 block format (MINMATCH 4, last 5 bytes literals).
        vectors = [
            # 4 literals, one match of 23 at offset 4 (nibble 15 + 4), 5 last literals.
            (b'abcd' * 8, '4f61626364' '0400' '04' '50' '6461626364'),
            # A match of exactly 19 = MINMATCH + 15: nibble 15 and an extension byte of 0.
            ((b'abcd' * 6)[:23] + b'XYZWV', '4f61626364' '0400' '00' '50' '58595a5756'),
            # An overlapping match (offset 1) of 21: nibble 15 + 2.
            (b'a' * 22 + b'bcdef', '1f61' '0100' '02' '50' '6263646566'),
            # Below 13 bytes everything is a literal.
            (b'abcabcabcabc', 'c0' + b'abcabcabcabc'.hex()),
            (b'', '00'),
        ]
        for data, expected in vectors:
            with self.subTest(data=data[:12]):
                self.assertEqual(C.lz4_block_compress(data).hex(), expected)
                self.assertEqual(result(lambda: C.lz4_block_decompress(bytes.fromhex(expected), len(data))),
                                 ('ok', data))
        # A literal run of 300: nibble 15, then 255 and 30.
        noise = stream(300)
        self.assertEqual(C.lz4_block_compress(noise), b'\xf0\xff\x1e' + noise)
        # Roundtrips, offsets past 64 KiB included.
        samples = [b'x', stream(13), b'the turn log ' * 300, stream(4096) * 3, stream(70000) + stream(70000)[:5000],
                   bytes(range(256)) * 20, b'\x00' * 100000]
        for data in samples:
            with self.subTest(size=len(data)):
                packed = C.lz4_block_compress(data)
                self.assertEqual(result(lambda: C.lz4_block_decompress(packed, len(data))), ('ok', data))
        self.assertLess(len(C.lz4_block_compress(b'the turn log ' * 300)), 100)
        # The decoder's bounds.
        self.assertEqual(result(lambda: C.lz4_block_decompress(bytes.fromhex('4f616263640000045064616263'), 32)),
                         ('refused', 'lz4_bad_offset'))
        self.assertEqual(result(lambda: C.lz4_block_decompress(bytes.fromhex('4f616263640900045064616263'), 32)),
                         ('refused', 'lz4_bad_offset'))
        self.assertEqual(result(lambda: C.lz4_block_decompress(bytes.fromhex('4f6162636404'), 32)),
                         ('refused', 'lz4_truncated'))
        self.assertEqual(result(lambda: C.lz4_block_decompress(bytes.fromhex(vectors[0][1]), 31)),
                         ('refused', 'lz4_overrun'))
        self.assertEqual(result(lambda: C.lz4_block_decompress(bytes.fromhex(vectors[0][1]), 33)),
                         ('refused', 'lz4_size_mismatch'))
        # A TBW1 frame with the LZ4 codec.
        big = record(1, payload={'text': 'repeated words ' * 200})
        frame = C.encode_frame(big, C.GENESIS, C.CODEC_LZ4)
        self.assertEqual(frame[4], C.CODEC_LZ4)
        self.assertLess(len(frame), len(C.canonical(big)) // 4)
        self.assertEqual(result(lambda: C.decode_frame(frame, C.GENESIS)), ('ok', big))
        self.assertEqual(result(lambda: C.encode_frame(big, C.GENESIS, 3)), ('refused', 'codec_unknown'))


if __name__ == '__main__':
    unittest.main()
