"""Snapshot encoding, blob materialization and verified reads of the TBW1 chain."""

from __future__ import annotations

from recursion_core import events


class _Counter:
    __module__ = __package__ + '.turnlog'
    __slots__ = ('statements', 'rows')

    def __init__(self) -> None:
        self.statements = self.rows = 0

    def trace(self, _statement) -> None:
        self.statements += 1


class Replay:
    """Read and verify persisted turns and folded state within the caller's transaction."""

    def _prev_digest(self, conn, seq: int) -> bytes:
        if seq == 1:
            return events.turnlog.C.GENESIS
        row = conn.execute('SELECT digest FROM turns WHERE seq = ?', (seq - 1,)).fetchone()
        if row is None:
            raise events.turnlog.TurnLogRefusal('chain_gap')
        return bytes(row[0])

    def _write_snapshot(self, conn, seq: int, digest: bytes, state: dict, open_map: dict | None = None) -> None:
        T = events.turnlog
        snap_state = state if open_map is None else {**state, 'open_approvals': list(open_map)}
        text = T.C.canonical({'head': digest.hex(), 'state': snap_state})
        if len(text) > T._SNAPSHOT_MAX:
            raise T.TurnLogRefusal('snapshot_too_large')
        refs = T.json.dumps(T._state_refs(state), separators=(',', ':'))
        conn.execute('INSERT INTO snapshot (seq, state, blob_digests) VALUES (?, ?, ?)',
                     (seq, T.zlib.compress(text, 6), refs))

    def _rows(self, conn, counter: _Counter, sql: str, params=()) -> list:
        rows = conn.execute(sql, params).fetchall()
        counter.rows += len(rows)
        return rows

    def _latest_snapshot(self, conn, counter: _Counter):
        rows = self._rows(conn, counter, 'SELECT seq, state, blob_digests FROM snapshot ORDER BY seq DESC LIMIT 1')
        return rows[0] if rows else None

    def _blob(self, conn, counter: _Counter, hexdigest: str) -> bytes:
        rows = self._rows(conn, counter, 'SELECT bytes FROM blobs WHERE digest = ?', (bytes.fromhex(hexdigest),))
        if not rows:
            return None
        data = bytes(rows[0][0])
        if events.turnlog.hashlib.sha256(data).hexdigest() != hexdigest:
            raise events.turnlog.TurnLogRefusal('blob_digest_mismatch')
        return data

    def _load_blobs(self, conn, counter: _Counter, digests) -> dict:
        loaded = {}
        for hexdigest in digests:
            data = self._blob(conn, counter, hexdigest)
            if data is None:
                raise events.turnlog.TurnLogRefusal('snapshot_blob_missing')
            loaded[hexdigest] = data
        return loaded

    def _check_config(self, conn, counter: _Counter) -> None:
        T = events.turnlog
        config = dict(self._rows(conn, counter, 'SELECT key, value FROM config'))
        if config.get('format') != 'TBW1':
            raise T.TurnLogRefusal('not_a_turn_log')
        if config.get('k') != str(self._k) or config.get('inline_threshold') != str(self._threshold):
            raise T.TurnLogRefusal('config_mismatch')

    def _decode_snapshot(self, raw) -> dict:
        T = events.turnlog
        inflater = T.zlib.decompressobj()
        try:
            text = inflater.decompress(bytes(raw), T._SNAPSHOT_MAX + 1)
        except T.zlib.error:
            raise T.TurnLogRefusal('snapshot_corrupt') from None
        if not inflater.eof or inflater.unused_data or len(text) > T._SNAPSHOT_MAX:
            raise T.TurnLogRefusal('snapshot_corrupt')
        try:
            obj = T.C._strict_loads(text)
        except (T.C.TurnFrameError, RecursionError):
            raise T.TurnLogRefusal('snapshot_corrupt') from None
        if not isinstance(obj, dict) or set(obj) != {'head', 'state'} or not isinstance(obj['head'], str):
            raise T.TurnLogRefusal('snapshot_corrupt')
        T._check_state(obj['state'])
        return obj

    @staticmethod
    def _parse_snapshot_refs(digests_text) -> list:
        T = events.turnlog
        if not isinstance(digests_text, str):
            raise T.TurnLogRefusal('snapshot_refs_corrupt')
        try:
            digests = T.json.loads(digests_text)
        except (ValueError, TypeError, RecursionError):
            raise T.TurnLogRefusal('snapshot_refs_corrupt') from None
        if not isinstance(digests, list) or not all(isinstance(d, str) for d in digests):
            raise T.TurnLogRefusal('snapshot_refs_corrupt')
        return digests

    @staticmethod
    def _materialize(state: dict, loaded: dict) -> dict:
        latest, decoded = {}, {}
        for name, entry in state['latest'].items():
            if 'v' in entry:
                latest[name] = entry['v']
                continue
            sha = entry['ref']['sha256']
            if sha not in decoded:
                data = loaded.get(sha)
                if data is None:
                    raise events.turnlog.TurnLogRefusal('snapshot_blob_missing')
                decoded[sha] = data.decode('utf-8')
            latest[name] = decoded[sha]
        return {'count': state['count'], 'kinds': dict(state['kinds']), 'latest': latest,
                'open_approvals': list(state['open_approvals'])}

    @staticmethod
    def _verify_chunk(chunk, prev, expected):
        T = events.turnlog
        if (len(chunk) < 4 or (T.os.environ.get('RECURSION_NATIVE') or '').strip() == '0'
                or not all(type(frame) is bytes and len(frame) >= T.C.HEADER_SIZE and frame[4] == T.C.CODEC_LZ4
                           and type(digest) is bytes for _, _, frame, digest in chunk)):
            return None
        from recursion_core.events import _tbw1_native
        try:
            verified = _tbw1_native.verify_lz4_chain_batch(
                [row[2] for row in chunk], [row[3] for row in chunk], prev)
        except Exception as exc:
            code = getattr(exc, 'code', '')
            if isinstance(code, str) and (code.startswith(('E_TBW1_', 'E_LZ4_')) or code == 'E_BATCH_BOUND'):
                return None
            raise
        if verified is None or len(verified) != len(chunk):
            return None
        for i, (seq, turn_id, _) in enumerate(verified):
            if seq != expected + i or seq != chunk[i][0] or turn_id != chunk[i][1]:
                return None
        return verified

    @staticmethod
    def _chunk_sizes(conn):
        """Look ahead in the same transaction without materializing 128 large blobs.

        Budget the compressed input and, for a batch, the detached output and
        its Python copy. Header lengths are hints only, never verification.
        """
        T = events.turnlog
        budget = 128 * 1024
        sizes = conn.execute('SELECT length(frame), substr(frame, 5, 5) FROM turns ORDER BY seq')
        try:
            while page := sizes.fetchmany(128):
                native = (T.os.environ.get('RECURSION_NATIVE') or '').strip() != '0'
                count = used = 0
                for size, header in page:
                    size = size if type(size) is int else 0
                    if native and type(header) is bytes and len(header) == 5 and header[0] == T.C.CODEC_LZ4:
                        size += 2 * int.from_bytes(header[1:], 'little')
                    if count and used + size > budget:
                        yield count
                        count = used = 0
                    count += 1
                    used += size
                yield count
                del page
        finally:
            sizes.close()

    def _verified_turns(self, conn):
        """Check a whole chunk before folding any of it. Replay refusals in row order."""
        T = events.turnlog
        prev, expected = T.C.GENESIS, 1
        rows = conn.execute('SELECT seq, turn_id, frame, digest FROM turns ORDER BY seq')
        try:
            for count in self._chunk_sizes(conn):
                chunk = rows.fetchmany(count)
                if len(chunk) != count:
                    raise T.TurnLogRefusal('chain_gap')
                verified = self._verify_chunk(chunk, prev, expected)
                for i, (seq, turn_id, frame, digest) in enumerate(chunk):
                    if verified is None:
                        record = self._checked(seq, turn_id, frame, digest, prev, expected)
                    else:
                        record = T.json.loads(verified[i][2])
                        verified[i] = None
                    chunk[i] = None
                    prev, expected = bytes(digest), seq + 1
                    yield seq, prev, record
                del chunk, verified
            if rows.fetchone() is not None:
                raise T.TurnLogRefusal('chain_gap')
        finally:
            rows.close()

    def _mark_turns(self, conn, horizon, kept_states, reachable) -> None:
        """Validate the retained snapshots and mark tail blobs before sweeping anything."""
        T = events.turnlog
        state, opened = T._initial_state(), {}
        for seq, _, record in self._verified_turns(conn):
            if seq > horizon:
                reachable.update(ref['sha256'] for ref in record['refs'].values())
            T._fold(state, record, open_map=opened)
            if seq in kept_states:
                folded = {**state, 'open_approvals': list(opened)}
                if T.C.canonical(kept_states[seq]) != T.C.canonical(folded):
                    raise T.TurnLogRefusal('snapshot_state_mismatch')
        if kept_states:
            folded = {**state, 'open_approvals': list(opened)}
            current = {**self._state, 'open_approvals': list(self._open_map)}
            if T.C.canonical(folded) != T.C.canonical(current):
                raise T.TurnLogRefusal('snapshot_state_mismatch')

    def verify(self) -> int:
        """The full scan: every frame from genesis, every link, every snapshot's state and live blobs."""
        T = events.turnlog
        min_seq = self._head[0]

        def work(conn, counter):
            self._check_config(conn, counter)
            snaps = {s: (r, rt) for s, r, rt in conn.execute('SELECT seq, state, blob_digests FROM snapshot')}
            h_rows = conn.execute("SELECT value FROM config WHERE key = 'gc_horizon'").fetchall()
            try:
                horizon = int(h_rows[0][0]) if h_rows else 0
            except ValueError:
                raise T.TurnLogRefusal('config_corrupt') from None
            if horizon > 0 and horizon not in snaps:
                raise T.TurnLogRefusal('snapshot_missing')
            seq, state, open_map, checked_blobs = 0, T._initial_state(), {}, set()
            for seq, prev, record in self._verified_turns(conn):
                T._fold(state, record, open_map=open_map)
                if seq > horizon:
                    for ref in record['refs'].values():
                        sha = ref['sha256']
                        if sha not in checked_blobs:
                            if self._blob(conn, counter, sha) is None:
                                raise T.TurnLogRefusal('tail_blob_missing')
                            checked_blobs.add(sha)
                if seq in snaps:
                    raw_state, refs_text = snaps.pop(seq)
                    obj = self._decode_snapshot(raw_state)
                    if prev.hex() != obj['head']:
                        raise T.TurnLogRefusal('snapshot_head_mismatch')
                    refs = self._parse_snapshot_refs(refs_text)
                    if refs != T._state_refs(obj['state']):
                        raise T.TurnLogRefusal('snapshot_refs_mismatch')
                    if T.C.canonical(obj['state']) != T.C.canonical({**state, 'open_approvals': list(open_map)}):
                        raise T.TurnLogRefusal('snapshot_state_mismatch')
                    for sha in refs:
                        if sha not in checked_blobs:
                            if self._blob(conn, counter, sha) is None:
                                raise T.TurnLogRefusal('snapshot_blob_missing')
                            checked_blobs.add(sha)
            if snaps:
                raise T.TurnLogRefusal('snapshot_head_mismatch')
            if seq < min_seq:
                raise T.TurnLogRefusal('chain_truncated')
            return seq
        return self._reading(work)

    def read_turn(self, seq: int) -> dict:
        """One turn's record with its side-blob texts put back into its payload."""
        T = events.turnlog
        if type(seq) is not int or not 0 <= seq <= (1 << 63) - 1:
            raise T.TurnLogRefusal('seq_invalid')

        def work(conn, counter):
            rows = self._rows(conn, counter, 'SELECT seq, turn_id, frame, digest FROM turns WHERE seq = ?', (seq,))
            if not rows:
                raise T.TurnLogRefusal('turn_not_found')
            record = self._checked(*rows[0], self._prev_digest(conn, seq), seq)
            if not record['refs']:
                return record
            payload = dict(record['payload'])
            decoded = {}
            for name, ref in record['refs'].items():
                sha = ref['sha256']
                if sha not in decoded:
                    data = self._blob(conn, counter, sha)
                    if data is None:
                        horizon = self._rows(conn, counter, "SELECT value FROM config WHERE key = 'gc_horizon'")
                        if horizon and seq <= int(horizon[0][0]):
                            raise T.TurnLogRefusal('blob_collected')
                        raise T.TurnLogRefusal('blob_missing')
                    decoded[sha] = data.decode('utf-8')
                payload[name] = decoded[sha]
            return dict(record, payload=payload)
        return self._reading(work)
