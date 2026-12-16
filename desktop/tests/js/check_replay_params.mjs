import assert from "node:assert/strict";
import test from "node:test";
import { RefusedHere, replayTransport } from "../../ui/js/transport.js";

test("replay matches reordered request fields and checks cursor values", async () => {
  const cursor = { epoch: 1, seq: 2, session_id: "ses-a" };
  const params = { cursor, projection: "transcript" };
  const answer = { code: "ok", lines: [] };
  const replay = replayTransport([{ method: "events.read", params, answer }]);
  const reordered = { projection: "transcript", cursor: { session_id: "ses-a", epoch: 1, seq: 2 } };
  assert.deepEqual(await replay.call("events.read", reordered), answer);
  reordered.cursor.seq++;
  await assert.rejects(replay.call("events.read", reordered), RefusedHere);
});
