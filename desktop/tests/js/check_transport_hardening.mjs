import assert from "node:assert/strict";
import test from "node:test";
import { HELD } from "../../ui/js/actions.js";
import { RefusedHere, replayTransport, send } from "../../ui/js/transport.js";

const method = "run.list";
const [held] = Object.keys(HELD);
const answer = { code: "ok" };

function replay(params) {
  return replayTransport([{ method, params, answer }]);
}

test("invalid requests and unavailable transports are refused locally", async () => {
  const transport = replay({});
  for (const built of [null, undefined, 42, "run.list", {}, { method: 1 }, { method: Symbol() }]) {
    await assert.rejects(send(transport, method, built), RefusedHere);
  }
  assert.deepEqual(transport.calls, []);
  for (const bad of [null, undefined, {}, { call: 5 }]) {
    await assert.rejects(send(bad, method, { method, params: {} }), RefusedHere);
  }
});

test("send forwards the first method read from a getter", async () => {
  const transport = replay({});
  let reads = 0;
  const built = {
    get method() { return ++reads === 1 ? method : held; },
    params: {},
  };
  assert.deepEqual(await send(transport, "runs.refresh", built), answer);
  assert.equal(reads, 1);
  assert.deepEqual(transport.calls, [{ method, params: {} }]);
});

test("send refuses a held method on the first getter read without calling the transport", async () => {
  const transport = replay({});
  let reads = 0;
  const built = {
    get method() { return ++reads === 1 ? held : method; },
    params: {},
  };
  await assert.rejects(send(transport, "runs.refresh", built), RefusedHere);
  assert.equal(reads, 1);
  assert.deepEqual(transport.calls, []);
});

test("send never rereads a method that a Proxy would change", async () => {
  const transport = replay({});
  let reads = 0;
  const built = new Proxy({ method, params: {} }, {
    get(target, key, receiver) {
      if (key === "method" && ++reads === 2) target.method = held;
      return Reflect.get(target, key, receiver);
    },
  });
  assert.deepEqual(await send(transport, "runs.refresh", built), answer);
  assert.equal(reads, 1);
  assert.deepEqual(transport.calls, [{ method, params: {} }]);
});

test("replay accepts plain records and rejects dates in either position", async () => {
  const date = new Date(0);
  await assert.rejects(replay({}).call(method, date), RefusedHere);
  await assert.rejects(replay(date).call(method, {}), RefusedHere);
  await assert.rejects(replay(date).call(method, date), RefusedHere);
  assert.deepEqual(await replay({}).call(method, Object.create(null)), answer);
});

test("cycles are refused while shared siblings compare by value", async () => {
  const a = {}, b = {};
  a.self = a;
  b.self = b;
  await assert.rejects(replay(a).call(method, a), RefusedHere);
  await assert.rejects(replay(a).call(method, b), RefusedHere);
  const item = { id: 1 };
  assert.deepEqual(await replay([item, item]).call(method, [{ id: 1 }, { id: 1 }]), answer);
});

test("depth boundary applies even to identical objects", async () => {
  let data = {};
  for (let i = 0; i < 64; i++) data = [data];
  assert.deepEqual(await replay(data).call(method, data), answer);
  const tooDeep = [data];
  await assert.rejects(replay(tooDeep).call(method, tooDeep), RefusedHere);
});

test("recorded params are independent of caller writes, including during fallback", async () => {
  const clone = globalThis.structuredClone;
  try {
    for (const copy of [clone, undefined]) {
      globalThis.structuredClone = copy;
      const params = { nested: [{ id: 1 }] };
      const transport = replay(params);
      const response = await transport.call(method, params);
      params.nested[0].id = 2;
      response.code = "changed";
      assert.deepEqual(transport.calls, [{ method, params: { nested: [{ id: 1 }] } }]);
      assert.equal(answer.code, "ok");
    }
  } finally {
    globalThis.structuredClone = clone;
  }
});
