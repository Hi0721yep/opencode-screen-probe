import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import worker, {
  syncScreenShape,
  SCREEN_SHAPE_ACTIVE_KEY,
  SCREEN_SHAPE_PREVIOUS_KEY,
  SCREEN_SHAPE_HISTORY_PREFIX,
} from '../cron-worker/src/index.js';

const baseManifest = JSON.parse(fs.readFileSync(new URL('../artifacts/manifest.json', import.meta.url), 'utf8'));
const baseShapeBytes = fs.readFileSync(new URL(`../artifacts/shapes/${baseManifest.sha256}.json`, import.meta.url));
const baseShape = JSON.parse(baseShapeBytes.toString('utf8'));
const MANIFEST_URL = 'https://raw.githubusercontent.com/Hi0721yep/opencode-screen-probe/main/artifacts/manifest.json';

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function sha256(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function makeManifest(shapeBytes, shape, { revision, repo = 'Hi0721yep/opencode-screen-probe', branch = 'main' } = {}) {
  const digest = sha256(shapeBytes);
  return {
    schemaVersion: 1,
    channel: 'stable',
    revision,
    shapeId: shape.shapeId,
    sha256: digest,
    shapeUrl: `https://raw.githubusercontent.com/${repo}/${branch}/artifacts/shapes/${digest}.json`,
    source: {
      repo: shape.source.repo,
      tag: shape.source.tag,
      commit: shape.source.commit,
      license: shape.source.license,
    },
    ...(shape.source.generatedAt ? { generatedAt: shape.source.generatedAt } : {}),
    publishedAt: '2026-12-29T06:00:00.000Z',
  };
}

function makeFetch(routes) {
  const calls = [];
  const impl = async (url) => {
    const text = String(url);
    calls.push(text);
    const pathname = new URL(text).pathname;
    const entry = routes[pathname];
    if (!entry) return new Response('not found', { status: 404 });
    return new Response(entry.body, { status: entry.status ?? 200 });
  };
  return { impl, calls };
}

function makeKv(initial = {}) {
  const map = new Map(Object.entries(initial));
  const calls = [];
  return {
    map,
    calls,
    async get(key, options) {
      calls.push({ op: 'get', key, options });
      return map.has(key) ? map.get(key) : null;
    },
    async put(key, value, options) {
      calls.push({ op: 'put', key, value, options });
      map.set(key, value);
    },
  };
}

function routesFor(manifest, shapeBytes) {
  const manifestText = JSON.stringify(manifest);
  return {
    [new URL(MANIFEST_URL).pathname]: { body: manifestText },
    [new URL(manifest.shapeUrl).pathname]: { body: shapeBytes },
  };
}

function activeEnvelope(shape) {
  return JSON.stringify({
    revision: 1,
    shape,
  });
}

test('initial sync writes history and active, then becomes up to date', async () => {
  const kv = makeKv();
  const gateway = makeFetch(routesFor(baseManifest, baseShapeBytes));
  const env = { SCREEN_SHAPE: kv, MANIFEST_URL: MANIFEST_URL };

  const result = await syncScreenShape(env, { fetchImpl: gateway.impl, now: () => 1234 });
  assert.equal(result.status, 'updated');
  assert.equal(result.revision, baseManifest.revision);
  assert.equal(result.previousRevision, 0);
  assert.equal(result.shapeId, baseShape.shapeId);
  assert.deepEqual(result.writes, ['history', 'active']);
  assert.equal(gateway.calls.length, 2);
  assert.ok(gateway.calls[0].includes('_=1234'));
  assert.equal(gateway.calls[1], baseManifest.shapeUrl);

  const active = JSON.parse(kv.map.get(SCREEN_SHAPE_ACTIVE_KEY));
  assert.equal(active.revision, baseManifest.revision);
  assert.deepEqual(active.shape, baseShape);
  const history = JSON.parse(kv.map.get(`${SCREEN_SHAPE_HISTORY_PREFIX}${baseManifest.revision}`));
  assert.equal(history.revision, baseManifest.revision);
  assert.deepEqual(history.shape, baseShape);
  assert.equal(kv.map.has(SCREEN_SHAPE_PREVIOUS_KEY), false);

  const putsBefore = kv.calls.filter((call) => call.op === 'put').length;
  const second = await syncScreenShape(env, { fetchImpl: gateway.impl, now: () => 1234 });
  assert.equal(second.status, 'up_to_date');
  assert.equal(second.revision, baseManifest.revision);
  assert.equal(kv.calls.filter((call) => call.op === 'put').length, putsBefore);
});

test('new revision writes previous, history and active in order', async () => {
  const oldEnvelope = activeEnvelope(baseShape);
  const kv = makeKv({ [SCREEN_SHAPE_ACTIVE_KEY]: oldEnvelope });
  const nextShape = clone(baseShape);
  nextShape.shapeId = `ocshape_${'a'.repeat(16)}`;
  nextShape.request.body.messages[1].content = 'Reply with exactly: OK!';
  const nextBytes = Buffer.from(JSON.stringify(nextShape, null, 2) + '\n', 'utf8');
  const nextManifest = makeManifest(nextBytes, nextShape, { revision: 2 });
  const gateway = makeFetch(routesFor(nextManifest, nextBytes));

  const result = await syncScreenShape(
    { SCREEN_SHAPE: kv, MANIFEST_URL: MANIFEST_URL },
    { fetchImpl: gateway.impl, now: () => 1234 },
  );
  assert.equal(result.status, 'updated');
  assert.equal(result.revision, 2);
  assert.equal(result.previousRevision, 1);
  assert.deepEqual(result.writes, ['previous', 'history', 'active']);

  assert.equal(kv.map.get(SCREEN_SHAPE_PREVIOUS_KEY), oldEnvelope);
  const history = JSON.parse(kv.map.get(`${SCREEN_SHAPE_HISTORY_PREFIX}2`));
  assert.equal(history.revision, 2);
  assert.deepEqual(history.shape, nextShape);
  const active = JSON.parse(kv.map.get(SCREEN_SHAPE_ACTIVE_KEY));
  assert.equal(active.revision, 2);
  assert.deepEqual(active.shape, nextShape);

  const putKeys = kv.calls.filter((call) => call.op === 'put').map((call) => call.key);
  assert.deepEqual(putKeys, [
    SCREEN_SHAPE_PREVIOUS_KEY,
    `${SCREEN_SHAPE_HISTORY_PREFIX}2`,
    SCREEN_SHAPE_ACTIVE_KEY,
  ]);
});

test('stale manifest does not overwrite a newer active revision', async () => {
  const activeRaw = JSON.stringify({ revision: 5, shape: baseShape });
  const kv = makeKv({ [SCREEN_SHAPE_ACTIVE_KEY]: activeRaw });
  const staleManifest = { ...baseManifest, revision: 2 };
  const gateway = makeFetch(routesFor(staleManifest, baseShapeBytes));
  const result = await syncScreenShape(
    { SCREEN_SHAPE: kv, MANIFEST_URL: MANIFEST_URL },
    { fetchImpl: gateway.impl, now: () => 1234 },
  );
  assert.equal(result.status, 'stale_manifest');
  assert.equal(result.manifestRevision, 2);
  assert.equal(result.activeRevision, 5);
  assert.equal(kv.calls.filter((call) => call.op === 'put').length, 0);
  assert.equal(kv.map.get(SCREEN_SHAPE_ACTIVE_KEY), activeRaw);
});

test('corrupt active key is repaired at the same manifest revision', async () => {
  const kv = makeKv({
    [SCREEN_SHAPE_ACTIVE_KEY]: JSON.stringify({ revision: 1, shape: { invalid: true } }),
  });
  const gateway = makeFetch(routesFor({ ...baseManifest, revision: 1 }, baseShapeBytes));
  const result = await syncScreenShape(
    { SCREEN_SHAPE: kv, MANIFEST_URL: MANIFEST_URL },
    { fetchImpl: gateway.impl, now: () => 1234 },
  );
  assert.equal(result.status, 'repaired');
  assert.equal(result.revision, 1);
  assert.deepEqual(result.writes, ['active']);
  const active = JSON.parse(kv.map.get(SCREEN_SHAPE_ACTIVE_KEY));
  assert.equal(active.revision, 1);
  assert.deepEqual(active.shape, baseShape);
  assert.equal(kv.map.has(SCREEN_SHAPE_PREVIOUS_KEY), false);
});

test('sync fails closed on transport, manifest, hash, validation and KV errors', async () => {
  await assert.rejects(
    syncScreenShape({ MANIFEST_URL: MANIFEST_URL }, { fetchImpl: makeFetch({}).impl }),
    /missing_kv_binding/,
  );

  const kv = makeKv();
  await assert.rejects(
    syncScreenShape(
      { SCREEN_SHAPE: kv, MANIFEST_URL: MANIFEST_URL },
      { fetchImpl: makeFetch({}).impl },
    ),
    /manifest_fetch_failed: HTTP 404/,
  );
  assert.equal(kv.calls.filter((call) => call.op === 'put').length, 0);

  const badUrlManifest = { ...baseManifest, shapeUrl: 'https://evil.example/artifacts/shapes/' + baseManifest.sha256 + '.json' };
  await assert.rejects(
    syncScreenShape(
      { SCREEN_SHAPE: kv, MANIFEST_URL: MANIFEST_URL },
      { fetchImpl: makeFetch(routesFor(badUrlManifest, baseShapeBytes)).impl },
    ),
    /manifest_invalid: .*shapeUrl/,
  );

  const mismatched = makeManifest(Buffer.from('different bytes'), baseShape, { revision: 1 });
  await assert.rejects(
    syncScreenShape(
      { SCREEN_SHAPE: kv, MANIFEST_URL: MANIFEST_URL },
      { fetchImpl: makeFetch(routesFor(mismatched, baseShapeBytes)).impl },
    ),
    /shape_sha256_mismatch/,
  );

  const invalidShape = clone(baseShape);
  invalidShape.request.body.tools = [];
  const invalidBytes = Buffer.from(JSON.stringify(invalidShape, null, 2) + '\n');
  const invalidManifest = makeManifest(invalidBytes, invalidShape, { revision: 1 });
  await assert.rejects(
    syncScreenShape(
      { SCREEN_SHAPE: kv, MANIFEST_URL: MANIFEST_URL },
      { fetchImpl: makeFetch(routesFor(invalidManifest, invalidBytes)).impl },
    ),
    /shape_invalid/,
  );

  const wrongSource = clone(baseManifest);
  wrongSource.source.tag = 'v9.9.9';
  await assert.rejects(
    syncScreenShape(
      { SCREEN_SHAPE: kv, MANIFEST_URL: MANIFEST_URL },
      { fetchImpl: makeFetch(routesFor(wrongSource, baseShapeBytes)).impl },
    ),
    /shape_mismatch: source/,
  );

  const failingGetKv = {
    async get() { throw new Error('kv down'); },
    async put() {},
  };
  await assert.rejects(
    syncScreenShape(
      { SCREEN_SHAPE: failingGetKv, MANIFEST_URL: MANIFEST_URL },
      { fetchImpl: makeFetch(routesFor(baseManifest, baseShapeBytes)).impl },
    ),
    /kv_read_failed: kv down/,
  );

  const failingPutKv = {
    async get() { return null; },
    async put() { throw new Error('quota'); },
  };
  await assert.rejects(
    syncScreenShape(
      { SCREEN_SHAPE: failingPutKv, MANIFEST_URL: MANIFEST_URL },
      { fetchImpl: makeFetch(routesFor(baseManifest, baseShapeBytes)).impl },
    ),
    /kv_write_failed/,
  );
});

test('worker fetch handler is not publicly routable', async () => {
  const response = await worker.fetch(new Request('https://example.invalid/'));
  assert.equal(response.status, 404);
});
