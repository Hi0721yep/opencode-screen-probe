import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import worker, {
  syncScreenShape, syncTlsProfile,
  SCREEN_SHAPE_ACTIVE_KEY,
  SCREEN_SHAPE_PREVIOUS_KEY,
  SCREEN_SHAPE_HISTORY_PREFIX,
  TLS_PROFILE_ACTIVE_KEY,
  TLS_PROFILE_PREVIOUS_KEY,
  TLS_PROFILE_HISTORY_PREFIX,
} from '../cron-worker/src/index.js';
import { computeProfileHash } from '../shared/profile.js';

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
  assert.equal(gateway.calls.length, 3, 'up-to-date sync fetches only the manifest, not the shape artifact');
  assert.ok(gateway.calls[2].includes('_=1234'));
});

test('same-revision active drift is repaired without trusting the stale envelope', async () => {
  const staleShape = clone(baseShape);
  staleShape.shapeId = `ocshape_${'b'.repeat(16)}`;
  staleShape.request.body.messages[1].content = 'stale';
  const staleRaw = JSON.stringify({ revision: baseManifest.revision, shape: staleShape });
  const kv = makeKv({ [SCREEN_SHAPE_ACTIVE_KEY]: staleRaw });
  const gateway = makeFetch(routesFor(baseManifest, baseShapeBytes));
  const result = await syncScreenShape(
    { SCREEN_SHAPE: kv, MANIFEST_URL: MANIFEST_URL },
    { fetchImpl: gateway.impl, now: () => 1234 },
  );
  assert.equal(result.status, 'repaired');
  assert.equal(result.shapeId, baseManifest.shapeId);
  assert.deepEqual(result.writes, ['previous', 'active']);
  assert.equal(kv.map.get(SCREEN_SHAPE_PREVIOUS_KEY), staleRaw);
  assert.deepEqual(JSON.parse(kv.map.get(SCREEN_SHAPE_ACTIVE_KEY)).shape, baseShape);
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
  assert.equal(gateway.calls.length, 1, 'stale manifest never downloads the shape artifact');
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
    /missing_kv_binding: SCREEN_SHAPE KV namespace binding is required/,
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
    (err) => /shape_mismatch: source \(manifest anomalyco\/opencode@v9\.9\.9/.test(err.message),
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
    /kv_read_failed: kv down \(key screen-shape\/v1\/active\)/,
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

  await assert.rejects(
    syncScreenShape(
      { SCREEN_SHAPE: kv, MANIFEST_URL: 'not a url' },
      { fetchImpl: makeFetch({}).impl },
    ),
    /manifest_url_invalid: "not a url" is not a valid absolute URL/,
  );
  await assert.rejects(
    syncScreenShape(
      { SCREEN_SHAPE: kv, MANIFEST_URL: 'http://example.com/manifest.json' },
      { fetchImpl: makeFetch({}).impl },
    ),
    /manifest_url_must_be_https: expected https:\/\/, got http:/,
  );
  await assert.rejects(
    syncScreenShape(
      { SCREEN_SHAPE: kv, MANIFEST_URL: MANIFEST_URL },
      { fetchImpl: makeFetch({ [new URL(MANIFEST_URL).pathname]: { body: '{bad' } }).impl },
    ),
    /manifest_invalid_json: response from .* was not valid JSON/,
  );
});

test('sync reports JSON parse details and response body read failures', async () => {
  const kv = makeKv();
  await assert.rejects(
    syncScreenShape(
      { SCREEN_SHAPE: kv, MANIFEST_URL: MANIFEST_URL },
      { fetchImpl: makeFetch({ [new URL(MANIFEST_URL).pathname]: { body: '{bad' } }).impl },
    ),
    (err) => /^manifest_invalid_json: response from \S+ was not valid JSON \(.+\)$/.test(err.message),
  );

  const badShapeBytes = Buffer.from('{bad');
  const badShapeManifest = makeManifest(badShapeBytes, baseShape, { revision: 1 });
  await assert.rejects(
    syncScreenShape(
      { SCREEN_SHAPE: kv, MANIFEST_URL: MANIFEST_URL },
      { fetchImpl: makeFetch(routesFor(badShapeManifest, badShapeBytes)).impl },
    ),
    (err) => /^shape_invalid_json: response from \S+ was not valid JSON \(.+\)$/.test(err.message),
  );

  const fetchImpl = async () => ({
    ok: true,
    status: 200,
    statusText: 'OK',
    async arrayBuffer() { throw new Error('stream reset'); },
  });
  await assert.rejects(
    syncScreenShape(
      { SCREEN_SHAPE: kv, MANIFEST_URL: MANIFEST_URL },
      { fetchImpl },
    ),
    /manifest_fetch_failed: response body read failed: stream reset \(\S+\)/,
  );
});

test('worker fetch handler is not publicly routable', async () => {
  const response = await worker.fetch(new Request('https://example.invalid/'));
  assert.equal(response.status, 404);
});


const baseTlsManifest = JSON.parse(fs.readFileSync(new URL('../artifacts/tls-profile/manifest.json', import.meta.url), 'utf8'));
const baseTlsProfileBytes = fs.readFileSync(
  new URL(`../artifacts/tls-profile/profiles/${baseTlsManifest.sha256}.json`, import.meta.url),
);
const baseTlsProfile = JSON.parse(baseTlsProfileBytes.toString('utf8'));
const TLS_MANIFEST_URL = 'https://raw.githubusercontent.com/Hi0721yep/opencode-screen-probe/main/artifacts/tls-profile/manifest.json';

function makeTlsManifest(profileBytes, profile, { revision, repo = 'Hi0721yep/opencode-screen-probe', branch = 'main', sha256Override = null } = {}) {
  const digest = sha256(profileBytes);
  return {
    schemaVersion: 1,
    revision,
    profileHash: profile.profileHash,
    sha256: sha256Override || digest,
    profileUrl: `https://raw.githubusercontent.com/${repo}/${branch}/artifacts/tls-profile/profiles/${digest}.json`,
    source: {
      opencodeTag: profile.source.opencodeTag,
      bunVersion: profile.source.bunVersion,
      boringsslCommit: profile.source.boringsslCommit,
    },
    publishedAt: '2026-12-30T09:00:00.000Z',
  };
}

function tlsRoutesFor(manifest, profileBytes) {
  return {
    [new URL(TLS_MANIFEST_URL).pathname]: { body: JSON.stringify(manifest) },
    [new URL(manifest.profileUrl).pathname]: { body: profileBytes },
  };
}

test('TLS profile sync writes history and active, then becomes up to date', async () => {
  const kv = makeKv();
  const gateway = makeFetch(tlsRoutesFor(baseTlsManifest, baseTlsProfileBytes));
  const env = {
    SCREEN_SHAPE: kv,
    TLS_PROFILE_MANIFEST_URL: TLS_MANIFEST_URL,
  };
  const result = await syncTlsProfile(env, { fetchImpl: gateway.impl, now: () => 1234 });
  assert.equal(result.status, 'updated');
  assert.equal(result.revision, baseTlsManifest.revision);
  assert.equal(result.profileHash, baseTlsProfile.profileHash);
  assert.equal(result.previousRevision, 0);
  assert.deepEqual(result.writes, ['history', 'active']);
  assert.equal(gateway.calls.length, 2);
  assert.ok(gateway.calls[0].includes('_=1234'));
  assert.equal(gateway.calls[1], baseTlsManifest.profileUrl);

  const active = JSON.parse(kv.map.get(TLS_PROFILE_ACTIVE_KEY));
  assert.equal(active.revision, baseTlsManifest.revision);
  assert.deepEqual(active.profile, baseTlsProfile);
  const history = JSON.parse(kv.map.get(`${TLS_PROFILE_HISTORY_PREFIX}${baseTlsManifest.revision}`));
  assert.deepEqual(history.profile, baseTlsProfile);
  assert.equal(kv.map.has(TLS_PROFILE_PREVIOUS_KEY), false);

  const gatewayCallsBefore = gateway.calls.length;
  const second = await syncTlsProfile(env, { fetchImpl: gateway.impl, now: () => 1234 });
  assert.equal(second.status, 'up_to_date');
  assert.equal(second.profileHash, baseTlsProfile.profileHash);
  assert.equal(gateway.calls.length, gatewayCallsBefore + 1, 'up-to-date sync does not fetch the profile artifact');
});

test('TLS profile sync repairs same-revision drift and preserves previous active', async () => {
  const staleProfile = clone(baseTlsProfile);
  staleProfile.hardwareVariant = 'no_aes_hardware';
  staleProfile.profileHash = await computeProfileHash(staleProfile);
  const staleRaw = JSON.stringify({ revision: baseTlsManifest.revision, profile: staleProfile });
  const kv = makeKv({ [TLS_PROFILE_ACTIVE_KEY]: staleRaw });
  const gateway = makeFetch(tlsRoutesFor(baseTlsManifest, baseTlsProfileBytes));
  const result = await syncTlsProfile(
    { SCREEN_SHAPE: kv, TLS_PROFILE_MANIFEST_URL: TLS_MANIFEST_URL },
    { fetchImpl: gateway.impl, now: () => 1234 },
  );
  assert.equal(result.status, 'repaired');
  assert.equal(result.profileHash, baseTlsProfile.profileHash);
  assert.deepEqual(result.writes, ['previous', 'active']);
  assert.equal(kv.map.get(TLS_PROFILE_PREVIOUS_KEY), staleRaw);
  assert.deepEqual(JSON.parse(kv.map.get(TLS_PROFILE_ACTIVE_KEY)).profile, baseTlsProfile);
});

test('TLS profile sync rejects stale manifests and bad hashes/validation', async () => {
  const oldEnvelope = JSON.stringify({ revision: 7, profile: baseTlsProfile });
  const kv = makeKv({ [TLS_PROFILE_ACTIVE_KEY]: oldEnvelope });
  const staleGateway = makeFetch(tlsRoutesFor(baseTlsManifest, baseTlsProfileBytes));
  const stale = await syncTlsProfile(
    { SCREEN_SHAPE: kv, TLS_PROFILE_MANIFEST_URL: TLS_MANIFEST_URL },
    { fetchImpl: staleGateway.impl, now: () => 1234 },
  );
  assert.equal(stale.status, 'stale_manifest');
  assert.equal(kv.map.get(TLS_PROFILE_ACTIVE_KEY), oldEnvelope);

  const nextManifest = makeTlsManifest(baseTlsProfileBytes, baseTlsProfile, { revision: 2 });
  const badHashManifest = { ...nextManifest, sha256: '0'.repeat(64) };
  const badHashGateway = makeFetch(tlsRoutesFor(badHashManifest, baseTlsProfileBytes));
  await assert.rejects(
    () => syncTlsProfile(
      { SCREEN_SHAPE: makeKv(), TLS_PROFILE_MANIFEST_URL: TLS_MANIFEST_URL },
      { fetchImpl: badHashGateway.impl, now: () => 1234 },
    ),
    /profileUrl must be an https raw\.githubusercontent\.com/,
  );

  const corruptProfile = clone(baseTlsProfile);
  corruptProfile.profileHash = '0'.repeat(64);
  const corruptBytes = Buffer.from(JSON.stringify(corruptProfile));
  const corruptManifest = makeTlsManifest(corruptBytes, corruptProfile, { revision: 2 });
  const corruptGateway = makeFetch(tlsRoutesFor(corruptManifest, corruptBytes));
  await assert.rejects(
    () => syncTlsProfile(
      { SCREEN_SHAPE: makeKv(), TLS_PROFILE_MANIFEST_URL: TLS_MANIFEST_URL },
      { fetchImpl: corruptGateway.impl, now: () => 1234 },
    ),
    /tls_profile_invalid: profileHash does not match profile contents/,
  );
});

test('cron scheduled runs both screen-shape and TLS-profile syncs independently', async () => {
  const kv = makeKv();
  const routes = {
    ...routesFor(baseManifest, baseShapeBytes),
    ...tlsRoutesFor(baseTlsManifest, baseTlsProfileBytes),
  };
  const gateway = makeFetch(routes);
  const originalFetch = globalThis.fetch;
  globalThis.fetch = gateway.impl;
  const logs = [];
  const origLog = console.log;
  const origError = console.error;
  console.log = (...args) => logs.push(args);
  console.error = (...args) => logs.push(args);
  try {
    await worker.scheduled({}, { SCREEN_SHAPE: kv, MANIFEST_URL, TLS_PROFILE_MANIFEST_URL: TLS_MANIFEST_URL }, {});
  } finally {
    globalThis.fetch = originalFetch;
    console.log = origLog;
    console.error = origError;
  }
  assert.ok(kv.map.has(SCREEN_SHAPE_ACTIVE_KEY));
  assert.ok(kv.map.has(TLS_PROFILE_ACTIVE_KEY));
  assert.ok(logs.some((entry) => entry[0] === 'screen_shape_sync'));
  assert.ok(logs.some((entry) => entry[0] === 'tls_profile_sync'));
});
