import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import {
  buildScreenRequest,
  buildScreenSessionId,
  cipherArguments,
  decodeResponseBodyBytes,
  formatProbeDate,
  inspectSseBody,
  loadShape,
  loadTlsProfile,
  parseArgs,
} from '../tools/screen-shape/verify-live.mjs';

const manifestUrl = new URL('../artifacts/manifest.json', import.meta.url);
const tlsManifestUrl = new URL('../artifacts/tls-profile/manifest.json', import.meta.url);

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function sha256(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

test('loadShape resolves a published manifest and shape', () => {
  const loaded = loadShape(manifestUrl.pathname);
  assert.equal(loaded.shape.shapeId, loaded.manifest.shapeId);
  assert.equal(loaded.shape.source.repo, 'anomalyco/opencode');
  assert.equal(loaded.manifest.schemaVersion, 1);
  assert.ok(sha256(JSON.stringify(loaded.shape)).length === 64);
});

test('loadTlsProfile resolves a published manifest and cipherArguments preserves order', () => {
  const loaded = loadTlsProfile(tlsManifestUrl.pathname);
  assert.equal(loaded.profile.profileHash, loaded.manifest.profileHash);
  const ciphers = cipherArguments(loaded.profile);
  assert.equal(ciphers.tls13, 'TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256');
  assert.ok(ciphers.tls12.startsWith('ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:'));
  assert.throws(
    () => cipherArguments({ tls13: [4865, 9999], tls12: [47] }),
    /unsupported TLS cipher id in profile\.tls13: 9999/,
  );
});

test('buildScreenRequest rotates the workspace and derived project id for legacy canonical shapes', () => {
  const { shape } = loadShape(manifestUrl.pathname);
  const now = 1_797_092_516_038;
  const built = buildScreenRequest(shape, { now });
  assert.match(built.workspacePath, /^\/tmp\/opencode-screen-[0-9a-f]{12}\/workspace$/);
  assert.equal(built.projectId, crypto.createHash('sha1').update(`directory:${built.workspacePath}`).digest('hex'));
  assert.match(built.sessionId, /^ses_[0-9a-f]{12}[0-9A-Za-z]{14}$/);
  assert.equal(built.sessionId.slice(4, 16), buildScreenSessionId(now).slice(4, 16));

  const headText = new TextDecoder().decode(built.head);
  const bodyText = new TextDecoder().decode(built.body);
  assert.ok(headText.startsWith('POST /inference/openai/v1/chat/completions HTTP/1.1\r\n'));
  assert.ok(headText.includes(`\r\nx-opencode-project: ${built.projectId}\r\n`));
  assert.ok(headText.includes(`\r\nx-opencode-session: ${built.sessionId}\r\n`));
  assert.ok(headText.includes(`\r\nContent-Length: ${built.body.length}\r\n`));
  assert.ok(headText.endsWith(
    '\r\nConnection: keep-alive\r\nAccept: */*\r\nHost: opencode.ai\r\n' +
    `Accept-Encoding: gzip, deflate, br, zstd\r\nContent-Length: ${built.body.length}\r\n\r\n`,
  ));
  assert.ok(bodyText.includes(built.workspacePath));
  assert.ok(bodyText.includes(formatProbeDate(now)));
  assert.ok(!bodyText.includes('/home/user/project'));
  assert.ok(!headText.includes('{{oc_'));
  assert.ok(!bodyText.includes('{{oc_'));

  const headers = Object.fromEntries(built.headers.map((h) => [h.name.toLowerCase(), h.value]));
  assert.equal(headers.authorization, 'Bearer public');
  assert.equal(headers['x-opencode-project'], built.projectId);
  const b3 = Object.fromEntries(headText.split('\r\n').slice(1).filter((line) => line.includes(':')).map((line) => {
    const idx = line.indexOf(':');
    return [line.slice(0, idx), line.slice(idx + 1).trim()];
  })).b3;
  assert.match(b3, /^[0-9a-f]{32}-[0-9a-f]{16}-1-[0-9a-f]{16}$/);

  const builtAgain = buildScreenRequest(shape, { now });
  assert.notEqual(builtAgain.workspacePath, built.workspacePath);
  assert.notEqual(builtAgain.projectId, built.projectId);
  assert.notEqual(builtAgain.sessionId, built.sessionId);
});

test('buildScreenRequest expands {{oc_workspace}} and {{oc_project_id}} placeholders', () => {
  const { shape: original } = loadShape(manifestUrl.pathname);
  const shape = clone(original);
  shape.request.body = JSON.parse(JSON.stringify(shape.request.body).split('/home/user/project').join('{{oc_workspace}}'));
  shape.request.headers.find((header) => header.name.toLowerCase() === 'x-opencode-project').value = '{{oc_project_id}}';
  const built = buildScreenRequest(shape, { now: 1_797_092_516_038 });
  const bodyText = new TextDecoder().decode(built.body);
  const headText = new TextDecoder().decode(built.head);
  assert.ok(bodyText.includes(built.workspacePath));
  assert.ok(!bodyText.includes('{{oc_'));
  assert.ok(headText.includes(`\r\nx-opencode-project: ${built.projectId}\r\n`));
  assert.ok(!headText.includes('{{oc_'));
  assert.equal(built.projectId, crypto.createHash('sha1').update(`directory:${built.workspacePath}`).digest('hex'));
});

test('parseArgs accepts only direct probe options and rejects relay options', () => {
  const opts = parseArgs([
    '--shape', 'out/shape.json',
    '--tls-profile', 'tls_profile.generated.json',
    '--timeout-sec', '9',
    '--out', 'out/result.json',
  ]);
  assert.equal(opts.shape, 'out/shape.json');
  assert.equal(opts.manifest, null);
  assert.equal(opts.tlsProfile, 'tls_profile.generated.json');
  assert.equal(opts.timeoutSec, 9);
  assert.equal(opts.out, 'out/result.json');
  for (const arg of ['--relay', '--relays-url', '--attempts', '--concurrency', '--no-direct']) {
    assert.throws(
      () => parseArgs(['--shape', 'out/shape.json', arg]),
      new RegExp(`unknown option ${arg}`),
    );
  }
  assert.throws(
    () => parseArgs(['--shape', 'out/shape.json', '--manifest', 'artifacts/manifest.json']),
    /choose only one of --shape and --manifest/,
  );
});

test('inspectSseBody requires a real finish_reason and detects upstream errors', () => {
  const ok = inspectSseBody([
    'data: {"choices":[{"delta":{"content":"OK"},"finish_reason":null}]}',
    '',
    'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}',
    '',
    'data: [DONE]',
    '',
  ].join('\n'));
  assert.equal(ok.sawFinish, true);
  assert.equal(ok.finishReason, 'stop');
  assert.equal(ok.sawDone, true);
  assert.equal(ok.upstreamError, false);

  const incomplete = inspectSseBody('data: {"choices":[{"delta":{"content":"OK"},"finish_reason":null}]}\n\n');
  assert.equal(incomplete.sawFinish, false);

  const upstreamError = inspectSseBody('data: {"error":{"message":"boom"}}\n\n');
  assert.equal(upstreamError.upstreamError, true);
  assert.match(upstreamError.errorMessage, /boom/);
});

test('decodeResponseBodyBytes decodes gzip response bodies', () => {
  const plain = new TextEncoder().encode('data: {"choices":[{"finish_reason":"stop"}]}\n\n');
  const compressed = zlib.gzipSync(plain);
  const head = { headers: new Map([['content-encoding', 'gzip']]) };
  assert.deepEqual(decodeResponseBodyBytes(head, compressed), plain);
  const identityHead = { headers: new Map() };
  assert.deepEqual(decodeResponseBodyBytes(identityHead, compressed.slice(0, 3)), new Uint8Array(compressed.slice(0, 3)));
  assert.throws(
    () => decodeResponseBodyBytes({ headers: new Map([['content-encoding', 'compress']]) }, compressed),
    /unsupported response content-encoding: compress/,
  );
});
