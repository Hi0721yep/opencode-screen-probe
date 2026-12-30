#!/usr/bin/env node
// Verify a derived screen shape (and optional TLS profile) by sending one
// fresh official-shape screen request through a public TCP relay to
// https://opencode.ai and requiring HTTP 200 plus a completed SSE answer.
// Used by CI before publishing new shape/profile artifacts.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { execFile } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { validateScreenShape } from './validate.mjs';

const execFileAsync = promisify(execFile);

export const DEFAULT_RELAYS_URL = 'https://zip.cm.edu.kg/all.txt';
export const DEFAULT_ATTEMPTS = 500;
export const DEFAULT_CONCURRENCY = 12;
export const DEFAULT_TIMEOUT_SEC = 12;

const BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
const HEX_PAIRS = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));
const DAY_NAMES = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const MONTH_NAMES = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const CANONICAL_WORKSPACE_PATH = '/home/user/project';
const WORKSPACE_PATH_RE = /^\/[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/;
const TOKEN_RE = /\{\{oc_([a-z_]+)\}\}/g;
const TRANSPORT_HEADERS = new Set([
  'host', 'content-length', 'connection', 'accept-encoding', 'accept', 'transfer-encoding',
]);
const CIPHER_NAMES = new Map([
  [4865, 'TLS_AES_128_GCM_SHA256'],
  [4866, 'TLS_AES_256_GCM_SHA384'],
  [4867, 'TLS_CHACHA20_POLY1305_SHA256'],
  [49195, 'ECDHE-ECDSA-AES128-GCM-SHA256'],
  [49199, 'ECDHE-RSA-AES128-GCM-SHA256'],
  [49196, 'ECDHE-ECDSA-AES256-GCM-SHA384'],
  [49200, 'ECDHE-RSA-AES256-GCM-SHA384'],
  [52393, 'ECDHE-ECDSA-CHACHA20-POLY1305'],
  [52392, 'ECDHE-RSA-CHACHA20-POLY1305'],
  [49161, 'ECDHE-ECDSA-AES128-SHA'],
  [49171, 'ECDHE-RSA-AES128-SHA'],
  [49162, 'ECDHE-ECDSA-AES256-SHA'],
  [49172, 'ECDHE-RSA-AES256-SHA'],
  [156, 'AES128-GCM-SHA256'],
  [157, 'AES256-GCM-SHA384'],
  [47, 'AES128-SHA'],
  [53, 'AES256-SHA'],
]);

function sha256Hex(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function randomHex(byteLength) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  let text = '';
  for (let i = 0; i < bytes.length; i++) text += HEX_PAIRS[bytes[i]];
  return text;
}

function randomBase62(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  let text = '';
  for (let i = 0; i < bytes.length; i++) text += BASE62[bytes[i] % BASE62.length];
  return text;
}

export function buildScreenSessionId(now = Date.now()) {
  const millis = BigInt(Math.max(0, Math.trunc(Number(now) || 0)));
  const current = (millis * 0x1000n + 1n) & 0xFFFFFFFFFFFFFFFFn;
  const value = (~current) & 0xFFFFFFFFFFFFFFFFn;
  const prefix = (value & 0xFFFFFFFFFFFFn).toString(16).padStart(12, '0');
  return `ses_${prefix}${randomBase62(14)}`;
}

export function formatProbeDate(now = Date.now()) {
  const date = new Date(Number(now) || 0);
  const day = date.getUTCDate();
  return `${DAY_NAMES[date.getUTCDay()]} ${MONTH_NAMES[date.getUTCMonth()]} ${day < 10 ? `0${day}` : day} ${date.getUTCFullYear()}`;
}

function buildSyntheticWorkspacePath() {
  return `/tmp/opencode-screen-${randomHex(6)}/workspace`;
}

function fillTemplate(text, values) {
  return text.replace(TOKEN_RE, (whole, name) => (
    Object.prototype.hasOwnProperty.call(values, name) ? values[name] : whole
  ));
}

function assertSafeHeaderValue(value, headerName) {
  if (typeof value !== 'string' || /[\u0000\r\n]/.test(value)) {
    throw new Error(`unsafe header value after template expansion for ${headerName}: must not contain NUL, CR, or LF`);
  }
  return value;
}

export function buildScreenRequest(shape, { now = Date.now(), workspace } = {}) {
  const checked = validateScreenShape(shape);
  if (!checked.ok) throw new Error(`shape validation failed: ${checked.errors.join('; ')}`);
  const request = shape.request;
  const model = shape.target.model;
  let workspacePath;
  if (workspace === undefined) {
    workspacePath = buildSyntheticWorkspacePath();
  } else if (typeof workspace !== 'string' || workspace.length > 160 || !WORKSPACE_PATH_RE.test(workspace)) {
    throw new Error('invalid screen workspace path: expected an absolute ASCII path of at most 160 characters');
  } else {
    workspacePath = workspace;
  }
  const sessionId = buildScreenSessionId(now);
  const projectId = crypto.createHash('sha1').update(`directory:${workspacePath}`).digest('hex');
  const traceId = randomHex(16);
  const spanId = randomHex(8);
  const parentSpanId = randomHex(8);
  const values = {
    date: formatProbeDate(now),
    workspace: workspacePath,
    session_id: sessionId,
    project_id: projectId,
    trace_id: traceId,
    span_id: spanId,
    parent_span_id: parentSpanId,
  };

  const bodyJson = fillTemplate(
    JSON.stringify({ ...request.body, model }).split(CANONICAL_WORKSPACE_PATH).join(workspacePath),
    values,
  );
  const body = new TextEncoder().encode(bodyJson);

  const headers = [];
  for (const header of request.headers) {
    if (TRANSPORT_HEADERS.has(header.name.toLowerCase())) continue;
    const value = header.name.toLowerCase() === 'x-opencode-project'
      ? projectId
      : fillTemplate(header.value, values);
    headers.push({ name: header.name, value: assertSafeHeaderValue(value, header.name) });
  }
  const lines = [`${request.method} ${request.path} HTTP/1.1`];
  for (const header of headers) lines.push(`${header.name}: ${header.value}`);
  lines.push('Connection: keep-alive');
  lines.push('Accept: */*');
  lines.push(`Host: ${request.host}`);
  lines.push('Accept-Encoding: gzip, deflate, br, zstd');
  lines.push(`Content-Length: ${body.length}`);
  lines.push('', '');
  const head = new TextEncoder().encode(lines.join('\r\n'));
  return {
    head,
    body,
    headers,
    sessionId,
    model,
    shapeId: shape.shapeId,
    workspacePath,
    projectId,
    traceId,
    spanId,
    parentSpanId,
  };
}

export function loadShape(inputPath) {
  const resolved = path.resolve(inputPath);
  const raw = JSON.parse(fs.readFileSync(resolved, 'utf8'));
  if (raw && typeof raw === 'object' && raw.request && raw.request.host) {
    return { shape: raw, shapePath: resolved, source: resolved };
  }
  if (raw && typeof raw === 'object' && typeof raw.sha256 === 'string' && raw.shapeUrl) {
    const shapePath = path.join(path.dirname(resolved), 'shapes', `${raw.sha256}.json`);
    if (!fs.existsSync(shapePath)) throw new Error(`manifest shape file not found: ${shapePath}`);
    const bytes = fs.readFileSync(shapePath);
    const digest = sha256Hex(bytes);
    if (digest !== raw.sha256) throw new Error(`manifest shape sha256 mismatch: expected ${raw.sha256}, got ${digest}`);
    const shape = JSON.parse(bytes.toString('utf8'));
    if (shape.shapeId !== raw.shapeId) throw new Error(`manifest shapeId mismatch: expected ${raw.shapeId}, got ${shape.shapeId}`);
    return { shape, shapePath, manifest: raw, source: resolved };
  }
  throw new Error(`not a screen shape or manifest: ${resolved}`);
}

export function loadTlsProfile(inputPath) {
  const resolved = path.resolve(inputPath);
  const raw = JSON.parse(fs.readFileSync(resolved, 'utf8'));
  if (raw && Array.isArray(raw.tls13) && Array.isArray(raw.tls12)) {
    return { profile: raw, profilePath: resolved, source: resolved };
  }
  if (raw && typeof raw === 'object' && typeof raw.sha256 === 'string') {
    const profilePath = path.join(path.dirname(resolved), 'profiles', `${raw.sha256}.json`);
    if (!fs.existsSync(profilePath)) throw new Error(`manifest TLS profile file not found: ${profilePath}`);
    const bytes = fs.readFileSync(profilePath);
    const digest = sha256Hex(bytes);
    if (digest !== raw.sha256) throw new Error(`manifest TLS profile sha256 mismatch: expected ${raw.sha256}, got ${digest}`);
    const profile = JSON.parse(bytes.toString('utf8'));
    if (raw.profileHash && profile.profileHash !== raw.profileHash) {
      throw new Error(`manifest profileHash mismatch: expected ${raw.profileHash}, got ${profile.profileHash}`);
    }
    return { profile, profilePath, manifest: raw, source: resolved };
  }
  throw new Error(`not a TLS profile or manifest: ${resolved}`);
}

export function cipherArguments(profile) {
  const names = (ids, field) => ids.map((id) => {
    const name = CIPHER_NAMES.get(id);
    if (!name) throw new Error(`unsupported TLS cipher id in profile.${field}: ${id}`);
    return name;
  });
  if (!Array.isArray(profile?.tls13) || profile.tls13.length === 0) {
    throw new Error('TLS profile has no tls13 cipher list');
  }
  if (!Array.isArray(profile?.tls12) || profile.tls12.length === 0) {
    throw new Error('TLS profile has no tls12 cipher list');
  }
  return {
    tls13: names(profile.tls13, 'tls13').join(':'),
    tls12: names(profile.tls12, 'tls12').join(':'),
  };
}

export function parseRelayList(text) {
  const relays = [];
  const seen = new Set();
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line || line.startsWith('#')) continue;
    const match = /^(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9._-]+):(\d{1,5})$/.exec(line);
    if (!match) continue;
    const host = match[1].replace(/^\[|\]$/g, '');
    const port = Number(match[2]);
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) continue;
    const key = `${host.toLowerCase()}:${port}`;
    if (seen.has(key)) continue;
    seen.add(key);
    relays.push({ host, port });
  }
  return relays;
}

export function formatRelayAddress(relay) {
  const host = relay.host.includes(':') ? `[${relay.host}]` : relay.host;
  return `${host}:${relay.port}`;
}

function shuffledRelays(relays) {
  const out = relays.slice();
  for (let i = out.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

function parseCurlHeaders(text) {
  let status = 0;
  let headers = new Map();
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = rawLine.trimEnd();
    if (!line) continue;
    const statusMatch = /^HTTP\/\d(?:\.\d)?\s+(\d{3})/.exec(line);
    if (statusMatch) {
      status = Number(statusMatch[1]);
      headers = new Map();
      continue;
    }
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    headers.set(line.slice(0, idx).trim().toLowerCase(), line.slice(idx + 1).trim());
  }
  return { status, headers };
}

export function decodeResponseBodyBytes(head, rawBody, { maxBytes = 65536 } = {}) {
  const encodings = String(head?.headers?.get?.('content-encoding') || '')
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter((item) => item && item !== 'identity');
  let current = Buffer.from(rawBody);
  for (let i = encodings.length - 1; i >= 0; i--) {
    const encoding = encodings[i];
    const options = Number.isFinite(maxBytes) ? { maxOutputLength: maxBytes } : undefined;
    if (encoding === 'gzip' || encoding === 'x-gzip') current = zlib.gunzipSync(current, options);
    else if (encoding === 'deflate' || encoding === 'x-deflate') current = zlib.inflateSync(current, options);
    else if (encoding === 'br') current = zlib.brotliDecompressSync(current, options);
    else if (encoding === 'zstd') current = zlib.zstdDecompressSync(current, options);
    else throw new Error(`unsupported response content-encoding: ${encoding}`);
  }
  if (current.length > maxBytes) throw new Error(`response body exceeds ${maxBytes} bytes`);
  return new Uint8Array(current);
}

export function inspectSseBody(text) {
  let sawFinish = false;
  let finishReason = null;
  let sawDone = false;
  let upstreamError = false;
  let errorMessage = '';
  let dataLines = [];
  const flush = () => {
    if (dataLines.length === 0) return;
    const payload = dataLines.join('\n').trim();
    dataLines = [];
    if (!payload) return;
    if (payload === '[DONE]') {
      sawDone = true;
      return;
    }
    let data;
    try { data = JSON.parse(payload); } catch { return; }
    if (!data || typeof data !== 'object' || Array.isArray(data)) return;
    if (Object.prototype.hasOwnProperty.call(data, 'error') && data.error) {
      upstreamError = true;
      if (!errorMessage) errorMessage = typeof data.error === 'string' ? data.error : (data.error.message || data.error.type || 'upstream_error');
      return;
    }
    if (!Array.isArray(data.choices)) return;
    for (const choice of data.choices) {
      const reason = choice?.finish_reason;
      if (typeof reason !== 'string' || reason.length === 0) continue;
      if (reason === 'error' || reason === 'network_error') {
        upstreamError = true;
        finishReason = 'error';
        if (!errorMessage) errorMessage = reason;
      } else {
        sawFinish = true;
        finishReason = reason;
      }
    }
  };
  for (const rawLine of String(text || '').split(/\r\n|\n|\r/)) {
    if (rawLine === '') {
      flush();
      continue;
    }
    if (rawLine.startsWith('data:')) dataLines.push(rawLine.slice(5).replace(/^ /, ''));
  }
  flush();
  return { sawFinish, finishReason, sawDone, upstreamError, errorMessage };
}

function summarizeBodyPreview(text) {
  return String(text || '').replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 300);
}

async function runCurlAttempt({ relay = null, shape, profile, timeoutSec, tmpDir, attempt }) {
  const startedAt = Date.now();
  const request = buildScreenRequest(shape);
  const ciphers = cipherArguments(profile);
  const attemptDir = path.join(tmpDir, `attempt-${attempt}`);
  fs.mkdirSync(attemptDir, { recursive: true });
  const bodyPath = path.join(attemptDir, 'request.body.json');
  const headerPath = path.join(attemptDir, 'response.head.txt');
  const responseBodyPath = path.join(attemptDir, 'response.body.bin');
  fs.writeFileSync(bodyPath, request.body);

  const args = [
    '--silent', '--show-error', '--noproxy', '*', '--http1.1',
    '--ciphers', ciphers.tls12,
    '--tls13-ciphers', ciphers.tls13,
    '--connect-timeout', '5',
    '--max-time', String(timeoutSec),
  ];
  if (relay) args.push('--connect-to', `opencode.ai:443:${formatRelayAddress(relay)}`);
  args.push('--header', 'Accept-Encoding: gzip, deflate, br, zstd');
  for (const header of request.headers) args.push('--header', `${header.name}: ${header.value}`);
  args.push(
    '--data-binary', `@${bodyPath}`,
    '--dump-header', headerPath,
    '--output', responseBodyPath,
    '--write-out', '%{http_code}',
    '--url', `https://${shape.request.host}${shape.request.path}`,
  );
  const base = {
    relay: relay ? formatRelayAddress(relay) : 'direct',
    workspacePath: request.workspacePath,
    projectId: request.projectId,
    sessionId: request.sessionId,
  };
  let result;
  try {
    result = await execFileAsync('curl', args, {
      encoding: 'utf8',
      timeout: (timeoutSec + 5) * 1000,
      maxBuffer: 1024 * 1024,
    });
  } catch (err) {
    const elapsedMs = Date.now() - startedAt;
    let error;
    if (err?.killed) error = `curl timed out after ${timeoutSec + 5}s`;
    else if (typeof err?.code === 'number') error = `curl exit ${err.code}: ${String(err?.stderr || '').trim().slice(0, 300)}`;
    else error = String(err?.message || err).slice(0, 300);
    return { ...base, elapsedMs, ok: false, status: 0, kind: 'curl_error', error };
  }
  const elapsedMs = Date.now() - startedAt;
  const headRaw = fs.existsSync(headerPath) ? fs.readFileSync(headerPath, 'utf8') : '';
  const parsedHead = parseCurlHeaders(headRaw);
  const status = Number(String(result.stdout || '').trim()) || parsedHead.status || 0;
  base.elapsedMs = elapsedMs;
  const rawBody = fs.existsSync(responseBodyPath) ? fs.readFileSync(responseBodyPath) : Buffer.alloc(0);
  let decodedBody = new Uint8Array(rawBody);
  let decodeError = null;
  try {
    decodedBody = decodeResponseBodyBytes(parsedHead, rawBody, { maxBytes: 65536 });
  } catch (err) {
    decodeError = String(err?.message || err);
  }
  if (status !== 200) {
    const text = new TextDecoder().decode(decodedBody);
    return {
      ...base, ok: false, status,
      kind: status === 429 ? 'http_429' : `http_${status}`,
      contentType: parsedHead.headers.get('content-type') || null,
      bodyPreview: summarizeBodyPreview(text),
    };
  }
  const contentType = parsedHead.headers.get('content-type') || '';
  if (!/^text\/event-stream(?:\s*;|$)/i.test(contentType)) {
    return {
      ...base, ok: false, status, kind: 'invalid_response',
      contentType: contentType || null,
      error: `screen HTTP 200 response is not text/event-stream (got ${contentType || 'none'})`,
    };
  }
  if (decodeError) {
    return { ...base, ok: false, status, kind: 'decode_error', contentType, error: decodeError };
  }
  const text = new TextDecoder().decode(decodedBody);
  const stream = inspectSseBody(text);
  if (stream.upstreamError) {
    return {
      ...base, ok: false, status, kind: 'upstream_error', contentType,
      error: `upstream SSE error event: ${stream.errorMessage || 'upstream_error'}`,
      bodyPreview: summarizeBodyPreview(text),
    };
  }
  if (!stream.sawFinish) {
    return {
      ...base, ok: false, status, kind: 'incomplete_stream', contentType,
      error: 'screen SSE response ended without a non-empty finish_reason',
      bodyPreview: summarizeBodyPreview(text),
    };
  }
  return {
    ...base,
    ok: true,
    status: 200,
    kind: 'ok',
    contentType,
    finishReason: stream.finishReason,
    sawDone: stream.sawDone,
    bytes: decodedBody.length,
  };
}

function parseArgs(argv) {
  const opts = {
    shape: null,
    manifest: null,
    tlsProfile: 'artifacts/tls-profile/manifest.json',
    relaysUrl: process.env.SCREEN_VERIFY_RELAYS_URL || DEFAULT_RELAYS_URL,
    relays: [],
    attempts: DEFAULT_ATTEMPTS,
    concurrency: DEFAULT_CONCURRENCY,
    timeoutSec: DEFAULT_TIMEOUT_SEC,
    noDirect: false,
    out: null,
    help: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const value = () => {
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) throw new Error(`missing value for ${arg}`);
      i++;
      return next;
    };
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--shape') opts.shape = value();
    else if (arg === '--manifest') opts.manifest = value();
    else if (arg === '--tls-profile') opts.tlsProfile = value();
    else if (arg === '--relays-url') opts.relaysUrl = value();
    else if (arg === '--relay') opts.relays.push(value());
    else if (arg === '--attempts') opts.attempts = Number(value());
    else if (arg === '--concurrency') opts.concurrency = Number(value());
    else if (arg === '--timeout-sec') opts.timeoutSec = Number(value());
    else if (arg === '--no-direct') opts.noDirect = true;
    else if (arg === '--out') opts.out = value();
    else if (arg.startsWith('--')) throw new Error(`unknown option ${arg}`);
    else if (opts.shape === null && opts.manifest === null) opts.shape = arg;
    else throw new Error(`unexpected positional argument ${arg}`);
  }
  if (opts.shape && opts.manifest) throw new Error('choose only one of --shape and --manifest');
  if (!Number.isInteger(opts.attempts) || opts.attempts < 1 || opts.attempts > 1000) {
    throw new Error('--attempts must be an integer between 1 and 1000');
  }
  if (!Number.isInteger(opts.concurrency) || opts.concurrency < 1 || opts.concurrency > 32) {
    throw new Error('--concurrency must be an integer between 1 and 32');
  }
  if (!Number.isFinite(opts.timeoutSec) || opts.timeoutSec <= 0 || opts.timeoutSec > 120) {
    throw new Error('--timeout-sec must be between 0 and 120');
  }
  return opts;
}

async function fetchRelayList(url) {
  const response = await fetch(url, { signal: AbortSignal.timeout(20_000), headers: { 'User-Agent': 'opencode-screen-probe-verify/1' } });
  if (!response.ok) throw new Error(`relay source fetch failed: HTTP ${response.status} ${response.statusText}`.trim());
  const text = await response.text();
  const relays = parseRelayList(text);
  if (relays.length === 0) throw new Error(`relay source returned no usable relays: ${url}`);
  return relays;
}

export async function main(argv = process.argv.slice(2)) {
  const opts = parseArgs(argv);
  if (opts.help) {
    console.log(`Usage:
  node tools/screen-shape/verify-live.mjs --shape out/shape.json [options]
  node tools/screen-shape/verify-live.mjs --manifest artifacts/manifest.json [options]

Options:
  --shape <path>         Derived or published shape JSON
  --manifest <path>      Shape manifest JSON (loads shapes/<sha256>.json next to it)
  --tls-profile <path>   TLS profile JSON or manifest (default: artifacts/tls-profile/manifest.json)
  --relays-url <url>     Relay source URL (default: ${DEFAULT_RELAYS_URL})
  --relay <host:port>    Explicit relay candidate; repeatable (skips direct and relay source fetch)
  --no-direct            Skip the direct connection attempt and use relays only
  --attempts <n>         Maximum relay candidates to try after direct fails (default: ${DEFAULT_ATTEMPTS}, max 1000)
  --concurrency <n>      Parallel relay attempts (default: ${DEFAULT_CONCURRENCY}, max 32)
  --timeout-sec <n>      Per-attempt curl timeout (default: ${DEFAULT_TIMEOUT_SEC})
  --out <path>           Write the JSON result to a file`);
    return { ok: true, help: true };
  }
  if (!opts.shape && !opts.manifest) throw new Error('one of --shape or --manifest is required');
  const loadedShape = loadShape(opts.shape || opts.manifest);
  const validated = validateScreenShape(loadedShape.shape);
  if (!validated.ok) throw new Error(`shape validation failed: ${validated.errors.join('; ')}`);
  const loadedProfile = loadTlsProfile(opts.tlsProfile);
  cipherArguments(loadedProfile.profile);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-screen-verify-'));
  let directAttempt = null;
  let relayAttempts = [];
  let relaySource = null;
  let maxAttempts = 0;
  let success = null;
  let route = null;
  try {
    if (opts.relays.length === 0 && !opts.noDirect) {
      directAttempt = await runCurlAttempt({
        shape: loadedShape.shape,
        profile: loadedProfile.profile,
        timeoutSec: opts.timeoutSec,
        tmpDir,
        attempt: 'direct',
      });
      maxAttempts++;
      console.error(
        'direct -> ' +
        (directAttempt.ok ? `HTTP 200 (${directAttempt.finishReason || 'finish'})` : `${directAttempt.kind}${directAttempt.status ? ` ${directAttempt.status}` : ''}`),
      );
      if (directAttempt.ok) {
        success = directAttempt;
        route = 'direct';
        relaySource = 'direct';
      }
    }
    if (!success) {
      let candidates;
      if (opts.relays.length > 0) {
        candidates = parseRelayList(opts.relays.join('\n'));
        if (candidates.length !== opts.relays.length) {
          throw new Error('invalid --relay entry: expected host:port');
        }
        relaySource = 'explicit';
      } else {
        candidates = await fetchRelayList(opts.relaysUrl);
        relaySource = opts.relaysUrl;
      }
      const selected = shuffledRelays(candidates).slice(0, Math.min(opts.attempts, candidates.length));
      maxAttempts += selected.length;
      const attempts = new Array(selected.length);
      let nextIndex = 0;
      const runWorker = async () => {
        for (;;) {
          if (success) return;
          const index = nextIndex++;
          if (index >= selected.length) return;
          const attempt = await runCurlAttempt({
            relay: selected[index],
            shape: loadedShape.shape,
            profile: loadedProfile.profile,
            timeoutSec: opts.timeoutSec,
            tmpDir,
            attempt: index + 1,
          });
          attempts[index] = attempt;
          console.error(
            `attempt ${index + 1}/${selected.length} ${attempt.relay} -> ` +
            (attempt.ok ? `HTTP 200 (${attempt.finishReason || 'finish'})` : `${attempt.kind}${attempt.status ? ` ${attempt.status}` : ''}`),
          );
          if (attempt.ok) {
            if (!success) {
              success = attempt;
              route = 'relay';
            }
            return;
          }
        }
      };
      const workerCount = Math.min(opts.concurrency, selected.length);
      await Promise.all(Array.from({ length: workerCount }, () => runWorker()));
      relayAttempts = attempts.filter(Boolean);
    }
  } finally {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch { /* ignore */ }
  }
  const performed = (directAttempt ? [directAttempt] : []).concat(relayAttempts);
  const failures = performed.filter((attempt) => !attempt.ok);
  const summary = {
    ok: Boolean(success),
    route: route || 'none',
    shapeId: loadedShape.shape.shapeId,
    source: loadedShape.shape.source,
    shapePath: loadedShape.shapePath,
    tlsProfileHash: loadedProfile.profile.profileHash,
    tlsProfilePath: loadedProfile.profilePath,
    relaySource: relaySource || (opts.relays.length > 0 ? 'explicit' : opts.relaysUrl),
    attempts: performed.length,
    maxAttempts,
    concurrency: opts.concurrency,
    direct: directAttempt,
    success,
    failures,
  };
  if (opts.out) {
    const outPath = path.resolve(opts.out);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, `${JSON.stringify(summary, null, 2)}\n`);
  }
  console.log(JSON.stringify(summary, null, 2));
  if (!success) {
    console.error(`screen live verification failed: no HTTP 200 after ${performed.length} attempt(s)`);
    process.exitCode = 1;
  }
  return summary;
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  main().catch((err) => {
    console.error(`screen live verification error: ${err?.message || err}`);
    process.exitCode = 1;
  });
}
