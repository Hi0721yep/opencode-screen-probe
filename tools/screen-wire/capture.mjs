// Capture the official OpenCode release binary's screen-request wire behavior
// against a local TLS mock. Nothing here contacts opencode.ai or any other
// external host: the official CLI talks to a loopback raw-TCP relay in front
// of a local TLS terminator, and every non-local proxy request is blocked.
//
// The capture records:
//   - the exact client TLS record sequence and TCP write chunks,
//   - the HTTP screen request headers/body metadata,
//   - connection reuse/close behavior after normal and retry responses,
//   - stream completion behavior without [DONE] and with a stalled response,
//   - HelloRetryRequest second ClientHello bytes,
//   - TLS 1.2 fallback record layout.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import {
  parseClientHelloRecord, EXT_PRE_SHARED_KEY,
} from '../../shared/tls/client-hello-template.js';

const MODEL = 'deepseek-v4.1-flash-free';
export const SCREEN_WIRE_SCENARIOS = Object.freeze([
  'normal',
  'retry-keepalive',
  'retry-close',
  'no-done',
  'stall-after-finish',
  'hrr',
  'tls12',
]);

function checkBinaryVersion(binary, tag) {
  if (!tag) throw new Error('tag is required');
  if (!/^v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(tag)) {
    throw new Error(`invalid release tag ${tag}`);
  }
  const version = tag.replace(/^v/, '');
  let reported;
  try {
    reported = execFileSync(binary, ['--version'], { encoding: 'utf8', timeout: 30_000 }).trim();
  } catch (err) {
    throw new Error(`failed to run official binary --version: ${err?.message || err}`);
  }
  const escaped = version.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  if (!new RegExp(`(^|\\s)v?${escaped}(\\s|$)`).test(reported)) {
    throw new Error(`official binary version mismatch: expected ${version}, got ${JSON.stringify(reported.slice(0, 160))}`);
  }
  if (!/\bopencode\b/i.test(reported)) {
    throw new Error(`unexpected --version output from official binary: ${JSON.stringify(reported.slice(0, 160))}`);
  }
  return reported;
}

function fileSha256(filePath) {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(filePath, 'r');
  try {
    const buffer = Buffer.allocUnsafe(1024 * 1024);
    for (;;) {
      const read = fs.readSync(fd, buffer, 0, buffer.length, null);
      if (read <= 0) break;
      hash.update(buffer.subarray(0, read));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest('hex');
}

function validateReleaseBinary({ binary, tag }) {
  if (!tag) throw new Error('tag is required');
  if (!binary) throw new Error('official release binary is required');
  const releaseBinary = path.resolve(binary);
  if (!fs.existsSync(releaseBinary)) throw new Error(`official release binary not found: ${releaseBinary}`);
  try {
    fs.accessSync(releaseBinary, fs.constants.X_OK);
  } catch {
    throw new Error(`official release binary is not executable: ${releaseBinary}`);
  }
  const reportedVersion = checkBinaryVersion(releaseBinary, tag);
  const stat = fs.statSync(releaseBinary);
  return {
    releaseBinary,
    reportedVersion,
    binaryInfo: {
      path: releaseBinary,
      bytes: stat.size,
      sha256: fileSha256(releaseBinary),
      version: reportedVersion,
    },
  };
}

function generateLocalhostCertificate(dir) {
  const keyPath = path.join(dir, 'localhost.key');
  const certPath = path.join(dir, 'localhost.crt');
  const openssl = process.env.OPENSSL_BIN || 'openssl';
  try {
    execFileSync(openssl, [
      'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
      '-keyout', keyPath, '-out', certPath, '-days', '2',
      '-subj', '/CN=localhost',
      '-addext', 'subjectAltName=DNS:localhost',
      '-addext', 'basicConstraints=critical,CA:TRUE',
      '-addext', 'keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign',
    ], { stdio: ['ignore', 'ignore', 'pipe'], timeout: 30_000 });
  } catch (err) {
    const detail = err?.stderr ? String(err.stderr).slice(-800) : (err?.message || String(err));
    throw new Error(`failed to generate localhost TLS certificate with openssl: ${detail}`);
  }
  return { key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath), certPath };
}

function sseCompletion() {
  const now = Math.floor(Date.now() / 1000);
  const id = 'chatcmpl_screen_wire_probe';
  const events = [
    {
      id, object: 'chat.completion.chunk', created: now, model: MODEL,
      choices: [{ index: 0, delta: { role: 'assistant', content: 'OK' }, finish_reason: null }],
    },
    {
      id, object: 'chat.completion.chunk', created: now, model: MODEL,
      choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
    },
    {
      id, object: 'chat.completion.chunk', created: now, model: MODEL, choices: [],
      usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
    },
  ];
  return events.map((event) => `data: ${JSON.stringify(event)}\n\n`).join('') + 'data: [DONE]\n\n';
}

function splitRecordsRaw(buffer) {
  const records = [];
  let offset = 0;
  while (buffer.length - offset >= 5) {
    const type = buffer[offset];
    const version = (buffer[offset + 1] << 8) | buffer[offset + 2];
    const length = buffer.readUInt16BE(offset + 3);
    if (length > 0xffff) break;
    if (buffer.length - offset < 5 + length) break;
    const raw = Buffer.from(buffer.subarray(offset, offset + 5 + length));
    records.push({ type, version, length, raw });
    offset += 5 + length;
  }
  return { records, remainderBytes: buffer.length - offset };
}

export function parseTlsRecordSequence(buffer, { includeRaw = false } = {}) {
  const view = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
  const { records, remainderBytes } = splitRecordsRaw(view);
  return {
    records: records.map((record, index) => ({
      index,
      type: record.type,
      version: record.version,
      length: record.length,
      ...(includeRaw ? { raw: record.raw } : {}),
    })),
    remainderBytes,
  };
}

// Derive which trailing client application-data records encode an HTTP request
// of `plaintextBytes`. AES-GCM TLS 1.3 records add 1 inner content type + 16 tag
// bytes; TLS 1.2 adds an 8-byte explicit nonce + 16 tag bytes.
export function deriveRequestRecordLayout(records, {
  plaintextBytes, overhead = 17,
} = {}) {
  if (!Array.isArray(records) || !Number.isInteger(plaintextBytes) || plaintextBytes < 0) {
    return { matched: false, plaintextBytes, records: [] };
  }
  let end = records.length;
  const postRequestRecords = [];
  if (overhead === 17) {
    while (end > 0) {
      const record = records[end - 1];
      const plaintextLength = record.length - overhead;
      // A TLS 1.3 close_notify alert is a 2-byte payload encrypted as a 19-byte
      // application_data record. Peel such trailing alert records off first.
      if (record.type === 23 && plaintextLength === 2) {
        postRequestRecords.unshift({ ...record, plaintextLength });
        end--;
        continue;
      }
      break;
    }
  }
  let remaining = plaintextBytes;
  let start = end;
  const matched = [];
  while (start > 0 && remaining > 0) {
    const record = records[start - 1];
    if (record.type !== 23) break;
    const plaintextLength = record.length - overhead;
    if (plaintextLength <= 0) break;
    matched.unshift({ ...record, plaintextLength });
    remaining -= plaintextLength;
    start--;
  }
  if (remaining !== 0) {
    return {
      matched: false,
      plaintextBytes,
      records: [],
      postRequestRecords,
    };
  }
  return {
    matched: true,
    plaintextBytes,
    headerOrPreRequestRecords: records.slice(0, start),
    records: matched,
    postRequestRecords,
  };
}

function parseRequestHead(head) {
  const rawHead = Buffer.from(head);
  const lines = rawHead.toString('latin1').split('\r\n');
  const [method, url] = (lines[0] || '').split(' ');
  const headers = [];
  let contentLength = 0;
  for (const line of lines.slice(1)) {
    if (!line) break;
    const idx = line.indexOf(':');
    if (idx < 0) continue;
    const name = line.slice(0, idx);
    const value = line.slice(idx + 1).trim();
    headers.push([name, value]);
    if (name.toLowerCase() === 'content-length') contentLength = Number(value) || 0;
  }
  return { method, url, headers, contentLength, rawHead };
}

function writeMaybeRaw(rawDir, name, bytes) {
  if (!rawDir) return;
  fs.mkdirSync(rawDir, { recursive: true });
  fs.writeFileSync(path.join(rawDir, name), bytes);
}

function describeClientHello(record) {
  if (!record || record.type !== 22) return null;
  try {
    const parsed = parseClientHelloRecord(record.raw);
    const pskIndexes = [];
    parsed.extensions.forEach((ext, index) => {
      if (ext.type === EXT_PRE_SHARED_KEY) pskIndexes.push(index);
    });
    return {
      recordLength: record.length,
      resumed: pskIndexes.length > 0,
      preSharedKeyExtensionIndex: pskIndexes.length ? pskIndexes[0] : null,
      extensionTypes: parsed.extensions.map((ext) => ext.type),
      keyShareGroups: (() => {
        const ext = parsed.extensions.find((item) => item.type === 51);
        return ext?.keyShares?.map((item) => item.group) || [];
      })(),
      supportedGroups: (() => {
        const ext = parsed.extensions.find((item) => item.type === 10);
        return ext?.groups || [];
      })(),
      earlyDataOffered: parsed.extensions.some((item) => item.type === 42),
      record: record.raw,
    };
  } catch (err) {
    return { parseError: String(err?.message || err), recordLength: record.length };
  }
}

function serializableClientHello(info) {
  if (!info) return null;
  const { record, ...rest } = info;
  return rest;
}

function listExceptionText(err) {
  return String(err?.code || err?.message || err).slice(0, 240);
}

export async function captureScreenWireScenario({
  binary,
  tag,
  scenario = 'normal',
  timeoutMs = 20_000,
  stallWaitMs = 5_000,
  rawDir = null,
} = {}) {
  if (!SCREEN_WIRE_SCENARIOS.includes(scenario)) {
    throw new Error(`unsupported screen-wire scenario ${scenario}; expected ${SCREEN_WIRE_SCENARIOS.join(', ')}`);
  }
  const { releaseBinary, binaryInfo } = validateReleaseBinary({ binary, tag });
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-screen-wire-'));
  const home = path.join(tmpRoot, 'home');
  const workspace = path.join(tmpRoot, 'workspace');
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(workspace, { recursive: true });
  const cert = generateLocalhostCertificate(tmpRoot);

  const started = Date.now();
  const now = () => Date.now() - started;
  const timeline = [];
  const connections = new Map();
  const relayByUpstreamPort = new Map();
  const tlsSockets = new Set();
  const relaySockets = new Set();
  const relayUpstreams = new Set();
  const blockerSockets = new Set();
  let nextRelayConn = 0;
  let globalRequests = 0;
  let blocked = [];
  let child = null;
  let stdout = '';
  let stderr = '';
  let exitInfo = null;
  let killedByHarness = false;
  let tlsServer = null;
  let relayServer = null;
  let blockerServer = null;

  const pushTimeline = (connId, type, extra = {}) => {
    timeline.push({ tMs: now(), conn: connId, type, ...extra });
  };

  const scenarioOverrides = scenario === 'hrr'
    ? { ecdhCurve: 'secp384r1' }
    : scenario === 'tls12'
      ? { minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2' }
      : {};

  try {
    tlsServer = tls.createServer({
      key: cert.key,
      cert: cert.cert,
      minVersion: 'TLSv1.3',
      maxVersion: 'TLSv1.3',
      ALPNProtocols: ['http/1.1'],
      ...scenarioOverrides,
    }, (socket) => {
      tlsSockets.add(socket);
      const relayConn = relayByUpstreamPort.get(socket.remotePort) || null;
      const connId = relayConn?.id || null;
      if (relayConn) {
        relayConn.tlsVersion = socket.getProtocol?.() || null;
        relayConn.alpn = socket.alpnProtocol || null;
      }
      pushTimeline(connId, 'tls_accept', {
        tlsVersion: relayConn?.tlsVersion || null,
        alpn: socket.alpnProtocol || null,
      });
      socket.on('close', () => {
        tlsSockets.delete(socket);
        pushTimeline(connId, 'tls_close');
      });
      socket.on('error', (err) => {
        pushTimeline(connId, 'tls_error', { error: listExceptionText(err) });
      });

      let buffer = Buffer.alloc(0);
      socket.on('data', (chunk) => {
        pushTimeline(connId, 'tls_data_in', { bytes: chunk.length });
        buffer = Buffer.concat([buffer, chunk]);
        for (;;) {
          const headEnd = buffer.indexOf('\r\n\r\n');
          if (headEnd < 0) break;
          const head = parseRequestHead(buffer.subarray(0, headEnd));
          if (buffer.length < headEnd + 4 + head.contentLength) break;
          const body = buffer.subarray(headEnd + 4, headEnd + 4 + head.contentLength);
          buffer = buffer.subarray(headEnd + 4 + head.contentLength);
          const requestAtMs = now();
          const request = {
            atMs: requestAtMs,
            method: head.method,
            url: head.url,
            wireHeadBytes: headEnd + 4,
            bodyBytes: body.length,
            requestBytes: headEnd + 4 + body.length,
            bodySha256: crypto.createHash('sha256').update(body).digest('hex'),
            headers: head.headers,
            // Keep the exact raw head text including the terminating CRLFCRLF.
            rawHead: (head.rawHead.toString('latin1') + '\r\n\r\n'),
          };
          if (relayConn) {
            relayConn.requests.push(request);
            relayConn.rawBodies.push(Buffer.from(body));
          }
          pushTimeline(connId, 'http_request', {
            method: request.method,
            url: request.url,
            wireHeadBytes: request.wireHeadBytes,
            bodyBytes: request.bodyBytes,
            bodySha256: request.bodySha256,
            headers: request.headers.map(([name, value]) => ({ name, value })),
          });
          handleRequest(relayConn, request, socket);
        }
      });
      socket.on('end', () => pushTimeline(connId, 'tls_end'));
    });
    tlsServer.on('tlsClientError', (err) => pushTimeline(null, 'tls_client_error', { error: listExceptionText(err) }));
    tlsServer.on('newSession', (id, session, cb) => {
      pushTimeline(null, 'new_session', { bytes: session?.length || 0 });
      if (typeof cb === 'function') cb();
    });

    function handleRequest(relayConn, request, socket) {
      globalRequests++;
      const isFirstRetryAttempt = (scenario === 'retry-keepalive' || scenario === 'retry-close') &&
        globalRequests === 1;
      if (isFirstRetryAttempt) {
        const responseBody = '{"error":{"message":"local retry test","type":"server_error"}}';
        const closeConnection = scenario === 'retry-close';
        setTimeout(() => {
          if (socket.destroyed) return;
          pushTimeline(relayConn?.id || null, 'http_response', {
            status: 500,
            connection: closeConnection ? 'close' : 'keep-alive',
          });
          const head = [
            'HTTP/1.1 500 Internal Server Error',
            'Content-Type: application/json',
            `Content-Length: ${Buffer.byteLength(responseBody)}`,
            ...(closeConnection ? ['Connection: close'] : []),
            '', '',
          ].join('\r\n');
          socket.write(head + responseBody, () => {
            if (closeConnection) {
              setTimeout(() => { try { socket.end(); } catch { /* ignore */ } }, 50);
            }
          });
        }, 50);
        return;
      }

      const fullPayload = sseCompletion();
      let payloadToSend = fullPayload;
      let declaredLength = Buffer.byteLength(fullPayload);
      if (scenario === 'no-done') {
        payloadToSend = fullPayload.replace('data: [DONE]\n\n', '');
        declaredLength = Buffer.byteLength(payloadToSend);
      } else if (scenario === 'stall-after-finish') {
        const marker = '"finish_reason":"stop"';
        const idx = fullPayload.indexOf(marker);
        const eventEnd = fullPayload.indexOf('\n\n', idx);
        payloadToSend = fullPayload.slice(0, eventEnd + 2);
      }
      setTimeout(() => {
        if (socket.destroyed) return;
        pushTimeline(relayConn?.id || null, 'http_response', {
          status: 200,
          connection: 'keep-alive',
          bytes: Buffer.byteLength(payloadToSend),
          declaredLength,
        });
        const head = [
          'HTTP/1.1 200 OK',
          'Content-Type: text/event-stream',
          'Cache-Control: no-cache',
          `Content-Length: ${declaredLength}`,
          '', '',
        ].join('\r\n');
        socket.write(head + payloadToSend, () => {
          if (scenario !== 'stall-after-finish') {
            pushTimeline(relayConn?.id || null, 'http_response_written', {});
          }
        });
      }, 50);
    }

    await new Promise((resolve, reject) => {
      tlsServer.once('error', reject);
      tlsServer.listen(0, '127.0.0.1', resolve);
    });
    const tlsPort = tlsServer.address().port;

    relayServer = net.createServer({ allowHalfOpen: true }, (client) => {
      const id = `conn-${++nextRelayConn}`;
      const conn = {
        id,
        startedAtMs: now(),
        clientData: Buffer.alloc(0),
        serverData: Buffer.alloc(0),
        clientWriteChunks: [],
        serverWriteChunks: [],
        requests: [],
        rawBodies: [],
        tlsVersion: null,
        alpn: null,
        upstreamLocalPort: null,
        clientFinAtMs: null,
        clientCloseAtMs: null,
        clientError: null,
        events: [],
      };
      connections.set(id, conn);
      relaySockets.add(client);
      pushTimeline(id, 'tcp_accept');
      client.on('error', (err) => {
        conn.clientError = listExceptionText(err);
        pushTimeline(id, 'client_error', { error: conn.clientError });
      });
      client.on('end', () => {
        conn.clientFinAtMs = now();
        pushTimeline(id, 'client_fin');
      });
      client.on('close', (hadError) => {
        conn.clientCloseAtMs = now();
        pushTimeline(id, 'client_close', { hadError });
      });

      const upstream = net.connect({ host: '127.0.0.1', port: tlsPort, allowHalfOpen: true });
      relayUpstreams.add(upstream);
      upstream.on('connect', () => {
        conn.upstreamLocalPort = upstream.localPort;
        relayByUpstreamPort.set(upstream.localPort, conn);
      });
      upstream.on('error', () => {
        try { client.destroy(); } catch { /* ignore */ }
      });
      upstream.on('end', () => {
        try { client.end(); } catch { /* ignore */ }
      });
      upstream.on('close', () => {
        relayUpstreams.delete(upstream);
        if (!client.destroyed && !client.writableEnded) {
          try { client.end(); } catch { /* ignore */ }
        }
      });
      upstream.on('data', (chunk) => {
        conn.serverData = Buffer.concat([conn.serverData, chunk]);
        conn.serverWriteChunks.push({ tMs: now(), bytes: chunk.length });
        pushTimeline(id, 'srv2cli', { bytes: chunk.length });
        if (!client.destroyed) client.write(chunk);
      });
      client.on('data', (chunk) => {
        conn.clientData = Buffer.concat([conn.clientData, chunk]);
        conn.clientWriteChunks.push({ tMs: now(), bytes: chunk.length });
        pushTimeline(id, 'cli2srv', { bytes: chunk.length });
        if (!upstream.destroyed) upstream.write(chunk);
      });
      client.on('end', () => {
        try { upstream.end(); } catch { /* ignore */ }
      });
      client.on('close', () => {
        if (!upstream.destroyed) upstream.destroy();
      });
    });
    await new Promise((resolve, reject) => {
      relayServer.once('error', reject);
      relayServer.listen(0, '127.0.0.1', resolve);
    });
    const relayPort = relayServer.address().port;

    blockerServer = net.createServer((socket) => {
      blockerSockets.add(socket);
      socket.on('close', () => blockerSockets.delete(socket));
      socket.on('error', () => {});
      let buffer = '';
      let recorded = false;
      socket.on('data', (chunk) => {
        if (buffer.length < 16384) buffer += chunk.toString('latin1');
        if (!recorded && (buffer.includes('\r\n\r\n') || buffer.length >= 16384)) {
          recorded = true;
          blocked.push((buffer.split('\r\n')[0] || '').slice(0, 200));
          try {
            socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
          } catch { /* ignore */ }
        }
      });
    });
    await new Promise((resolve) => blockerServer.listen(0, '127.0.0.1', resolve));
    const blockerUrl = `http://127.0.0.1:${blockerServer.address().port}`;

    const config = {
      $schema: 'https://opencode.ai/config.json',
      model: `opencode/${MODEL}`,
      providers: {
        opencode: {
          settings: { baseURL: `https://localhost:${relayPort}/inference/openai/v1`, apiKey: 'public' },
          models: { [MODEL]: {} },
        },
      },
    };
    const env = {};
    for (const [key, value] of Object.entries(process.env)) {
      if (/^(OPENCODE|AGENT|AI_AGENT)(_|$)/.test(key)) continue;
      if (['http_proxy', 'https_proxy', 'all_proxy', 'no_proxy', 'bun_options'].includes(key.toLowerCase())) continue;
      env[key] = value;
    }
    Object.assign(env, {
      HOME: home,
      XDG_CONFIG_HOME: path.join(home, '.config'),
      XDG_DATA_HOME: path.join(home, '.local', 'share'),
      XDG_CACHE_HOME: path.join(home, '.cache'),
      TZ: 'UTC',
      OPENCODE_CONFIG_CONTENT: JSON.stringify(config),
      OPENCODE_CONFIG_DIR: path.join(home, '.config', 'opencode'),
      OPENCODE_DISABLE_MODELS_FETCH: '1',
      OPENCODE_DISABLE_AUTOUPDATE: '1',
      OPENCODE_DISABLE_PROJECT_CONFIG: '1',
      OPENCODE_DISABLE_CLAUDE_CODE: '1',
      OPENCODE_DISABLE_CLAUDE_CODE_PROMPT: '1',
      OPENCODE_DISABLE_CLAUDE_CODE_SKILLS: '1',
      OPENCODE_DISABLE_CHANNEL_DB: '1',
      NO_COLOR: '1',
      CI: '1',
      HTTP_PROXY: blockerUrl,
      HTTPS_PROXY: blockerUrl,
      ALL_PROXY: blockerUrl,
      http_proxy: blockerUrl,
      https_proxy: blockerUrl,
      all_proxy: blockerUrl,
      NO_PROXY: 'localhost,127.0.0.1',
      no_proxy: 'localhost,127.0.0.1',
      NODE_EXTRA_CA_CERTS: cert.certPath,
      SSL_CERT_FILE: cert.certPath,
    });

    pushTimeline('cli', 'spawn');
    child = spawn(releaseBinary, [
      'run', '--model', `opencode/${MODEL}`, '--title', 'screen wire probe',
      '--format', 'json', 'Reply with exactly: OK',
    ], { cwd: workspace, env, stdio: ['ignore', 'pipe', 'pipe'] });
    child.stdout.on('data', (chunk) => {
      stdout = (stdout + chunk.toString()).slice(-32768);
      pushTimeline('cli', 'stdout', { bytes: chunk.length });
    });
    child.stderr.on('data', (chunk) => {
      stderr = (stderr + chunk.toString()).slice(-32768);
      pushTimeline('cli', 'stderr', { bytes: chunk.length });
    });
    child.once('exit', (code, signal) => {
      exitInfo = { code, signal, tMs: now() };
      pushTimeline('cli', 'exit', { code, signal });
    });
    child.once('error', (err) => {
      pushTimeline('cli', 'spawn_error', { error: listExceptionText(err) });
    });

    const deadlineMs = scenario === 'stall-after-finish' ? stallWaitMs : timeoutMs;
    const deadline = Date.now() + deadlineMs;
    while (!exitInfo && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    if (!exitInfo) {
      killedByHarness = true;
      pushTimeline('cli', 'kill_timeout');
      try { child.kill('SIGKILL'); } catch { /* ignore */ }
      const killWait = Date.now() + 1500;
      while (!exitInfo && Date.now() < killWait) {
        await new Promise((resolve) => setTimeout(resolve, 25));
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 200));

    if (blocked.length) {
      throw new Error(`official CLI attempted blocked non-local proxy requests: ${blocked.join(' | ')}`);
    }

    const reportConnections = [];
    for (const conn of connections.values()) {
      if (rawDir) {
        writeMaybeRaw(rawDir, `${scenario}-${conn.id}.client.bin`, conn.clientData);
        writeMaybeRaw(rawDir, `${scenario}-${conn.id}.server.bin`, conn.serverData);
      }
      const { records: rawRecords, remainderBytes } = splitRecordsRaw(conn.clientData);
      const recordMetadata = rawRecords.map((record, index) => ({
        index, type: record.type, version: record.version, length: record.length,
      }));
      const firstRequestAt = conn.requests[0]?.atMs;
      const requestPlaintextBytes = conn.requests.reduce((sum, request) => sum + request.requestBytes, 0);
      const tlsVersion = conn.tlsVersion || (scenario === 'tls12' ? 'TLSv1.2' : 'TLSv1.3');
      const overhead = tlsVersion === 'TLSv1.2' ? 24 : 17;
      const requestRecordLayout = requestPlaintextBytes > 0
        ? deriveRequestRecordLayout(recordMetadata, { plaintextBytes: requestPlaintextBytes, overhead })
        : null;
      const firstTlsRecord = rawRecords[0] || null;
      const firstClientHelloInfo = describeClientHello(firstTlsRecord);
      let secondClientHelloInfo = null;
      let helloRetryRequestObserved = false;
      if (scenario === 'hrr') {
        const candidates = rawRecords.filter((record) => record.type === 22);
        if (candidates.length >= 2) {
          secondClientHelloInfo = describeClientHello(candidates[1]);
          helloRetryRequestObserved = Boolean(secondClientHelloInfo?.keyShareGroups?.length);
        }
      }
      const requests = conn.requests.map((request) => ({
        atMs: request.atMs,
        method: request.method,
        url: request.url,
        wireHeadBytes: request.wireHeadBytes,
        bodyBytes: request.bodyBytes,
        requestBytes: request.requestBytes,
        bodySha256: request.bodySha256,
        rawHead: request.rawHead,
        headers: request.headers,
      }));
      reportConnections.push({
        id: conn.id,
        startedAtMs: conn.startedAtMs,
        tlsVersion,
        alpn: conn.alpn,
        clientBytes: conn.clientData.length,
        serverBytes: conn.serverData.length,
        clientWriteChunks: conn.clientWriteChunks,
        serverWriteChunks: conn.serverWriteChunks,
        clientRecords: recordMetadata,
        remainderBytes,
        firstClientHello: serializableClientHello(firstClientHelloInfo),
        ...(scenario === 'hrr' ? {
          helloRetryRequestObserved,
          secondClientHello: serializableClientHello(secondClientHelloInfo),
        } : {}),
        requests,
        requestRecordLayout,
        lifecycle: {
          clientFinAtMs: conn.clientFinAtMs,
          clientCloseAtMs: conn.clientCloseAtMs,
          clientError: conn.clientError,
          requestsPerConnection: requests.length,
          responseRelativeToFirstRequestMs: firstRequestAt !== undefined && conn.clientFinAtMs !== null
            ? conn.clientFinAtMs - firstRequestAt : null,
        },
      });
    }

    if (rawDir) {
      // Keep HRR CH2 raw bytes available to callers that need the exact record.
      for (const conn of connections.values()) {
        if (scenario !== 'hrr') continue;
        const raw = splitRecordsRaw(conn.clientData).records.filter((record) => record.type === 22);
        if (raw.length >= 2) {
          writeMaybeRaw(rawDir, `${scenario}-${conn.id}.ch2.bin`, raw[1].raw);
        }
      }
    }

    const summary = {
      scenario,
      timeoutMs,
      stallWaitMs,
      outcome: {
        exit: exitInfo,
        killedByHarness,
        timedOut: killedByHarness && scenario !== 'stall-after-finish',
        stdoutBytes: Buffer.byteLength(stdout),
        stderrBytes: Buffer.byteLength(stderr),
        stdoutPreview: stdout.slice(0, 1200),
        stderrPreview: stderr.slice(0, 1200),
        blocked,
      },
      connections: reportConnections,
      timeline,
    };
    return {
      report: summary,
      binaryInfo,
    };
  } finally {
    for (const socket of tlsSockets) { try { socket.destroy(); } catch { /* ignore */ } }
    for (const socket of relaySockets) { try { socket.destroy(); } catch { /* ignore */ } }
    for (const socket of relayUpstreams) { try { socket.destroy(); } catch { /* ignore */ } }
    for (const socket of blockerSockets) { try { socket.destroy(); } catch { /* ignore */ } }
    try { child?.kill('SIGKILL'); } catch { /* ignore */ }
    try { tlsServer?.close(); } catch { /* ignore */ }
    try { relayServer?.close(); } catch { /* ignore */ }
    try { blockerServer?.close(); } catch { /* ignore */ }
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch { /* ignore */ }
  }
}

export async function captureAllScreenWireScenarios({
  binary, tag, scenarios = SCREEN_WIRE_SCENARIOS, timeoutMs = 20_000, stallWaitMs = 5_000, rawDir = null,
} = {}) {
  if (!tag) throw new Error('tag is required');
  const unknown = scenarios.filter((scenario) => !SCREEN_WIRE_SCENARIOS.includes(scenario));
  if (unknown.length) throw new Error(`unsupported screen-wire scenarios: ${unknown.join(', ')}`);
  const results = {};
  let binaryInfo = null;
  for (const scenario of scenarios) {
    const { report, binaryInfo: info } = await captureScreenWireScenario({
      binary, tag, scenario, timeoutMs, stallWaitMs, rawDir,
    });
    binaryInfo = info;
    results[scenario] = report;
  }
  return {
    schemaVersion: 1,
    capturedAt: new Date().toISOString(),
    tag,
    binaryInfo,
    scenarios: results,
  };
}

export const __test__ = {
  splitRecordsRaw,
  parseRequestHead,
  sseCompletion,
};
