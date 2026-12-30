// Capture the real TLS ClientHello from a pinned official OpenCode release
// binary without contacting opencode.ai.
//
// Fresh handshake: the binary is pointed at
// https://opencode.ai/inference/openai/v1 while HTTPS_PROXY points at a
// loopback HTTP CONNECT listener. The listener answers CONNECT locally, reads
// the first TLS ClientHello record, and closes before any ServerHello/cert.
//
// Resumed handshake: Bun 1.4.4's fetch() session cache bypasses proxy tunnels,
// so the binary is pointed at a loopback HTTPS server (localhost) with a
// generated self-signed CA in NODE_EXTRA_CA_CERTS/SSL_CERT_FILE. The server
// answers 500 + Connection: close to trigger the CLI retry; the retry offers
// the TLS 1.3 NewSessionTicket as a trailing pre_shared_key extension. A
// blocking loopback proxy is configured for every non-local destination so a
// stray opencode.ai request fails closed instead of leaving the machine.

import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import tls from 'node:tls';
import { execFileSync, spawn } from 'node:child_process';
import {
  parseClientHelloRecord, EXT_PRE_SHARED_KEY,
} from '../../shared/tls/client-hello-template.js';

const PROXY_ENV_KEYS = new Set([
  'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy', 'bun_options',
]);

function checkBinaryVersion(binary, version) {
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
  const version = String(tag).replace(/^v/, '');
  if (!/^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/.test(version)) throw new Error(`invalid release tag ${tag}`);
  if (!binary) throw new Error('official release binary is required');
  const releaseBinary = path.resolve(binary);
  if (!fs.existsSync(releaseBinary)) throw new Error(`official release binary not found: ${releaseBinary}`);
  try {
    fs.accessSync(releaseBinary, fs.constants.X_OK);
  } catch {
    throw new Error(`official release binary is not executable: ${releaseBinary}`);
  }
  const reportedVersion = checkBinaryVersion(releaseBinary, version);
  const binaryStat = fs.statSync(releaseBinary);
  const binaryInfo = {
    package: '@opencode/cli-linux-x64',
    version,
    bytes: binaryStat.size,
    sha256: fileSha256(releaseBinary),
  };
  return { releaseBinary, version, reportedVersion, binaryInfo };
}

function sanitizedEnv() {
  const env = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (/^(OPENCODE|AGENT|AI_AGENT)(_|$)/.test(key)) continue;
    if (PROXY_ENV_KEYS.has(key.toLowerCase())) continue;
    env[key] = value;
  }
  return env;
}

function baseCliEnv(home, config) {
  const env = sanitizedEnv();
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
  });
  return env;
}

function captureRecordFromProxy(server, captureTimeoutMs) {
  let resolveCapture;
  let rejectCapture;
  const captured = new Promise((resolve, reject) => {
    resolveCapture = resolve;
    rejectCapture = reject;
  });
  const timer = setTimeout(() => {
    rejectCapture(new Error(`timed out after ${captureTimeoutMs}ms waiting for the official binary TLS ClientHello`));
  }, captureTimeoutMs);
  let done = false;
  const finish = (err, record) => {
    if (done) return;
    done = true;
    clearTimeout(timer);
    if (err) rejectCapture(err);
    else resolveCapture(record);
  };

  server.on('connection', (socket) => {
    let stage = 'connect';
    let buf = Buffer.alloc(0);
    socket.on('error', () => {});
    socket.on('data', (chunk) => {
      try {
        buf = Buffer.concat([buf, chunk]);
        if (stage === 'connect') {
          const headEnd = buf.indexOf('\r\n\r\n');
          if (headEnd < 0) {
            if (buf.length > 16384) throw new Error('proxy CONNECT header too large');
            return;
          }
          const head = buf.subarray(0, headEnd).toString('latin1');
          const requestLine = head.split('\r\n')[0];
          if (!/^CONNECT\s+opencode\.ai:443\s+HTTP\/1\.[01]$/.test(requestLine)) {
            socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n');
            throw new Error(`unexpected proxy request from official binary: ${JSON.stringify(requestLine.slice(0, 160))}`);
          }
          buf = buf.subarray(headEnd + 4);
          stage = 'tls';
          socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        }
        if (stage === 'tls') {
          if (buf.length < 5) return;
          if (buf[0] !== 22) throw new Error(`expected TLS handshake record, got content type ${buf[0]}`);
          const length = buf.readUInt16BE(3);
          if (length < 4 || length > 0xffff) throw new Error(`invalid TLS record length ${length}`);
          if (buf.length < 5 + length) return;
          const record = Buffer.from(buf.subarray(0, 5 + length));
          finish(null, record);
          socket.destroy();
        }
      } catch (err) {
        finish(err);
        try { socket.destroy(); } catch { /* ignore */ }
      }
    });
  });
  return captured;
}

export async function captureClientHello({ binary, tag, timeoutMs = 180_000 } = {}) {
  const { releaseBinary, reportedVersion, binaryInfo } = validateReleaseBinary({ binary, tag });
  const server = net.createServer();
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const port = server.address().port;
  const captured = captureRecordFromProxy(server, Math.min(timeoutMs, 60_000));
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-tls-clienthello-'));
  const home = path.join(tmpRoot, 'home');
  const workspace = path.join(tmpRoot, 'workspace');
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(workspace, { recursive: true });
  const proxyUrl = `http://127.0.0.1:${port}`;
  const config = {
    $schema: 'https://opencode.ai/config.json',
    model: 'opencode/deepseek-v4.1-flash-free',
    providers: {
      opencode: {
        settings: { baseURL: 'https://opencode.ai/inference/openai/v1', apiKey: 'public' },
        models: { 'deepseek-v4.1-flash-free': {} },
      },
    },
  };
  const env = baseCliEnv(home, config);
  Object.assign(env, {
    HTTP_PROXY: proxyUrl,
    HTTPS_PROXY: proxyUrl,
    ALL_PROXY: proxyUrl,
    NO_PROXY: '',
  });

  let stdout = '';
  let stderr = '';
  let child = null;
  let timedOut = false;
  try {
    child = spawn(releaseBinary, [
      'run',
      '--model', 'opencode/deepseek-v4.1-flash-free',
      '--title', 'TLS ClientHello probe',
      '--format', 'json',
      'Reply with exactly: OK',
    ], { cwd: workspace, env, stdio: ['ignore', 'pipe', 'pipe'] });
    child.stdout.on('data', (chunk) => { stdout = (stdout + chunk.toString()).slice(-16384); });
    child.stderr.on('data', (chunk) => { stderr = (stderr + chunk.toString()).slice(-16384); });
    child.once('error', () => {});
    const deadline = setTimeout(() => {
      timedOut = true;
      try { child.kill('SIGKILL'); } catch { /* ignore */ }
    }, timeoutMs);
    try {
      const record = await captured;
      if (timedOut) throw new Error(`official CLI capture timed out after ${timeoutMs}ms`);
      return { record: new Uint8Array(record), binaryInfo, reportedVersion };
    } finally {
      clearTimeout(deadline);
    }
  } catch (err) {
    const detail = stderr || stdout;
    throw new Error(`ClientHello capture failed: ${err?.message || err}${detail ? ` (CLI output: ${detail.slice(-800)})` : ''}`);
  } finally {
    try { child?.kill('SIGKILL'); } catch { /* ignore */ }
    server.close();
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch { /* ignore */ }
  }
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
  return {
    key: fs.readFileSync(keyPath),
    cert: fs.readFileSync(certPath),
    certPath,
  };
}

function listenLoopback(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
}

export async function captureResumedClientHello({ binary, tag, timeoutMs = 180_000 } = {}) {
  const { releaseBinary, reportedVersion, binaryInfo } = validateReleaseBinary({ binary, tag });
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-tls-resumed-'));
  const home = path.join(tmpRoot, 'home');
  const workspace = path.join(tmpRoot, 'workspace');
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(workspace, { recursive: true });

  const tlsSockets = new Set();
  const relayClients = new Set();
  const relayUpstreams = new Set();
  const blockerSockets = new Set();
  let tlsServer = null;
  let relayServer = null;
  let blockerServer = null;
  let child = null;
  let stdout = '';
  let stderr = '';
  let timedOut = false;

  try {
    const localhostCertificate = generateLocalhostCertificate(tmpRoot);

    tlsServer = tls.createServer({
      key: localhostCertificate.key,
      cert: localhostCertificate.cert,
      minVersion: 'TLSv1.3',
      maxVersion: 'TLSv1.3',
      ALPNProtocols: ['http/1.1'],
    }, (socket) => {
      tlsSockets.add(socket);
      socket.on('close', () => tlsSockets.delete(socket));
      socket.on('error', () => {});
      let buf = Buffer.alloc(0);
      let responded = false;
      socket.on('data', (chunk) => {
        if (responded) return;
        buf = Buffer.concat([buf, chunk]);
        const headEnd = buf.indexOf('\r\n\r\n');
        if (headEnd < 0) {
          if (buf.length > 65536) socket.destroy();
          return;
        }
        const head = buf.subarray(0, headEnd).toString('latin1');
        const requestLine = head.split('\r\n')[0];
        if (!/^POST \/inference\/openai\/v1\/chat\/completions HTTP\/1\.[01]$/.test(requestLine)) {
          rejected(new Error(`unexpected local HTTP request from official binary: ${JSON.stringify(requestLine.slice(0, 160))}`));
          socket.destroy();
          return;
        }
        const match = /\r\ncontent-length:\s*(\d+)/i.exec(head);
        const bodyLength = match ? Number(match[1]) : 0;
        if (!Number.isSafeInteger(bodyLength) || bodyLength < 0 || bodyLength > 16 * 1024 * 1024) {
          rejected(new Error(`invalid local HTTP request body length: ${match?.[1]}`));
          socket.destroy();
          return;
        }
        if (buf.length < headEnd + 4 + bodyLength) return;
        responded = true;
        const responseBody = '{"error":{"message":"local retry test","type":"server_error"}}';
        setTimeout(() => {
          if (socket.destroyed) return;
          socket.write(`HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: ${responseBody.length}\r\nConnection: close\r\n\r\n${responseBody}`, () => {
            setTimeout(() => { try { socket.end(); } catch { /* ignore */ } }, 100);
          });
        }, 100);
      });
    });
    tlsServer.on('tlsClientError', () => {});
    tlsServer.on('newSession', (id, session, cb) => {
      if (typeof cb === 'function') cb();
    });
    await listenLoopback(tlsServer);
    const tlsPort = tlsServer.address().port;

    const blocked = [];
    blockerServer = net.createServer((socket) => {
      blockerSockets.add(socket);
      socket.on('close', () => blockerSockets.delete(socket));
      socket.on('error', () => {});
      let buf = '';
      let recorded = false;
      socket.on('data', (chunk) => {
        if (buf.length < 16384) buf += chunk.toString('latin1');
        if (!recorded && (buf.includes('\r\n\r\n') || buf.length >= 16384)) {
          recorded = true;
          const line = (buf.split('\r\n')[0] || '').slice(0, 200);
          blocked.push(line || '<unparseable proxy request>');
        }
        if (recorded) {
          try { socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'); } catch { /* ignore */ }
        }
      });
    });
    await listenLoopback(blockerServer);
    const blockerPort = blockerServer.address().port;

    let resolveCapture;
    let rejectCapture;
    const captured = new Promise((resolve, reject) => {
      resolveCapture = resolve;
      rejectCapture = reject;
    });
    let done = false;
    let timer = null;
    const finish = (err, record) => {
      if (done) return;
      done = true;
      if (timer) clearTimeout(timer);
      if (err) rejectCapture(err);
      else resolveCapture(record);
    };
    const rejected = (err) => finish(err);
    let freshSeen = false;
    timer = setTimeout(() => {
      finish(new Error(
        `timed out after ${Math.min(timeoutMs, 60_000)}ms waiting for the official binary resumed ClientHello ` +
        `(freshSeen=${freshSeen}, blocked=${blocked.join(' | ') || 'none'})`,
      ));
    }, Math.min(timeoutMs, 60_000));

    relayServer = net.createServer((client) => {
      relayClients.add(client);
      client.on('close', () => relayClients.delete(client));
      client.on('error', () => {});
      let captureBuffer = Buffer.alloc(0);
      let captureDone = false;
      const upstream = net.connect(tlsPort, '127.0.0.1');
      relayUpstreams.add(upstream);
      upstream.on('close', () => relayUpstreams.delete(upstream));
      upstream.on('error', () => { try { client.destroy(); } catch { /* ignore */ } });
      upstream.on('data', (chunk) => {
        if (!client.destroyed) client.write(chunk);
      });
      upstream.on('end', () => { try { client.end(); } catch { /* ignore */ } });
      upstream.on('close', () => { if (!client.destroyed) client.destroy(); });
      client.on('end', () => { try { upstream.end(); } catch { /* ignore */ } });
      client.on('close', () => { if (!upstream.destroyed) upstream.destroy(); });
      client.on('data', (chunk) => {
        if (!captureDone) {
          captureBuffer = Buffer.concat([captureBuffer, chunk]);
          if (captureBuffer.length >= 5) {
            if (captureBuffer[0] !== 22) {
              finish(new Error(`expected TLS handshake record from official binary, got content type ${captureBuffer[0]}`));
              try { client.destroy(); } catch { /* ignore */ }
              return;
            }
            const recordLength = captureBuffer.readUInt16BE(3);
            if (recordLength < 4 || recordLength > 0xffff) {
              finish(new Error(`invalid TLS record length ${recordLength} from official binary`));
              try { client.destroy(); } catch { /* ignore */ }
              return;
            }
            if (captureBuffer.length >= 5 + recordLength) {
              const record = Buffer.from(captureBuffer.subarray(0, 5 + recordLength));
              captureDone = true;
              try {
                const parsed = parseClientHelloRecord(record);
                const pskIndexes = [];
                parsed.extensions.forEach((ext, index) => {
                  if (ext.type === EXT_PRE_SHARED_KEY) pskIndexes.push(index);
                });
                if (pskIndexes.length === 0) {
                  freshSeen = true;
                } else {
                  if (pskIndexes.length !== 1 || pskIndexes[0] !== parsed.extensions.length - 1) {
                    throw new Error('resumed ClientHello pre_shared_key extension layout is invalid');
                  }
                  if (!freshSeen) throw new Error('captured a resumed ClientHello before any fresh ClientHello');
                  clearTimeout(timer);
                  finish(null, record);
                }
              } catch (err) {
                clearTimeout(timer);
                finish(err);
                try { client.destroy(); } catch { /* ignore */ }
                return;
              }
            }
          }
        }
        if (!upstream.destroyed) upstream.write(chunk);
      });
    });
    await listenLoopback(relayServer);
    const relayPort = relayServer.address().port;

    const blockerUrl = `http://127.0.0.1:${blockerPort}`;
    const config = {
      $schema: 'https://opencode.ai/config.json',
      model: 'opencode/deepseek-v4.1-flash-free',
      providers: {
        opencode: {
          settings: { baseURL: `https://localhost:${relayPort}/inference/openai/v1`, apiKey: 'public' },
          models: { 'deepseek-v4.1-flash-free': {} },
        },
      },
    };
    const env = baseCliEnv(home, config);
    Object.assign(env, {
      HTTP_PROXY: blockerUrl,
      HTTPS_PROXY: blockerUrl,
      ALL_PROXY: blockerUrl,
      http_proxy: blockerUrl,
      https_proxy: blockerUrl,
      all_proxy: blockerUrl,
      NO_PROXY: 'localhost,127.0.0.1',
      no_proxy: 'localhost,127.0.0.1',
      NODE_EXTRA_CA_CERTS: localhostCertificate.certPath,
      SSL_CERT_FILE: localhostCertificate.certPath,
    });

    try {
      child = spawn(releaseBinary, [
        'run',
        '--model', 'opencode/deepseek-v4.1-flash-free',
        '--title', 'TLS resumed ClientHello probe',
        '--format', 'json',
        'Reply with exactly: OK',
      ], { cwd: workspace, env, stdio: ['ignore', 'pipe', 'pipe'] });
      child.stdout.on('data', (chunk) => { stdout = (stdout + chunk.toString()).slice(-16384); });
      child.stderr.on('data', (chunk) => { stderr = (stderr + chunk.toString()).slice(-16384); });
      child.once('error', () => {});
      const deadline = setTimeout(() => {
        timedOut = true;
        try { child.kill('SIGKILL'); } catch { /* ignore */ }
      }, timeoutMs);
      try {
        const record = await captured;
        clearTimeout(timer);
        if (timedOut) throw new Error(`official CLI capture timed out after ${timeoutMs}ms`);
        if (blocked.length) {
          throw new Error(`official CLI attempted blocked non-local proxy requests: ${blocked.join(' | ')}`);
        }
        return { record: new Uint8Array(record), binaryInfo, reportedVersion };
      } finally {
        clearTimeout(deadline);
      }
    } catch (err) {
      const detail = stderr || stdout;
      throw new Error(`Resumed ClientHello capture failed: ${err?.message || err}${detail ? ` (CLI output: ${detail.slice(-800)})` : ''}`);
    }
  } finally {
    try { child?.kill('SIGKILL'); } catch { /* ignore */ }
    for (const socket of [...tlsSockets, ...relayClients, ...relayUpstreams, ...blockerSockets]) {
      try { socket.destroy(); } catch { /* ignore */ }
    }
    for (const server of [tlsServer, relayServer, blockerServer]) {
      try { server?.close(); } catch { /* ignore */ }
    }
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch { /* ignore */ }
  }
}
