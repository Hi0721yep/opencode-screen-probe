// Runs a pinned official OpenCode release binary against a local mock
// OpenAI-compatible endpoint and returns the exact first chat-completions POST.
// The official binary renders the prompt, tool schemas, headers and body with
// the same release channel/flags as production users; this file only records
// bytes and supplies a minimal SSE completion.

import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, execFileSync } from 'node:child_process';

function sseCompletion(model) {
  const now = Math.floor(Date.now() / 1000);
  const id = 'chatcmpl_screen_shape_probe';
  const events = [
    {
      id, object: 'chat.completion.chunk', created: now, model,
      choices: [{ index: 0, delta: { role: 'assistant', content: 'OK' }, finish_reason: null }],
    },
    {
      id, object: 'chat.completion.chunk', created: now, model,
      choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
    },
    {
      id, object: 'chat.completion.chunk', created: now, model, choices: [],
      usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
    },
  ];
  return events.map((event) => `data: ${JSON.stringify(event)}\n\n`).join('') + 'data: [DONE]\n\n';
}

function startMockServer() {
  const captured = [];
  const server = net.createServer((socket) => {
    let buf = Buffer.alloc(0);
    let handled = false;
    const onData = (chunk) => {
      if (handled) return;
      buf = Buffer.concat([buf, chunk]);
      const headEnd = buf.indexOf('\r\n\r\n');
      if (headEnd < 0) return;
      const headText = buf.subarray(0, headEnd).toString('latin1');
      const lines = headText.split('\r\n');
      const [method, url] = lines[0].split(' ');
      const headers = [];
      let contentLength = 0;
      for (const line of lines.slice(1)) {
        const idx = line.indexOf(':');
        if (idx < 0) continue;
        const name = line.slice(0, idx);
        const value = line.slice(idx + 1).trim();
        headers.push([name, value]);
        if (name.toLowerCase() === 'content-length') contentLength = Number(value) || 0;
      }
      if (buf.length < headEnd + 4 + contentLength) return;
      handled = true;
      const bodyBuffer = buf.subarray(headEnd + 4, headEnd + 4 + contentLength);
      const bodyText = bodyBuffer.toString('utf8');
      let body = null;
      try { body = JSON.parse(bodyText); } catch { /* recorded as text */ }
      const entry = { method, url, rawHead: headText + '\r\n\r\n', headers, bodyText, bodyBytes: bodyBuffer.length };
      if (method === 'POST' && url === '/inference/openai/v1/chat/completions' && body?.stream === true) {
        captured.push(entry);
        const payload = Buffer.from(sseCompletion(String(body.model || 'unknown')), 'utf8');
        socket.write(
          'HTTP/1.1 200 OK\r\n' +
          'content-type: text/event-stream\r\n' +
          'cache-control: no-cache\r\n' +
          `content-length: ${payload.length}\r\n` +
          'connection: close\r\n\r\n',
        );
        socket.end(payload);
      } else {
        const payload = Buffer.from('not found');
        socket.write(
          'HTTP/1.1 404 Not Found\r\n' +
          'content-type: text/plain\r\n' +
          `content-length: ${payload.length}\r\n` +
          'connection: close\r\n\r\n',
        );
        socket.end(payload);
      }
      socket.off('data', onData);
    };
    socket.on('data', onData);
    socket.on('error', () => {});
  });
  return { server, captured };
}

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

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

export async function captureOfficialRequest({
  binary,
  tag,
  model = 'deepseek-v4.1-flash-free',
  timeoutMs = 180_000,
}) {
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
    path: releaseBinary,
    bytes: binaryStat.size,
    sha256: fileSha256(releaseBinary),
    version: reportedVersion,
  };

  const { server, captured } = startMockServer();
  const port = await listen(server);
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-shape-'));
  const home = path.join(tmpRoot, 'home');
  const workspace = path.join(tmpRoot, 'workspace');
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(workspace, { recursive: true });
  // A closed local proxy blocks accidental external model calls if a future
  // official CLI stops honoring the configured model baseURL.
  const blockedProxy = 'http://127.0.0.1:9';

  const config = {
    $schema: 'https://opencode.ai/config.json',
    model: `opencode/${model}`,
    providers: {
      opencode: {
        settings: { baseURL: `http://127.0.0.1:${port}/inference/openai/v1`, apiKey: 'public' },
        models: { [model]: {} },
      },
    },
  };
  const env = {};
  for (const [key, value] of Object.entries(process.env)) {
    // Do not inherit session/config hints from the caller's OpenCode environment.
    if (/^(OPENCODE|AGENT|AI_AGENT)(_|$)/.test(key)) continue;
    if (['http_proxy', 'https_proxy', 'all_proxy', 'no_proxy', 'BUN_OPTIONS'].includes(key)) continue;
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
    HTTP_PROXY: blockedProxy,
    HTTPS_PROXY: blockedProxy,
    ALL_PROXY: blockedProxy,
    NO_PROXY: '127.0.0.1,localhost',
    NO_COLOR: '1',
    CI: '1',
  });

  const cliArgs = [
    'run',
    '--model', `opencode/${model}`,
    '--title', 'Screen shape probe',
    '--format', 'json',
    'Reply with exactly: OK',
  ];

  let stdout = '';
  let stderr = '';
  let exitCode = null;
  let signal = null;
  let timedOut = false;
  try {
    const child = spawn(releaseBinary, cliArgs, { cwd: workspace, env, stdio: ['ignore', 'pipe', 'pipe'] });
    child.stdout.on('data', (chunk) => { stdout = (stdout + chunk.toString()).slice(-32768); });
    child.stderr.on('data', (chunk) => { stderr = (stderr + chunk.toString()).slice(-32768); });
    const timer = setTimeout(() => {
      timedOut = true;
      try { child.kill('SIGKILL'); } catch { /* ignore */ }
    }, timeoutMs);
    const exited = new Promise((resolve) => child.once('exit', (code, sig) => resolve({ code, sig })));
    const result = await exited;
    clearTimeout(timer);
    exitCode = result.code;
    signal = result.sig;
    if (timedOut) throw new Error(`official CLI capture timed out after ${timeoutMs}ms`);
    if (exitCode !== 0) {
      throw new Error(`official CLI exited with ${exitCode}: ${stderr.slice(-1200) || stdout.slice(-1200)}`);
    }
  } finally {
    server.close();
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch { /* ignore */ }
  }
  if (captured.length !== 1) {
    throw new Error(`expected exactly one official chat request, captured ${captured.length}`);
  }
  const request = captured[0];
  return {
    request,
    workspace,
    home,
    tmpRoot,
    version,
    stdout,
    stderr,
    mode: 'release-binary',
    binaryInfo,
  };
}
