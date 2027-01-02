// Capture the official release binary's version-sensitive helper requests
// (session title and conversation compaction) through a loopback OpenAI-
// compatible mock. The binary is started as a local `serve` process and driven
// through its public HTTP API; no external network traffic is possible because
// the model base URL points at 127.0.0.1 and all proxy variables point at a
// closed local port.

import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';

const MAIN_PROMPT = 'Reply with exactly: OK';
const FOLLOWUP_PROMPT = 'Reply with exactly: OK again';
const COMPACTION_SUMMARY = [
  '## Objective',
  '- Reply OK',
  '',
  '## Requirements',
  '- (none)',
  '',
  '## Decisions',
  '- (none)',
  '',
  '## Work State',
  '### Completed',
  '- (none)',
  '### Active',
  '- (none)',
  '### Blocked',
  '- (none)',
  '',
  '## Next Move',
  '1. (none)',
  '',
  '## Relevant Files',
  '- (none)',
  '',
  '## Important Context',
  '- (none)',
].join('\n');

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function sseCompletion(model, content) {
  const now = Math.floor(Date.now() / 1000);
  const id = 'chatcmpl_contract_probe';
  const events = [
    {
      id, object: 'chat.completion.chunk', created: now, model,
      choices: [{ index: 0, delta: { role: 'assistant', content }, finish_reason: null }],
    },
    {
      id, object: 'chat.completion.chunk', created: now, model,
      choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
    },
    {
      id, object: 'chat.completion.chunk', created: now, model, choices: [],
      usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 },
    },
  ];
  return events.map((event) => `data: ${JSON.stringify(event)}\n\n`).join('') + 'data: [DONE]\n\n';
}

function messageText(content) {
  if (typeof content === 'string') return content;
  if (!Array.isArray(content)) return '';
  let out = '';
  for (const part of content) {
    if (!part || typeof part !== 'object') continue;
    if (typeof part.text === 'string') out += `\n${part.text}`;
    else if (typeof part.content === 'string') out += `\n${part.content}`;
  }
  return out;
}

function isCompactionPromptRequest(body) {
  const messages = Array.isArray(body?.messages) ? body.messages : [];
  const last = [...messages].reverse().find((message) => message?.role === 'user');
  const text = messageText(last?.content);
  return text.includes('You MUST use this format for your response') ||
    text.includes('You MUST summarize the conversation above') ||
    text.includes('Update the existing checkpoint in the conversation above');
}

function startMockModelServer() {
  const requests = [];
  const sockets = new Set();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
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
      const entry = {
        method, url, headers, bodyText, body,
        bodyBytes: bodyBuffer.length,
        receivedAt: Date.now(),
      };
      const isChat = method === 'POST' && url === '/inference/openai/v1/chat/completions' &&
        body?.stream === true;
      if (isChat) {
        requests.push(entry);
        let content = 'OK';
        if (isCompactionPromptRequest(body)) content = COMPACTION_SUMMARY;
        const payload = Buffer.from(sseCompletion(String(body.model || 'unknown'), content), 'utf8');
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
  return {
    server,
    requests,
    close() {
      for (const socket of sockets) {
        try { socket.destroy(); } catch { /* ignore */ }
      }
      server.close();
    },
  };
}

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

function isolatedEnv(home, workspace, model, modelPort) {
  const config = {
    $schema: 'https://opencode.ai/config.json',
    model: `opencode/${model}`,
    providers: {
      opencode: {
        settings: { baseURL: `http://127.0.0.1:${modelPort}/inference/openai/v1`, apiKey: 'public' },
        models: { [model]: {} },
      },
    },
  };
  const env = {};
  for (const [key, value] of Object.entries(process.env)) {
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
    HTTP_PROXY: 'http://127.0.0.1:9',
    HTTPS_PROXY: 'http://127.0.0.1:9',
    ALL_PROXY: 'http://127.0.0.1:9',
    NO_PROXY: '127.0.0.1,localhost',
    NO_COLOR: '1',
    CI: '1',
  });
  return env;
}

async function waitFor(predicate, timeoutMs, label, intervalMs = 100) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = predicate();
    if (value) return value;
    if (Date.now() >= deadline) throw new Error(`timed out waiting for ${label} after ${timeoutMs}ms`);
    await sleep(intervalMs);
  }
}

export async function captureRewriteContract({
  binary,
  tag,
  model = 'deepseek-v4.1-flash-free',
  timeoutMs = 120_000,
}) {
  if (!tag) throw new Error('tag is required');
  if (!binary) throw new Error('official release binary is required');
  const releaseBinary = path.resolve(binary);
  if (!fs.existsSync(releaseBinary)) throw new Error(`official release binary not found: ${releaseBinary}`);

  const mock = startMockModelServer();
  const modelPort = await listen(mock.server);
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-contract-'));
  const home = path.join(tmpRoot, 'home');
  const workspace = path.join(tmpRoot, 'workspace');
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(workspace, { recursive: true });

  let serverOut = '';
  let child = null;
  const exitState = { code: null, signal: null };
  try {
    const port = await freePort();
    const env = isolatedEnv(home, workspace, model, modelPort);
    child = spawn(releaseBinary, ['serve', '--hostname', '127.0.0.1', '--port', String(port)], {
      cwd: workspace, env, stdio: ['ignore', 'pipe', 'pipe'],
    });
    child.stdout.on('data', (chunk) => { serverOut = (serverOut + chunk.toString()).slice(-16384); });
    child.stderr.on('data', (chunk) => { serverOut = (serverOut + chunk.toString()).slice(-16384); });
    child.once('exit', (code, signal) => {
      exitState.code = code;
      exitState.signal = signal;
    });

    const parsed = await waitFor(() => {
      if (exitState.code !== null && exitState.code !== 0) {
        throw new Error(`official serve exited early with ${exitState.code}: ${serverOut.slice(-800)}`);
      }
      const password = /server password\s+(\S+)/.exec(serverOut)?.[1] || '';
      const listening = /server listening on\s+http:\/\/127\.0\.0\.1:(\d+)/.exec(serverOut)?.[1] || '';
      if (!password || !listening) return null;
      return { password, port: Number(listening) };
    }, Math.min(timeoutMs, 60_000), 'official serve startup');

    const base = `http://127.0.0.1:${parsed.port}`;
    const auth = `Basic ${Buffer.from(`opencode:${parsed.password}`).toString('base64')}`;
    const api = async (method, pathname, body) => {
      const res = await fetch(`${base}${pathname}`, {
        method,
        headers: { authorization: auth, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        signal: AbortSignal.timeout(30_000),
      });
      if (!res.ok) {
        throw new Error(`official serve API ${method} ${pathname} failed with HTTP ${res.status}: ${(await res.text()).slice(0, 400)}`);
      }
      return res;
    };
    await waitFor(() => mock.requests.length === 0, 1000, 'initial idle', 200).catch(() => {});
    const createdRes = await api('POST', '/api/session', {
      model: { providerID: 'opencode', id: model },
      location: { directory: workspace },
    });
    const created = await createdRes.json();
    const sessionID = created?.data?.id;
    if (typeof sessionID !== 'string' || !sessionID) {
      throw new Error('official serve did not return a session id for contract capture');
    }

    const promptAndWait = async (text) => {
      await api('POST', `/api/session/${sessionID}/prompt`, { text, delivery: 'queue' });
      await api('POST', `/api/experimental/session/${sessionID}/wait`);
    };
    const waitForRequestCount = async (predicate, label) => {
      const deadline = Date.now() + 10_000;
      for (;;) {
        const found = predicate();
        if (found) return found;
        if (Date.now() >= deadline) throw new Error(`official serve produced no ${label} request within 10s`);
        await sleep(100);
      }
    };

    await promptAndWait(MAIN_PROMPT);
    const titleRequest = await waitForRequestCount(
      () => mock.requests.find((entry) => entry.body && !Array.isArray(entry.body.tools)),
      'title helper',
    );
    const mainRequest = mock.requests.find((entry) => entry !== titleRequest && Array.isArray(entry.body?.tools));
    if (!mainRequest) throw new Error('official serve produced no main chat request with tools');

    const compactionStart = mock.requests.length;
    await api('POST', `/api/session/${sessionID}/compact`, {});
    await api('POST', `/api/experimental/session/${sessionID}/wait`);
    const compactionInitialRequest = await waitForRequestCount(
      () => mock.requests.slice(compactionStart).find((entry) => entry.body && Array.isArray(entry.body.tools)),
      'initial compaction',
    );

    await promptAndWait(FOLLOWUP_PROMPT);
    const compactionUpdateStart = mock.requests.length;
    await api('POST', `/api/session/${sessionID}/compact`, {});
    await api('POST', `/api/experimental/session/${sessionID}/wait`);
    const compactionUpdateRequest = await waitForRequestCount(
      () => mock.requests.slice(compactionUpdateStart).find((entry) => entry.body && Array.isArray(entry.body.tools)),
      'update compaction',
    );

    return {
      workspace,
      home,
      tmpRoot,
      version: String(tag).replace(/^v/, ''),
      mode: 'release-serve-contract',
      mainRequest,
      titleRequest,
      compactionInitialRequest,
      compactionUpdateRequest,
      requests: mock.requests,
    };
  } finally {
    if (child && exitState.code === null && exitState.signal === null) {
      try { child.kill('SIGKILL'); } catch { /* ignore */ }
    }
    mock.close();
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch { /* ignore */ }
  }
}
