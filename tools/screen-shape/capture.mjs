// Runs a pinned official OpenCode CLI checkout against a local mock
// OpenAI-compatible endpoint and returns the exact first chat-completions POST.
// The official code renders the prompt, tool schemas, headers and body; this
// file only records bytes and supplies a minimal SSE completion.

import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';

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
      const entry = { method, url, headers, bodyText };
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

export async function captureOfficialRequest({
  officialDir,
  bun,
  tag,
  model = 'deepseek-v4.1-flash-free',
  timeoutMs = 180_000,
}) {
  if (!officialDir || !bun || !tag) throw new Error('officialDir, bun and tag are required');
  if (!fs.existsSync(path.join(officialDir, 'packages/cli/src/index.ts'))) {
    throw new Error(`official CLI entrypoint not found under ${officialDir}`);
  }
  const version = String(tag).replace(/^v/, '');
  if (!/^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/.test(version)) throw new Error(`invalid release tag ${tag}`);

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
  const env = {
    ...process.env,
    HOME: home,
    XDG_CONFIG_HOME: path.join(home, '.config'),
    XDG_DATA_HOME: path.join(home, '.local', 'share'),
    XDG_CACHE_HOME: path.join(home, '.cache'),
    TZ: 'UTC',
    OPENCODE_CONFIG_CONTENT: JSON.stringify(config),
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
  };
  for (const key of ['http_proxy', 'https_proxy', 'all_proxy', 'no_proxy']) delete env[key];
  // Do not inherit session/config hints from the caller's OpenCode environment.
  for (const key of Object.keys(env)) {
    if (/^(OPENCODE|AGENT|AI_AGENT)(_|$)/.test(key)) delete env[key];
  }
  env.OPENCODE_CONFIG_CONTENT = JSON.stringify(config);

  // The CLI spawns `serve` as a child process using the same runtime, so the
  // JSX tsconfig override must be inherited through BUN_OPTIONS rather than a
  // one-off parent CLI flag.
  const tsconfig = [
    path.join(officialDir, 'packages/cli/tsconfig.json'),
    path.join(officialDir, 'packages/tui/tsconfig.json'),
  ].find((candidate) => fs.existsSync(candidate));
  if (tsconfig) {
    env.BUN_OPTIONS = `${env.BUN_OPTIONS || ''} --tsconfig-override ${tsconfig}`.trim();
  }
  const args = [
    path.join(officialDir, 'packages/cli/src/index.ts'),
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
    const child = spawn(bun, args, { cwd: workspace, env, stdio: ['ignore', 'pipe', 'pipe'] });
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
  }
  if (captured.length !== 1) {
    throw new Error(`expected exactly one official chat request, captured ${captured.length}`);
  }
  const request = captured[0];
  return { request, workspace, home, tmpRoot, version, stdout, stderr };
}
