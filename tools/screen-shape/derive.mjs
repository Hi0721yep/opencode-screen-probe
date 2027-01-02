#!/usr/bin/env node
// Derive the screening request shape from the pinned official OpenCode release
// binary. The released binary renders the prompt, tool schemas, headers and
// body with the same channel/flags as production users; this script sanitizes
// dynamic values (IDs, date, local home/workspace paths) into placeholders or
// canonical values and validates the resulting immutable shape artifact.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { captureOfficialRequest } from './capture.mjs';
import { captureRewriteContract } from './capture-contract.mjs';
import { buildRewriteProfile } from './rewrite-profile.mjs';
import { validateScreenShape, SCREEN_SHAPE_MAX_BYTES } from './validate.mjs';

const DEFAULT_MODEL = 'deepseek-v4.1-flash-free';
const CANONICAL_HOME = '/home/user';
const TRANSPORT_HEADERS = new Set([
  'host', 'content-length', 'connection', 'accept-encoding', 'accept', 'transfer-encoding',
]);
const EXPECTED_TRANSPORT_TAIL = ['connection', 'accept', 'host', 'accept-encoding', 'content-length'];

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const key = arg.slice(2);
    const value = argv[i + 1];
    if (value === undefined || value.startsWith('--')) throw new Error(`missing value for --${key}`);
    args[key] = value;
    i++;
  }
  return args;
}

function git(officialDir, ...args) {
  return execFileSync('git', ['-C', officialDir, ...args], { encoding: 'utf8' }).trim();
}

function sha1Hex(text) {
  return crypto.createHash('sha1').update(text).digest('hex');
}

function sha256Hex(text) {
  return crypto.createHash('sha256').update(text).digest('hex');
}

function replaceAll(text, needle, replacement) {
  if (!needle) return text;
  return text.split(needle).join(replacement);
}

function sanitizePrompt(text, { home, workspace, tmpRoot }) {
  let out = text;
  out = replaceAll(out, workspace, '{{oc_workspace}}');
  out = replaceAll(out, home, CANONICAL_HOME);
  out = replaceAll(out, tmpRoot, CANONICAL_HOME);
  out = out.replace(
    /Today's date: [A-Z][a-z]{2} [A-Z][a-z]{2} \d{2} \d{4}/g,
    "Today's date: {{oc_date}}",
  );
  if (!out.includes('{{oc_workspace}}')) {
    throw new Error('sanitized prompt does not reference the {{oc_workspace}} placeholder');
  }
  const hostHome = os.homedir();
  for (const forbidden of [home, workspace, tmpRoot, hostHome.length > 1 ? hostHome : '', '/tmp/opencode-shape-']) {
    if (forbidden && out.includes(forbidden)) throw new Error(`sanitized prompt still contains ${forbidden}`);
  }
  return out;
}

function normalizeHeaders(rawHeaders, { version, workspace, bodyBytes }) {
  const headers = [];
  const transportSeen = [];
  const capturedProjectId = sha1Hex(`directory:${workspace}`);
  let sawProject = false;
  for (const [name, value] of rawHeaders) {
    const lower = name.toLowerCase();
    if (TRANSPORT_HEADERS.has(lower)) {
      // Transport headers are rebuilt by the runtime in the exact order and
      // casing emitted by the official Bun HTTP client. Fail loudly if a new
      // release changes them instead of silently sending stale bytes.
      transportSeen.push(lower);
      if (lower === 'connection' && value !== 'keep-alive') {
        throw new Error(`unexpected official Connection header: ${value}`);
      }
      if (lower === 'accept' && value !== '*/*') {
        throw new Error(`unexpected official Accept header: ${value}`);
      }
      if (lower === 'accept-encoding' && value !== 'gzip, deflate, br, zstd') {
        throw new Error(`unexpected official Accept-Encoding header: ${value}`);
      }
      if (lower === 'content-length' && Number(value) !== bodyBytes) {
        throw new Error(`official Content-Length ${value} does not match captured body bytes ${bodyBytes}`);
      }
      if (lower === 'host' && !/^(?:127\.0\.0\.1|localhost):\d+$/.test(value)) {
        throw new Error(`unexpected official mock Host header: ${value}`);
      }
      continue;
    }
    let nextValue = value;
    if (lower === 'user-agent') {
      if (!/^opencode\/[^/\s]+\/[^/\s]+\/cli$/.test(nextValue)) throw new Error(`unexpected official User-Agent: ${nextValue}`);
      const expected = `opencode/latest/${version}/cli`;
      if (nextValue !== expected) {
        throw new Error(`official release User-Agent mismatch: got ${nextValue}, expected ${expected}`);
      }
    } else if (lower === 'b3') {
      if (!/^[0-9a-f]{32}-[0-9a-f]{16}-1-[0-9a-f]{16}$/.test(nextValue)) {
        throw new Error(`unexpected official b3 header format: ${nextValue}`);
      }
      nextValue = '{{oc_trace_id}}-{{oc_span_id}}-1-{{oc_parent_span_id}}';
    } else if (lower === 'traceparent') {
      if (!/^00-[0-9a-f]{32}-[0-9a-f]{16}-01$/.test(nextValue)) {
        throw new Error(`unexpected official traceparent header format: ${nextValue}`);
      }
      nextValue = '00-{{oc_trace_id}}-{{oc_span_id}}-01';
    } else if (lower === 'x-opencode-project') {
      sawProject = true;
      // A clean non-git workspace derives its project ID from the directory
      // path. Failing here rejects a workspace nested inside a repo (where git
      // remote/root-commit identity would replace this value).
      if (nextValue !== capturedProjectId) {
        throw new Error(`captured project id ${nextValue} does not match clean workspace id ${capturedProjectId}`);
      }
      nextValue = '{{oc_project_id}}';
    } else if (['x-opencode-session', 'x-opencode-session-id', 'x-session-affinity', 'x-session-id'].includes(lower)) {
      nextValue = '{{oc_session_id}}';
    } else if (lower === 'authorization') {
      if (nextValue !== 'Bearer public') throw new Error('official free-tier Authorization changed');
    }
    headers.push({ name, value: nextValue });
  }
  if (!sawProject) throw new Error('captured request is missing x-opencode-project');
  if (transportSeen.join(',') !== EXPECTED_TRANSPORT_TAIL.join(',')) {
    throw new Error(`official transport header tail changed: ${transportSeen.join(',')}`);
  }
  return headers;
}

function shapeIdFor(shape) {
  const hashable = {
    ...shape,
    source: { ...shape.source, generatedAt: undefined },
  };
  return `ocshape_${sha256Hex(JSON.stringify(hashable)).slice(0, 16)}`;
}

function emitDefaultModule(shapePath, outputPath) {
  const raw = JSON.parse(fs.readFileSync(shapePath, 'utf8'));
  const checked = validateScreenShape(raw);
  if (!checked.ok) throw new Error(`cannot emit invalid fallback: ${checked.errors.join('; ')}`);
  const js = [
    '// Generated by tools/screen-shape/derive.mjs. Do not edit by hand.',
    `// Source: ${raw.source.repo} ${raw.source.tag} (${raw.source.commit}), ${raw.source.license}.`,
    `export const DEFAULT_SCREEN_SHAPE = ${JSON.stringify(raw, null, 2)};`,
    '',
  ].join('\n');
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.writeFileSync(outputPath, js);
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const tag = args.tag;
  const outPath = args.out;
  const model = args.model || DEFAULT_MODEL;
  const generatedAt = args['generated-at'] || new Date().toISOString();
  if (!args.binary || !tag || !outPath) {
    throw new Error('usage: derive.mjs --binary <official-release-binary> --tag <vX.Y.Z> --out <shape.json> [--official-dir <checkout> | --commit <sha>] [--emit-default <js>]');
  }
  if (!/^v\d+\.\d+\.\d+$/.test(tag)) throw new Error(`only stable release tags are supported, got ${tag}`);

  const expectedVersion = tag.replace(/^v/, '');
  let commit;
  if (args['official-dir']) {
    const officialDir = path.resolve(args['official-dir']);
    const pkg = JSON.parse(fs.readFileSync(path.join(officialDir, 'package.json'), 'utf8'));
    if (pkg.version !== expectedVersion) {
      throw new Error(`official checkout version ${pkg.version} does not match tag ${tag}`);
    }
    commit = git(officialDir, 'rev-parse', 'HEAD');
  } else if (args.commit) {
    commit = args.commit;
  } else {
    throw new Error('either --official-dir or --commit is required');
  }
  if (!/^[0-9a-f]{40}$/.test(commit)) throw new Error(`invalid official commit ${commit}`);

  const binary = path.resolve(args.binary);
  const captured = await captureOfficialRequest({ binary, tag, model });
  const contractCaptured = await captureRewriteContract({ binary, tag, model });
  const { request, workspace, home, tmpRoot, version, mode, binaryInfo } = captured;
  const body = JSON.parse(request.bodyText);
  if (request.method !== 'POST' || request.url !== '/inference/openai/v1/chat/completions') {
    throw new Error(`unexpected official request line: ${request.method} ${request.url}`);
  }
  if (!Array.isArray(body.messages) || body.messages.length !== 2 ||
      body.messages[0].role !== 'system' || body.messages[1].role !== 'user') {
    throw new Error('unexpected official message layout');
  }
  if (body.model !== model) throw new Error(`official request used model ${body.model}, expected ${model}`);
  if (!Array.isArray(body.tools) || body.tools.length === 0) throw new Error('official request had no tools');
  if (body.stream !== true || body.stream_options?.include_usage !== true) {
    throw new Error('official request did not include streaming usage');
  }
  if (!Number.isInteger(body.max_completion_tokens) || body.max_completion_tokens <= 0) {
    throw new Error('official request did not include max_completion_tokens');
  }

  const system = sanitizePrompt(body.messages[0].content, { home, workspace, tmpRoot });
  if (!system.includes('{{oc_date}}')) throw new Error('official prompt date placeholder was not inserted');
  const rewrite = buildRewriteProfile({
    systemTemplate: system,
    rawHeaders: request.headers,
    titleRequest: contractCaptured.titleRequest,
    compactionInitialRequest: contractCaptured.compactionInitialRequest,
    compactionUpdateRequest: contractCaptured.compactionUpdateRequest,
  });
  const normalizedBody = {
    ...body,
    messages: [
      { ...body.messages[0], content: system },
      { ...body.messages[1] },
    ],
  };
  const bodyText = JSON.stringify(normalizedBody);
  const hostHome = os.homedir();
  for (const forbidden of [home, workspace, tmpRoot, hostHome.length > 1 ? hostHome : '', '/tmp/opencode-shape-']) {
    if (bodyText.includes(forbidden)) throw new Error(`sanitized body still contains ${forbidden}`);
  }
  if (/Provider ID:\s*capture\b/.test(system)) {
    throw new Error('legacy capture markers leaked into generated prompt');
  }

  const shape = {
    schemaVersion: 1,
    shapeId: '',
    source: {
      repo: 'anomalyco/opencode',
      tag,
      commit,
      license: 'MIT',
      generatedAt,
    },
    target: {
      model,
      provider: 'opencode',
      protocol: 'openai-chat',
    },
    request: {
      method: 'POST',
      host: 'opencode.ai',
      path: '/inference/openai/v1/chat/completions',
      headers: normalizeHeaders(request.headers, {
        version,
        workspace,
        bodyBytes: request.bodyBytes ?? Buffer.byteLength(request.bodyText, 'utf8'),
      }),
      body: normalizedBody,
    },
    rewrite,
  };
  shape.shapeId = shapeIdFor(shape);
  const bytes = Buffer.byteLength(JSON.stringify(shape), 'utf8');
  if (bytes > SCREEN_SHAPE_MAX_BYTES) throw new Error(`shape is ${bytes} bytes, above ${SCREEN_SHAPE_MAX_BYTES}`);
  const checked = validateScreenShape(shape);
  if (!checked.ok) throw new Error(`derived shape failed validation: ${checked.errors.slice(0, 12).join('; ')}`);
  fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(shape, null, 2) + '\n');
  if (args['emit-default']) emitDefaultModule(outPath, path.resolve(args['emit-default']));
  console.log(JSON.stringify({
    shapeId: shape.shapeId,
    tag,
    commit,
    mode,
    binarySha256: binaryInfo?.sha256 || null,
    bytes,
    headers: shape.request.headers.length,
    tools: shape.request.body.tools.length,
    systemChars: system.length,
    maxCompletionTokens: shape.request.body.max_completion_tokens,
    rewriteProfile: rewrite.schemaVersion === 1,
    out: outPath,
  }));
}

main().catch((err) => {
  console.error(err?.stack || String(err));
  process.exit(1);
});
