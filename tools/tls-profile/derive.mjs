#!/usr/bin/env node
// Method A TLS profile derivation:
// OpenCode stable release tag -> Bun version pin -> Bun BoringSSL commit -> BoringSSL defaults.
// Only pinned tags/commits are fetched; no main/dev branches.

import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { parseBoringSslProfile } from './parse-boringssl.mjs';
import { captureClientHello, captureResumedClientHello } from './capture.mjs';
import {
  parseClientHelloRecord, normalizeClientHello, normalizeResumedClientHello,
  extractClientHelloDynamics, validateClientHelloTemplate, templateServerName,
  templateAlpnProtocols,
} from '../../shared/tls/client-hello-template.js';
import { computeProfileHash, validateProfile } from '../../shared/profile.js';

const USER_AGENT = 'cf-pages-egress-tls-profile/1';
const BORINGSSL_FILES = [
  'include/openssl/ssl.h',
  'ssl/internal.h',
  'ssl/ssl_cipher.cc',
  'ssl/handshake_client.cc',
  'ssl/ssl_lib.cc',
];

function sha256Hex(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function fetchText(url, { fetchImpl = fetch, headers = {}, retries = 3 } = {}) {
  let lastError = null;
  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      const res = await fetchImpl(url, { headers: { 'User-Agent': USER_AGENT, ...headers } });
      if (res.ok) return await res.text();
      const status = res.status;
      lastError = new Error(`HTTP ${status} fetching ${url}`);
      if (status !== 429 && status < 500) break;
    } catch (err) {
      lastError = new Error(`fetch failed for ${url}: ${err?.message || err}`);
    }
    if (attempt < retries) await sleep(200 * attempt);
  }
  throw lastError || new Error(`Failed to fetch ${url}`);
}

export async function parseOpencodePins(opencodeTag, { fetchImpl = fetch } = {}) {
  if (typeof opencodeTag !== 'string' || !/^v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$/.test(opencodeTag)) {
    throw new Error(`opencodeTag must be a pinned release tag, got ${JSON.stringify(opencodeTag)}`);
  }
  const base = `https://raw.githubusercontent.com/anomalyco/opencode/${encodeURIComponent(opencodeTag)}`;
  const pkgText = await fetchText(`${base}/package.json`, { fetchImpl });
  let pkg;
  try { pkg = JSON.parse(pkgText); } catch { throw new Error('OpenCode package.json is not valid JSON'); }
  const pm = typeof pkg.packageManager === 'string' ? /^bun@(\d+\.\d+\.\d+)$/.exec(pkg.packageManager.trim()) : null;
  if (!pm) throw new Error(`OpenCode package.json packageManager is not bun@x.y.z (${JSON.stringify(pkg.packageManager)})`);
  const packageBun = pm[1];

  const releaseText = await fetchText(`${base}/.github/workflows/release.yml`, { fetchImpl });
  const bunVersionMatches = [...releaseText.matchAll(/\bbun-version:\s*["']?(\d+\.\d+\.\d+)["']?/g)].map((m) => m[1]);
  const compileMatches = [...releaseText.matchAll(/\bBUN_COMPILE_RELEASE:\s*["']?bun-v(\d+\.\d+\.\d+)["']?/g)].map((m) => m[1]);
  const waVersions = [...new Set(bunVersionMatches)];
  const compileVersions = [...new Set(compileMatches)];
  if (waVersions.length !== 1 || compileVersions.length !== 1) {
    throw new Error(`OpenCode release workflow Bun pins ambiguous: bun-version=${JSON.stringify(waVersions)} BUN_COMPILE_RELEASE=${JSON.stringify(compileVersions)}`);
  }
  if (waVersions[0] !== packageBun || compileVersions[0] !== packageBun) {
    throw new Error(`OpenCode Bun pin mismatch: packageManager=bun@${packageBun}, bun-version=${waVersions[0]}, BUN_COMPILE_RELEASE=bun-v${compileVersions[0]}`);
  }
  return { opencodeTag, bunVersion: packageBun, packageJsonText: pkgText, releaseWorkflowText: releaseText };
}

export async function parseBunBoringSslCommit(bunVersion, { fetchImpl = fetch } = {}) {
  if (!/^\d+\.\d+\.\d+$/.test(bunVersion)) throw new Error(`invalid Bun version ${bunVersion}`);
  const url = `https://raw.githubusercontent.com/oven-sh/bun/bun-v${bunVersion}/scripts/build/deps/boringssl.ts`;
  const text = await fetchText(url, { fetchImpl });
  const commits = [...new Set([...text.matchAll(/BORINGSSL_COMMIT\s*=\s*["']([0-9a-f]{40})["']/g)].map((m) => m[1]))];
  if (commits.length !== 1) {
    throw new Error(`Bun ${bunVersion} BORINGSSL_COMMIT pin expected exactly one 40-hex commit, found ${commits.length}`);
  }
  return { boringsslCommit: commits[0], bunFileText: text };
}

function bytesEqual(left, right) {
  if (!left || !right || left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i++) diff |= left[i] ^ right[i];
  return diff === 0;
}

function sameTemplate(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

export async function captureStableClientHello({
  binary, tag, captureImpl = captureClientHello, timeoutMs = 180_000,
} = {}) {
  if (!binary) throw new Error('official release binary is required to capture the TLS ClientHello');
  const captures = [];
  for (let i = 0; i < 2; i++) {
    const result = await captureImpl({ binary, tag, timeoutMs });
    if (!(result?.record instanceof Uint8Array)) throw new Error('ClientHello capture did not return a TLS record');
    if (!result?.binaryInfo) throw new Error('ClientHello capture did not return official binary metadata');
    const parsed = parseClientHelloRecord(result.record);
    const template = normalizeClientHello(parsed);
    captures.push({
      template,
      parsed,
      dynamics: extractClientHelloDynamics(parsed),
      binaryInfo: result.binaryInfo,
      record: result.record,
    });
  }
  if (!sameTemplate(captures[0].template, captures[1].template)) {
    throw new Error('official binary ClientHello changed between two independent captures; refusing to derive a non-deterministic template');
  }
  for (const field of ['package', 'version', 'bytes', 'sha256']) {
    if (captures[0].binaryInfo[field] !== captures[1].binaryInfo[field]) {
      throw new Error(`official binary metadata field ${field} changed between captures`);
    }
  }
  const first = captures[0];
  const second = captures[1];
  if (bytesEqual(first.dynamics.clientRandom, second.dynamics.clientRandom)) {
    throw new Error('official ClientHello client_random did not change between captures');
  }
  if (first.template.sessionIdLength > 0 &&
      bytesEqual(first.dynamics.sessionId, second.dynamics.sessionId)) {
    throw new Error('official ClientHello session_id did not change between captures');
  }
  if (first.dynamics.keyShares.size === 0) {
    throw new Error('official ClientHello did not contain key_share entries');
  }
  for (const [group, firstShare] of first.dynamics.keyShares) {
    const secondShare = second.dynamics.keyShares.get(group);
    if (!secondShare || bytesEqual(firstShare, secondShare)) {
      throw new Error(`official ClientHello key share for group 0x${group.toString(16)} did not change between captures`);
    }
  }
  return {
    template: first.template,
    binaryInfo: { ...first.binaryInfo },
    record: first.record,
    captures: 2,
  };
}

export async function captureStableResumedClientHello({
  binary, tag, clientHello, captureImpl = captureResumedClientHello, timeoutMs = 180_000,
} = {}) {
  if (!binary) throw new Error('official release binary is required to capture the resumed TLS ClientHello');
  if (!clientHello) throw new Error('fresh ClientHello template is required to verify resumed ClientHello');
  const templateErrors = validateClientHelloTemplate(clientHello);
  if (templateErrors.length) {
    throw new Error(`invalid fresh ClientHello template: ${templateErrors.join('; ')}`);
  }
  if (templateServerName(clientHello) !== 'opencode.ai') {
    throw new Error(`fresh ClientHello template SNI must be opencode.ai, got ${JSON.stringify(templateServerName(clientHello))}`);
  }
  if (!templateAlpnProtocols(clientHello).includes('http/1.1')) {
    throw new Error('fresh ClientHello template ALPN must include http/1.1');
  }
  const captures = [];
  for (let i = 0; i < 2; i++) {
    const result = await captureImpl({ binary, tag, timeoutMs });
    if (!(result?.record instanceof Uint8Array)) throw new Error('resumed ClientHello capture did not return a TLS record');
    if (!result?.binaryInfo) throw new Error('resumed ClientHello capture did not return official binary metadata');
    if (result.freshSeen === false) throw new Error('resumed ClientHello capture did not observe a fresh handshake first');
    const parsed = parseClientHelloRecord(result.record);
    const resumed = normalizeResumedClientHello(parsed, { serverName: 'opencode.ai' });
    if (resumed.captureServerName !== 'localhost') {
      throw new Error(`resumed ClientHello capture SNI must be localhost, got ${JSON.stringify(resumed.captureServerName)}`);
    }
    if (!sameTemplate(resumed.template, clientHello)) {
      const freshExt = clientHello.extensions.map((ext) => `0x${ext.type.toString(16)}`).join(',');
      const resumedExt = resumed.template.extensions.map((ext) => `0x${ext.type.toString(16)}`).join(',');
      throw new Error(
        'official resumed ClientHello static fields differ from the fresh ClientHello template ' +
        `(fresh extensions=${freshExt}; resumed extensions=${resumedExt})`,
      );
    }
    captures.push({
      parsed,
      resumed,
      binaryInfo: result.binaryInfo,
    });
  }
  for (const field of ['package', 'version', 'bytes', 'sha256']) {
    if (captures[0].binaryInfo[field] !== captures[1].binaryInfo[field]) {
      throw new Error(`official binary metadata field ${field} changed between resumed captures`);
    }
  }
  const first = captures[0];
  const second = captures[1];
  if (bytesEqual(first.parsed.clientRandom, second.parsed.clientRandom)) {
    throw new Error('official resumed ClientHello client_random did not change between captures');
  }
  if (first.parsed.sessionId.length > 0 &&
      bytesEqual(first.parsed.sessionId, second.parsed.sessionId)) {
    throw new Error('official resumed ClientHello session_id did not change between captures');
  }
  const firstDynamics = extractClientHelloDynamics(first.parsed);
  const secondDynamics = extractClientHelloDynamics(second.parsed);
  if (firstDynamics.keyShares.size === 0) {
    throw new Error('official resumed ClientHello did not contain key_share entries');
  }
  for (const [group, firstShare] of firstDynamics.keyShares) {
    const secondShare = secondDynamics.keyShares.get(group);
    if (!secondShare || bytesEqual(firstShare, secondShare)) {
      throw new Error(`official resumed ClientHello key share for group 0x${group.toString(16)} did not change between captures`);
    }
  }
  if (bytesEqual(first.resumed.psk.ticket, second.resumed.psk.ticket)) {
    throw new Error('official resumed ClientHello PSK ticket did not change between captures');
  }
  if (bytesEqual(first.resumed.psk.binder, second.resumed.psk.binder)) {
    throw new Error('official resumed ClientHello PSK binder did not change between captures');
  }
  return {
    binaryInfo: { ...first.binaryInfo },
    captures: 2,
    hashNames: [first.resumed.psk.hashName, second.resumed.psk.hashName],
  };
}

export async function deriveProfile({
  opencodeTag, hardwareVariant = 'aes_hardware', fetchImpl = fetch,
  binary = null, binaryInfo = null, clientHello = null, captureImpl = captureClientHello,
  resumedCaptureImpl = captureResumedClientHello,
} = {}) {
  const pins = await parseOpencodePins(opencodeTag, { fetchImpl });
  const bunPin = await parseBunBoringSslCommit(pins.bunVersion, { fetchImpl });
  const files = {};
  const sourceFiles = [];
  for (const path of BORINGSSL_FILES) {
    const url = `https://raw.githubusercontent.com/oven-sh/boringssl/${bunPin.boringsslCommit}/${path}`;
    const text = await fetchText(url, { fetchImpl });
    files[path] = text;
    sourceFiles.push({ path, sha256: sha256Hex(text), bytes: new TextEncoder().encode(text).length });
  }
  const parsed = parseBoringSslProfile(files, { hardwareVariant });
  let template = null;
  let capturedBinaryInfo = binaryInfo;
  if (clientHello !== null && clientHello !== undefined) {
    if (clientHello instanceof Uint8Array) {
      template = normalizeClientHello(parseClientHelloRecord(clientHello));
    } else {
      template = clientHello;
      const templateErrors = validateClientHelloTemplate(template);
      if (templateErrors.length) throw new Error(`invalid clientHello template: ${templateErrors.join('; ')}`);
    }
  } else if (binary) {
    const captured = await captureStableClientHello({
      binary, tag: opencodeTag, captureImpl,
    });
    template = captured.template;
    capturedBinaryInfo = captured.binaryInfo;
    const resumed = await captureStableResumedClientHello({
      binary, tag: opencodeTag, clientHello: template, captureImpl: resumedCaptureImpl,
    });
    for (const field of ['package', 'version', 'bytes', 'sha256']) {
      if (resumed.binaryInfo[field] !== capturedBinaryInfo[field]) {
        throw new Error(`official binary metadata field ${field} changed between fresh and resumed captures`);
      }
    }
  }
  if (template) {
    if (!capturedBinaryInfo) {
      throw new Error('schemaVersion 2 profile derivation requires official binary metadata');
    }
    if (capturedBinaryInfo.version !== opencodeTag.replace(/^v/, '')) {
      throw new Error(`official binary version ${capturedBinaryInfo.version} does not match tag ${opencodeTag}`);
    }
    if (templateServerName(template) !== 'opencode.ai') {
      throw new Error(`captured ClientHello SNI must be opencode.ai, got ${JSON.stringify(templateServerName(template))}`);
    }
    if (!templateAlpnProtocols(template).includes('http/1.1')) {
      throw new Error('captured ClientHello ALPN must include http/1.1');
    }
  }
  const source = {
    opencodeRepo: 'anomalyco/opencode',
    opencodeTag: pins.opencodeTag,
    bunRepo: 'oven-sh/bun',
    bunVersion: pins.bunVersion,
    bunTag: `bun-v${pins.bunVersion}`,
    boringsslRepo: 'oven-sh/boringssl',
    boringsslCommit: bunPin.boringsslCommit,
    files: sourceFiles,
  };
  if (capturedBinaryInfo) {
    source.opencodeBinary = {
      package: capturedBinaryInfo.package,
      version: capturedBinaryInfo.version,
      bytes: capturedBinaryInfo.bytes,
      sha256: capturedBinaryInfo.sha256,
    };
  }
  const profile = {
    schemaVersion: template ? 2 : 1,
    generatedBy: 'tools/tls-profile/derive.mjs',
    hardwareVariant,
    tls13: parsed.tls13,
    tls12: parsed.tls12,
    combined: parsed.combined,
    ...(template ? { clientHello: template } : {}),
    source,
  };
  profile.profileHash = await computeProfileHash(profile);
  const validation = await validateProfile(profile);
  if (!validation.ok) throw new Error(`derived profile failed validation: ${validation.errors.join('; ')}`);
  return profile;
}

async function getLatestStableTag(fetchImpl = fetch) {
  const headers = { 'User-Agent': USER_AGENT, Accept: 'application/vnd.github+json' };
  if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  const res = await fetchImpl('https://api.github.com/repos/anomalyco/opencode/releases/latest', { headers });
  if (!res.ok) throw new Error(`GitHub releases/latest HTTP ${res.status}`);
  const data = await res.json();
  if (!data || data.draft || data.prerelease || typeof data.tag_name !== 'string') {
    throw new Error('GitHub latest release is not a stable tagged release');
  }
  return data.tag_name;
}

function parseArgs(argv) {
  const args = { hardwareVariant: 'aes_hardware' };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--latest') args.latest = true;
    else if (arg === '--opencode-tag') args.opencodeTag = argv[++i];
    else if (arg === '--binary') args.binary = argv[++i];
    else if (arg === '--hardware-variant') args.hardwareVariant = argv[++i];
    else if (arg === '--out') args.out = argv[++i];
    else if (arg === '--help' || arg === '-h') args.help = true;
    else throw new Error(`Unknown argument: ${arg}`);
  }
  return args;
}

async function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(String(err.message || err));
    process.exit(2);
  }
  if (args.help) {
    console.error('Usage: derive.mjs --binary <official-release-binary> --opencode-tag <vX.Y.Z> | --latest [--hardware-variant aes_hardware|no_aes_hardware] [--out profile.json]');
    return;
  }
  if (!args.latest && !args.opencodeTag) {
    console.error('Either --opencode-tag or --latest is required');
    process.exit(2);
  }
  if (!args.binary) {
    console.error('--binary <official-release-binary> is required: TLS ClientHello must be derived from a pinned official release binary');
    process.exit(2);
  }
  const opencodeTag = args.latest ? await getLatestStableTag() : args.opencodeTag;
  const profile = await deriveProfile({ opencodeTag, hardwareVariant: args.hardwareVariant, binary: args.binary });
  const json = `${JSON.stringify(profile, null, 2)}\n`;
  if (args.out) await writeFile(resolve(args.out), json, 'utf8');
  else process.stdout.write(json);
  console.error(`derived ${opencodeTag} -> bun-v${profile.source.bunVersion} -> ${profile.source.boringsslCommit} schema=v${profile.schemaVersion} binarySha256=${profile.source.opencodeBinary?.sha256 || 'n/a'} resumedClientHello=verified profileHash=${profile.profileHash}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((err) => {
    console.error(`derive failed: ${err?.message || err}`);
    process.exit(1);
  });
}
