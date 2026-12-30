// Cloudflare Cron Worker: pulls the latest published screen shape artifact
// into the shared SCREEN_SHAPE KV namespace. No public HTTP route is exposed.
//
// KV layout (shared with the Pages Function / Registry Worker runtime):
//   screen-shape/v1/active            envelope { revision, shape }
//   screen-shape/v1/previous          previous active envelope
//   screen-shape/v1/history/<rev>     immutable envelope for a published revision

import { validateScreenShape, SCREEN_SHAPE_SCHEMA_VERSION } from '../../tools/screen-shape/validate.mjs';
import { validateProfile } from '../../shared/profile.js';

export const SCREEN_SHAPE_ACTIVE_KEY = 'screen-shape/v1/active';
export const SCREEN_SHAPE_PREVIOUS_KEY = 'screen-shape/v1/previous';
export const SCREEN_SHAPE_HISTORY_PREFIX = 'screen-shape/v1/history/';
export const DEFAULT_MANIFEST_URL =
  'https://raw.githubusercontent.com/Hi0721yep/opencode-screen-probe/main/artifacts/manifest.json';
export const TLS_PROFILE_ACTIVE_KEY = 'tls-profile/v1/active';
export const TLS_PROFILE_PREVIOUS_KEY = 'tls-profile/v1/previous';
export const TLS_PROFILE_HISTORY_PREFIX = 'tls-profile/v1/history/';
export const DEFAULT_TLS_PROFILE_MANIFEST_URL =
  'https://raw.githubusercontent.com/Hi0721yep/opencode-screen-probe/main/artifacts/tls-profile/manifest.json';

const MAX_MANIFEST_BYTES = 64 * 1024;
const MAX_SHAPE_BYTES = 512 * 1024;
const MAX_TLS_MANIFEST_BYTES = 64 * 1024;
const MAX_TLS_PROFILE_BYTES = 256 * 1024;
const SHA256_RE = /^[0-9a-f]{64}$/;
const SHAPE_ID_RE = /^ocshape_[0-9a-f]{16,64}$/;
const COMMIT_RE = /^[0-9a-f]{40}$/;
const TAG_RE = /^v\d+\.\d+\.\d+$/;
const MANIFEST_KEYS = new Set([
  'schemaVersion', 'channel', 'revision', 'shapeId', 'sha256', 'shapeUrl',
  'source', 'generatedAt', 'publishedAt',
]);
const MANIFEST_SOURCE_KEYS = new Set(['repo', 'tag', 'commit', 'license']);

function isObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function hex(bytes) {
  let out = '';
  for (const byte of bytes) out += byte.toString(16).padStart(2, '0');
  return out;
}

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return hex(new Uint8Array(digest));
}

function validateShapeUrl(value, sha256) {
  if (typeof value !== 'string' || value.length > 512) return false;
  let url;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.protocol !== 'https:' || url.hostname !== 'raw.githubusercontent.com') return false;
  if (url.username || url.password || url.port || url.search || url.hash) return false;
  const parts = url.pathname.split('/').filter(Boolean);
  if (parts.length !== 6) return false;
  if (parts.slice(0, 3).some((part) => !part || part === '.' || part === '..' || part.includes('..'))) return false;
  return parts[3] === 'artifacts' && parts[4] === 'shapes' && parts[5] === `${sha256}.json`;
}

function validateManifest(manifest) {
  const errors = [];
  if (!isObject(manifest)) return ['manifest must be a JSON object'];
  for (const key of Object.keys(manifest)) {
    if (!MANIFEST_KEYS.has(key)) errors.push(`manifest.${key} is not allowed`);
  }
  if (manifest.schemaVersion !== SCREEN_SHAPE_SCHEMA_VERSION) {
    errors.push(`manifest.schemaVersion must be ${SCREEN_SHAPE_SCHEMA_VERSION}`);
  }
  if (manifest.channel !== undefined && manifest.channel !== 'stable') {
    errors.push('manifest.channel must be omitted or "stable"');
  }
  if (!Number.isInteger(manifest.revision) || manifest.revision < 1) {
    errors.push('manifest.revision must be a positive integer');
  }
  if (typeof manifest.shapeId !== 'string' || !SHAPE_ID_RE.test(manifest.shapeId)) {
    errors.push('manifest.shapeId must match ocshape_<16-64 lowercase hex characters>');
  }
  if (typeof manifest.sha256 !== 'string' || !SHA256_RE.test(manifest.sha256)) {
    errors.push('manifest.sha256 must be 64 lowercase hex characters');
  }
  if (typeof manifest.sha256 === 'string' && !validateShapeUrl(manifest.shapeUrl, manifest.sha256)) {
    errors.push('manifest.shapeUrl must be an https raw.githubusercontent.com artifact URL matching sha256');
  }
  if (!isObject(manifest.source)) {
    errors.push('manifest.source must be an object');
  } else {
    for (const key of Object.keys(manifest.source)) {
      if (!MANIFEST_SOURCE_KEYS.has(key)) errors.push(`manifest.source.${key} is not allowed`);
    }
    if (manifest.source.repo !== 'anomalyco/opencode') errors.push('manifest.source.repo must be anomalyco/opencode');
    if (typeof manifest.source.tag !== 'string' || !TAG_RE.test(manifest.source.tag)) {
      errors.push('manifest.source.tag must match vX.Y.Z');
    }
    if (typeof manifest.source.commit !== 'string' || !COMMIT_RE.test(manifest.source.commit)) {
      errors.push('manifest.source.commit must be a 40-character lowercase hex commit');
    }
    if (manifest.source.license !== 'MIT') errors.push('manifest.source.license must be MIT');
  }
  for (const key of ['generatedAt', 'publishedAt']) {
    if (manifest[key] !== undefined &&
        (typeof manifest[key] !== 'string' || Number.isNaN(Date.parse(manifest[key])))) {
      errors.push(`manifest.${key} must be an ISO timestamp`);
    }
  }
  return errors;
}

const TLS_MANIFEST_KEYS = new Set([
  'schemaVersion', 'revision', 'profileHash', 'sha256', 'profileUrl',
  'source', 'publishedAt',
]);
const TLS_MANIFEST_SOURCE_KEYS = new Set(['opencodeTag', 'bunVersion', 'boringsslCommit']);
const BUN_VERSION_RE = /^\d+\.\d+\.\d+$/;

function validateTlsProfileUrl(value, sha256) {
  if (typeof value !== 'string' || value.length > 512) return false;
  let url;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.protocol !== 'https:' || url.hostname !== 'raw.githubusercontent.com') return false;
  if (url.username || url.password || url.port || url.search || url.hash) return false;
  const parts = url.pathname.split('/').filter(Boolean);
  if (parts.length !== 7) return false;
  if (parts.slice(0, 3).some((part) => !part || part === '.' || part === '..' || part.includes('..'))) return false;
  return parts[3] === 'artifacts' && parts[4] === 'tls-profile' &&
    parts[5] === 'profiles' && parts[6] === `${sha256}.json`;
}

function validateTlsManifest(manifest) {
  const errors = [];
  if (!isObject(manifest)) return ['manifest must be a JSON object'];
  for (const key of Object.keys(manifest)) {
    if (!TLS_MANIFEST_KEYS.has(key)) errors.push(`manifest.${key} is not allowed`);
  }
  if (manifest.schemaVersion !== 1) errors.push('manifest.schemaVersion must be 1');
  if (!Number.isInteger(manifest.revision) || manifest.revision < 1) {
    errors.push('manifest.revision must be a positive integer');
  }
  if (typeof manifest.profileHash !== 'string' || !SHA256_RE.test(manifest.profileHash)) {
    errors.push('manifest.profileHash must be 64 lowercase hex characters');
  }
  if (typeof manifest.sha256 !== 'string' || !SHA256_RE.test(manifest.sha256)) {
    errors.push('manifest.sha256 must be 64 lowercase hex characters');
  }
  if (typeof manifest.sha256 === 'string' && !validateTlsProfileUrl(manifest.profileUrl, manifest.sha256)) {
    errors.push('manifest.profileUrl must be an https raw.githubusercontent.com tls-profile artifact URL matching sha256');
  }
  if (!isObject(manifest.source)) {
    errors.push('manifest.source must be an object');
  } else {
    for (const key of Object.keys(manifest.source)) {
      if (!TLS_MANIFEST_SOURCE_KEYS.has(key)) errors.push(`manifest.source.${key} is not allowed`);
    }
    if (typeof manifest.source.opencodeTag !== 'string' || !TAG_RE.test(manifest.source.opencodeTag)) {
      errors.push('manifest.source.opencodeTag must match vX.Y.Z');
    }
    if (typeof manifest.source.bunVersion !== 'string' || !BUN_VERSION_RE.test(manifest.source.bunVersion)) {
      errors.push('manifest.source.bunVersion must match x.y.z');
    }
    if (typeof manifest.source.boringsslCommit !== 'string' || !COMMIT_RE.test(manifest.source.boringsslCommit)) {
      errors.push('manifest.source.boringsslCommit must be a 40-character lowercase hex commit');
    }
  }
  if (manifest.publishedAt !== undefined &&
      (typeof manifest.publishedAt !== 'string' || Number.isNaN(Date.parse(manifest.publishedAt)))) {
    errors.push('manifest.publishedAt must be an ISO timestamp');
  }
  return errors;
}

async function fetchBytes(url, { fetchImpl, maxBytes, timeoutMs, label }) {
  let response;
  try {
    response = await fetchImpl(url, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        accept: 'application/json',
        'user-agent': 'opencode-screen-probe-sync/1',
      },
    });
  } catch (err) {
    throw new Error(`${label}_fetch_failed: ${err?.message || err} (${url})`);
  }
  const statusText = response.statusText ? ` ${String(response.statusText).slice(0, 60)}` : '';
  if (!response.ok) {
    throw new Error(`${label}_fetch_failed: HTTP ${response.status}${statusText} (${url})`);
  }
  let buffer;
  try {
    buffer = await response.arrayBuffer();
  } catch (err) {
    throw new Error(`${label}_fetch_failed: response body read failed: ${err?.message || err} (${url})`);
  }
  if (buffer.byteLength > maxBytes) {
    throw new Error(`${label}_too_large: got ${buffer.byteLength} bytes, maximum is ${maxBytes}`);
  }
  return new Uint8Array(buffer);
}

async function readActiveState(kv) {
  let raw;
  try {
    raw = await kv.get(SCREEN_SHAPE_ACTIVE_KEY, { type: 'text' });
  } catch (err) {
    throw new Error(`kv_read_failed: ${err?.message || err} (key ${SCREEN_SHAPE_ACTIVE_KEY})`);
  }
  if (raw === null || raw === undefined) {
    return { raw: null, exists: false, revision: 0, valid: false };
  }
  if (typeof raw !== 'string') return { raw, exists: true, revision: 0, valid: false };
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { raw, exists: true, revision: 0, valid: false };
  }
  if (!isObject(parsed) ||
      Object.keys(parsed).some((key) => key !== 'revision' && key !== 'shape') ||
      !Number.isInteger(parsed.revision) || parsed.revision < 1 ||
      !isObject(parsed.shape)) {
    return { raw, exists: true, revision: 0, valid: false };
  }
  const checked = validateScreenShape(parsed.shape);
  return {
    raw,
    exists: true,
    revision: parsed.revision,
    valid: checked.ok,
    shapeId: checked.ok && typeof parsed.shape.shapeId === 'string' ? parsed.shape.shapeId : null,
  };
}

export async function syncScreenShape(env, options = {}) {
  const kv = env?.SCREEN_SHAPE;
  if (!kv || typeof kv.get !== 'function' || typeof kv.put !== 'function') {
    throw new Error('missing_kv_binding: SCREEN_SHAPE KV namespace binding is required');
  }
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    throw new Error('fetch_unavailable: global fetch is not defined; pass options.fetchImpl');
  }
  const now = typeof options.now === 'function' ? options.now : () => Date.now();
  const manifestUrlText = env?.MANIFEST_URL || DEFAULT_MANIFEST_URL;
  let manifestUrl;
  try {
    manifestUrl = new URL(manifestUrlText);
  } catch {
    const preview = String(manifestUrlText).replace(/[\u0000-\x1f\x7f]/g, '?').slice(0, 160);
    throw new Error(`manifest_url_invalid: "${preview}" is not a valid absolute URL`);
  }
  if (manifestUrl.protocol !== 'https:') {
    throw new Error(`manifest_url_must_be_https: expected https://, got ${manifestUrl.protocol}`);
  }
  manifestUrl.searchParams.set('_', String(now()));

  const manifestBytes = await fetchBytes(manifestUrl.href, {
    fetchImpl,
    maxBytes: MAX_MANIFEST_BYTES,
    timeoutMs: 20_000,
    label: 'manifest',
  });
  let manifest;
  try {
    manifest = JSON.parse(new TextDecoder().decode(manifestBytes));
  } catch (err) {
    const detail = String(err?.message || err).replace(/\s+/g, ' ').slice(0, 160);
    throw new Error(`manifest_invalid_json: response from ${manifestUrl.href} was not valid JSON (${detail})`);
  }
  const manifestErrors = validateManifest(manifest);
  if (manifestErrors.length) throw new Error(`manifest_invalid: ${manifestErrors.slice(0, 8).join('; ')}`);

  // Check the active KV envelope before downloading the shape artifact: steady
  // state runs (same valid revision) and stale manifests can return without
  // fetching, hashing, parsing and validating the shape just to discard it.
  const active = await readActiveState(kv);
  if (manifest.revision < active.revision) {
    return {
      status: 'stale_manifest',
      manifestRevision: manifest.revision,
      activeRevision: active.revision,
      shapeId: manifest.shapeId,
    };
  }
  const activeMatches = active.valid && active.shapeId === manifest.shapeId;
  if (manifest.revision === active.revision && activeMatches) {
    return { status: 'up_to_date', revision: manifest.revision, shapeId: manifest.shapeId };
  }

  const shapeBytes = await fetchBytes(manifest.shapeUrl, {
    fetchImpl,
    maxBytes: MAX_SHAPE_BYTES,
    timeoutMs: 20_000,
    label: 'shape',
  });
  const actualSha256 = await sha256Hex(shapeBytes);
  if (actualSha256 !== manifest.sha256) {
    throw new Error(`shape_sha256_mismatch: expected ${manifest.sha256}, got ${actualSha256}`);
  }
  let shape;
  try {
    shape = JSON.parse(new TextDecoder().decode(shapeBytes));
  } catch (err) {
    const detail = String(err?.message || err).replace(/\s+/g, ' ').slice(0, 160);
    throw new Error(`shape_invalid_json: response from ${manifest.shapeUrl} was not valid JSON (${detail})`);
  }
  const shapeChecked = validateScreenShape(shape);
  if (!shapeChecked.ok) throw new Error(`shape_invalid: ${shapeChecked.errors.slice(0, 8).join('; ')}`);
  if (shape.shapeId !== manifest.shapeId) {
    throw new Error(`shape_mismatch: shapeId (manifest ${manifest.shapeId}, shape ${shape.shapeId})`);
  }
  if (shape.schemaVersion !== manifest.schemaVersion) {
    throw new Error(`shape_mismatch: schemaVersion (manifest ${manifest.schemaVersion}, shape ${shape.schemaVersion})`);
  }
  if (shape.source.repo !== manifest.source.repo ||
      shape.source.tag !== manifest.source.tag ||
      shape.source.commit !== manifest.source.commit ||
      shape.source.license !== manifest.source.license) {
    throw new Error(`shape_mismatch: source (manifest ${manifest.source.repo}@${manifest.source.tag}/${manifest.source.commit}/${manifest.source.license}, shape ${shape.source.repo}@${shape.source.tag}/${shape.source.commit}/${shape.source.license})`);
  }
  if (manifest.generatedAt !== undefined && shape.source.generatedAt !== manifest.generatedAt) {
    throw new Error(`shape_mismatch: generatedAt (manifest ${manifest.generatedAt}, shape ${shape.source.generatedAt ?? 'missing'})`);
  }

  const repair = manifest.revision === active.revision;
  const envelopeText = JSON.stringify({ revision: manifest.revision, shape });
  const writes = [];
  try {
    if (active.valid) {
      await kv.put(SCREEN_SHAPE_PREVIOUS_KEY, active.raw);
      writes.push('previous');
    }
    if (!repair) {
      await kv.put(`${SCREEN_SHAPE_HISTORY_PREFIX}${manifest.revision}`, envelopeText);
      writes.push('history');
    }
    await kv.put(SCREEN_SHAPE_ACTIVE_KEY, envelopeText);
    writes.push('active');
  } catch (err) {
    throw new Error(`kv_write_failed after ${writes.join(',') || 'none'}: ${err?.message || err}`);
  }

  return {
    status: repair ? 'repaired' : 'updated',
    revision: manifest.revision,
    previousRevision: active.valid ? active.revision : 0,
    shapeId: shape.shapeId,
    sha256: manifest.sha256,
    writes,
  };
}

async function readActiveTlsState(kv) {
  let raw;
  try {
    raw = await kv.get(TLS_PROFILE_ACTIVE_KEY, { type: 'text' });
  } catch (err) {
    throw new Error(`kv_read_failed: ${err?.message || err} (key ${TLS_PROFILE_ACTIVE_KEY})`);
  }
  if (raw === null || raw === undefined) {
    return { raw: null, exists: false, revision: 0, valid: false, profileHash: null };
  }
  if (typeof raw !== 'string') return { raw, exists: true, revision: 0, valid: false, profileHash: null };
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { raw, exists: true, revision: 0, valid: false, profileHash: null };
  }
  if (!isObject(parsed) ||
      Object.keys(parsed).some((key) => key !== 'revision' && key !== 'profile') ||
      !Number.isInteger(parsed.revision) || parsed.revision < 1 ||
      !isObject(parsed.profile)) {
    return { raw, exists: true, revision: 0, valid: false, profileHash: null };
  }
  let checked;
  try {
    checked = await validateProfile(parsed.profile);
  } catch {
    checked = { ok: false };
  }
  return {
    raw,
    exists: true,
    revision: parsed.revision,
    valid: Boolean(checked?.ok),
    profileHash: checked?.ok && typeof parsed.profile.profileHash === 'string'
      ? parsed.profile.profileHash : null,
  };
}

export async function syncTlsProfile(env, options = {}) {
  const kv = env?.TLS_PROFILE || env?.SCREEN_SHAPE;
  if (!kv || typeof kv.get !== 'function' || typeof kv.put !== 'function') {
    throw new Error('missing_kv_binding: SCREEN_SHAPE or TLS_PROFILE KV namespace binding is required');
  }
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    throw new Error('fetch_unavailable: global fetch is not defined; pass options.fetchImpl');
  }
  const now = typeof options.now === 'function' ? options.now : () => Date.now();
  const manifestUrlText = env?.TLS_PROFILE_MANIFEST_URL || DEFAULT_TLS_PROFILE_MANIFEST_URL;
  let manifestUrl;
  try {
    manifestUrl = new URL(manifestUrlText);
  } catch {
    const preview = String(manifestUrlText).replace(/[\u0000-\u001f\u007f]/g, '?').slice(0, 160);
    throw new Error(`tls_manifest_url_invalid: "${preview}" is not a valid absolute URL`);
  }
  if (manifestUrl.protocol !== 'https:') {
    throw new Error(`tls_manifest_url_must_be_https: expected https://, got ${manifestUrl.protocol}`);
  }
  manifestUrl.searchParams.set('_', String(now()));

  const manifestBytes = await fetchBytes(manifestUrl.href, {
    fetchImpl,
    maxBytes: MAX_TLS_MANIFEST_BYTES,
    timeoutMs: 20_000,
    label: 'tls_manifest',
  });
  let manifest;
  try {
    manifest = JSON.parse(new TextDecoder().decode(manifestBytes));
  } catch (err) {
    const detail = String(err?.message || err).replace(/\s+/g, ' ').slice(0, 160);
    throw new Error(`tls_manifest_invalid_json: response from ${manifestUrl.href} was not valid JSON (${detail})`);
  }
  const manifestErrors = validateTlsManifest(manifest);
  if (manifestErrors.length) {
    throw new Error(`tls_manifest_invalid: ${manifestErrors.slice(0, 8).join('; ')}`);
  }

  const active = await readActiveTlsState(kv);
  if (manifest.revision < active.revision) {
    return {
      status: 'stale_manifest',
      manifestRevision: manifest.revision,
      activeRevision: active.revision,
      profileHash: manifest.profileHash,
    };
  }
  const activeMatches = active.valid && active.profileHash === manifest.profileHash;
  if (manifest.revision === active.revision && activeMatches) {
    return { status: 'up_to_date', revision: manifest.revision, profileHash: manifest.profileHash };
  }

  const profileBytes = await fetchBytes(manifest.profileUrl, {
    fetchImpl,
    maxBytes: MAX_TLS_PROFILE_BYTES,
    timeoutMs: 20_000,
    label: 'tls_profile',
  });
  const actualSha256 = await sha256Hex(profileBytes);
  if (actualSha256 !== manifest.sha256) {
    throw new Error(`tls_profile_sha256_mismatch: expected ${manifest.sha256}, got ${actualSha256}`);
  }
  let profile;
  try {
    profile = JSON.parse(new TextDecoder().decode(profileBytes));
  } catch (err) {
    const detail = String(err?.message || err).replace(/\s+/g, ' ').slice(0, 160);
    throw new Error(`tls_profile_invalid_json: response from ${manifest.profileUrl} was not valid JSON (${detail})`);
  }
  const profileChecked = await validateProfile(profile);
  if (!profileChecked.ok) {
    throw new Error(`tls_profile_invalid: ${profileChecked.errors.slice(0, 8).join('; ')}`);
  }
  if (profile.profileHash !== manifest.profileHash) {
    throw new Error(`tls_profile_mismatch: profileHash (manifest ${manifest.profileHash}, profile ${profile.profileHash})`);
  }
  const ps = profile.source || {};
  if (ps.opencodeTag !== manifest.source.opencodeTag ||
      ps.bunVersion !== manifest.source.bunVersion ||
      ps.boringsslCommit !== manifest.source.boringsslCommit) {
    throw new Error(`tls_profile_mismatch: source (manifest ${manifest.source.opencodeTag}/${manifest.source.bunVersion}/${manifest.source.boringsslCommit}, profile ${ps.opencodeTag}/${ps.bunVersion}/${ps.boringsslCommit})`);
  }

  const repair = manifest.revision === active.revision;
  const envelopeText = JSON.stringify({ revision: manifest.revision, profile });
  const writes = [];
  try {
    if (active.valid) {
      await kv.put(TLS_PROFILE_PREVIOUS_KEY, active.raw);
      writes.push('previous');
    }
    if (!repair) {
      await kv.put(`${TLS_PROFILE_HISTORY_PREFIX}${manifest.revision}`, envelopeText);
      writes.push('history');
    }
    await kv.put(TLS_PROFILE_ACTIVE_KEY, envelopeText);
    writes.push('active');
  } catch (err) {
    throw new Error(`kv_write_failed after ${writes.join(',') || 'none'}: ${err?.message || err}`);
  }

  return {
    status: repair ? 'repaired' : 'updated',
    revision: manifest.revision,
    previousRevision: active.valid ? active.revision : 0,
    profileHash: profile.profileHash,
    sha256: manifest.sha256,
    writes,
  };
}

export default {
  async scheduled(_event, env, _ctx) {
    const jobs = [
      ['screen_shape_sync', () => syncScreenShape(env, { now: () => Date.now() })],
      ['tls_profile_sync', () => syncTlsProfile(env, { now: () => Date.now() })],
    ];
    const results = await Promise.allSettled(jobs.map(([, run]) => Promise.resolve().then(run)));
    let firstError = null;
    results.forEach((result, index) => {
      const label = jobs[index][0];
      if (result.status === 'fulfilled') {
        console.log(label, JSON.stringify(result.value));
      } else {
        const message = result.reason?.message || String(result.reason);
        console.error(`${label}_failed`, message);
        if (!firstError) firstError = result.reason;
      }
    });
    if (firstError) throw firstError;
  },

  async fetch() {
    return new Response(null, { status: 404 });
  },
};
