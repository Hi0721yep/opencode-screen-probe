// Cloudflare Cron Worker: pulls the latest published screen shape artifact
// into the shared SCREEN_SHAPE KV namespace. No public HTTP route is exposed.
//
// KV layout (shared with the Pages Function / Registry Worker runtime):
//   screen-shape/v1/active            envelope { revision, shape }
//   screen-shape/v1/previous          previous active envelope
//   screen-shape/v1/history/<rev>     immutable envelope for a published revision

import { validateScreenShape, SCREEN_SHAPE_SCHEMA_VERSION } from '../../tools/screen-shape/validate.mjs';

export const SCREEN_SHAPE_ACTIVE_KEY = 'screen-shape/v1/active';
export const SCREEN_SHAPE_PREVIOUS_KEY = 'screen-shape/v1/previous';
export const SCREEN_SHAPE_HISTORY_PREFIX = 'screen-shape/v1/history/';
export const DEFAULT_MANIFEST_URL =
  'https://raw.githubusercontent.com/Hi0721yep/opencode-screen-probe/main/artifacts/manifest.json';

const MAX_MANIFEST_BYTES = 64 * 1024;
const MAX_SHAPE_BYTES = 512 * 1024;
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
  if (manifest.channel !== undefined && manifest.channel !== 'stable') errors.push('manifest.channel must be stable');
  if (!Number.isInteger(manifest.revision) || manifest.revision < 1) {
    errors.push('manifest.revision must be a positive integer');
  }
  if (typeof manifest.shapeId !== 'string' || !SHAPE_ID_RE.test(manifest.shapeId)) {
    errors.push('manifest.shapeId is invalid');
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
      errors.push('manifest.source.tag is invalid');
    }
    if (typeof manifest.source.commit !== 'string' || !COMMIT_RE.test(manifest.source.commit)) {
      errors.push('manifest.source.commit is invalid');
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
    throw new Error(`${label}_fetch_failed: ${err?.message || err}`);
  }
  if (!response.ok) throw new Error(`${label}_fetch_failed: HTTP ${response.status}`);
  const buffer = await response.arrayBuffer();
  if (buffer.byteLength > maxBytes) throw new Error(`${label}_too_large`);
  return new Uint8Array(buffer);
}

async function readActiveState(kv) {
  let raw;
  try {
    raw = await kv.get(SCREEN_SHAPE_ACTIVE_KEY, { type: 'text' });
  } catch (err) {
    throw new Error(`kv_read_failed: ${err?.message || err}`);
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
  return { raw, exists: true, revision: parsed.revision, valid: checked.ok };
}

export async function syncScreenShape(env, options = {}) {
  const kv = env?.SCREEN_SHAPE;
  if (!kv || typeof kv.get !== 'function' || typeof kv.put !== 'function') {
    throw new Error('missing_kv_binding: SCREEN_SHAPE');
  }
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== 'function') throw new Error('fetch_unavailable');
  const now = typeof options.now === 'function' ? options.now : () => Date.now();
  const manifestUrlText = env?.MANIFEST_URL || DEFAULT_MANIFEST_URL;
  let manifestUrl;
  try {
    manifestUrl = new URL(manifestUrlText);
  } catch {
    throw new Error('manifest_url_invalid');
  }
  if (manifestUrl.protocol !== 'https:') throw new Error('manifest_url_must_be_https');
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
  } catch {
    throw new Error('manifest_invalid_json');
  }
  const manifestErrors = validateManifest(manifest);
  if (manifestErrors.length) throw new Error(`manifest_invalid: ${manifestErrors.slice(0, 8).join('; ')}`);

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
  } catch {
    throw new Error('shape_invalid_json');
  }
  const shapeChecked = validateScreenShape(shape);
  if (!shapeChecked.ok) throw new Error(`shape_invalid: ${shapeChecked.errors.slice(0, 8).join('; ')}`);
  if (shape.shapeId !== manifest.shapeId) throw new Error('shape_mismatch: shapeId');
  if (shape.schemaVersion !== manifest.schemaVersion) throw new Error('shape_mismatch: schemaVersion');
  if (shape.source.repo !== manifest.source.repo ||
      shape.source.tag !== manifest.source.tag ||
      shape.source.commit !== manifest.source.commit ||
      shape.source.license !== manifest.source.license) {
    throw new Error('shape_mismatch: source');
  }
  if (manifest.generatedAt !== undefined && shape.source.generatedAt !== manifest.generatedAt) {
    throw new Error('shape_mismatch: generatedAt');
  }

  const active = await readActiveState(kv);
  if (manifest.revision < active.revision) {
    return {
      status: 'stale_manifest',
      manifestRevision: manifest.revision,
      activeRevision: active.revision,
      shapeId: manifest.shapeId,
    };
  }
  if (manifest.revision === active.revision && active.valid) {
    return { status: 'up_to_date', revision: manifest.revision, shapeId: manifest.shapeId };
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

export default {
  async scheduled(_event, env, _ctx) {
    try {
      const result = await syncScreenShape(env, { now: () => Date.now() });
      console.log('screen_shape_sync', JSON.stringify(result));
    } catch (err) {
      console.error('screen_shape_sync_failed', err?.message || String(err));
      throw err;
    }
  },

  async fetch() {
    return new Response(null, { status: 404 });
  },
};
