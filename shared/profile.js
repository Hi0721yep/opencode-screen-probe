// Versioned TLS-profile validation and hashing shared by CI, DO, and Pages.

import {
  validateClientHelloTemplate, templateServerName, templateAlpnProtocols,
} from './tls/client-hello-template.js';

export const PROFILE_SCHEMA_VERSION = 2;
export const LEGACY_PROFILE_SCHEMA_VERSION = 1;
export const SUPPORTED_PROFILE_SCHEMA_VERSIONS = new Set([
  LEGACY_PROFILE_SCHEMA_VERSION, PROFILE_SCHEMA_VERSION,
]);
export const HARDWARE_VARIANTS = new Set(['aes_hardware', 'no_aes_hardware']);
// Client data plane currently implements exactly these three TLS 1.3 suites.
export const SUPPORTED_TLS13_SUITES = new Set([4865, 4866, 4867]);
const MAX_COMBINED = 64;

const textEncoder = new TextEncoder();

function isUint16(value) {
  return Number.isInteger(value) && value > 0 && value <= 0xffff;
}

function isHex(value, length) {
  if (typeof value !== 'string' || value.length !== length) return false;
  for (let i = 0; i < length; i++) {
    const code = value.charCodeAt(i);
    if (!((code >= 48 && code <= 57) || (code >= 97 && code <= 102))) return false;
  }
  return true;
}

export function profileCanonicalForHash(profile) {
  const canonical = {
    schemaVersion: profile.schemaVersion,
    hardwareVariant: profile.hardwareVariant,
    tls13: [...profile.tls13],
    tls12: [...profile.tls12],
    combined: [...profile.combined],
  };
  if (profile.schemaVersion === PROFILE_SCHEMA_VERSION) {
    canonical.clientHello = profile.clientHello;
    canonical.source = profile.source;
  }
  return canonical;
}

export async function computeProfileHash(profile) {
  const canonical = JSON.stringify(profileCanonicalForHash(profile));
  const digest = await globalThis.crypto.subtle.digest('SHA-256', textEncoder.encode(canonical));
  let hex = '';
  for (const byte of new Uint8Array(digest)) hex += byte.toString(16).padStart(2, '0');
  return hex;
}

export function validateProfileShape(profile) {
  const errors = [];
  if (!profile || typeof profile !== 'object' || Array.isArray(profile)) return ['profile must be an object'];
  if (!SUPPORTED_PROFILE_SCHEMA_VERSIONS.has(profile.schemaVersion)) {
    errors.push(`schemaVersion must be ${LEGACY_PROFILE_SCHEMA_VERSION} or ${PROFILE_SCHEMA_VERSION}`);
  }
  if (!HARDWARE_VARIANTS.has(profile.hardwareVariant)) {
    errors.push(`hardwareVariant must be one of ${[...HARDWARE_VARIANTS].join(', ')}`);
  }
  for (const field of ['tls13', 'tls12', 'combined']) {
    if (!Array.isArray(profile[field])) {
      errors.push(`${field} must be an array`);
      continue;
    }
    if (profile[field].length === 0) errors.push(`${field} must not be empty`);
    if (profile[field].length > MAX_COMBINED) errors.push(`${field} must have at most ${MAX_COMBINED} entries`);
    if (!profile[field].every(isUint16)) errors.push(`${field} entries must be valid uint16 suite ids`);
    if (new Set(profile[field]).size !== profile[field].length) errors.push(`${field} contains duplicates`);
  }
  if (Array.isArray(profile.tls13) && Array.isArray(profile.tls12) && Array.isArray(profile.combined)) {
    if (!profile.tls13.every((suite) => SUPPORTED_TLS13_SUITES.has(suite))) {
      errors.push(`tls13 must contain only supported suites (${[...SUPPORTED_TLS13_SUITES].join(', ')})`);
    }
    if (profile.tls12.some((suite) => SUPPORTED_TLS13_SUITES.has(suite))) {
      errors.push(`tls12 must not contain TLS 1.3 suites (${[...SUPPORTED_TLS13_SUITES].join(', ')})`);
    }
    if (profile.tls12.some((suite) => profile.tls13.includes(suite))) {
      errors.push('tls13 and tls12 must be disjoint');
    }
    const expectedCombined = [...(profile.tls13 || []), ...(profile.tls12 || [])];
    if (profile.combined.length !== expectedCombined.length ||
        profile.combined.some((suite, index) => suite !== expectedCombined[index])) {
      errors.push('combined must equal tls13 followed by tls12, in order');
    }
  }
  const src = profile.source;
  if (!src || typeof src !== 'object' || Array.isArray(src)) {
    errors.push('source must be an object');
  } else {
    if (typeof src.opencodeTag !== 'string' || !src.opencodeTag) errors.push('source.opencodeTag is required and must be a non-empty string');
    if (typeof src.bunVersion !== 'string' || !/^\d+\.\d+\.\d+$/.test(src.bunVersion)) errors.push('source.bunVersion must use x.y.z version format');
    if (!isHex(src.boringsslCommit, 40)) errors.push('source.boringsslCommit must be a 40-hex commit');
    if (!Array.isArray(src.files) || src.files.length === 0) {
      errors.push('source.files must be a non-empty array');
    } else {
      for (const file of src.files) {
        if (!file || typeof file.path !== 'string' || !isHex(file.sha256, 64) || !Number.isInteger(file.bytes)) {
          errors.push('source.files entries need path, 64-hex sha256, and integer bytes');
          break;
        }
      }
    }
    if (profile.schemaVersion === LEGACY_PROFILE_SCHEMA_VERSION) {
      if (profile.clientHello !== undefined) {
        errors.push('schemaVersion 1 profile must not include clientHello');
      }
      if (src.opencodeBinary !== undefined) {
        errors.push('schemaVersion 1 profile must not include source.opencodeBinary');
      }
    }
    if (profile.schemaVersion === PROFILE_SCHEMA_VERSION) {
      const bin = src.opencodeBinary;
      if (!bin || typeof bin !== 'object' || Array.isArray(bin)) {
        errors.push('source.opencodeBinary must be an object for schemaVersion 2');
      } else {
        if (typeof bin.package !== 'string' || !bin.package) errors.push('source.opencodeBinary.package must be a non-empty string');
        if (typeof bin.version !== 'string' || !/^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$/.test(bin.version)) {
          errors.push('source.opencodeBinary.version must use release version format');
        }
        if (!isHex(bin.sha256, 64)) errors.push('source.opencodeBinary.sha256 must be a 64-hex sha256');
        if (!Number.isInteger(bin.bytes) || bin.bytes <= 0) errors.push('source.opencodeBinary.bytes must be a positive integer');
        if (typeof src.opencodeTag === 'string' && typeof bin.version === 'string' &&
            src.opencodeTag.replace(/^v/, '') !== bin.version) {
          errors.push('source.opencodeBinary.version must match source.opencodeTag');
        }
      }
      const templateErrors = validateClientHelloTemplate(profile.clientHello);
      for (const error of templateErrors) errors.push(`clientHello: ${error}`);
      if (templateErrors.length === 0) {
        if (templateServerName(profile.clientHello) !== 'opencode.ai') {
          errors.push('clientHello server_name must be opencode.ai');
        }
        if (!templateAlpnProtocols(profile.clientHello).includes('http/1.1')) {
          errors.push('clientHello ALPN protocols must include http/1.1');
        }
      }
      if (Array.isArray(profile.clientHello?.cipherSuites) && Array.isArray(profile.combined)) {
        if (profile.clientHello.cipherSuites.length !== profile.combined.length ||
            profile.clientHello.cipherSuites.some((suite, index) => suite !== profile.combined[index])) {
          errors.push('clientHello.cipherSuites must equal profile.combined in order');
        }
      }
    }
  }
  if (!isHex(profile.profileHash, 64)) errors.push('profileHash must be a 64-character lowercase hex sha256');
  return errors;
}

export async function validateProfile(profile) {
  const errors = validateProfileShape(profile);
  if (errors.length) return { ok: false, errors };
  const expectedHash = await computeProfileHash(profile);
  if (profile.profileHash !== expectedHash) {
    return {
      ok: false,
      errors: ['profileHash does not match profile contents; recompute it from schemaVersion, hardwareVariant, tls13, tls12, combined, and for schemaVersion 2 clientHello and source'],
    };
  }
  return { ok: true, errors: [], profileHash: expectedHash };
}
