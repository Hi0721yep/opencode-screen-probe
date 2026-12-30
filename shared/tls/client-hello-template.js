// Parse, normalize, validate and rebuild a TLS 1.3 ClientHello template.
// The template is derived from the pinned official OpenCode release binary by
// tools/tls-profile/capture.mjs; runtime only fills random, session id, key
// shares and optional PSK binder bytes.

export const CLIENT_HELLO_TEMPLATE_VERSION = 1;

export const TLS_GROUPS = Object.freeze({
  0x11ec: Object.freeze({ id: 0x11ec, name: 'X25519MLKEM768', publicKeyLength: 1216, serverShareLength: 1120 }),
  0x001d: Object.freeze({ id: 0x001d, name: 'X25519', publicKeyLength: 32, serverShareLength: 32 }),
  0x0017: Object.freeze({ id: 0x0017, name: 'P-256', publicKeyLength: 65, serverShareLength: 65 }),
  0x0018: Object.freeze({ id: 0x0018, name: 'P-384', publicKeyLength: 97, serverShareLength: 97 }),
});

export const EXT_SERVER_NAME = 0;
export const EXT_SUPPORTED_GROUPS = 10;
export const EXT_SIGNATURE_ALGORITHMS = 13;
export const EXT_ALPN = 16;
export const EXT_PRE_SHARED_KEY = 41;
export const EXT_SUPPORTED_VERSIONS = 43;
export const EXT_KEY_SHARE = 51;

const TLS_VERSION_13 = 0x0304;
const MAX_CIPHER_SUITES = 128;
const MAX_EXTENSIONS = 64;
const MAX_EXTENSION_BYTES = 16384;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function readUint16(bytes, offset) {
  return bytes[offset] << 8 | bytes[offset + 1];
}

function readUint24(bytes, offset) {
  return bytes[offset] << 16 | bytes[offset + 1] << 8 | bytes[offset + 2];
}

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-f]*$/.test(hex)) {
    throw new Error('hex data must be lowercase even-length hexadecimal');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function uint16Bytes(value) {
  return Uint8Array.of(value >> 8 & 255, value & 255);
}

function concatBytes(...parts) {
  let length = 0;
  for (const part of parts) length += part.length;
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function isUint16(value) {
  return Number.isInteger(value) && value >= 0 && value <= 0xffff;
}

function serializeSniData(serverName) {
  const nameBytes = textEncoder.encode(serverName);
  if (!nameBytes.length || nameBytes.length > 0xff) throw new Error('invalid SNI server name length');
  const entry = concatBytes(Uint8Array.of(0), uint16Bytes(nameBytes.length), nameBytes);
  return concatBytes(uint16Bytes(entry.length), entry);
}

function serializeU16Vector(values) {
  const data = new Uint8Array(2 * values.length);
  for (let i = 0; i < values.length; i++) {
    data[i * 2] = values[i] >> 8 & 255;
    data[i * 2 + 1] = values[i] & 255;
  }
  return concatBytes(uint16Bytes(data.length), data);
}

function serializeVersions(versions) {
  const data = new Uint8Array(1 + 2 * versions.length);
  data[0] = 2 * versions.length;
  for (let i = 0; i < versions.length; i++) {
    data[1 + i * 2] = versions[i] >> 8 & 255;
    data[1 + i * 2 + 1] = versions[i] & 255;
  }
  return data;
}

function serializeAlpn(protocols) {
  const entries = protocols.map((protocol) => {
    const bytes = textEncoder.encode(protocol);
    if (!bytes.length || bytes.length > 255) throw new Error('invalid ALPN protocol length');
    return concatBytes(Uint8Array.of(bytes.length), bytes);
  });
  const list = concatBytes(...entries);
  return concatBytes(uint16Bytes(list.length), list);
}

function serializeKeyShares(entries, keyShares = null) {
  const parts = [];
  let total = 0;
  for (const entry of entries) {
    const value = keyShares
      ? keyShares.get(entry.group)
      : new Uint8Array(entry.length);
    if (!(value instanceof Uint8Array) || value.length !== entry.length) {
      throw new Error(`key share for group 0x${entry.group.toString(16)} must be ${entry.length} bytes`);
    }
    const part = concatBytes(uint16Bytes(entry.group), uint16Bytes(entry.length), value);
    parts.push(part);
    total += part.length;
  }
  return concatBytes(uint16Bytes(total), ...parts);
}

function parseSniData(data) {
  if (data.length < 5) throw new Error('truncated server_name extension');
  const listLength = readUint16(data, 0);
  if (listLength !== data.length - 2 || listLength < 3) throw new Error('invalid server_name list length');
  if (data[2] !== 0) throw new Error('server_name name_type must be host_name (0)');
  const nameLength = readUint16(data, 3);
  if (3 + nameLength !== listLength || 5 + nameLength !== data.length) {
    throw new Error('server_name list must contain one host_name');
  }
  const serverName = textDecoder.decode(data.subarray(5, 5 + nameLength));
  if (!serverName || !/^[A-Za-z0-9.-]+$/.test(serverName)) throw new Error('invalid server_name value');
  return serverName;
}

function parseU16Vector(data, label) {
  if (data.length < 2) throw new Error(`truncated ${label} extension`);
  const listLength = readUint16(data, 0);
  if (listLength !== data.length - 2 || listLength % 2 !== 0 || listLength === 0) {
    throw new Error(`invalid ${label} vector length`);
  }
  const values = [];
  for (let offset = 2; offset < data.length; offset += 2) values.push(readUint16(data, offset));
  return values;
}

function parseVersions(data) {
  if (data.length < 3 || data[0] !== data.length - 1 || data[0] % 2 !== 0) {
    throw new Error('invalid supported_versions extension length');
  }
  const versions = [];
  for (let offset = 1; offset < data.length; offset += 2) versions.push(readUint16(data, offset));
  return versions;
}

function parseAlpn(data) {
  if (data.length < 3) throw new Error('truncated ALPN extension');
  const listLength = readUint16(data, 0);
  if (listLength !== data.length - 2 || listLength === 0) throw new Error('invalid ALPN list length');
  const protocols = [];
  let offset = 2;
  while (offset < data.length) {
    const length = data[offset++];
    if (!length || offset + length > data.length) throw new Error('invalid ALPN protocol entry');
    protocols.push(textDecoder.decode(data.subarray(offset, offset + length)));
    offset += length;
  }
  if (offset !== data.length) throw new Error('malformed ALPN list');
  return protocols;
}

function parseKeyShares(data) {
  if (data.length < 2) throw new Error('truncated key_share extension');
  const listLength = readUint16(data, 0);
  if (listLength !== data.length - 2 || listLength === 0) throw new Error('invalid key_share list length');
  const shares = [];
  const seen = new Set();
  let offset = 2;
  while (offset < data.length) {
    if (offset + 4 > data.length) throw new Error('truncated key_share entry');
    const group = readUint16(data, offset);
    const length = readUint16(data, offset + 2);
    offset += 4;
    if (!length || offset + length > data.length) throw new Error('invalid key_share entry length');
    if (seen.has(group)) throw new Error(`duplicate key_share group 0x${group.toString(16)}`);
    seen.add(group);
    shares.push({ group, key: data.slice(offset, offset + length) });
    offset += length;
  }
  if (offset !== data.length) throw new Error('malformed key_share extension');
  return shares;
}

function parsePskExtension(data) {
  if (data.length < 6) throw new Error('truncated pre_shared_key extension');
  const identitiesLength = readUint16(data, 0);
  const identitiesEnd = 2 + identitiesLength;
  if (identitiesEnd + 2 > data.length) throw new Error('invalid pre_shared_key identities length');
  const identities = [];
  let offset = 2;
  while (offset < identitiesEnd) {
    if (offset + 2 > identitiesEnd) throw new Error('truncated pre_shared_key identity');
    const ticketLength = readUint16(data, offset);
    offset += 2;
    if (!ticketLength || offset + ticketLength + 4 > identitiesEnd) {
      throw new Error('invalid pre_shared_key identity length');
    }
    const ticket = data.slice(offset, offset + ticketLength);
    offset += ticketLength;
    const obfuscatedTicketAge = (
      data[offset] * 0x1000000 + (data[offset + 1] << 16) + (data[offset + 2] << 8) + data[offset + 3]
    ) >>> 0;
    offset += 4;
    identities.push({ ticket, obfuscatedTicketAge });
  }
  if (offset !== identitiesEnd) throw new Error('malformed pre_shared_key identities');
  const bindersLength = readUint16(data, identitiesEnd);
  if (identitiesEnd + 2 + bindersLength !== data.length || bindersLength < 33) {
    throw new Error('invalid pre_shared_key binders length');
  }
  const binders = [];
  let binderOffset = identitiesEnd + 2;
  const binderEnd = binderOffset + bindersLength;
  while (binderOffset < binderEnd) {
    const binderLength = data[binderOffset++];
    if (!binderLength || binderOffset + binderLength > binderEnd) {
      throw new Error('invalid pre_shared_key binder');
    }
    binders.push({ binder: data.slice(binderOffset, binderOffset + binderLength) });
    binderOffset += binderLength;
  }
  if (binderOffset !== binderEnd) throw new Error('malformed pre_shared_key binders');
  return { identities, binders };
}

function extensionDataFromParsed(ext) {
  if (ext.type === EXT_SERVER_NAME) return serializeSniData(ext.serverName);
  if (ext.type === EXT_SUPPORTED_GROUPS) return serializeU16Vector(ext.groups);
  if (ext.type === EXT_SIGNATURE_ALGORITHMS) return serializeU16Vector(ext.signatureAlgorithms);
  if (ext.type === EXT_ALPN) return serializeAlpn(ext.protocols);
  if (ext.type === EXT_SUPPORTED_VERSIONS) return serializeVersions(ext.versions);
  if (ext.type === EXT_KEY_SHARE) return serializeKeyShares(ext.keyShares);
  return ext.bytes;
}

function isGreaseValue(value) {
  return (value & 0x0f0f) === 0x0a0a;
}

export function parseClientHelloRecord(recordBytes) {
  const bytes = recordBytes instanceof Uint8Array ? recordBytes : new Uint8Array(recordBytes);
  if (bytes.length < 5 + 4) throw new Error('truncated TLS ClientHello record');
  if (bytes[0] !== 22) throw new Error(`expected TLS handshake record (22), got ${bytes[0]}`);
  const recordVersion = readUint16(bytes, 1);
  const recordLength = readUint16(bytes, 3);
  if (recordLength !== bytes.length - 5) {
    throw new Error(`TLS record length mismatch: header=${recordLength}, actual=${bytes.length - 5}`);
  }
  let offset = 5;
  if (bytes[offset] !== 1) throw new Error(`expected ClientHello handshake message (1), got ${bytes[offset]}`);
  const handshakeLength = readUint24(bytes, offset + 1);
  if (handshakeLength !== bytes.length - offset - 4) {
    throw new Error('ClientHello handshake length mismatch (expected exactly one unfragmented ClientHello)');
  }
  offset += 4;
  if (offset + 38 > bytes.length) throw new Error('truncated ClientHello body');
  const legacyVersion = readUint16(bytes, offset); offset += 2;
  const clientRandom = bytes.slice(offset, offset + 32); offset += 32;
  const sessionIdLength = bytes[offset++];
  if (sessionIdLength > 32 || offset + sessionIdLength > bytes.length) throw new Error('invalid ClientHello session id');
  const sessionId = bytes.slice(offset, offset + sessionIdLength); offset += sessionIdLength;
  if (offset + 2 > bytes.length) throw new Error('truncated cipher suites');
  const cipherLength = readUint16(bytes, offset); offset += 2;
  if (!cipherLength || cipherLength % 2 !== 0 || offset + cipherLength > bytes.length) {
    throw new Error('invalid cipher suites length');
  }
  const cipherSuites = [];
  for (let end = offset + cipherLength; offset < end; offset += 2) cipherSuites.push(readUint16(bytes, offset));
  if (offset >= bytes.length) throw new Error('missing compression methods');
  const compressionLength = bytes[offset++];
  if (!compressionLength || offset + compressionLength > bytes.length) throw new Error('invalid compression methods');
  const compressionMethods = [...bytes.subarray(offset, offset + compressionLength)];
  offset += compressionLength;
  if (offset + 2 > bytes.length) throw new Error('missing extensions length');
  const extensionsLength = readUint16(bytes, offset); offset += 2;
  if (offset + extensionsLength !== bytes.length) throw new Error('extensions length does not reach end of ClientHello');
  const extensions = [];
  const extensionEnd = bytes.length;
  while (offset < extensionEnd) {
    if (offset + 4 > extensionEnd) throw new Error('truncated extension header');
    const type = readUint16(bytes, offset);
    const length = readUint16(bytes, offset + 2);
    offset += 4;
    if (length > MAX_EXTENSION_BYTES || offset + length > extensionEnd) {
      throw new Error(`invalid extension 0x${type.toString(16)} length`);
    }
    const data = bytes.slice(offset, offset + length);
    offset += length;
    if (type === EXT_SERVER_NAME) {
      extensions.push({ type, serverName: parseSniData(data), bytes: data });
    } else if (type === EXT_SUPPORTED_GROUPS) {
      extensions.push({ type, groups: parseU16Vector(data, 'supported_groups'), bytes: data });
    } else if (type === EXT_SIGNATURE_ALGORITHMS) {
      extensions.push({ type, signatureAlgorithms: parseU16Vector(data, 'signature_algorithms'), bytes: data });
    } else if (type === EXT_ALPN) {
      extensions.push({ type, protocols: parseAlpn(data), bytes: data });
    } else if (type === EXT_SUPPORTED_VERSIONS) {
      extensions.push({ type, versions: parseVersions(data), bytes: data });
    } else if (type === EXT_KEY_SHARE) {
      extensions.push({ type, keyShares: parseKeyShares(data).map((entry) => ({ group: entry.group, key: entry.key })), bytes: data });
    } else if (type === EXT_PRE_SHARED_KEY) {
      const psk = parsePskExtension(data);
      extensions.push({ type, psk, bytes: data });
    } else {
      extensions.push({ type, bytes: data });
    }
  }
  if (offset !== extensionEnd) throw new Error('malformed ClientHello extensions');
  return {
    recordVersion,
    legacyVersion,
    clientRandom,
    sessionId,
    cipherSuites,
    compressionMethods,
    extensions,
    raw: bytes,
  };
}

function normalizeTemplateExtension(ext) {
  if (ext.type === EXT_SERVER_NAME) {
    const normalized = { type: ext.type, serverName: ext.serverName };
    const rebuilt = serializeSniData(ext.serverName);
    if (bytesToHex(rebuilt) !== bytesToHex(ext.bytes)) throw new Error('non-canonical server_name extension');
    return normalized;
  }
  if (ext.type === EXT_SUPPORTED_GROUPS) {
    return { type: ext.type, groups: [...ext.groups] };
  }
  if (ext.type === EXT_SIGNATURE_ALGORITHMS) {
    return { type: ext.type, signatureAlgorithms: [...ext.signatureAlgorithms] };
  }
  if (ext.type === EXT_ALPN) {
    return { type: ext.type, protocols: [...ext.protocols] };
  }
  if (ext.type === EXT_SUPPORTED_VERSIONS) {
    return { type: ext.type, versions: [...ext.versions] };
  }
  if (ext.type === EXT_KEY_SHARE) {
    return {
      type: ext.type,
      keyShares: ext.keyShares.map((entry) => ({ group: entry.group, length: entry.key.length })),
    };
  }
  if (ext.type === EXT_PRE_SHARED_KEY) {
    throw new Error('fresh ClientHello capture unexpectedly contains pre_shared_key');
  }
  return { type: ext.type, data: bytesToHex(ext.bytes) };
}

function templateFromNormalizedExtensions(parsed, extensions) {
  const template = {
    templateVersion: CLIENT_HELLO_TEMPLATE_VERSION,
    recordVersion: parsed.recordVersion,
    legacyVersion: parsed.legacyVersion,
    sessionIdLength: parsed.sessionId.length,
    cipherSuites: [...parsed.cipherSuites],
    compressionMethods: [...parsed.compressionMethods],
    extensions,
  };
  const errors = validateClientHelloTemplate(template);
  if (errors.length) throw new Error(`invalid ClientHello template: ${errors.join('; ')}`);
  return template;
}

export function normalizeClientHello(parsed) {
  if (!parsed || typeof parsed !== 'object') throw new Error('parsed ClientHello is required');
  const template = templateFromNormalizedExtensions(parsed, parsed.extensions.map(normalizeTemplateExtension));
  const dynamics = extractClientHelloDynamics(parsed);
  // Exact roundtrip proves every byte of the captured wire image is represented.
  const rebuilt = buildClientHelloFromTemplate(template, {
    clientRandom: dynamics.clientRandom,
    sessionId: dynamics.sessionId,
    keyShares: dynamics.keyShares,
    serverName: templateServerName(template),
    alpn: templateAlpnProtocols(template),
  });
  const record = wrapClientHelloRecord(rebuilt.bytes, template.recordVersion);
  if (bytesToHex(record) !== bytesToHex(parsed.raw)) {
    throw new Error('normalized ClientHello template does not reproduce the captured bytes');
  }
  return template;
}

export function normalizeResumedClientHello(parsed, { serverName = null } = {}) {
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.extensions)) {
    throw new Error('parsed resumed ClientHello is required');
  }
  if (serverName !== null && (typeof serverName !== 'string' || !/^[A-Za-z0-9.-]+$/.test(serverName))) {
    throw new Error('resumed ClientHello serverName must be a valid DNS name');
  }
  const pskExtensions = parsed.extensions.filter((ext) => ext.type === EXT_PRE_SHARED_KEY);
  if (pskExtensions.length !== 1) {
    throw new Error('resumed ClientHello must contain exactly one pre_shared_key extension');
  }
  if (parsed.extensions.at(-1)?.type !== EXT_PRE_SHARED_KEY) {
    throw new Error('resumed ClientHello pre_shared_key extension must be last');
  }
  const pskExt = parsed.extensions.at(-1);
  const psk = pskExt.psk || parsePskExtension(pskExt.bytes);
  if (psk.identities.length !== 1) {
    throw new Error('resumed ClientHello must contain exactly one PSK identity');
  }
  if (psk.binders.length !== 1) {
    throw new Error('resumed ClientHello must contain exactly one PSK binder');
  }
  const binder = psk.binders[0].binder;
  const hashName = binder.length === 32 ? 'SHA-256' : binder.length === 48 ? 'SHA-384' : null;
  if (!hashName) {
    throw new Error(`resumed ClientHello PSK binder length must be 32 or 48 bytes, got ${binder.length}`);
  }
  const captureServerName = parsed.extensions.find((ext) => ext.type === EXT_SERVER_NAME)?.serverName;
  if (typeof captureServerName !== 'string' || !captureServerName) {
    throw new Error('resumed ClientHello is missing server_name');
  }
  const staticExtensions = parsed.extensions.slice(0, -1).map(normalizeTemplateExtension);
  const captureTemplate = templateFromNormalizedExtensions(parsed, staticExtensions);
  const dynamics = extractClientHelloDynamics(parsed);
  const rebuilt = assembleClientHello(captureTemplate, {
    clientRandom: dynamics.clientRandom,
    sessionId: dynamics.sessionId,
    keyShares: dynamics.keyShares,
    serverName: captureServerName,
    alpn: templateAlpnProtocols(captureTemplate),
  }, { rawTrailingExtensionData: pskExt.bytes });
  const record = wrapClientHelloRecord(rebuilt.bytes, captureTemplate.recordVersion);
  if (bytesToHex(record) !== bytesToHex(parsed.raw)) {
    throw new Error('normalized resumed ClientHello template does not reproduce the captured bytes');
  }
  let template = captureTemplate;
  if (serverName !== null) {
    template = templateFromNormalizedExtensions(parsed, captureTemplate.extensions.map((ext) => (
      ext.type === EXT_SERVER_NAME ? { ...ext, serverName } : ext
    )));
  }
  const identity = psk.identities[0];
  return {
    template,
    captureTemplate,
    captureServerName,
    psk: {
      hashName,
      ticket: identity.ticket,
      obfuscatedTicketAge: identity.obfuscatedTicketAge,
      binder,
    },
  };
}

export function extractClientHelloDynamics(parsed) {
  const keyShares = new Map();
  for (const ext of parsed.extensions) {
    if (ext.type === EXT_KEY_SHARE) {
      for (const entry of ext.keyShares) keyShares.set(entry.group, entry.key);
    }
  }
  return {
    clientRandom: parsed.clientRandom,
    sessionId: parsed.sessionId,
    keyShares,
  };
}

export function validateClientHelloTemplate(template) {
  const errors = [];
  if (!template || typeof template !== 'object' || Array.isArray(template)) {
    return ['clientHello template must be an object'];
  }
  if (template.templateVersion !== CLIENT_HELLO_TEMPLATE_VERSION) {
    errors.push(`clientHello.templateVersion must be ${CLIENT_HELLO_TEMPLATE_VERSION}`);
  }
  if (!isUint16(template.recordVersion)) errors.push('clientHello.recordVersion must be a uint16');
  if (!isUint16(template.legacyVersion)) errors.push('clientHello.legacyVersion must be a uint16');
  if (!Number.isInteger(template.sessionIdLength) || template.sessionIdLength < 0 || template.sessionIdLength > 32) {
    errors.push('clientHello.sessionIdLength must be an integer between 0 and 32');
  }
  if (!Array.isArray(template.cipherSuites) || template.cipherSuites.length === 0 || template.cipherSuites.length > MAX_CIPHER_SUITES) {
    errors.push('clientHello.cipherSuites must be a non-empty array with at most 128 entries');
  } else {
    if (!template.cipherSuites.every(isUint16)) errors.push('clientHello.cipherSuites entries must be uint16');
    if (new Set(template.cipherSuites).size !== template.cipherSuites.length) {
      errors.push('clientHello.cipherSuites must not contain duplicates');
    }
    if (template.cipherSuites.some(isGreaseValue)) errors.push('clientHello.cipherSuites must not contain GREASE values');
  }
  if (!Array.isArray(template.compressionMethods) || template.compressionMethods.length !== 1 || template.compressionMethods[0] !== 0) {
    errors.push('clientHello.compressionMethods must be [0]');
  }
  if (!Array.isArray(template.extensions) || template.extensions.length === 0 || template.extensions.length > MAX_EXTENSIONS) {
    errors.push('clientHello.extensions must be a non-empty array with at most 64 entries');
    return errors;
  }
  const seenTypes = new Set();
  let sawSni = false;
  let sawGroups = false;
  let sawSigAlgs = false;
  let sawAlpn = false;
  let sawVersions = false;
  let sawKeyShare = false;
  let supportedGroups = null;
  let keyShareGroups = null;
  for (const ext of template.extensions) {
    if (!ext || typeof ext !== 'object' || Array.isArray(ext) || !isUint16(ext.type)) {
      errors.push('clientHello.extensions entries must have a uint16 type');
      continue;
    }
    if (seenTypes.has(ext.type)) errors.push(`clientHello extension 0x${ext.type.toString(16)} appears more than once`);
    seenTypes.add(ext.type);
    if (isGreaseValue(ext.type)) errors.push('clientHello extensions must not contain GREASE values');
    try {
      if (ext.type === EXT_PRE_SHARED_KEY) {
        errors.push('clientHello template must not include pre_shared_key; resumed PSK is appended at runtime');
      } else if (ext.type === EXT_SERVER_NAME) {
        sawSni = true;
        if (typeof ext.serverName !== 'string' || !/^[A-Za-z0-9.-]+$/.test(ext.serverName)) {
          errors.push('server_name extension must contain a valid serverName');
        }
      } else if (ext.type === EXT_SUPPORTED_GROUPS) {
        sawGroups = true;
        if (!Array.isArray(ext.groups) || !ext.groups.length || !ext.groups.every(isUint16)) {
          errors.push('supported_groups extension must contain a non-empty uint16 array');
        } else if (ext.groups.some(isGreaseValue) || new Set(ext.groups).size !== ext.groups.length) {
          errors.push('supported_groups extension must not contain duplicates or GREASE values');
        } else {
          supportedGroups = ext.groups;
        }
      } else if (ext.type === EXT_SIGNATURE_ALGORITHMS) {
        sawSigAlgs = true;
        if (!Array.isArray(ext.signatureAlgorithms) || !ext.signatureAlgorithms.length || !ext.signatureAlgorithms.every(isUint16)) {
          errors.push('signature_algorithms extension must contain a non-empty uint16 array');
        } else if (ext.signatureAlgorithms.some(isGreaseValue)) {
          errors.push('signature_algorithms extension must not contain GREASE values');
        }
      } else if (ext.type === EXT_ALPN) {
        sawAlpn = true;
        if (!Array.isArray(ext.protocols) || !ext.protocols.length ||
            !ext.protocols.every((p) => typeof p === 'string' && p.length > 0 && p.length <= 255)) {
          errors.push('ALPN extension must contain valid protocol names');
        }
      } else if (ext.type === EXT_SUPPORTED_VERSIONS) {
        sawVersions = true;
        if (!Array.isArray(ext.versions) || !ext.versions.length || !ext.versions.every(isUint16)) {
          errors.push('supported_versions extension must contain a non-empty uint16 array');
        } else if (!ext.versions.includes(TLS_VERSION_13)) {
          errors.push('supported_versions extension must include TLS 1.3 (0x0304)');
        }
      } else if (ext.type === EXT_KEY_SHARE) {
        sawKeyShare = true;
        if (!Array.isArray(ext.keyShares) || !ext.keyShares.length) {
          errors.push('key_share extension must contain at least one key share');
        } else {
          const seenGroups = new Set();
          keyShareGroups = [];
          for (const entry of ext.keyShares) {
            if (!entry || !isUint16(entry.group) || !Number.isInteger(entry.length)) {
              errors.push('key_share entries need group and length');
              continue;
            }
            if (seenGroups.has(entry.group)) errors.push(`key_share group 0x${entry.group.toString(16)} is duplicated`);
            seenGroups.add(entry.group);
            keyShareGroups.push(entry.group);
            const meta = TLS_GROUPS[entry.group];
            if (!meta) {
              errors.push(`key_share group 0x${entry.group.toString(16)} is not supported by the runtime`);
            } else if (entry.length !== meta.publicKeyLength) {
              errors.push(`key_share group ${meta.name} length must be ${meta.publicKeyLength}, got ${entry.length}`);
            }
          }
        }
      } else {
        if (typeof ext.data !== 'string') errors.push(`extension 0x${ext.type.toString(16)} needs hex data`);
        else hexToBytes(ext.data);
      }
    } catch (err) {
      errors.push(String(err?.message || err));
    }
  }
  if (!sawSni) errors.push('clientHello template must include server_name');
  if (!sawGroups) errors.push('clientHello template must include supported_groups');
  if (!sawSigAlgs) errors.push('clientHello template must include signature_algorithms');
  if (!sawAlpn) errors.push('clientHello template must include ALPN');
  if (!sawVersions) errors.push('clientHello template must include supported_versions');
  if (!sawKeyShare) errors.push('clientHello template must include key_share');
  if (supportedGroups && keyShareGroups) {
    const offered = new Set(supportedGroups);
    for (const group of keyShareGroups) {
      if (!offered.has(group)) {
        errors.push(`key_share group 0x${group.toString(16)} must be listed in supported_groups`);
      }
    }
  }
  return errors;
}

export function templateExtension(template, type) {
  if (!template || !Array.isArray(template.extensions)) return null;
  return template.extensions.find((ext) => ext.type === type) || null;
}

export function templateServerName(template) {
  return templateExtension(template, EXT_SERVER_NAME)?.serverName || '';
}

export function templateAlpnProtocols(template) {
  return templateExtension(template, EXT_ALPN)?.protocols || [];
}

export function templateSignatureAlgorithms(template) {
  return templateExtension(template, EXT_SIGNATURE_ALGORITHMS)?.signatureAlgorithms || [];
}

export function templateKeyShareGroups(template) {
  return (templateExtension(template, EXT_KEY_SHARE)?.keyShares || []).map((entry) => entry.group);
}

export function templateKeyShareDefinitions(template) {
  return templateExtension(template, EXT_KEY_SHARE)?.keyShares || [];
}

function extensionDataForBuild(ext, { serverName, keyShares }) {
  if (ext.type === EXT_SERVER_NAME) return serializeSniData(serverName || ext.serverName);
  if (ext.type === EXT_SUPPORTED_GROUPS) return serializeU16Vector(ext.groups);
  if (ext.type === EXT_SIGNATURE_ALGORITHMS) return serializeU16Vector(ext.signatureAlgorithms);
  if (ext.type === EXT_ALPN) return serializeAlpn(ext.protocols);
  if (ext.type === EXT_SUPPORTED_VERSIONS) return serializeVersions(ext.versions);
  if (ext.type === EXT_KEY_SHARE) return serializeKeyShares(ext.keyShares, keyShares);
  return hexToBytes(ext.data);
}

function serializePsk(hashName, ticket, obfuscatedAge) {
  const hashLength = hashName === 'SHA-256' ? 32 : hashName === 'SHA-384' ? 48 : 0;
  if (!hashLength) throw new Error(`unsupported PSK hash: ${hashName}`);
  if (!(ticket instanceof Uint8Array) || !ticket.length || ticket.length > 0xffff) {
    throw new Error('invalid PSK ticket');
  }
  const identity = concatBytes(uint16Bytes(ticket.length), ticket, Uint8Array.of(
    obfuscatedAge >>> 24 & 255, obfuscatedAge >>> 16 & 255, obfuscatedAge >>> 8 & 255, obfuscatedAge & 255,
  ));
  const identities = concatBytes(uint16Bytes(identity.length), identity);
  const binders = concatBytes(uint16Bytes(hashLength + 1), Uint8Array.of(hashLength), new Uint8Array(hashLength));
  const pskData = concatBytes(identities, binders);
  return {
    extension: concatBytes(uint16Bytes(EXT_PRE_SHARED_KEY), uint16Bytes(pskData.length), pskData),
    hashLength,
  };
}

function assembleClientHello(template, dynamics = {}, { rawTrailingExtensionData = null } = {}) {
  const errors = validateClientHelloTemplate(template);
  if (errors.length) throw new Error(`invalid ClientHello template: ${errors.join('; ')}`);
  const clientRandom = dynamics.clientRandom;
  if (!(clientRandom instanceof Uint8Array) || clientRandom.length !== 32) {
    throw new Error('clientRandom must be 32 bytes');
  }
  const sessionIdLength = template.sessionIdLength;
  let sessionId = dynamics.sessionId;
  if (sessionId === undefined) {
    sessionId = new Uint8Array(sessionIdLength);
    if (sessionIdLength) crypto.getRandomValues(sessionId);
  }
  if (!(sessionId instanceof Uint8Array) || sessionId.length !== sessionIdLength) {
    throw new Error(`sessionId must be ${sessionIdLength} bytes`);
  }
  const keyShareMap = new Map();
  if (dynamics.keyShares instanceof Map) {
    for (const [group, value] of dynamics.keyShares) keyShareMap.set(Number(group), value);
  } else if (dynamics.keyShares && typeof dynamics.keyShares === 'object') {
    for (const [group, value] of Object.entries(dynamics.keyShares)) keyShareMap.set(Number(group), value);
  }
  for (const [group, value] of keyShareMap) {
    const meta = TLS_GROUPS[group];
    if (!meta) throw new Error(`unsupported key share group 0x${Number(group).toString(16)}`);
    if (!(value instanceof Uint8Array) || value.length !== meta.publicKeyLength) {
      throw new Error(`key share for group ${meta.name} must be ${meta.publicKeyLength} bytes`);
    }
  }
  const serverName = dynamics.serverName || templateServerName(template);
  if (typeof serverName !== 'string' || !serverName) throw new Error('serverName is required');
  const alpn = dynamics.alpn || templateAlpnProtocols(template);
  if (!Array.isArray(alpn) || alpn.join('\0') !== templateAlpnProtocols(template).join('\0')) {
    throw new Error('requested ALPN protocols do not match the ClientHello template');
  }
  const cipherBytes = new Uint8Array(template.cipherSuites.length * 2);
  for (let i = 0; i < template.cipherSuites.length; i++) {
    cipherBytes[i * 2] = template.cipherSuites[i] >> 8 & 255;
    cipherBytes[i * 2 + 1] = template.cipherSuites[i] & 255;
  }
  const extensionParts = template.extensions.map((ext) => {
    const data = extensionDataForBuild(ext, { serverName, keyShares: keyShareMap });
    return concatBytes(uint16Bytes(ext.type), uint16Bytes(data.length), data);
  });
  let pskHashLength = 0;
  if (rawTrailingExtensionData !== null) {
    if (dynamics.psk) throw new Error('raw PSK extension cannot be combined with computed PSK');
    if (!(rawTrailingExtensionData instanceof Uint8Array)) {
      throw new Error('rawTrailingExtensionData must be bytes');
    }
    extensionParts.push(concatBytes(
      uint16Bytes(EXT_PRE_SHARED_KEY),
      uint16Bytes(rawTrailingExtensionData.length),
      rawTrailingExtensionData,
    ));
  } else if (dynamics.psk) {
    const psk = serializePsk(dynamics.psk.hashName, dynamics.psk.ticket, dynamics.psk.obfuscatedAge >>> 0);
    extensionParts.push(psk.extension);
    pskHashLength = psk.hashLength;
  }
  const extensions = concatBytes(...extensionParts);
  const body = concatBytes(
    uint16Bytes(template.legacyVersion),
    clientRandom,
    Uint8Array.of(sessionIdLength),
    sessionId,
    uint16Bytes(cipherBytes.length),
    cipherBytes,
    Uint8Array.of(template.compressionMethods.length, ...template.compressionMethods),
    uint16Bytes(extensions.length),
    extensions,
  );
  const headerAndBody = new Uint8Array(4 + body.length);
  headerAndBody[0] = 1;
  headerAndBody[1] = body.length >> 16 & 255;
  headerAndBody[2] = body.length >> 8 & 255;
  headerAndBody[3] = body.length & 255;
  headerAndBody.set(body, 4);
  return {
    bytes: headerAndBody,
    randomOffset: 6,
    sessionIdOffset: 39,
    pskBinderOffset: pskHashLength ? headerAndBody.length - pskHashLength : -1,
    pskTranscriptLength: pskHashLength ? headerAndBody.length - (2 + 1 + pskHashLength) : -1,
    recordVersion: template.recordVersion,
  };
}

export function buildClientHelloFromTemplate(template, dynamics = {}) {
  return assembleClientHello(template, dynamics);
}

export function wrapClientHelloRecord(handshakeBytes, recordVersion) {
  const bytes = handshakeBytes instanceof Uint8Array ? handshakeBytes : new Uint8Array(handshakeBytes);
  if (bytes.length > 0xffff) throw new Error('ClientHello exceeds one TLS record');
  const record = new Uint8Array(5 + bytes.length);
  record[0] = 22;
  record[1] = recordVersion >> 8 & 255;
  record[2] = recordVersion & 255;
  record[3] = bytes.length >> 8 & 255;
  record[4] = bytes.length & 255;
  record.set(bytes, 5);
  return record;
}
