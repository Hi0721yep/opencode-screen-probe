#!/usr/bin/env node
// Parse a pinned BoringSSL tree and derive the Bun/BoringSSL default client cipher order.
// Fails closed whenever the source layout or defaults differ from the rules below.

function stripComments(text) {
  return text
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/\/\/[^\n]*/g, ' ');
}

function findMatchingBrace(text, openIndex) {
  if (text[openIndex] !== '{') throw new Error('internal: expected open brace');
  let depth = 0;
  let i = openIndex;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i++;
      while (i < text.length) {
        if (text[i] === '\\') { i += 2; continue; }
        if (text[i] === quote) { i++; break; }
        i++;
      }
      continue;
    }
    if (ch === '/' && text[i + 1] === '/') {
      i = text.indexOf('\n', i);
      if (i === -1) break;
      continue;
    }
    if (ch === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      if (end === -1) break;
      i = end + 2;
      continue;
    }
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) return i;
    }
    i++;
  }
  throw new Error('Unbalanced braces in source');
}

function uniqueMatch(text, regex, label) {
  const matches = [...text.matchAll(regex)];
  if (matches.length !== 1) {
    throw new Error(`${label}: expected exactly one match, found ${matches.length}`);
  }
  return matches[0];
}

function parseSymbolMap(sslHeader) {
  const map = new Map();
  for (const match of sslHeader.matchAll(/#define\s+(SSL_CIPHER_[A-Z0-9_]+)\s+(0x[0-9a-fA-F]+)\b/g)) {
    const name = match[1];
    const value = Number.parseInt(match[2], 16);
    if (!Number.isInteger(value) || value <= 0 || value > 0xffff) continue;
    if (map.has(name) && map.get(name) !== value) throw new Error(`conflicting value for ${name}`);
    map.set(name, value);
  }
  if (map.size === 0) throw new Error('no SSL_CIPHER_* protocol id defines found in include/openssl/ssl.h');
  return map;
}

function parseKCiphers(cipherSource) {
  const startMatch = uniqueMatch(cipherSource, /kCiphers\s*\[\]\s*=\s*\{/g, 'kCiphers array declaration');
  const open = cipherSource.indexOf('{', startMatch.index);
  const close = findMatchingBrace(cipherSource, open);
  const inner = cipherSource.slice(open + 1, close);
  const entries = [];
  let i = 0;
  while (i < inner.length) {
    if (inner[i] === '"' || inner[i] === "'") {
      const q = inner[i++];
      while (i < inner.length) {
        if (inner[i] === '\\') { i += 2; continue; }
        if (inner[i] === q) { i++; break; }
        i++;
      }
      continue;
    }
    if (inner[i] === '/' && inner[i + 1] === '/') { i = inner.indexOf('\n', i); if (i === -1) break; continue; }
    if (inner[i] === '/' && inner[i + 1] === '*') { const e = inner.indexOf('*/', i + 2); if (e === -1) break; i = e + 2; continue; }
    if (inner[i] === '{') {
      const end = findMatchingBrace(inner, i);
      const block = inner.slice(i, end + 1);
      const symbol = /\b(SSL_CIPHER_[A-Z0-9_]+)\b/.exec(block)?.[1];
      if (!symbol) throw new Error('kCiphers entry missing SSL_CIPHER_* symbol');
      entries.push({ symbol, block });
      i = end + 1;
      continue;
    }
    i++;
  }
  if (entries.length === 0) throw new Error('kCiphers array has no entries');
  return entries;
}

function parseDeprecatedIds(cipherSource, symbolMap, cipherEntries) {
  const fnRegex = /\bbool\s+ssl_cipher_is_deprecated\s*\([^)]*\)\s*\{/g;
  const m = uniqueMatch(cipherSource, fnRegex, 'ssl_cipher_is_deprecated');
  const open = cipherSource.indexOf('{', m.index);
  const close = findMatchingBrace(cipherSource, open);
  const body = stripComments(cipherSource.slice(open + 1, close)).replace(/\s+/g, ' ').trim();
  const expression = body.replace(/^return\s+/, '').replace(/;\s*$/, '').trim();
  const clauses = expression.split('||').map((clause) => clause.trim()).filter(Boolean);
  if (clauses.length === 0 || !clauses.every(Boolean)) {
    throw new Error('ssl_cipher_is_deprecated: unable to parse return expression');
  }
  const ids = new Set();
  let recognized = 0;
  for (const clause of clauses) {
    const protocolMatch = /^(?:cipher->)?protocol_id\s*==\s*(SSL_CIPHER_[A-Z0-9_]+)$/.exec(clause);
    if (protocolMatch) {
      const value = symbolMap.get(protocolMatch[1]);
      if (value === undefined) throw new Error(`ssl_cipher_is_deprecated references unknown symbol ${protocolMatch[1]}`);
      ids.add(value);
      recognized++;
      continue;
    }
    const encMatch = /^(?:cipher->)?algorithm_enc\s*==\s*(SSL_[A-Z0-9_]+)$/.exec(clause);
    if (encMatch) {
      const flag = encMatch[1];
      let found = 0;
      for (const entry of cipherEntries) {
        if (new RegExp(`\\b${flag}\\b`).test(entry.block)) {
          const value = symbolMap.get(entry.symbol);
          if (value === undefined) throw new Error(`kCiphers references unknown symbol ${entry.symbol}`);
          ids.add(value);
          found++;
        }
      }
      if (found === 0) throw new Error(`ssl_cipher_is_deprecated flag ${flag} matched no cipher entries`);
      recognized++;
      continue;
    }
    throw new Error(`ssl_cipher_is_deprecated: unsupported clause: ${clause.slice(0, 80)}`);
  }
  if (recognized === 0) throw new Error('ssl_cipher_is_deprecated: no recognized rules; refusing to guess');
  return ids;
}

function parseArraySymbols(source, arrayName, symbolMap, label = arrayName) {
  const re = new RegExp(`static\\s+const\\s+uint16_t\\s+${arrayName}\\s*\\[\\s*\\]\\s*=\\s*\\{`, 'g');
  const matches = [...source.matchAll(re)];
  if (matches.length !== 1) throw new Error(`${label}: expected one ${arrayName} array, found ${matches.length}`);
  const open = source.indexOf('{', matches[0].index);
  const close = findMatchingBrace(source, open);
  const body = stripComments(source.slice(open + 1, close));
  const symbols = [];
  let leftover = body;
  for (const match of body.matchAll(/SSL_CIPHER_[A-Z0-9_]+/g)) {
    symbols.push(match[0]);
    leftover = leftover.replace(match[0], '');
  }
  leftover = leftover.replace(/[,\s]/g, '');
  if (leftover.length) throw new Error(`${label}: unsupported tokens in ${arrayName}: ${leftover.slice(0, 40)}`);
  if (!symbols.length) throw new Error(`${label}: ${arrayName} is empty`);
  for (const sym of symbols) {
    if (!symbolMap.has(sym)) throw new Error(`${label}: unknown cipher symbol ${sym}`);
  }
  return { symbols, body };
}

function parseTls13DefaultArrays(files, symbolMap) {
  const candidates = [];
  for (const [fileKey, text] of Object.entries(files)) {
    if (typeof text !== 'string') continue;
    const aesCount = [...text.matchAll(/static\s+const\s+uint16_t\s+kCiphersAESHardware\s*\[\s*\]\s*=\s*\{/g)].length;
    const noAesCount = [...text.matchAll(/static\s+const\s+uint16_t\s+kCiphersNoAESHardware\s*\[\s*\]\s*=\s*\{/g)].length;
    if (aesCount || noAesCount) candidates.push({ fileKey, text, aesCount, noAesCount });
  }
  const valid = candidates.filter((c) => c.aesCount > 0 || c.noAesCount > 0);
  const aesTotal = valid.reduce((n, c) => n + c.aesCount, 0);
  const noAesTotal = valid.reduce((n, c) => n + c.noAesCount, 0);
  if (aesTotal !== 1 || noAesTotal !== 1) {
    throw new Error(`TLS 1.3 default arrays: expected one AES and one no-AES array, found aes=${aesTotal} noAes=${noAesTotal}`);
  }
  const aesHolder = valid.find((c) => c.aesCount === 1);
  const noAesHolder = valid.find((c) => c.noAesCount === 1);
  if (!aesHolder || !noAesHolder || aesHolder.fileKey !== noAesHolder.fileKey) {
    throw new Error('TLS 1.3 default AES/no-AES arrays are not in the same source file');
  }
  const holder = aesHolder;
  if (holder.fileKey === 'ssl/handshake_client.cc') {
    if (!holder.text.includes('ssl_write_client_cipher_list')) {
      throw new Error('TLS 1.3 arrays in handshake_client.cc without ssl_write_client_cipher_list');
    }
  } else if (holder.fileKey === 'ssl/ssl_cipher.cc') {
    if (!holder.text.includes('ssl_create_default_tls13_cipher_list')) {
      throw new Error('TLS 1.3 arrays in ssl_cipher.cc without ssl_create_default_tls13_cipher_list');
    }
  } else {
    throw new Error(`TLS 1.3 arrays found in unexpected file ${holder.fileKey}`);
  }
  const aes = parseArraySymbols(holder.text, 'kCiphersAESHardware', symbolMap, holder.fileKey);
  const noAes = parseArraySymbols(holder.text, 'kCiphersNoAESHardware', symbolMap, holder.fileKey);
  return {
    sourceFile: holder.fileKey,
    aesHardware: aes.symbols.map((s) => symbolMap.get(s)),
    noAesHardware: noAes.symbols.map((s) => symbolMap.get(s)),
  };
}

export function parseBoringSslProfile(files, { hardwareVariant = 'aes_hardware' } = {}) {
  if (hardwareVariant !== 'aes_hardware' && hardwareVariant !== 'no_aes_hardware') {
    throw new Error(`invalid hardwareVariant: ${hardwareVariant}`);
  }
  const sslHeader = files['include/openssl/ssl.h'];
  const cipherSource = files['ssl/ssl_cipher.cc'];
  const sslLib = files['ssl/ssl_lib.cc'];
  if (typeof sslHeader !== 'string' || typeof cipherSource !== 'string' || typeof sslLib !== 'string') {
    throw new Error('missing include/openssl/ssl.h, ssl/ssl_cipher.cc, or ssl/ssl_lib.cc');
  }
  if (!/SSL_CTX_set_strict_cipher_list\s*\(\s*ret\.get\(\)\s*,\s*SSL_DEFAULT_CIPHER_LIST\s*\)/.test(sslLib)) {
    throw new Error('ssl_lib.cc does not apply SSL_DEFAULT_CIPHER_LIST via SSL_CTX_set_strict_cipher_list');
  }
  const defaultListMacros = [...sslHeader.matchAll(/#define\s+SSL_DEFAULT_CIPHER_LIST\s+"([^"]*)"/g)].map((m) => m[1]);
  if (defaultListMacros.length !== 1 || defaultListMacros[0] !== 'ALL') {
    throw new Error(`SSL_DEFAULT_CIPHER_LIST must be exactly "ALL" (found ${JSON.stringify(defaultListMacros)})`);
  }

  const symbolMap = parseSymbolMap(sslHeader);
  const cipherEntries = parseKCiphers(cipherSource);
  for (const entry of cipherEntries) {
    if (!symbolMap.has(entry.symbol)) throw new Error(`kCiphers symbol ${entry.symbol} missing from ssl.h`);
  }
  const pskSymbols = new Set();
  for (const entry of cipherEntries) {
    if (/\bSSL_kPSK\b|\bSSL_aPSK\b/.test(entry.block)) pskSymbols.add(entry.symbol);
  }
  const deprecatedIds = parseDeprecatedIds(cipherSource, symbolMap, cipherEntries);

  const aes = parseArraySymbols(cipherSource, 'kAESCiphers', symbolMap, 'ssl/ssl_cipher.cc');
  const chacha = parseArraySymbols(cipherSource, 'kChaChaCiphers', symbolMap, 'ssl/ssl_cipher.cc');
  const legacy = parseArraySymbols(cipherSource, 'kLegacyCiphers', symbolMap, 'ssl/ssl_cipher.cc');
  const ordered12Symbols = hardwareVariant === 'aes_hardware'
    ? [...aes.symbols, ...chacha.symbols, ...legacy.symbols]
    : [...chacha.symbols, ...aes.symbols, ...legacy.symbols];
  const tls12 = [];
  for (const symbol of ordered12Symbols) {
    if (pskSymbols.has(symbol)) continue;
    const id = symbolMap.get(symbol);
    if (deprecatedIds.has(id)) continue;
    if (!tls12.includes(id)) tls12.push(id);
  }
  if (tls12.length === 0) throw new Error('TLS 1.2 cipher order is empty after filtering');

  const tls13Defaults = parseTls13DefaultArrays(files, symbolMap);
  const tls13 = hardwareVariant === 'aes_hardware' ? tls13Defaults.aesHardware : tls13Defaults.noAesHardware;
  if (!tls13.length) throw new Error('TLS 1.3 default cipher list is empty');
  for (const id of tls13) {
    if (id < 0x1301 || id > 0x13ff) throw new Error(`non-TLS1.3 suite 0x${id.toString(16)} in TLS 1.3 defaults`);
  }
  if (new Set(tls13).size !== tls13.length) throw new Error('duplicate suite in TLS 1.3 defaults');
  if (new Set(tls12).size !== tls12.length) throw new Error('duplicate suite in TLS 1.2 defaults');
  if (tls12.some((id) => tls13.includes(id))) throw new Error('TLS 1.2 and TLS 1.3 suite lists overlap');

  return {
    tls13,
    tls12,
    combined: [...tls13, ...tls12],
    details: {
      tls13SourceFile: tls13Defaults.sourceFile,
      pskFiltered: [...pskSymbols],
      deprecatedFiltered: [...deprecatedIds],
    },
  };
}
