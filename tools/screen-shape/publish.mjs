#!/usr/bin/env node
// Publish a validated shape as an immutable artifact and bump the public
// manifest only when the artifact bytes change.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { validateScreenShape } from './validate.mjs';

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

function sha256Hex(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function readJsonIfExists(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    if (err?.code === 'ENOENT') return null;
    throw err;
  }
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const shapePath = args.shape;
  const artifactsDir = path.resolve(args.artifacts || 'artifacts');
  const repo = args.repo || process.env.GITHUB_REPOSITORY || 'Hi0721yep/opencode-screen-probe';
  const branch = args.branch || 'main';
  if (!shapePath) {
    throw new Error('usage: publish.mjs --shape <shape.json> [--artifacts <dir>] [--repo owner/name] [--branch main]');
  }
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) throw new Error(`invalid repo ${repo}`);
  if (!/^[A-Za-z0-9_.-]+$/.test(branch)) throw new Error(`invalid branch ${branch}`);

  const shapeText = fs.readFileSync(shapePath, 'utf8');
  let shape;
  try {
    shape = JSON.parse(shapeText);
  } catch (err) {
    throw new Error(`shape is not valid JSON: ${err?.message || err}`);
  }
  const checked = validateScreenShape(shape);
  if (!checked.ok) throw new Error(`shape failed validation: ${checked.errors.slice(0, 12).join('; ')}`);

  const bytes = Buffer.from(shapeText, 'utf8');
  const sha256 = sha256Hex(bytes);
  const shapesDir = path.join(artifactsDir, 'shapes');
  const manifestPath = path.join(artifactsDir, 'manifest.json');
  const shapeFile = path.join(shapesDir, `${sha256}.json`);
  const shapeUrl = `https://raw.githubusercontent.com/${repo}/${branch}/artifacts/shapes/${sha256}.json`;
  const existing = readJsonIfExists(manifestPath);
  const existingRevision = Number.isInteger(existing?.revision) && existing.revision >= 1 ? existing.revision : 0;

  // shapeId hashes the whole shape except source.generatedAt, so a scheduled
  // re-derivation of the same release with a fresh timestamp keeps the same
  // shapeId. Only a semantic change publishes a new immutable artifact and
  // bumps the manifest revision; unchanged derivations leave artifacts alone.
  const unchanged = Boolean(existing &&
    existing.schemaVersion === 1 &&
    existing.channel === 'stable' &&
    existing.shapeId === shape.shapeId &&
    existing.source?.repo === shape.source.repo &&
    existing.source?.tag === shape.source.tag &&
    existing.source?.commit === shape.source.commit &&
    typeof existing.sha256 === 'string' && /^[0-9a-f]{64}$/.test(existing.sha256));

  if (unchanged) {
    console.log(JSON.stringify({
      changed: false,
      revision: existingRevision,
      sha256: existing.sha256,
      shapeId: shape.shapeId,
      tag: shape.source.tag,
    }));
    return;
  }

  fs.mkdirSync(shapesDir, { recursive: true });
  if (fs.existsSync(shapeFile)) {
    const existingBytes = fs.readFileSync(shapeFile);
    if (sha256Hex(existingBytes) !== sha256) {
      throw new Error(`immutable artifact collision at ${shapeFile}`);
    }
  } else {
    fs.writeFileSync(shapeFile, bytes, { mode: 0o644 });
  }

  const revision = existingRevision + 1;
  const manifest = {
    schemaVersion: 1,
    channel: 'stable',
    revision,
    shapeId: shape.shapeId,
    sha256,
    shapeUrl,
    source: {
      repo: shape.source.repo,
      tag: shape.source.tag,
      commit: shape.source.commit,
      license: shape.source.license,
    },
    ...(shape.source.generatedAt ? { generatedAt: shape.source.generatedAt } : {}),
    publishedAt: new Date().toISOString(),
  };
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', { mode: 0o644 });
  console.log(JSON.stringify({
    changed: true,
    revision,
    sha256,
    shapeId: shape.shapeId,
    tag: shape.source.tag,
    commit: shape.source.commit,
    shapeUrl,
  }));
}

try {
  main();
} catch (err) {
  console.error(err?.stack || String(err));
  process.exit(1);
}
