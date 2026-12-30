#!/usr/bin/env node
// Publish a validated TLS profile as an immutable artifact and bump the
// manifest only when the profile bytes change. CI writes this artifact into
// the public probe repository; the runtime Cron Worker pulls the manifest into
// KV. Nothing here contacts production Workers or needs admin credentials.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { validateProfile } from '../../shared/profile.js';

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

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const profilePath = args.profile;
  const artifactsDir = path.resolve(args.artifacts || 'artifacts');
  const repo = args.repo || process.env.GITHUB_REPOSITORY || 'Hi0721yep/opencode-screen-probe';
  const branch = args.branch || 'main';
  if (!profilePath) {
    throw new Error('usage: publish.mjs --profile <profile.json> [--artifacts <dir>] [--repo owner/name] [--branch main]');
  }
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) throw new Error(`invalid repo ${repo}`);
  if (!/^[A-Za-z0-9_.-]+$/.test(branch)) throw new Error(`invalid branch ${branch}`);

  const profileText = fs.readFileSync(profilePath, 'utf8');
  let profile;
  try {
    profile = JSON.parse(profileText);
  } catch (err) {
    throw new Error(`profile is not valid JSON: ${err?.message || err}`);
  }
  const checked = await validateProfile(profile);
  if (!checked.ok) throw new Error(`profile failed validation: ${checked.errors.slice(0, 12).join('; ')}`);

  const bytes = Buffer.from(profileText, 'utf8');
  const sha256 = sha256Hex(bytes);
  const profilesDir = path.join(artifactsDir, 'tls-profile', 'profiles');
  const manifestPath = path.join(artifactsDir, 'tls-profile', 'manifest.json');
  const profileFile = path.join(profilesDir, `${sha256}.json`);
  const profileUrl = `https://raw.githubusercontent.com/${repo}/${branch}/artifacts/tls-profile/profiles/${sha256}.json`;
  const existing = readJsonIfExists(manifestPath);
  const existingRevision = Number.isInteger(existing?.revision) && existing.revision >= 1 ? existing.revision : 0;
  const source = {
    opencodeTag: profile.source.opencodeTag,
    bunVersion: profile.source.bunVersion,
    boringsslCommit: profile.source.boringsslCommit,
  };

  fs.mkdirSync(profilesDir, { recursive: true });
  if (fs.existsSync(profileFile)) {
    const existingBytes = fs.readFileSync(profileFile);
    if (sha256Hex(existingBytes) !== sha256) {
      throw new Error(`immutable artifact collision at ${profileFile}`);
    }
  } else {
    fs.writeFileSync(profileFile, bytes, { mode: 0o644 });
  }

  const unchanged = existing &&
    existing.schemaVersion === 1 &&
    existing.profileHash === profile.profileHash &&
    existing.sha256 === sha256 &&
    existing.profileUrl === profileUrl &&
    existing.source?.opencodeTag === source.opencodeTag &&
    existing.source?.bunVersion === source.bunVersion &&
    existing.source?.boringsslCommit === source.boringsslCommit;

  if (unchanged) {
    console.log(JSON.stringify({
      changed: false,
      revision: existingRevision,
      profileHash: profile.profileHash,
      sha256,
      tag: source.opencodeTag,
    }));
    return;
  }

  const revision = existingRevision + 1;
  const manifest = {
    schemaVersion: 1,
    revision,
    profileHash: profile.profileHash,
    sha256,
    profileUrl,
    source,
    publishedAt: new Date().toISOString(),
  };
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', { mode: 0o644 });
  console.log(JSON.stringify({
    changed: true,
    revision,
    profileHash: profile.profileHash,
    sha256,
    tag: source.opencodeTag,
    profileUrl,
  }));
}

main().catch((err) => {
  console.error(err?.stack || String(err));
  process.exit(1);
});
