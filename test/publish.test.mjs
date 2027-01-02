import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'artifacts/manifest.json'), 'utf8'));
const baseShape = JSON.parse(
  fs.readFileSync(path.join(ROOT, 'artifacts/shapes', `${manifest.sha256}.json`), 'utf8'),
);

function shapeIdFor(shape) {
  const hashable = { ...shape, source: { ...shape.source, generatedAt: undefined } };
  return `ocshape_${crypto.createHash('sha256').update(JSON.stringify(hashable)).digest('hex').slice(0, 16)}`;
}

function publish(dir, shape) {
  const shapePath = path.join(dir, 'shape.json');
  fs.writeFileSync(shapePath, JSON.stringify(shape, null, 2) + '\n');
  const run = spawnSync(process.execPath, [
    path.join(ROOT, 'tools/screen-shape/publish.mjs'),
    '--shape', shapePath,
    '--artifacts', path.join(dir, 'artifacts'),
    '--repo', 'example/probe',
  ], { encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr);
  return JSON.parse(run.stdout.trim());
}

function candidate(generatedAt, mutate) {
  const shape = JSON.parse(JSON.stringify(baseShape));
  shape.source.generatedAt = generatedAt;
  shape.rewrite = {
    schemaVersion: 1,
    system: { dateMarker: "Today's date: ", workspaceMarker: 'Working directory:' },
    session: {
      headers: ['x-opencode-session', 'x-opencode-session-id', 'x-session-affinity', 'x-session-id'],
      parentHeader: 'x-opencode-parent-session-id',
      idPrefix: 'ses_',
      idTimestampHex: 12,
      idSuffixLength: 14,
    },
    title: {
      systemPrefix: 'You name conversations so the user can find them later in a list of past sessions.',
      userPrefixes: ['Here is the first message of the conversation:'],
      replySuffixes: ['Reply with only the title.'],
    },
    compaction: {
      formatMarker: 'You MUST use this format for your response',
      promptMarkers: ['You MUST summarize the conversation above into a structured summary'],
      trailingMessages: 4,
    },
  };
  if (mutate) mutate(shape);
  shape.shapeId = shapeIdFor(shape);
  return shape;
}

test('publish bumps revision only when semantic content changes', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'probe-publish-'));
  try {
    const first = publish(dir, candidate('2027-01-01T00:00:00.000Z'));
    assert.equal(first.changed, true);
    assert.equal(first.revision, 1);
    const manifestPath = path.join(dir, 'artifacts/manifest.json');
    const manifestAfterFirst = fs.readFileSync(manifestPath, 'utf8');
    const filesAfterFirst = fs.readdirSync(path.join(dir, 'artifacts/shapes'));

    // Same content, fresh generatedAt: shapeId is identical, manifest and
    // artifact directory stay byte-for-byte unchanged.
    const second = publish(dir, candidate('2027-01-02T00:00:00.000Z'));
    assert.equal(second.changed, false);
    assert.equal(second.revision, 1);
    assert.equal(second.shapeId, first.shapeId);
    assert.equal(fs.readFileSync(manifestPath, 'utf8'), manifestAfterFirst);
    assert.deepEqual(fs.readdirSync(path.join(dir, 'artifacts/shapes')), filesAfterFirst);

    // Semantic change (new compaction marker) produces a new shapeId, a new
    // immutable artifact and revision 2.
    const third = publish(dir, candidate('2027-01-03T00:00:00.000Z', (shape) => {
      shape.rewrite.compaction.promptMarkers = ['You MUST summarize the conversation above'];
      shape.rewrite.compaction.trailingMessages = 5;
    }));
    assert.equal(third.changed, true);
    assert.equal(third.revision, 2);
    assert.notEqual(third.shapeId, first.shapeId);
    const updated = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    assert.equal(updated.revision, 2);
    assert.equal(updated.generatedAt, '2027-01-03T00:00:00.000Z');
    assert.equal(fs.readdirSync(path.join(dir, 'artifacts/shapes')).length, 2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
