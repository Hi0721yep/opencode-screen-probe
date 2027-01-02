import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { validateScreenShape } from '../tools/screen-shape/validate.mjs';
import {
  buildRewriteProfile,
  deriveCompactionContract,
  deriveSessionContract,
  deriveSystemMarkers,
  deriveTitleContract,
} from '../tools/screen-shape/rewrite-profile.mjs';

const manifest = JSON.parse(fs.readFileSync(new URL('../artifacts/manifest.json', import.meta.url), 'utf8'));
const shape = JSON.parse(fs.readFileSync(new URL(`../artifacts/shapes/${manifest.sha256}.json`, import.meta.url), 'utf8'));

const SYSTEM_TEMPLATE = [
  'Prefix instructions.',
  '',
  "Today's date: {{oc_date}}",
  '',
  '<env>',
  '  Working directory: {{oc_workspace}}',
  '  Workspace root folder: {{oc_workspace}}',
  '</env>',
].join('\n');

const SESSION_ID = 'ses_d298a2a34ffeUm6piO8fLeQ2TL';
const RAW_HEADERS = [
  ['Authorization', 'Bearer public'],
  ['x-opencode-session', SESSION_ID],
  ['x-opencode-session-id', SESSION_ID],
  ['x-session-affinity', SESSION_ID],
  ['x-session-id', SESSION_ID],
];

const TITLE_REQUEST = {
  body: {
    model: 'deepseek-v4.1-flash-free',
    messages: [
      { role: 'system', content: 'You name conversations so the user can find them later in a list of past sessions.\n\nMore instructions.' },
      {
        role: 'user',
        content: 'Here is the first message of the conversation:\n\n<message>\nReply with exactly: OK\n</message>\n\nReply with only the title.',
      },
    ],
    stream: true,
  },
};

const COMPACTION_INITIAL = {
  body: {
    messages: [
      { role: 'system', content: 'system' },
      { role: 'user', content: 'Reply with exactly: OK' },
      { role: 'assistant', content: 'OK' },
      {
        role: 'user',
        content: 'You MUST summarize the conversation above into a structured summary that will be given to another agent to resume the work.\n\nYou MUST use this format for your response (you may omit sections).\n<template>\n## Objective\n</template>',
      },
    ],
  },
};

const COMPACTION_UPDATE = {
  body: {
    messages: [
      { role: 'system', content: 'system' },
      { role: 'user', content: 'Reply with exactly: OK' },
      { role: 'assistant', content: 'OK' },
      { role: 'user', content: 'You MUST summarize the conversation above into a structured summary.' },
      { role: 'assistant', content: '## Objective\n- ok' },
      {
        role: 'user',
        content: 'Update the existing checkpoint in the conversation above into one consolidated summary.\n\nYou MUST use this format for your response (you may omit sections).',
      },
    ],
  },
};

function derivedProfile() {
  return buildRewriteProfile({
    systemTemplate: SYSTEM_TEMPLATE,
    rawHeaders: RAW_HEADERS,
    titleRequest: TITLE_REQUEST,
    compactionInitialRequest: COMPACTION_INITIAL,
    compactionUpdateRequest: COMPACTION_UPDATE,
  });
}

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

test('rewrite profile derivation extracts runtime anchors from captured requests', () => {
  const profile = derivedProfile();
  assert.deepEqual(profile.system, {
    dateMarker: "Today's date: ",
    workspaceMarker: 'Working directory:',
  });
  assert.deepEqual(profile.session.headers, [
    'x-opencode-session', 'x-opencode-session-id', 'x-session-affinity', 'x-session-id',
  ]);
  assert.equal(profile.session.idPrefix, 'ses_');
  assert.equal(profile.session.idTimestampHex, 12);
  assert.equal(profile.session.idSuffixLength, 14);
  assert.equal(
    profile.title.systemPrefix,
    'You name conversations so the user can find them later in a list of past sessions.',
  );
  assert.ok(profile.title.userPrefixes.includes('Here is the first message of the conversation:'));
  assert.ok(profile.title.userPrefixes.includes('Here is the conversation so far:'));
  assert.deepEqual(profile.title.replySuffixes, [
    'Reply with only the title.',
    'Reply with only a different title.',
  ]);
  assert.equal(profile.compaction.formatMarker, 'You MUST use this format for your response');
  assert.equal(profile.compaction.promptMarkers.length, 2);
  assert.equal(profile.compaction.trailingMessages, 4);
});

test('rewrite derivation rejects unexpected session and title captures', () => {
  assert.throws(() => deriveSessionContract([['x-opencode-session', 'not-a-session']]), /no official session id/);
  assert.throws(
    () => deriveSessionContract([['x-opencode-session', SESSION_ID]]),
    /only 1 session id headers/,
  );
  assert.throws(
    () => deriveTitleContract({ body: { messages: [{ role: 'system', content: 'x' }] } }),
    /title helper/,
  );
  assert.throws(() => deriveSystemMarkers('no placeholders here'), /date marker|workspace marker/);
  assert.throws(
    () => deriveCompactionContract({ body: { messages: [{ role: 'user', content: 'nothing' }] } }, COMPACTION_UPDATE),
    /compaction format marker/,
  );
});

test('shapes with a valid rewrite profile remain valid and legacy shapes stay valid', () => {
  assert.deepEqual(validateScreenShape(shape), { ok: true, errors: [] });
  const withProfile = clone(shape);
  withProfile.rewrite = derivedProfile();
  assert.deepEqual(validateScreenShape(withProfile), { ok: true, errors: [] });
});

test('validator rejects malformed rewrite profiles', () => {
  const base = clone(shape);
  base.rewrite = derivedProfile();
  const cases = [
    ['unknown top-level key', (s) => { s.rewrite.extra = true; }, /rewrite\.extra is not allowed/],
    ['wrong schemaVersion', (s) => { s.rewrite.schemaVersion = 2; }, /schemaVersion/],
    ['missing date marker in system template', (s) => { s.rewrite.system.dateMarker = 'Missing marker: '; }, /dateMarker/],
    ['missing workspace marker in system template', (s) => { s.rewrite.system.workspaceMarker = 'Absent:'; }, /workspaceMarker/],
    ['unknown system key', (s) => { s.rewrite.system.extra = 'x'; }, /system\.extra is not allowed/],
    ['duplicate session header', (s) => { s.rewrite.session.headers[1] = s.rewrite.session.headers[0]; }, /duplicated/],
    ['parent header duplicated in headers', (s) => { s.rewrite.session.headers.push(s.rewrite.session.parentHeader); }, /parentHeader/],
    ['uppercase session header', (s) => { s.rewrite.session.headers[0] = 'X-Session'; }, /headers\[0\] is invalid/],
    ['bad id prefix', (s) => { s.rewrite.session.idPrefix = 'SES-'; }, /idPrefix/],
    ['non-integer timestamp length', (s) => { s.rewrite.session.idTimestampHex = 12.5; }, /idTimestampHex/],
    ['empty title system prefix', (s) => { s.rewrite.title.systemPrefix = ''; }, /systemPrefix/],
    ['empty reply suffixes', (s) => { s.rewrite.title.replySuffixes = []; }, /replySuffixes/],
    ['multiline prompt marker', (s) => { s.rewrite.compaction.promptMarkers = ['a\nb']; }, /promptMarkers/],
    ['trailing messages out of range', (s) => { s.rewrite.compaction.trailingMessages = 99; }, /trailingMessages/],
    ['rewrite not an object', (s) => { s.rewrite = 'profile'; }, /rewrite must be an object/],
  ];
  for (const [name, mutate, expected] of cases) {
    const candidate = clone(base);
    mutate(candidate);
    const result = validateScreenShape(candidate);
    assert.equal(result.ok, false, `${name} should be rejected`);
    assert.ok(
      result.errors.some((error) => expected.test(error)),
      `${name}: expected ${expected} in ${JSON.stringify(result.errors)}`,
    );
  }
});
