import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { validateScreenShape } from '../tools/screen-shape/validate.mjs';

const manifest = JSON.parse(fs.readFileSync(new URL('../artifacts/manifest.json', import.meta.url), 'utf8'));
const shapeBytes = fs.readFileSync(new URL(`../artifacts/shapes/${manifest.sha256}.json`, import.meta.url), 'utf8');
const shape = JSON.parse(shapeBytes);

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

test('published artifact is a complete validated official shape', () => {
  const result = validateScreenShape(shape);
  assert.deepEqual(result, { ok: true, errors: [] });
  assert.equal(shape.source.repo, 'anomalyco/opencode');
  assert.equal(shape.source.license, 'MIT');
  assert.match(shape.source.commit, /^[0-9a-f]{40}$/);
  assert.equal(shape.request.method, 'POST');
  assert.equal(shape.request.host, 'opencode.ai');
  assert.equal(shape.request.path, '/inference/openai/v1/chat/completions');
  assert.ok(shape.request.body.tools.length > 1);
  assert.ok(shape.request.body.max_completion_tokens > 32);
  const system = shape.request.body.messages.find((message) => message.role === 'system').content;
  assert.match(system, /\{\{oc_date\}\}/);
  // The local/dev channel enables experimental flags and adds a Code Mode
  // prompt plus tools that released builds do not send.
  assert.ok(!system.includes('## agent(), agent.start() and llm() in Code Mode'));
  assert.ok(!system.includes('tools.edit'));
  assert.ok(shape.request.body.tools.some((tool) => tool.function.name === 'read'));
  assert.ok(shape.request.body.tools.some((tool) => tool.function.name === 'write'));
  const project = shape.request.headers.find((header) => header.name.toLowerCase() === 'x-opencode-project');
  assert.match(
    String(project?.value || ''),
    /^(?:\{\{oc_project_id\}\}|[0-9a-f]{40})$/,
  );
  for (const header of shape.request.headers) {
    assert.doesNotMatch(header.name, /^(host|content-length|connection|accept-encoding|accept)$/i);
  }
  const serialized = JSON.stringify(shape);
  assert.ok(!serialized.includes('/tmp/opencode-shape-'));
  assert.ok(!serialized.includes('opencode/latest/2.3.2/cli'));
  assert.ok(!serialized.includes('local/local'));
  assert.ok(!system.includes('Provider ID: capture'));
});

test('validator accepts dynamic workspace and project placeholders', () => {
  const candidate = clone(shape);
  candidate.request.headers.find((header) => header.name === 'x-opencode-project').value = '{{oc_project_id}}';
  candidate.request.body.messages = candidate.request.body.messages.map((message) => ({
    ...message,
    content: message.content.split('/home/user/project').join('{{oc_workspace}}'),
  }));
  assert.deepEqual(validateScreenShape(candidate), { ok: true, errors: [] });
});

test('validator rejects unsafe or incomplete shapes', () => {
  const cases = [];

  const wrongVersion = clone(shape);
  wrongVersion.schemaVersion = 2;
  cases.push(wrongVersion);

  const badHost = clone(shape);
  badHost.request.host = 'evil.example';
  cases.push(badHost);

  const badPath = clone(shape);
  badPath.request.path = '/v1/chat/completions';
  cases.push(badPath);

  const badAuth = clone(shape);
  badAuth.request.headers.find((header) => header.name.toLowerCase() === 'authorization').value = 'Bearer secret';
  cases.push(badAuth);

  const reservedHeader = clone(shape);
  reservedHeader.request.headers.push({ name: 'Content-Length', value: '1' });
  cases.push(reservedHeader);

  const reservedAccept = clone(shape);
  reservedAccept.request.headers.push({ name: 'Accept', value: '*/*' });
  cases.push(reservedAccept);

  const crlfHeader = clone(shape);
  crlfHeader.request.headers.find((header) => header.name.toLowerCase() === 'user-agent').value += '\r\nX-Evil: 1';
  cases.push(crlfHeader);

  const unknownPlaceholder = clone(shape);
  unknownPlaceholder.request.headers.find((header) => header.name === 'x-opencode-project').value = '{{oc_secret}}';
  cases.push(unknownPlaceholder);

  const badProject = clone(shape);
  badProject.request.headers.find((header) => header.name === 'x-opencode-project').value = 'not-a-project';
  cases.push(badProject);

  const missingProject = clone(shape);
  missingProject.request.headers = missingProject.request.headers.filter((header) => header.name !== 'x-opencode-project');
  cases.push(missingProject);

  const missingStream = clone(shape);
  delete missingStream.request.body.stream_options;
  cases.push(missingStream);

  const noTools = clone(shape);
  noTools.request.body.tools = [];
  cases.push(noTools);

  const badTool = clone(shape);
  badTool.request.body.tools[0].function.name = 'bad name';
  cases.push(badTool);

  const extraBodyKey = clone(shape);
  extraBodyKey.request.body.unexpected = true;
  cases.push(extraBodyKey);

  const extraShapeKey = clone(shape);
  extraShapeKey.extra = true;
  cases.push(extraShapeKey);

  for (const candidate of cases) {
    assert.equal(validateScreenShape(candidate).ok, false);
  }
});
