#!/usr/bin/env node
// Validate a derived shape artifact from disk. Exits non-zero on any error.
import fs from 'node:fs';
import { validateScreenShape } from './validate.mjs';

const file = process.argv[2];
if (!file) {
  console.error('usage: node tools/screen-shape/validate-cli.mjs <shape.json>');
  process.exit(2);
}

let shape;
try {
  shape = JSON.parse(fs.readFileSync(file, 'utf8'));
} catch (err) {
  console.error(`cannot read or parse ${file}: ${err?.message || err}`);
  process.exit(1);
}

const result = validateScreenShape(shape);
if (!result.ok) {
  console.error(`invalid screen shape ${file}:`);
  for (const error of result.errors) console.error(`  - ${error}`);
  process.exit(1);
}
console.log(JSON.stringify({
  ok: true,
  file,
  shapeId: shape.shapeId,
  tag: shape.source.tag,
  commit: shape.source.commit,
  headers: shape.request.headers.length,
  tools: shape.request.body.tools.length,
}));
