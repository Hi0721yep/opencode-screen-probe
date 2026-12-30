#!/usr/bin/env node
// CLI: capture the official release binary's screen-request wire behavior.
//
// node tools/screen-wire/capture-cli.mjs \
//   --binary out/opencode-release/package/bin/opencode \
//   --tag v2.7.0 \
//   --out screen_wire_capture.json \
//   --raw-dir out/screen-wire-raw

import fs from 'node:fs';
import path from 'node:path';
import {
  captureAllScreenWireScenarios, SCREEN_WIRE_SCENARIOS,
} from './capture.mjs';

function parseArgs(argv) {
  const args = { scenarios: [] };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) throw new Error(`unexpected positional argument ${arg}`);
    const key = arg.slice(2);
    if (key === 'list-scenarios') {
      args.listScenarios = true;
      continue;
    }
    const value = argv[i + 1];
    if (value === undefined || value.startsWith('--')) throw new Error(`missing value for --${key}`);
    if (key === 'scenario') {
      for (const name of value.split(',').map((item) => item.trim()).filter(Boolean)) {
        args.scenarios.push(name);
      }
    } else if (key === 'timeout-ms' || key === 'stall-ms') {
      const parsed = Number(value);
      if (!Number.isFinite(parsed) || parsed <= 0) throw new Error(`--${key} must be a positive number`);
      args[key] = Math.trunc(parsed);
    } else if (key === 'raw-dir' || key === 'out' || key === 'binary' || key === 'tag') {
      args[key] = value;
    } else {
      throw new Error(`unknown option --${key}`);
    }
    i++;
  }
  return args;
}

function summarize(report) {
  const out = {
    scenario: report.scenario,
    exit: report.outcome.exit,
    killedByHarness: report.outcome.killedByHarness,
    blocked: report.outcome.blocked,
    connections: [],
  };
  for (const conn of report.connections) {
    const summary = {
      id: conn.id,
      tlsVersion: conn.tlsVersion,
      clientRecords: conn.clientRecords.map((record) => [record.type, record.length]),
      clientWriteChunks: conn.clientWriteChunks.map((chunk) => [chunk.tMs, chunk.bytes]),
      requests: conn.requests.map((request) => ({
        atMs: request.atMs,
        method: request.method,
        url: request.url,
        wireHeadBytes: request.wireHeadBytes,
        bodyBytes: request.bodyBytes,
        requestBytes: request.requestBytes,
        bodySha256: request.bodySha256,
        headerNames: request.headers.map(([name]) => name),
      })),
      requestRecordLayout: conn.requestRecordLayout ? {
        matched: conn.requestRecordLayout.matched,
        plaintextBytes: conn.requestRecordLayout.plaintextBytes,
        records: conn.requestRecordLayout.records.map((record) => ({
          index: record.index,
          type: record.type,
          length: record.length,
          plaintextLength: record.plaintextLength,
        })),
        postRequestRecords: (conn.requestRecordLayout.postRequestRecords || []).map((record) => ({
          index: record.index,
          type: record.type,
          length: record.length,
          plaintextLength: record.plaintextLength,
        })),
      } : null,
      firstClientHello: conn.firstClientHello ? {
        recordLength: conn.firstClientHello.recordLength,
        resumed: conn.firstClientHello.resumed,
        keyShareGroups: conn.firstClientHello.keyShareGroups,
        earlyDataOffered: conn.firstClientHello.earlyDataOffered,
      } : null,
      ...(conn.helloRetryRequestObserved !== undefined ? {
        helloRetryRequestObserved: conn.helloRetryRequestObserved,
        secondClientHello: conn.secondClientHello ? {
          recordLength: conn.secondClientHello.recordLength,
          resumed: conn.secondClientHello.resumed,
          keyShareGroups: conn.secondClientHello.keyShareGroups,
          extensionTypes: conn.secondClientHello.extensionTypes,
        } : null,
      } : {}),
      lifecycle: conn.lifecycle,
    };
    out.connections.push(summary);
  }
  return out;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.listScenarios) {
    console.log(SCREEN_WIRE_SCENARIOS.join('\n'));
    return;
  }
  if (!args.binary || !args.tag || !args.out) {
    throw new Error(
      'usage: capture-cli.mjs --binary <official-release-binary> --tag <vX.Y.Z> --out <capture.json> ' +
      '[--scenario <name[,name...]>] [--raw-dir <dir>] [--timeout-ms <ms>] [--stall-ms <ms>]',
    );
  }
  const scenarios = args.scenarios.length ? args.scenarios : [...SCREEN_WIRE_SCENARIOS];
  const capture = await captureAllScreenWireScenarios({
    binary: args.binary,
    tag: args.tag,
    scenarios,
    timeoutMs: args['timeout-ms'] || 20_000,
    stallWaitMs: args['stall-ms'] || 5_000,
    rawDir: args['raw-dir'] ? path.resolve(args['raw-dir']) : null,
  });
  fs.mkdirSync(path.dirname(path.resolve(args.out)), { recursive: true });
  fs.writeFileSync(args.out, JSON.stringify(capture, null, 2) + '\n');
  const summary = {
    tag: capture.tag,
    capturedAt: capture.capturedAt,
    binary: {
      bytes: capture.binaryInfo?.bytes ?? null,
      sha256: capture.binaryInfo?.sha256 ?? null,
      version: capture.binaryInfo?.version ?? null,
    },
    scenarios: Object.fromEntries(
      Object.entries(capture.scenarios).map(([name, report]) => [name, summarize(report)]),
    ),
  };
  console.log(JSON.stringify(summary, null, 2));
  console.error(`wrote ${path.resolve(args.out)}`);
}

main().catch((err) => {
  console.error(err?.stack || String(err));
  process.exit(1);
});
