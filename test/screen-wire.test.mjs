import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseTlsRecordSequence,
  deriveRequestRecordLayout,
} from '../tools/screen-wire/capture.mjs';

function encodeRecord(type, length, fill = 0) {
  const record = Buffer.alloc(5 + length, fill);
  record[0] = type;
  record[1] = 3;
  record[2] = 3;
  record.writeUInt16BE(length, 3);
  return record;
}

test('parseTlsRecordSequence reports each complete record and trailing remainder', () => {
  const buffer = Buffer.concat([
    encodeRecord(22, 1495),
    encodeRecord(20, 1),
    encodeRecord(23, 16401),
    Buffer.from([23, 3, 3, 0, 100, 1, 2, 3]),
  ]);
  const parsed = parseTlsRecordSequence(buffer);
  assert.deepEqual(parsed.records, [
    { index: 0, type: 22, version: 0x0303, length: 1495 },
    { index: 1, type: 20, version: 0x0303, length: 1 },
    { index: 2, type: 23, version: 0x0303, length: 16401 },
  ]);
  assert.equal(parsed.remainderBytes, 8);
});

test('deriveRequestRecordLayout matches TLS 1.3 screen request records and peels a close_notify alert', () => {
  const records = [
    { index: 0, type: 22, version: 0x0303, length: 1495 },
    { index: 1, type: 20, version: 0x0303, length: 1 },
    { index: 2, type: 23, version: 0x0303, length: 69 },
    { index: 3, type: 23, version: 0x0303, length: 16401 },
    { index: 4, type: 23, version: 0x0303, length: 5593 },
    { index: 5, type: 23, version: 0x0303, length: 19 },
  ];
  const layout = deriveRequestRecordLayout(records, {
    plaintextBytes: 16384 + 5576,
    overhead: 17,
  });
  assert.equal(layout.matched, true);
  assert.deepEqual(layout.records.map((record) => record.plaintextLength), [16384, 5576]);
  assert.deepEqual(layout.records.map((record) => record.index), [3, 4]);
  assert.deepEqual(layout.postRequestRecords.map((record) => record.plaintextLength), [2]);
  assert.deepEqual(layout.headerOrPreRequestRecords.map((record) => record.index), [0, 1, 2]);
});

test('deriveRequestRecordLayout matches TLS 1.2 screen request records', () => {
  const records = [
    { index: 0, type: 22, version: 0x0303, length: 1495 },
    { index: 1, type: 22, version: 0x0303, length: 37 },
    { index: 2, type: 20, version: 0x0303, length: 1 },
    { index: 3, type: 22, version: 0x0303, length: 40 },
    { index: 4, type: 23, version: 0x0303, length: 16408 },
    { index: 5, type: 23, version: 0x0303, length: 5600 },
  ];
  const layout = deriveRequestRecordLayout(records, {
    plaintextBytes: 16384 + 5576,
    overhead: 24,
  });
  assert.equal(layout.matched, true);
  assert.deepEqual(layout.records.map((record) => record.plaintextLength), [16384, 5576]);
  assert.equal(layout.postRequestRecords.length, 0);
});

test('deriveRequestRecordLayout rejects plaintext that does not align to encrypted records', () => {
  const records = [
    { index: 0, type: 23, version: 0x0303, length: 16401 },
    { index: 1, type: 23, version: 0x0303, length: 5593 },
  ];
  const layout = deriveRequestRecordLayout(records, {
    plaintextBytes: 21961,
    overhead: 17,
  });
  assert.equal(layout.matched, false);
  assert.deepEqual(layout.records, []);
});
