import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  filterFormats,
  countByCategory,
  computeBarWidths,
  formatSeconds,
} from '../docs/logic.js';

const formats = JSON.parse(
  fs.readFileSync(path.resolve('docs/data/formats.json'), 'utf8'),
);
const bench = JSON.parse(
  fs.readFileSync(path.resolve('docs/data/benchmarks.json'), 'utf8'),
);

test('59 formats matrix matches expected count and search filtering', () => {
  assert.equal(formats.length, 59);
  const counts = countByCategory(formats);
  assert.equal(counts.ALL, 59);
  assert.ok(counts.DiskAndFilesystem >= 20);

  const rar = filterFormats(formats, 'ALL', 'rar5');
  assert.equal(rar.length, 1);
  assert.equal(rar[0].id, 'Rar5');

  const empty = filterFormats(formats, 'ALL', 'nonexistent_xyz_999');
  assert.equal(empty.length, 0);
});

test('verified benchmark data has consistent metrics and bar geometry', () => {
  assert.equal(bench.benchmarks.length, 7);
  for (const row of bench.benchmarks) {
    assert.ok(row.sevenz_val > 0);
    assert.ok(row.zipr_val > 0);
    assert.ok(row.speedup > 1.0);
    const { sevenzPct, ziprPct } = computeBarWidths(row.sevenz_val, row.zipr_val);
    assert.ok(sevenzPct <= 100 && ziprPct >= 2);
  }
  assert.equal(formatSeconds(1.548), '1.548s');
});
