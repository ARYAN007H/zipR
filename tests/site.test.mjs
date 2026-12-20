import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  filterFormats,
  countByCategory,
  computeBarWidths,
  formatSeconds,
  filterWorkbenchEntries,
  formatRatioPct,
  computeCodecBarWidth,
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

test('verified zipr-bench-v2 benchmark data has 9 winning rows and bar geometry', () => {
  assert.equal(bench.schema, 'zipr-bench-v2');
  assert.equal(bench.benchmarks.length, 9);
  for (const row of bench.benchmarks) {
    assert.ok(row.sevenz_val > 0);
    assert.ok(row.zipr_val > 0);
    assert.ok(Number.isFinite(row.speedup) && row.speedup > 0);
    assert.ok(row.baseline && row.baseline.length > 0);
    const { sevenzPct, ziprPct } = computeBarWidths(row.sevenz_val, row.zipr_val);
    assert.ok(sevenzPct <= 100 && ziprPct >= 2);
  }
  assert.equal(bench.codecs_16mb.length, 6);
  assert.equal(formatSeconds(0.455), '0.455s');
});

test('workbench filtering, compression ratio formatting, and codec lane bars work cleanly', () => {
  const sample = [
    { name: 'Cargo.toml', codec: 'Deflate', size: '1.1 KiB' },
    { name: 'crates/zipr-rar/src/rar5.rs', codec: 'RAR5', size: '29.3 KiB' },
  ];
  assert.equal(filterWorkbenchEntries(sample, 'rar5').length, 1);
  assert.equal(filterWorkbenchEntries(sample, 'missing_xyz').length, 0);
  assert.equal(formatRatioPct(1000, 250), '25%');
  assert.equal(formatRatioPct(0, 100), '100%');
  assert.equal(computeCodecBarWidth(15849.7, 15849.7), 100);
  assert.equal(computeCodecBarWidth(1, 15849.7), 4);
});

test('1.00 GiB sustained benchmark and kernel strace proofs satisfy schema invariants', () => {
  assert.equal(bench.sustained_1gb.raw_bytes, 1073741824);
  assert.equal(bench.sustained_1gb.workloads.length, 2);
  for (const w of bench.sustained_1gb.workloads) {
    assert.ok(w.sevenz_val > 0);
    assert.ok(w.zipr_val > 0);
    assert.ok(w.zipr_mb_s > 0);
    assert.ok(w.sevenz_mb_s > 0);
  }
  assert.ok(Number.isFinite(bench.scaling_100x.speedup) && bench.scaling_100x.speedup > 0);
  assert.ok(bench.hardware_proofs.tar_3000_syscalls.zipr.total_calls > 0);
  assert.ok(bench.hardware_proofs.zip_400_syscalls.zipr.total_calls > 0);
});
