import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  CATEGORY_LABELS,
  SUPPORT_LABELS,
  filterFormats,
  filterFormatsBySupportAndCategory,
  countByCategory,
  countBySupport,
  computeBarWidths,
  formatSeconds,
  formatThroughput,
  computeCgroupCeilingPct,
  filterWorkbenchEntries,
  formatRatioPct,
  computeCodecBarWidth,
  buildCliCommand,
  exampleCommandForFormat,
} from '../docs/logic.js';

const formats = JSON.parse(
  fs.readFileSync(path.resolve('docs/data/formats.json'), 'utf8'),
);
const bench = JSON.parse(
  fs.readFileSync(path.resolve('docs/data/benchmarks.json'), 'utf8'),
);

test('59 formats matrix matches exact 3-tier support counts and filtering', () => {
  assert.equal(formats.length, 59);
  assert.equal(Object.keys(CATEGORY_LABELS).length, 7);
  assert.equal(Object.keys(SUPPORT_LABELS).length, 4);

  const catCounts = countByCategory(formats);
  assert.equal(catCounts.ALL, 59);
  assert.ok(catCounts.DiskAndFilesystem >= 20);

  const supCounts = countBySupport(formats);
  assert.deepEqual(supCounts, {
    ALL: 59,
    Full: 10,
    ExtractOnly: 32,
    IdentifyOnly: 17,
  });
  assert.equal(formats.filter((f) => f.read).length, 42);
  assert.equal(formats.filter((f) => f.write).length, 10);

  const rar = filterFormats(formats, 'ALL', 'rar5');
  assert.equal(rar.length, 1);
  assert.equal(rar[0].id, 'Rar5');

  const fullCore = filterFormatsBySupportAndCategory(formats, 'Full', 'CoreArchive', '');
  assert.equal(fullCore.length, 3);

  const qcowDisk = filterFormatsBySupportAndCategory(formats, 'ExtractOnly', 'DiskAndFilesystem', 'qcow');
  assert.equal(qcowDisk.length, 1);
  assert.equal(qcowDisk[0].id, 'Qcow2');

  const identifyDisk = filterFormatsBySupportAndCategory(formats, 'IdentifyOnly', 'DiskAndFilesystem', 'squashfs');
  assert.equal(identifyDisk.length, 1);
  assert.equal(identifyDisk[0].id, 'SquashFs');

  assert.equal(filterFormats(formats, 'ALL', 'nonexistent_xyz_999').length, 0);
});

test('benchmarks.json completeness, Wave 20 CI metadata, and syscall invariants', () => {
  assert.equal(bench.schema, 'zipr-bench-v2');
  assert.equal(bench.ci_run_id, 50826532573);
  assert.equal(bench.git_sha, 'bd873c3');
  assert.ok(typeof bench.ci_url === 'string' && bench.ci_url.includes('50826532573'));
  assert.ok(typeof bench.corpus_note === 'string' && bench.corpus_note.length > 20);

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
  assert.equal(bench.sustained_1gb.raw_bytes, 1073741824);
  assert.equal(bench.sustained_1gb.workloads.length, 2);
  for (const w of bench.sustained_1gb.workloads) {
    assert.ok(w.sevenz_val > 0 && w.zipr_val > 0 && w.zipr_mb_s > 0 && w.sevenz_mb_s > 0);
  }
  assert.ok(Number.isFinite(bench.scaling_100x.speedup) && bench.scaling_100x.speedup > 100);

  assert.ok(
    bench.hardware_proofs.tar_3000_syscalls.zipr.total_calls <
      bench.hardware_proofs.tar_3000_syscalls.sevenz.total_calls,
  );
  assert.ok(
    bench.hardware_proofs.zip_400_syscalls.zipr.total_calls <
      bench.hardware_proofs.zip_400_syscalls.sevenz.total_calls,
  );
});

test('low_ram_cgroup block satisfies MemoryMax=128M invariants', () => {
  const cg = bench.low_ram_cgroup;
  assert.ok(cg);
  assert.equal(cg.ci_run_id, 50825744917);
  assert.equal(cg.runs.length, 10);
  for (const r of cg.runs) {
    assert.ok(r.vm_hwm_mib > 0 && r.vm_hwm_mib < 128, `run ${r.id} exceeded 128 MiB`);
    if (r.mode === 'cgroup_128m') {
      assert.ok(r.vm_hwm_mib <= 10, `cgroup run ${r.id} exceeded 10 MiB (${r.vm_hwm_mib})`);
    }
  }
  const pct = computeCgroupCeilingPct(5.6, 128);
  assert.ok(pct >= 4 && pct <= 5, `expected pct in [4, 5], got ${pct}`);
});

test('pure logic helpers handle throughput, CLI builder, workbench, and format commands', () => {
  assert.equal(formatSeconds(0.455), '0.455s');
  assert.equal(formatThroughput(1552.5), '1.52 GiB/s');
  assert.equal(formatThroughput(112.8), '112.8 MiB/s');

  const sample = [
    { name: 'Cargo.toml', codec: 'Deflate', size: '1.1 KiB' },
    { name: 'crates/zipr-rar/src/rar5.rs', codec: 'RAR5', size: '29.3 KiB' },
  ];
  assert.equal(filterWorkbenchEntries(sample, 'rar5').length, 1);
  assert.equal(filterWorkbenchEntries(sample, 'missing_xyz').length, 0);
  assert.equal(formatRatioPct(1000, 250), '25%');
  assert.equal(formatRatioPct(0, 100), '100%');
  assert.equal(computeCodecBarWidth(3921.1, 3921.1), 100);
  assert.equal(computeCodecBarWidth(1, 3921.1), 4);

  const shortCmd = buildCliCommand('extract', { shortAliases: true, recursive: true, stripComponents: true });
  assert.equal(shortCmd, 'zipr x -r --strip-components 1 archive.zip -o ./out');
  const fullCmd = buildCliCommand('verify', { shortAliases: false, lowRam: true });
  assert.equal(fullCmd, 'zipr --threads 2 verify archive.zip');
  const stdinCmd = buildCliCommand('stdin', { shortAliases: true });
  assert.ok(stdinCmd.includes('--password-stdin'));

  const zipFmt = formats.find((f) => f.id === 'Zip');
  const rar5Fmt = formats.find((f) => f.id === 'Rar5');
  const qcowFmt = formats.find((f) => f.id === 'Qcow2');
  const sqfsFmt = formats.find((f) => f.id === 'SquashFs');
  assert.ok(exampleCommandForFormat(zipFmt).startsWith('zipr a '));
  assert.ok(exampleCommandForFormat(rar5Fmt).startsWith('zipr x '));
  assert.ok(exampleCommandForFormat(qcowFmt).startsWith('zipr x '));
  assert.ok(exampleCommandForFormat(sqfsFmt).includes('identify-only'));
});

test('static site craft & integrity guard (no glassmorphism, no opacity traps, valid assets)', () => {
  const html = fs.readFileSync(path.resolve('docs/index.html'), 'utf8');
  const css = fs.readFileSync(path.resolve('docs/styles.css'), 'utf8');

  assert.equal(
    /backdrop-filter/i.test(css),
    false,
    'docs/styles.css must never use backdrop-filter (zero glassmorphism)',
  );
  assert.equal(
    /\.reveal\s*\{[^}]*opacity\s*:\s*0/i.test(css),
    false,
    'docs/styles.css must never gate sections behind .reveal { opacity: 0 }',
  );
  assert.equal(
    /background-clip\s*:\s*text/i.test(css),
    false,
    'docs/styles.css must never use gradient text clipping',
  );
  assert.equal(
    /data-sheen/i.test(css),
    false,
    'docs/styles.css must not use Linear-clone radial hover border sheen',
  );
  assert.equal(
    /#ff5436|#ff4a1c|#e5322d|#c81e1e/i.test(css),
    false,
    'docs/styles.css must not contain orange/warm-red accent colors',
  );
  assert.ok(fs.existsSync(path.resolve('install.sh')), 'install.sh must exist at repo root');
  assert.equal(html.includes('50701470139'), false, 'docs/index.html must not contain stale CI run 50701470139');
  assert.equal(html.includes('releases/tag/v0.1.0'), false, 'docs/index.html must use releases/latest, not hardcoded releases/tag/v0.1.0');
  assert.ok(html.includes('10 full read/write'), 'docs/index.html must reflect Wave 21 10 full read/write tier count');
  assert.ok(html.includes('119 TESTS PASSING'), 'docs/index.html must reflect 119 workspace tests');

  const requiredIds = [
    'hero',
    'c',
    'cue',
    'race',
    'tabs',
    'press',
    'bed',
    'formats',
    'pile',
    'scale',
    'dialNeedle',
    'crates',
    'crateShelf',
    'cli',
    'cmds',
    'get',
    'dls',
  ];
  for (const id of requiredIds) {
    assert.ok(html.includes(`id="${id}"`), `Missing required element #${id} in docs/index.html`);
  }

  for (const asset of [
    'docs/data/sample.zipr',
    'docs/data/sample-index.json',
    'docs/data/benchmarks.json',
    'docs/data/formats.json',
  ]) {
    assert.ok(fs.existsSync(path.resolve(asset)), `Missing required asset ${asset}`);
  }

  // Verify JS syntax cleanly
  execFileSync(process.execPath, ['--check', path.resolve('docs/logic.js')]);
  execFileSync(process.execPath, ['--check', path.resolve('docs/app.js')]);
});
