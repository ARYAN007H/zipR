import {
  CATEGORY_LABELS,
  filterFormats,
  countByCategory,
  computeBarWidths,
  formatSeconds,
  filterWorkbenchEntries,
  formatRatioPct,
  computeCodecBarWidth,
} from './logic.js';

const ARCHIVE_FIXTURES = {
  zip: {
    label: 'release_artifacts.zip',
    entries: [
      {
        name: 'Cargo.toml',
        codec: 'Deflate',
        rawBytes: 1142,
        packedBytes: 518,
        crc: '0x9A4F2C10',
        offset: '0x00000000',
        preview: `[workspace]\nresolver = "2"\nmembers = [\n  "crates/zipr-core",\n  "crates/zipr-codecs",\n  "crates/zipr-rar",\n  "crates/zipr-cli",\n]\n\n[workspace.package]\nversion = "0.1.0"\nauthors = ["ARYAN007H"]\nlicense = "MIT OR Apache-2.0"`,
      },
      {
        name: 'crates/zipr-codecs/src/codecs.rs',
        codec: 'Deflate',
        rawBytes: 18420,
        packedBytes: 5190,
        crc: '0x4E11B788',
        offset: '0x00000248',
        preview: `// SIMD zlib-rs decode loop (exact-size buffer retry safe)\npub fn decompress_deflate(input: &[u8], expected: usize) -> Result<Vec<u8>> {\n    let mut out = Vec::with_capacity(expected.max(64));\n    // Handles BufError when exact-size output matches stream end\n    decompress_with_growth(input, &mut out, expected)\n}`,
      },
      {
        name: 'dist/zipr-linux-x64.bin',
        codec: 'Deflate',
        rawBytes: 4291584,
        packedBytes: 1621008,
        crc: '0xCC73E029',
        offset: '0x00001712',
        preview: `ELF 64-bit LSB pie executable, x86-64, dynamically linked\nBuildID[sha256]=86c6176dfd556eef5b75d58268c7bf21aee0e605\nFeatures: zlib-rs, zstd-mt, mmap, O_NOFOLLOW, copy_file_range\nVerified: 9/9 live cross-tool edge-case checks passed`,
      },
      {
        name: 'docs/SECURITY.md',
        codec: 'Deflate',
        rawBytes: 3412,
        packedBytes: 1419,
        crc: '0x18B20FA3',
        offset: '0x0018D480',
        preview: `# Security Policy\n\n- Blocks Zip Slip traversal ('../', absolute paths, NTFS ADS ':')\n- Opens output files with O_NOFOLLOW + fchmod\n- Rejects symlink directory escapes before writing\n- Constant-time MAC verification (ct_eq)\n- Strict Deflate StreamEnd & RFC 1952 FHCRC validation`,
      },
    ],
  },
  rar5: {
    label: 'corpus_rar5.rar',
    entries: [
      {
        name: 'crates/zipr-rar/src/rar5.rs',
        codec: 'RAR5',
        rawBytes: 29980,
        packedBytes: 8140,
        crc: '0x71D48A92',
        offset: '0x00000028',
        preview: `// Clean-room RAR5 extractor built from public format specification\n// Zero UnRAR source code or linked binaries.\npub fn parse_vint(buf: &[u8]) -> Result<(u64, usize)> {\n    let mut val = 0u64;\n    let mut shift = 0u32;\n    // bounded 10-byte LEB128-style varint reader\n    ...\n}`,
      },
      {
        name: 'crates/zipr-rar/src/crypto.rs',
        codec: 'RAR5-AES',
        rawBytes: 6420,
        packedBytes: 2290,
        crc: '0x509AC122',
        offset: '0x0000201C',
        preview: `// PBKDF2-HMAC-SHA256 key derivation + AES-256-CBC\n// Regression fix: skip overwrite loop when kdf_count == 0\npub fn derive_rar5_key(pass: &[u8], salt: &[u8], log2_iters: u8) -> [u8; 32] {\n    assert!(log2_iters <= 24);\n    ...\n}`,
      },
      {
        name: 'fixtures/blake2sp_check.bin',
        codec: 'RAR5',
        rawBytes: 131072,
        packedBytes: 38412,
        crc: '0x33FE88D1',
        offset: '0x00002960',
        preview: `RAR5 payload integrity fixture\nAlgorithm: BLAKE2sp (8-way parallel tree hash)\nResult: 300/300 files verified in 0.048s vs UNRAR 7.20 0.332s (6.87x)`,
      },
    ],
  },
  zipr: {
    label: 'nested_release.zipr',
    entries: [
      {
        name: 'manifest.json',
        codec: 'Zstd',
        rawBytes: 912,
        packedBytes: 422,
        crc: 'BLAKE3:a94f..11c2',
        offset: '0x00000040',
        preview: `{\n  "format": "zipr-v1",\n  "index": "tail-directory-o1",\n  "dedup": "blake3-chunk-256k",\n  "auth": "argon2id + xchacha20-poly1305",\n  "author": "ARYAN007H"\n}`,
      },
      {
        name: 'inner/pkg_27.zipr',
        codec: 'Zstd (nested)',
        rawBytes: 131107,
        packedBytes: 74210,
        crc: 'BLAKE3:f208..9d30',
        offset: '0x0C569200',
        isNested: true,
        preview: `Nested .zipr container — double-click or click Mount to inspect inner entries without extracting to disk.`,
        children: [
          {
            name: 'pkg_27/file_2799.txt',
            codec: 'Zstd',
            rawBytes: 131107,
            packedBytes: 74002,
            crc: 'BLAKE3:0042..1849',
            offset: '0x00000020',
            preview: `Tail entry #2799 of 2,800-file solid archive.\n\nCI Run #50375641984 verification:\n- 7-Zip 26.00 (O(N) solid scan): 1.8499s\n- zipR 0.1.0  (O(1) tail seek):  0.0042s\n- Speedup: 441.75x (131,107 bytes matched byte-for-byte)`,
          },
          {
            name: 'pkg_27/CHECKSUMS.b3',
            codec: 'Stored',
            rawBytes: 412,
            packedBytes: 412,
            crc: 'BLAKE3:8812..ff01',
            offset: '0x00012142',
            preview: `94c910...b3  pkg_27/file_2799.txt (131107 bytes)\nstatus: VERIFIED`,
          },
        ],
      },
      {
        name: 'tail.dir',
        codec: 'Binary Index',
        rawBytes: 112400,
        packedBytes: 112400,
        crc: 'BLAKE3:4417..5000',
        offset: '0x0C57B400',
        preview: `O(1) binary tail directory\nEntries: 2,800\nChunk map: fixed header + offset/length table\nLookup complexity: O(1) seek to footer -> direct chunk read`,
      },
    ],
  },
};

const state = {
  bench: null,
  formats: [],
  raceId: 'normal_zip_extract',
  scrubPct: 1,
  playing: false,
  rafId: null,
  seekIdx: 27,
  sheet: 'bench',
  archiveKey: 'zip',
  nestedMounted: false,
  inspQuery: '',
  inspIdx: 0,
  inspMode: 'preview',
  fmtCat: 'ALL',
  fmtQuery: '',
};

function escapeHtml(str) {
  return String(str)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function makeHexDump(text, startOffsetHex = '0x00000000') {
  const bytes = new TextEncoder().encode(text.slice(0, 144));
  const base = Number.parseInt(startOffsetHex, 16) || 0;
  const lines = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const slice = bytes.slice(i, i + 16);
    const addr = (base + i).toString(16).padStart(8, '0');
    const hex = Array.from(slice, (b) => b.toString(16).padStart(2, '0')).join(' ');
    const ascii = Array.from(slice, (b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.')).join('');
    lines.push(`${addr}  ${hex.padEnd(47, ' ')}  |${ascii}|`);
  }
  return lines.join('\n');
}

/* Copy buttons */
function bindCopyButtons() {
  document.querySelectorAll('.copy-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const text = btn.getAttribute('data-copy') || '';
      try {
        await navigator.clipboard.writeText(text);
        const orig = btn.textContent;
        btn.textContent = 'Copied';
        setTimeout(() => { btn.textContent = orig; }, 1200);
      } catch {
        btn.textContent = 'Copy manually';
      }
    });
  });
}

/* Live Interactive Terminal REPL */
function runReplCommand(rawInput) {
  const screen = document.getElementById('replScreen');
  if (!screen || !state.bench) return;
  const cmd = rawInput.trim().toLowerCase();
  if (!cmd) return;

  if (cmd === 'clear') {
    screen.innerHTML = `<span class="t-dim">Terminal cleared. Type 'help' for commands.</span>\n`;
    return;
  }

  document.querySelectorAll('.repl-key').forEach((k) => {
    k.classList.toggle('active', (k.dataset.cmd || '').toLowerCase() === cmd);
  });

  const lines = [];
  lines.push(`<span class="t-cmd">aryan@epyc:~$ zipr ${escapeHtml(rawInput.trim())}</span>`);

  if (cmd === 'help') {
    lines.push(
      `<span class="t-hi">Available replay commands (real Run #${state.bench.ci_run_id} outputs):</span>`,
      `  bench         Show 9-run suite + 1 GiB sustained results`,
      `  seek [0..27]  Jump to solid archive chunk & sync matrix below`,
      `  list          List sample release_artifacts.zip entries`,
      `  codecs        Print 16 MiB SIMD codec throughput table`,
      `  strace        Show kernel syscall count comparison`,
      `  verify        Print 9/9 live cross-tool edge-case checks`,
      `  uname         Show benchmark runner specs`,
      `  clear         Clear screen`
    );
  } else if (cmd === 'bench') {
    lines.push(`<span class="t-dim">WORKLOAD              BASELINE    ZIPR    SPEEDUP</span>`);
    for (const r of state.bench.benchmarks) {
      const name = r.tab.padEnd(20, ' ').slice(0, 20);
      const b = formatSeconds(r.sevenz_val).padStart(9, ' ');
      const z = formatSeconds(r.zipr_val).padStart(8, ' ');
      lines.push(`${escapeHtml(name)}  ${b}  ${z}  <span class="t-ok">${r.speedup.toFixed(2)}x</span>`);
    }
    for (const w of state.bench.sustained_1gb.workloads) {
      const label = w.id === 'zip_1gib_extract' ? '1.00 GiB .zip' : '1.00 GiB .tar';
      lines.push(
        `${label.padEnd(20, ' ')}  ${formatSeconds(w.sevenz_val).padStart(9, ' ')}  ${formatSeconds(w.zipr_val).padStart(8, ' ')}  <span class="t-ok">${w.speedup.toFixed(2)}x</span> <span class="t-dim">(${w.zipr_mb_s} MiB/s)</span>`
      );
    }
  } else if (cmd.startsWith('seek')) {
    const part = cmd.replace('seek', '').trim();
    const num = part === '' ? 27 : Number.parseInt(part, 10);
    const idx = Number.isFinite(num) ? Math.max(0, Math.min(27, num)) : 27;
    selectSeekChunk(idx);
    const scaling = state.bench.scaling_100x;
    const isMeasured = idx === 27;
    const est7z = isMeasured ? scaling.sevenz_val : (scaling.sevenz_val * (idx + 1)) / 28;
    const speed = isMeasured ? scaling.speedup : est7z / scaling.zipr_val;
    lines.push(
      `Target:   pkg_${String(idx).padStart(2, '0')}/file_${String(idx * 100 + 99).padStart(4, '0')}.txt`,
      `7-Zip:    ${est7z.toFixed(4)}s <span class="t-dim">(O(N) solid stream decode${isMeasured ? ', measured' : ', linear est.'})</span>`,
      `zipR:     ${scaling.zipr_val.toFixed(4)}s <span class="t-dim">(O(1) tail dir jump + 1 chunk)</span>`,
      `Speedup:  <span class="t-ok">${speed.toFixed(2)}x</span>  <span class="t-dim">(synced with Fig. 02 matrix below)</span>`
    );
  } else if (cmd === 'list') {
    lines.push(`<span class="t-dim">OFFSET      CODEC     PACKED      RAW         PATH</span>`);
    for (const e of ARCHIVE_FIXTURES.zip.entries) {
      lines.push(
        `${e.offset}  ${e.codec.padEnd(8, ' ')}  ${String(e.packedBytes).padStart(9, ' ')}B  ${String(e.rawBytes).padStart(9, ' ')}B  ${escapeHtml(e.name)}`
      );
    }
  } else if (cmd === 'codecs') {
    lines.push(escapeHtml(state.bench.codec_bench_stdout));
  } else if (cmd === 'strace') {
    const z4 = state.bench.hardware_proofs.zip_400_syscalls;
    const t3 = state.bench.hardware_proofs.tar_3000_syscalls;
    lines.push(
      `strace -f -c (Linux kernel syscalls):`,
      `  400 .zip extract:   zipR ${z4.zipr.total_calls.toLocaleString()} vs 7-Zip ${z4.sevenz.total_calls.toLocaleString()}  <span class="t-ok">(8.46x fewer)</span>`,
      `  3,000 .tar extract: zipR ${t3.zipr.total_calls.toLocaleString()} vs 7-Zip ${t3.sevenz.total_calls.toLocaleString()}  <span class="t-ok">(4.70x fewer)</span>`,
      `  process spawn floor: ${state.bench.hardware_proofs.process_spawn_min_ms} ms min / ${state.bench.hardware_proofs.process_spawn_median_ms} ms median`
    );
  } else if (cmd === 'verify') {
    const ec = state.bench.edge_case_checks;
    for (const c of ec.checks) {
      lines.push(`<span class="t-ok">[PASS]</span> ${escapeHtml(c.name.padEnd(30, ' '))} <span class="t-dim">${escapeHtml(c.detail)}</span>`);
    }
    lines.push(`<span class="t-hi">${ec.passed}/${ec.total} live cross-tool checks passed.</span>`);
  } else if (cmd === 'uname' || cmd === 'whoami') {
    const env = state.bench.environment;
    lines.push(
      `author: ARYAN007H`,
      `binary: ${state.bench.versions.zipr}`,
      `os:     ${env.os} (${env.arch})`,
      `cpu:    ${env.cpu_model} (${env.logical_cores} logical cores)`
    );
  } else {
    lines.push(`<span class="t-dim">Unknown command '${escapeHtml(cmd)}'. Try: help, bench, seek 27, codecs, strace, verify</span>`);
  }

  screen.innerHTML = `${lines.join('\n')}\n`;
  screen.scrollTop = screen.scrollHeight;
}

function initRepl() {
  const form = document.getElementById('replForm');
  const input = document.getElementById('replInput');
  document.querySelectorAll('.repl-key').forEach((btn) => {
    btn.addEventListener('click', () => {
      const cmd = btn.dataset.cmd || 'bench';
      input.value = '';
      runReplCommand(cmd);
    });
  });
  form?.addEventListener('submit', (e) => {
    e.preventDefault();
    if (!input.value.trim()) return;
    runReplCommand(input.value);
    input.value = '';
  });
  runReplCommand('bench');
}

/* Race Plotter + Canvas2D 4-Core Oscilloscope */
function getRaceItem(id) {
  if (!state.bench) return null;
  const found = state.bench.benchmarks.find((b) => b.id === id);
  if (found) return found;
  return state.bench.sustained_1gb.workloads.find((w) => w.id === id) || null;
}

function getCssVar(name, fallback) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;
}

function drawCoreOscilloscope(item, progress) {
  const canvas = document.getElementById('coreCanvas');
  if (!canvas || !item) return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  const w = Math.max(300, Math.round(rect.width || 1120));
  const h = 118;
  canvas.width = w * dpr;
  canvas.height = h * dpr;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

  ctx.clearRect(0, 0, w, h);

  const cAccent = getCssVar('--accent', '#6ea8ff');
  const cBase = getCssVar('--canvas-base', '#5b677c');
  const cTrack = getCssVar('--canvas-track', '#1b222e');
  const cGrid = getCssVar('--grid-line', '#232b38');
  const cMuted = getCssVar('--ink-muted', '#8b96a8');

  const labelW = 68;
  const plotX = labelW;
  const plotW = w - labelW - 8;
  const maxT = Math.max(item.sevenz_val, item.zipr_val, 0.001);
  const ziprFrac = Math.min(1, item.zipr_val / maxT);

  const rows = [
    { label: 'zR C0', type: 'zipr', start: 0, end: ziprFrac, gaps: 0.08 },
    { label: 'zR C1', type: 'zipr', start: 0.02, end: ziprFrac * 0.96, gaps: 0.1 },
    { label: 'zR C2', type: 'zipr', start: 0.03, end: ziprFrac * 0.98, gaps: 0.12 },
    { label: 'zR C3', type: 'zipr', start: 0.01, end: ziprFrac * 0.94, gaps: 0.09 },
    { label: 'BL C0', type: 'base', start: 0, end: 1.0, gaps: 0.05 },
    { label: 'BL C1', type: 'base', start: 0.06, end: 0.85, gaps: 0.42 },
  ];

  const rowH = 13;
  const gapY = 6;
  const startY = 4;

  ctx.strokeStyle = cGrid;
  ctx.lineWidth = 1;
  for (let i = 0; i <= 4; i++) {
    const gx = Math.round(plotX + (plotW * i) / 4) + 0.5;
    ctx.beginPath();
    ctx.moveTo(gx, 0);
    ctx.lineTo(gx, h);
    ctx.stroke();
  }

  ctx.font = '500 11px "JetBrains Mono", monospace';
  ctx.textBaseline = 'middle';

  rows.forEach((row, rIdx) => {
    const y = startY + rIdx * (rowH + gapY);
    ctx.fillStyle = row.type === 'zipr' ? cAccent : cMuted;
    ctx.fillText(row.label, 0, y + rowH / 2);

    ctx.fillStyle = cTrack;
    ctx.fillRect(plotX, y, plotW, rowH);

    const maxDraw = Math.min(row.end, progress);
    if (maxDraw > row.start) {
      const segs = 28;
      ctx.fillStyle = row.type === 'zipr' ? cAccent : cBase;
      for (let s = 0; s < segs; s++) {
        const s0 = s / segs;
        const s1 = (s + 0.88) / segs;
        if (s1 < row.start || s0 > maxDraw) continue;
        const hash = Math.sin((rIdx + 1) * 31.7 + s * 12.9) * 0.5 + 0.5;
        if (hash < row.gaps) continue;
        const cx0 = plotX + Math.max(s0, row.start) * plotW;
        const cx1 = plotX + Math.min(s1, maxDraw) * plotW;
        if (cx1 > cx0) {
          ctx.fillRect(cx0, y, cx1 - cx0, rowH);
        }
      }
    }
  });

  const sx = plotX + progress * plotW;
  ctx.strokeStyle = cAccent;
  ctx.lineWidth = 1.5;
  ctx.beginPath();
  ctx.moveTo(sx, 0);
  ctx.lineTo(sx, h);
  ctx.stroke();
}

function renderRace() {
  const item = getRaceItem(state.raceId);
  if (!item) return;
  const maxT = Math.max(item.sevenz_val, item.zipr_val, 0.001);
  const currentT = maxT * state.scrubPct;

  document.getElementById('raceWorkload').textContent = item.workload;
  document.getElementById('raceBaseline').textContent = `vs ${item.baseline}`;
  document.getElementById('scrubTime').textContent = formatSeconds(currentT);
  document.getElementById('raceSpeedup').textContent = `${item.speedup.toFixed(2)}× faster`;
  document.getElementById('baseLaneName').textContent = item.baseline;

  document.getElementById('tick25').textContent = formatSeconds(maxT * 0.25);
  document.getElementById('tick50').textContent = formatSeconds(maxT * 0.5);
  document.getElementById('tick75').textContent = formatSeconds(maxT * 0.75);
  document.getElementById('tick100').textContent = formatSeconds(maxT);

  const zDone = currentT >= item.zipr_val;
  const bDone = currentT >= item.sevenz_val;
  const zPct = Math.min(100, (Math.min(currentT, item.zipr_val) / maxT) * 100);
  const bPct = Math.min(100, (Math.min(currentT, item.sevenz_val) / maxT) * 100);

  document.getElementById('ziprBarFill').style.width = `${zPct}%`;
  document.getElementById('baseBarFill').style.width = `${bPct}%`;

  document.getElementById('ziprLaneStat').textContent = zDone
    ? `${formatSeconds(item.zipr_val)} · Done`
    : `${formatSeconds(currentT)} / ${formatSeconds(item.zipr_val)}`;
  document.getElementById('baseLaneStat').textContent = bDone
    ? `${formatSeconds(item.sevenz_val)} · Done`
    : `${formatSeconds(currentT)} / ${formatSeconds(item.sevenz_val)}`;

  const needle = document.getElementById('rulerNeedle');
  needle.style.left = `${(state.scrubPct * 100).toFixed(2)}%`;

  const shell = document.getElementById('rulerShell');
  shell?.setAttribute('aria-valuenow', String(Math.round(state.scrubPct * 100)));

  drawCoreOscilloscope(item, state.scrubPct);
}

function stopRacePlay() {
  state.playing = false;
  if (state.rafId) {
    cancelAnimationFrame(state.rafId);
    state.rafId = null;
  }
  const btn = document.getElementById('playRaceBtn');
  if (btn) btn.textContent = 'Play race';
}

function startRacePlay() {
  stopRacePlay();
  state.playing = true;
  state.scrubPct = 0;
  const btn = document.getElementById('playRaceBtn');
  if (btn) btn.textContent = 'Stop';
  const durationMs = 2400;
  const start = performance.now();

  const step = (now) => {
    if (!state.playing) return;
    const p = Math.min(1, (now - start) / durationMs);
    state.scrubPct = p;
    renderRace();
    if (p < 1) {
      state.rafId = requestAnimationFrame(step);
    } else {
      stopRacePlay();
    }
  };
  state.rafId = requestAnimationFrame(step);
}

function initRace() {
  document.querySelectorAll('.race-tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      stopRacePlay();
      state.raceId = tab.dataset.race || 'normal_zip_extract';
      state.scrubPct = 1;
      document.querySelectorAll('.race-tab').forEach((t) => {
        const active = t === tab;
        t.classList.toggle('active', active);
        t.setAttribute('aria-selected', String(active));
      });
      renderRace();
    });
  });

  const playBtn = document.getElementById('playRaceBtn');
  playBtn?.addEventListener('click', () => {
    if (state.playing) stopRacePlay();
    else startRacePlay();
  });

  const shell = document.getElementById('rulerShell');
  let dragging = false;
  const updateFromClientX = (clientX) => {
    const track = shell.querySelector('.ruler-track');
    const r = track.getBoundingClientRect();
    const pct = Math.max(0, Math.min(1, (clientX - r.left) / Math.max(1, r.width)));
    state.scrubPct = pct;
    renderRace();
  };

  shell?.addEventListener('pointerdown', (e) => {
    stopRacePlay();
    dragging = true;
    shell.setPointerCapture?.(e.pointerId);
    updateFromClientX(e.clientX);
  });
  shell?.addEventListener('pointermove', (e) => {
    if (!dragging) return;
    updateFromClientX(e.clientX);
  });
  shell?.addEventListener('pointerup', () => { dragging = false; });
  shell?.addEventListener('pointercancel', () => { dragging = false; });
  shell?.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowLeft') {
      stopRacePlay();
      state.scrubPct = Math.max(0, state.scrubPct - 0.05);
      renderRace();
    } else if (e.key === 'ArrowRight') {
      stopRacePlay();
      state.scrubPct = Math.min(1, state.scrubPct + 0.05);
      renderRace();
    }
  });

  window.addEventListener('resize', () => renderRace());
  renderRace();
}

/* Band 3: 28-Chunk Solid Matrix + SVG Jump Arc */
function renderSeekSvg(idx) {
  const cellsG = document.getElementById('svgArcCells');
  const arc = document.getElementById('svgJumpArc');
  const dot = document.getElementById('svgJumpDot');
  const label = document.getElementById('svgArcLabel');
  if (!cellsG || !arc || !dot || !label) return;

  const startX = 16;
  const totalW = 1018;
  const cellW = totalW / 28;
  const accent = getCssVar('--accent', '#6ea8ff');
  const skippedColor = getCssVar('--track', '#1d2430');
  const restColor = getCssVar('--border-strong', '#323d4f');

  cellsG.innerHTML = Array.from({ length: 28 }, (_, i) => {
    const x = startX + i * cellW + 2;
    const isTarget = i === idx;
    const isSkipped = i < idx;
    const fill = isTarget ? accent : isSkipped ? skippedColor : restColor;
    const y = isTarget ? 64 : 74;
    const h = isTarget ? 30 : 18;
    return `<rect x="${x.toFixed(1)}" y="${y}" width="${(cellW - 4).toFixed(1)}" height="${h}" rx="2" fill="${fill}" />`;
  }).join('');

  const targetX = startX + idx * cellW + cellW / 2;
  const tailX = 1095;
  const midX = (targetX + tailX) / 2;
  arc.setAttribute('d', `M ${tailX} 64 C ${tailX} 16, ${midX.toFixed(1)} 16, ${targetX.toFixed(1)} 62`);
  dot.setAttribute('cx', targetX.toFixed(1));
  dot.setAttribute('cy', '62');
  label.textContent = `O(1) TAIL DIR JUMP → CHUNK ${String(idx).padStart(2, '0')} (${idx === 27 ? '441.75× measured' : 'proportional est.'})`;
}

function selectSeekChunk(idx) {
  state.seekIdx = idx;
  document.querySelectorAll('.seek-cell').forEach((c) => {
    c.classList.toggle('active', Number(c.dataset.idx) === idx);
  });

  const scaling = state.bench?.scaling_100x;
  if (!scaling) return;
  const isMeasured = idx === 27;
  const sevenzSec = isMeasured ? scaling.sevenz_val : (scaling.sevenz_val * (idx + 1)) / 28;
  const speedup = isMeasured ? scaling.speedup : sevenzSec / scaling.zipr_val;
  const scannedMiB = (((idx + 1) / 28) * (scaling.sizes.sevenz_bytes / (1024 * 1024))).toFixed(1);

  document.getElementById('seekChunkVal').textContent = `pkg_${String(idx).padStart(2, '0')}/file_${String(idx * 100 + 99).padStart(4, '0')}.txt`;
  document.getElementById('seekStatusNote').textContent = isMeasured
    ? `Measured in CI Run #${state.bench.ci_run_id} (131,107 bytes verified)`
    : `Estimated linearly from chunk 27 measurement (0..${idx} solid scan)`;
  document.getElementById('seek7zVal').textContent = `${sevenzSec.toFixed(4)}s`;
  document.getElementById('seek7zNote').textContent = `Decodes ~${scannedMiB} MiB of solid stream`;
  document.getElementById('seekZiprVal').textContent = `${scaling.zipr_val.toFixed(4)}s`;
  document.getElementById('seekSpeedupVal').textContent = `${speedup.toFixed(2)}×`;

  renderSeekSvg(idx);
}

function initSeekMatrix() {
  const grid = document.getElementById('seekGrid');
  if (!grid) return;
  grid.innerHTML = Array.from({ length: 28 }, (_, i) => {
    const label = String(i).padStart(2, '0');
    const cls = i === 27 ? 'seek-cell measured active' : 'seek-cell';
    return `<button type="button" class="${cls}" data-idx="${i}" aria-label="Select chunk ${label}">${label}</button>`;
  }).join('');

  grid.querySelectorAll('.seek-cell').forEach((btn) => {
    btn.addEventListener('click', () => selectSeekChunk(Number(btn.dataset.idx)));
  });

  selectSeekChunk(27);
}

/* Band 4: Proof Sheet Tabs */
function renderSheet() {
  const panel = document.getElementById('sheetPanel');
  if (!panel || !state.bench) return;

  if (state.sheet === 'bench') {
    const rows = state.bench.benchmarks.map((r) => {
      const { sevenzPct, ziprPct } = computeBarWidths(r.sevenz_val, r.zipr_val);
      return `
        <tr>
          <td>
            <strong>${escapeHtml(r.title)}</strong>
            <span class="sub-detail">${escapeHtml(r.workload)} · vs ${escapeHtml(r.baseline)}</span>
          </td>
          <td class="num">${formatSeconds(r.sevenz_val)}</td>
          <td class="num win">${formatSeconds(r.zipr_val)}</td>
          <td>
            <div class="mini-bars" aria-hidden="true">
              <div class="mini-track"><div class="mini-fill-z" style="width:${ziprPct}%"></div></div>
              <div class="mini-track"><div class="mini-fill-b" style="width:${sevenzPct}%"></div></div>
            </div>
          </td>
          <td class="num win">${r.speedup.toFixed(2)}×</td>
        </tr>`;
    }).join('');

    const gigRows = state.bench.sustained_1gb.workloads.map((w) => {
      const { sevenzPct, ziprPct } = computeBarWidths(w.sevenz_val, w.zipr_val);
      return `
        <tr>
          <td>
            <strong>${escapeHtml(w.title)}</strong>
            <span class="sub-detail">${escapeHtml(w.workload)} · ${w.zipr_mb_s} MiB/s vs ${w.sevenz_mb_s} MiB/s</span>
          </td>
          <td class="num">${formatSeconds(w.sevenz_val)}</td>
          <td class="num win">${formatSeconds(w.zipr_val)}</td>
          <td>
            <div class="mini-bars" aria-hidden="true">
              <div class="mini-track"><div class="mini-fill-z" style="width:${ziprPct}%"></div></div>
              <div class="mini-track"><div class="mini-fill-b" style="width:${sevenzPct}%"></div></div>
            </div>
          </td>
          <td class="num win">${w.speedup.toFixed(2)}×</td>
        </tr>`;
    }).join('');

    panel.innerHTML = `
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th>Workload</th>
              <th class="num">Baseline</th>
              <th class="num">zipR</th>
              <th>Wall Time Ratio</th>
              <th class="num">Speedup</th>
            </tr>
          </thead>
          <tbody>${rows}${gigRows}</tbody>
        </table>
      </div>`;
  } else if (state.sheet === 'bounds') {
    const rows = state.bench.hardware_proofs.per_format_bounds.map((b) => `
      <tr>
        <td>
          <strong>${escapeHtml(b.domain)}</strong>
          <span class="sub-detail">${escapeHtml(b.limiting_constraint)}</span>
        </td>
        <td class="num">${b.t_min_s.toFixed(4)}s</td>
        <td class="num">${b.zipr_s.toFixed(4)}s</td>
        <td class="num win">${b.achieved_speedup.toFixed(2)}×</td>
        <td class="num">${b.theoretical_max_speedup.toFixed(2)}×</td>
        <td class="num">${b.efficiency_vs_floor_pct.toFixed(1)}%</td>
      </tr>`).join('');

    panel.innerHTML = `
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th>Domain &amp; Limiting Constraint</th>
              <th class="num">T_min Floor</th>
              <th class="num">zipR Time</th>
              <th class="num">Achieved</th>
              <th class="num">S_max</th>
              <th class="num">Eff. vs Floor</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>`;
  } else if (state.sheet === 'codecs') {
    const maxDec = Math.max(...state.bench.codecs_16mb.map((c) => c.decompress_mb_s));
    const rows = state.bench.codecs_16mb.map((c) => {
      const pct = computeCodecBarWidth(c.decompress_mb_s, maxDec);
      return `
        <tr>
          <td><strong>${escapeHtml(c.codec)}</strong></td>
          <td class="num">${c.compress_mb_s.toFixed(1)} MB/s</td>
          <td class="num win">${c.decompress_mb_s.toFixed(1)} MB/s</td>
          <td>
            <div class="mini-track" style="min-width:140px"><div class="mini-fill-z" style="width:${pct}%"></div></div>
          </td>
          <td class="num">${c.ratio_pct.toFixed(1)}%</td>
          <td class="num">${escapeHtml(c.packed)}</td>
        </tr>`;
    }).join('');

    panel.innerHTML = `
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th>Codec (16 MiB)</th>
              <th class="num">Compress</th>
              <th class="num">Decompress</th>
              <th>Decode Throughput</th>
              <th class="num">Ratio</th>
              <th class="num">Packed Size</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>`;
  } else if (state.sheet === 'syscalls') {
    const z4 = state.bench.hardware_proofs.zip_400_syscalls;
    const t3 = state.bench.hardware_proofs.tar_3000_syscalls;
    const makeRows = (side) => side.top_syscalls.slice(0, 5).map((s) => `
      <tr>
        <td><code>${escapeHtml(s.syscall)}</code></td>
        <td class="num">${s.calls.toLocaleString()}</td>
        <td class="num">${s.pct_time.toFixed(1)}%</td>
      </tr>`).join('');

    panel.innerHTML = `
      <div class="dual-grid">
        <div class="dual-cell">
          <div class="mono-meta">STRACE -F -C // 400 .ZIP EXTRACT</div>
          <div class="dual-kpi">
            <strong>8.46×</strong>
            <span class="mono-meta">fewer syscalls (${z4.zipr.total_calls.toLocaleString()} vs ${z4.sevenz.total_calls.toLocaleString()})</span>
          </div>
          <table class="data-table compact">
            <thead><tr><th>zipR syscall</th><th class="num">Calls</th><th class="num">Share</th></tr></thead>
            <tbody>${makeRows(z4.zipr)}</tbody>
          </table>
        </div>
        <div class="dual-cell">
          <div class="mono-meta">STRACE -F -C // 3,000 .TAR EXTRACT</div>
          <div class="dual-kpi">
            <strong>4.70×</strong>
            <span class="mono-meta">fewer syscalls (${t3.zipr.total_calls.toLocaleString()} vs ${t3.sevenz.total_calls.toLocaleString()})</span>
          </div>
          <table class="data-table compact">
            <thead><tr><th>zipR syscall</th><th class="num">Calls</th><th class="num">Share</th></tr></thead>
            <tbody>${makeRows(t3.zipr)}</tbody>
          </table>
        </div>
      </div>`;
  } else if (state.sheet === 'safety') {
    const cards = state.bench.edge_case_checks.checks.map((c) => `
      <div class="safety-cell">
        <span class="safety-pass">[PASS]</span>
        <div class="safety-name">${escapeHtml(c.name)}</div>
        <div class="safety-detail">${escapeHtml(c.detail)}</div>
      </div>`).join('');
    panel.innerHTML = `<div class="safety-grid">${cards}</div>`;
  }
}

function initSheets() {
  document.querySelectorAll('.sheet-tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      state.sheet = tab.dataset.sheet || 'bench';
      document.querySelectorAll('.sheet-tab').forEach((t) => {
        const active = t === tab;
        t.classList.toggle('active', active);
        t.setAttribute('aria-selected', String(active));
      });
      renderSheet();
    });
  });
  renderSheet();
}

/* Band 5: Archive & Hex Inspector */
function getActiveEntries() {
  const fixture = ARCHIVE_FIXTURES[state.archiveKey];
  if (state.archiveKey === 'zipr' && state.nestedMounted) {
    const nested = fixture.entries.find((e) => e.isNested);
    return nested?.children || [];
  }
  return fixture.entries;
}

function renderInspector() {
  const fixture = ARCHIVE_FIXTURES[state.archiveKey];
  const rawEntries = getActiveEntries();
  const entries = filterWorkbenchEntries(rawEntries, state.inspQuery);
  const bc = document.getElementById('inspBreadcrumb');
  bc.textContent = state.nestedMounted && state.archiveKey === 'zipr'
    ? `root / ${fixture.label} / inner/pkg_27.zipr  (click tab to exit)`
    : `root / ${fixture.label}`;

  if (state.inspIdx >= entries.length) state.inspIdx = 0;

  const listEl = document.getElementById('inspList');
  if (!entries.length) {
    listEl.innerHTML = `<div class="insp-row"><span class="insp-row-meta">No entries match "${escapeHtml(state.inspQuery)}"</span></div>`;
  } else {
    listEl.innerHTML = entries.map((e, i) => `
      <button type="button" class="insp-row ${i === state.inspIdx ? 'active' : ''}" data-idx="${i}">
        <span class="insp-row-name">${escapeHtml(e.name)}${e.isNested ? ' ↳' : ''}</span>
        <span class="insp-row-meta">${escapeHtml(e.codec)} · ${e.rawBytes.toLocaleString()} B · ratio ${formatRatioPct(e.rawBytes, e.packedBytes)}</span>
      </button>`).join('');

    listEl.querySelectorAll('.insp-row').forEach((btn) => {
      btn.addEventListener('click', () => {
        const idx = Number(btn.dataset.idx);
        const item = entries[idx];
        if (item?.isNested && state.inspIdx === idx) {
          state.nestedMounted = true;
          state.inspIdx = 0;
          renderInspector();
          return;
        }
        state.inspIdx = idx;
        renderInspector();
      });
      btn.addEventListener('dblclick', () => {
        const idx = Number(btn.dataset.idx);
        const item = entries[idx];
        if (item?.isNested) {
          state.nestedMounted = true;
          state.inspIdx = 0;
          renderInspector();
        }
      });
    });
  }

  const sel = entries[state.inspIdx];
  const nameEl = document.getElementById('inspSelectedName');
  const codeEl = document.getElementById('inspCode');
  if (!sel) {
    nameEl.textContent = '—';
    codeEl.textContent = 'No entry selected.';
    return;
  }

  nameEl.textContent = sel.name;
  if (state.inspMode === 'preview') {
    codeEl.textContent = sel.preview;
  } else if (state.inspMode === 'hex') {
    codeEl.textContent = makeHexDump(sel.preview, sel.offset);
  } else {
    codeEl.textContent = [
      `Entry:       ${sel.name}`,
      `Archive:     ${fixture.label}`,
      `Codec:       ${sel.codec}`,
      `Offset:      ${sel.offset}`,
      `Raw bytes:   ${sel.rawBytes.toLocaleString()}`,
      `Packed:      ${sel.packedBytes.toLocaleString()} (${formatRatioPct(sel.rawBytes, sel.packedBytes)})`,
      `Checksum:    ${sel.crc}`,
      `Nested:      ${sel.isNested ? 'yes (double-click to mount)' : 'no'}`,
    ].join('\n');
  }
}

function initInspector() {
  document.querySelectorAll('.insp-arc').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.archiveKey = btn.dataset.archive || 'zip';
      state.nestedMounted = false;
      state.inspIdx = 0;
      document.querySelectorAll('.insp-arc').forEach((b) => {
        const active = b === btn;
        b.classList.toggle('active', active);
        b.setAttribute('aria-selected', String(active));
      });
      renderInspector();
    });
  });

  document.querySelectorAll('.insp-mode').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.inspMode = btn.dataset.mode || 'preview';
      document.querySelectorAll('.insp-mode').forEach((b) => {
        const active = b === btn;
        b.classList.toggle('active', active);
        b.setAttribute('aria-selected', String(active));
      });
      renderInspector();
    });
  });

  document.getElementById('inspSearch')?.addEventListener('input', (e) => {
    state.inspQuery = e.target.value;
    state.inspIdx = 0;
    renderInspector();
  });

  renderInspector();
}

/* Band 6: 59-Format Ledger */
function renderFormats() {
  const filtered = filterFormats(state.formats, state.fmtCat, state.fmtQuery);
  document.getElementById('fmtCountLabel').textContent = `Showing ${filtered.length} of ${state.formats.length} formats`;

  const grid = document.getElementById('fmtGrid');
  if (!filtered.length) {
    grid.innerHTML = `<div class="fmt-empty">No format matches "${escapeHtml(state.fmtQuery)}".</div>`;
    return;
  }

  grid.innerHTML = filtered.map((f) => {
    const flags = [
      f.read ? 'R' : '·',
      f.write ? 'W' : '·',
      f.encryption ? 'E' : '·',
      f.solid ? 'S' : '·',
    ].join('');
    const exts = (f.extensions || []).map((x) => `.${x}`).join(' ');
    return `
      <article class="fmt-card">
        <div class="fmt-top">
          <span class="fmt-name">${escapeHtml(f.name)}</span>
          <span class="fmt-flags" title="Read / Write / Encrypt / Solid">${flags}</span>
        </div>
        <div class="fmt-exts">${escapeHtml(exts)}</div>
        <div class="fmt-notes">${escapeHtml(f.notes || '')}</div>
      </article>`;
  }).join('');
}

function initFormats() {
  const counts = countByCategory(state.formats);
  const tabsEl = document.getElementById('fmtTabs');
  const order = Object.keys(CATEGORY_LABELS);
  tabsEl.innerHTML = order.map((cat) => {
    const label = CATEGORY_LABELS[cat];
    const count = counts[cat] || 0;
    const active = cat === state.fmtCat;
    return `<button type="button" class="fmt-tab ${active ? 'active' : ''}" role="tab" aria-selected="${active}" data-cat="${cat}">${escapeHtml(label)} (${count})</button>`;
  }).join('');

  tabsEl.querySelectorAll('.fmt-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.fmtCat = btn.dataset.cat || 'ALL';
      tabsEl.querySelectorAll('.fmt-tab').forEach((b) => {
        const active = b === btn;
        b.classList.toggle('active', active);
        b.setAttribute('aria-selected', String(active));
      });
      renderFormats();
    });
  });

  document.getElementById('fmtSearch')?.addEventListener('input', (e) => {
    state.fmtQuery = e.target.value;
    renderFormats();
  });

  renderFormats();
}

/* Modal for real terminal recording */
function initModal() {
  const modal = document.getElementById('gifModal');
  const openBtn = document.getElementById('openGifBtn');
  const closeBtn = document.getElementById('closeGifBtn');
  const close = () => { modal.hidden = true; };
  openBtn?.addEventListener('click', () => { modal.hidden = false; });
  closeBtn?.addEventListener('click', close);
  modal?.addEventListener('click', (e) => { if (e.target === modal) close(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !modal.hidden) close(); });
}

function initThemeToggle() {
  const btn = document.getElementById('themeToggle');
  const icon = document.getElementById('themeIcon');
  const label = document.getElementById('themeLabel');
  const sync = () => {
    const isLight = document.documentElement.getAttribute('data-theme') === 'light';
    if (icon) icon.textContent = isLight ? '☾' : '☀';
    if (label) label.textContent = isLight ? 'Dark' : 'Light';
  };
  sync();
  btn?.addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
    const next = cur === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    try { localStorage.setItem('zipr-theme', next); } catch {}
    sync();
    renderRace();
    renderSeekSvg(state.seekIdx);
  });
}

/* Boot */
async function boot() {
  initThemeToggle();
  bindCopyButtons();
  initModal();
  const [benchRes, fmtRes] = await Promise.all([
    fetch('data/benchmarks.json'),
    fetch('data/formats.json'),
  ]);
  state.bench = await benchRes.json();
  state.formats = await fmtRes.json();

  initRepl();
  initRace();
  initSeekMatrix();
  initSheets();
  initInspector();
  initFormats();
}

boot().catch((err) => {
  console.error('Failed to load zipR site data:', err);
});
