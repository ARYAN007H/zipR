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
    label: 'release.zip',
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
        preview: `// SIMD zlib-rs decode loop (exact-size buffer retry safe)\npub fn decompress_deflate(input: &[u8], expected: usize) -> Result<Vec<u8>> {\n    let mut out = Vec::with_capacity(expected.max(64));\n    decompress_with_growth(input, &mut out, expected)\n}`,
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
    label: 'corpus.rar',
    entries: [
      {
        name: 'crates/zipr-rar/src/rar5.rs',
        codec: 'RAR5',
        rawBytes: 29980,
        packedBytes: 8140,
        crc: '0x71D48A92',
        offset: '0x00000028',
        preview: `// Clean-room RAR5 extractor from public specs (zero UnRAR code)\npub fn parse_vint(buf: &[u8]) -> Result<(u64, usize)> {\n    let mut val = 0u64;\n    let mut shift = 0u32;\n    ...\n}`,
      },
      {
        name: 'crates/zipr-rar/src/crypto.rs',
        codec: 'RAR5-AES',
        rawBytes: 6420,
        packedBytes: 2290,
        crc: '0x509AC122',
        offset: '0x0000201C',
        preview: `// PBKDF2-HMAC-SHA256 + AES-256-CBC (kdf_count == 0 fix)\npub fn derive_rar5_key(pass: &[u8], salt: &[u8], log2_iters: u8) -> [u8; 32] {\n    assert!(log2_iters <= 24);\n    ...\n}`,
      },
    ],
  },
  zipr: {
    label: 'nested.zipr',
    entries: [
      {
        name: 'manifest.json',
        codec: 'Zstd',
        rawBytes: 912,
        packedBytes: 422,
        crc: 'BLAKE3:a94f..11c2',
        offset: '0x00000040',
        preview: `{\n  "format": "zipr-v1",\n  "index": "tail-directory-o1",\n  "dedup": "blake3-chunk-256k",\n  "author": "ARYAN007H"\n}`,
      },
      {
        name: 'inner/pkg_27.zipr',
        codec: 'Zstd (nested)',
        rawBytes: 131107,
        packedBytes: 74210,
        crc: 'BLAKE3:f208..9d30',
        offset: '0x0C569200',
        isNested: true,
        preview: `Nested .zipr container — double-click (or click again) to peek inside without touching disk.`,
        children: [
          {
            name: 'pkg_27/file_2799.txt',
            codec: 'Zstd',
            rawBytes: 131107,
            packedBytes: 74002,
            crc: 'BLAKE3:0042..1849',
            offset: '0x00000020',
            preview: `Tail entry #2799 of 2,800-file solid archive.\n7-Zip 26.00 (O(N)): 1.8499s\nzipR 0.1.0  (O(1)): 0.0042s\nSpeedup: 441.75x (131,107 bytes verified)`,
          },
        ],
      },
      {
        name: 'tail.dir',
        codec: 'Binary index',
        rawBytes: 112400,
        packedBytes: 112400,
        crc: 'BLAKE3:4417..5000',
        offset: '0x0C57B400',
        preview: `O(1) binary tail directory\nEntries: 2,800\nLookup: footer seek -> single chunk decode`,
      },
    ],
  },
};

const DELTA_ROWS = [
  ['1.00 GiB .zip extract', '1.055s', '0.614s', '-41.8%', '3.20× → 5.50×', true],
  ['Normal .zip pack', '0.101s', '0.099s', '-2.0%', '14.44× → 14.65×', true],
  ['.zipr vs .7z extract', '0.153s', '0.151s', '-1.3%', '1.33× → 1.36×', true],
  ['Mmap .tar (3,000 files)', '0.122s', '0.121s', '-0.8%', '1.57× → 2.17×', true],
  ['Solid tail seek (2,800)', '0.0038s', '0.0042s', '+10.5%', '490.79× → 441.75×', false],
  ['Mainstream .tar.gz', '0.074s', '0.084s', '+13.5%', '3.60× → 3.15×', false],
  ['Nested .zip unwrap', '1.763s', '2.411s', '+36.8%', '8.51× → 6.53×', false],
  ['1.00 GiB .tar extract', '0.133s', '0.192s', '+44.4%', '2.26× → 1.62×', false],
];

const prefersReducedMotion = () =>
  window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;

const state = {
  bench: null,
  formats: [],
  seekIdx: 27,
  raceId: 'normal_zip_extract',
  scrub: 1,
  playing: false,
  rafId: null,
  sheet: 'suite',
  archiveKey: 'zip',
  nestedMounted: false,
  inspQuery: '',
  inspIdx: 0,
  inspMode: 'preview',
  fmtCat: 'ALL',
  fmtQuery: '',
  travelRaf: null,
};

const esc = (s) =>
  String(s)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');

const cssVar = (name, fallback) =>
  getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;

function hexDump(text, startHex = '0x00000000') {
  const bytes = new TextEncoder().encode(text.slice(0, 128));
  const base = Number.parseInt(startHex, 16) || 0;
  const out = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const chunk = bytes.slice(i, i + 16);
    const addr = (base + i).toString(16).padStart(8, '0');
    const hex = Array.from(chunk, (b) => b.toString(16).padStart(2, '0')).join(' ');
    const asc = Array.from(chunk, (b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.')).join('');
    out.push(`${addr}  ${hex.padEnd(47, ' ')}  ${asc}`);
  }
  return out.join('\n');
}

/* Scroll Progress Hairline */
function initScrollProgress() {
  const bar = document.getElementById('scrollProgress');
  if (!bar) return;
  let ticking = false;
  const update = () => {
    const doc = document.documentElement;
    const max = Math.max(1, doc.scrollHeight - window.innerHeight);
    const ratio = Math.max(0, Math.min(1, window.scrollY / max));
    bar.style.transform = `scaleX(${ratio.toFixed(4)})`;
    ticking = false;
  };
  window.addEventListener('scroll', () => {
    if (!ticking) {
      ticking = true;
      requestAnimationFrame(update);
    }
  }, { passive: true });
  update();
}

/* Pointer-Lit Workbench Rim */
function initWorkbenchGlow() {
  const frame = document.getElementById('workbenchFrame');
  if (!frame || prefersReducedMotion()) return;
  frame.addEventListener('pointermove', (e) => {
    const r = frame.getBoundingClientRect();
    frame.style.setProperty('--mx', `${(e.clientX - r.left).toFixed(1)}px`);
    frame.style.setProperty('--my', `${(e.clientY - r.top).toFixed(1)}px`);
  });
}

/* Sliding Tab Ink Indicator */
function moveTabInk(group) {
  if (!group) return;
  let ink = group.querySelector('.tab-ink');
  if (!ink) {
    ink = document.createElement('span');
    ink.className = 'tab-ink';
    ink.setAttribute('aria-hidden', 'true');
    group.appendChild(ink);
  }
  const active = group.querySelector('.active');
  if (!active) return;
  const gRect = group.getBoundingClientRect();
  const aRect = active.getBoundingClientRect();
  ink.style.width = `${aRect.width.toFixed(1)}px`;
  ink.style.transform = `translateX(${(aRect.left - gRect.left).toFixed(1)}px)`;
}

function syncAllTabInks() {
  document.querySelectorAll('.sliding-tabs').forEach(moveTabInk);
}

/* Count-Up Animation for Highlight Numbers */
function animateCountUp(el) {
  if (el.dataset.counted) return;
  el.dataset.counted = '1';
  const target = Number.parseFloat(el.dataset.target || '0');
  const decimals = Number.parseInt(el.dataset.decimals || '2', 10);
  if (prefersReducedMotion() || !Number.isFinite(target)) {
    el.textContent = target.toFixed(decimals);
    return;
  }
  const duration = 900;
  const start = performance.now();
  const tick = (now) => {
    const t = Math.min(1, (now - start) / duration);
    const eased = 1 - Math.pow(1 - t, 3);
    el.textContent = (target * eased).toFixed(decimals);
    if (t < 1) requestAnimationFrame(tick);
    else el.textContent = target.toFixed(decimals);
  };
  requestAnimationFrame(tick);
}

/* Scroll-Triggered Reveals */
function initReveals() {
  const els = document.querySelectorAll('.reveal');
  if (!('IntersectionObserver' in window) || prefersReducedMotion()) {
    els.forEach((el) => {
      el.classList.add('is-in');
      el.querySelectorAll('.countup').forEach(animateCountUp);
    });
    return;
  }
  const io = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        entry.target.classList.add('is-in');
        entry.target.querySelectorAll('.countup').forEach(animateCountUp);
        io.unobserve(entry.target);
      });
    },
    { threshold: 0.14, rootMargin: '0px 0px -30px 0px' },
  );
  els.forEach((el) => io.observe(el));
}

/* Theme toggle */
function initTheme() {
  const btn = document.getElementById('themeToggle');
  const sym = document.getElementById('themeSymbol');
  const sync = () => {
    const light = document.documentElement.getAttribute('data-theme') === 'light';
    if (sym) sym.textContent = light ? '☾' : '☀';
  };
  sync();
  btn?.addEventListener('click', () => {
    const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', next);
    try { localStorage.setItem('zipr-theme', next); } catch {}
    sync();
    if (state.bench) renderSeekSvg(state.seekIdx, false);
  });
}

/* Copy command */
function initCopy() {
  const btn = document.getElementById('heroCopyBtn');
  const st = document.getElementById('heroCopyState');
  btn?.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(btn.dataset.copy || '');
      if (st) st.textContent = 'Copied ✓';
      setTimeout(() => { if (st) st.textContent = 'Copy'; }, 1600);
    } catch {
      if (st) st.textContent = 'Press ⌘C';
    }
  });
}

/* Workbench tabs */
function initWorkbenchTabs() {
  const group = document.querySelector('[data-slider="wb"]');
  document.querySelectorAll('.wb-tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      const target = tab.dataset.wb;
      document.querySelectorAll('.wb-tab').forEach((t) => {
        const active = t === tab;
        t.classList.toggle('active', active);
        t.setAttribute('aria-selected', String(active));
      });
      moveTabInk(group);
      document.querySelectorAll('.wb-pane').forEach((p) => {
        const show = p.id === `wb-${target}`;
        p.hidden = !show;
        if (show) {
          p.classList.remove('active');
          void p.offsetWidth;
          p.classList.add('active');
        } else {
          p.classList.remove('active');
        }
      });
    });
  });
}

/* Tail Seek (exact 441.75× on chunk 27) with animated arc draw & travel beacon */
function renderSeekSvg(idx, animate = true) {
  const g = document.getElementById('seekCellsSvg');
  const arc = document.getElementById('seekArcPath');
  const glow = document.getElementById('seekArcGlow');
  const dot = document.getElementById('seekArcDot');
  const pulse = document.getElementById('seekArcPulse');
  const travel = document.getElementById('seekTravelDot');
  const lbl = document.getElementById('seekSvgLabel');
  if (!g || !arc || !dot || !lbl) return;

  const startX = 14;
  const totalW = 876;
  const cellW = totalW / 28;
  const ok = cssVar('--accent-ok', '#5dd39e');
  const mute = cssVar('--hairline-strong', 'rgba(255,255,255,0.14)');
  const dim = cssVar('--hairline', 'rgba(255,255,255,0.08)');

  g.innerHTML = Array.from({ length: 28 }, (_, i) => {
    const x = startX + i * cellW + 2;
    const isT = i === idx;
    const fill = isT ? ok : i < idx ? dim : mute;
    const y = isT ? 58 : 68;
    const h = isT ? 28 : 18;
    return `<rect x="${x.toFixed(1)}" y="${y}" width="${(cellW - 4).toFixed(1)}" height="${h}" rx="2" fill="${fill}" style="transition:fill .25s ease,height .25s ease" />`;
  }).join('');

  const tx = startX + idx * cellW + cellW / 2;
  const tailX = 933;
  const midX = (tx + tailX) / 2;
  const d = `M ${tailX} 56 C ${tailX} 14, ${midX.toFixed(1)} 14, ${tx.toFixed(1)} 55`;
  arc.setAttribute('d', d);
  glow?.setAttribute('d', d);
  dot.setAttribute('cx', tx.toFixed(1));
  dot.setAttribute('cy', '55');
  pulse?.setAttribute('cx', tx.toFixed(1));
  pulse?.setAttribute('cy', '55');
  lbl.textContent = `O(1) tail directory jump → chunk ${String(idx).padStart(2, '0')} (${idx === 27 ? 'measured 441.75×' : 'linear estimate'})`;

  if (animate && !prefersReducedMotion() && typeof arc.getTotalLength === 'function') {
    const len = arc.getTotalLength();
    arc.style.transition = 'none';
    arc.style.strokeDasharray = `${len}`;
    arc.style.strokeDashoffset = `${len}`;
    void arc.getBoundingClientRect();
    arc.style.transition = 'stroke-dashoffset 0.56s cubic-bezier(0.16, 1, 0.3, 1)';
    arc.style.strokeDashoffset = '0';

    if (travel) {
      if (state.travelRaf) cancelAnimationFrame(state.travelRaf);
      const t0 = performance.now();
      const dur = 560;
      travel.setAttribute('opacity', '1');
      const step = (now) => {
        const p = Math.min(1, (now - t0) / dur);
        const eased = 1 - Math.pow(1 - p, 3);
        const pt = arc.getPointAtLength(eased * len);
        travel.setAttribute('cx', pt.x.toFixed(1));
        travel.setAttribute('cy', pt.y.toFixed(1));
        if (p < 1) {
          state.travelRaf = requestAnimationFrame(step);
        } else {
          travel.setAttribute('opacity', '0');
          state.travelRaf = null;
        }
      };
      state.travelRaf = requestAnimationFrame(step);
    }
  } else {
    arc.style.strokeDasharray = 'none';
    arc.style.strokeDashoffset = '0';
  }
}

function selectChunk(idx, animate = true) {
  state.seekIdx = idx;
  document.querySelectorAll('.chunk-btn').forEach((b) => {
    b.classList.toggle('active', Number(b.dataset.idx) === idx);
  });
  const s = state.bench?.scaling_100x;
  if (!s) return;
  const measured = idx === 27;
  const t7 = measured ? s.sevenz_val : (s.sevenz_val * (idx + 1)) / 28;
  const sp = measured ? s.speedup : t7 / s.zipr_val;
  const multEl = document.getElementById('seekMult');
  multEl.textContent = `${sp.toFixed(2)}×`;
  if (animate) {
    multEl.classList.remove('pop');
    void multEl.offsetWidth;
    multEl.classList.add('pop');
    setTimeout(() => multEl.classList.remove('pop'), 260);
  }
  document.getElementById('seekMultSub').textContent = measured ? 'measured speedup' : 'estimated speedup';
  document.getElementById('sfEntry').textContent = `pkg_${String(idx).padStart(2, '0')}/file_${String(idx * 100 + 99).padStart(4, '0')}.txt`;
  document.getElementById('sf7z').textContent = `${t7.toFixed(4)}s`;
  document.getElementById('sfZipr').textContent = `${s.zipr_val.toFixed(4)}s`;
  document.getElementById('sfMode').textContent = measured ? 'Measured (131,107 B)' : 'Proportional estimate';
  renderSeekSvg(idx, animate);
}

function initSeek() {
  const strip = document.getElementById('chunkStrip');
  if (!strip) return;
  strip.innerHTML = Array.from({ length: 28 }, (_, i) => {
    const label = String(i).padStart(2, '0');
    return `<button type="button" class="chunk-btn${i === 27 ? ' active' : ''}" data-idx="${i}" aria-label="Select chunk ${label}">${label}</button>`;
  }).join('');
  strip.querySelectorAll('.chunk-btn').forEach((b) => {
    b.addEventListener('click', () => selectChunk(Number(b.dataset.idx), true));
  });
  selectChunk(27, true);
}

/* Terminal REPL with crisp staggered line reveal */
function runTerm(raw) {
  const out = document.getElementById('termOut');
  if (!out || !state.bench) return;
  const cmd = raw.trim().toLowerCase();
  if (!cmd) return;
  if (cmd === 'clear') {
    out.innerHTML = `<span class="term-line t-dim">Cleared. Try: bench, seek 27, codecs, strace, verify, list, help</span>`;
    return;
  }
  document.querySelectorAll('.term-key').forEach((k) => {
    k.classList.toggle('active', (k.dataset.cmd || '').toLowerCase() === cmd);
  });
  const lines = [`<span class="t-cmd">$ zipr ${esc(raw.trim())}</span>`];
  if (cmd === 'help') {
    lines.push(
      `bench         Run #${state.bench.ci_run_id} benchmark suite`,
      `seek [0..27]  Jump to solid archive chunk`,
      `codecs        16 MiB SIMD codec throughput`,
      `strace        Kernel syscall comparison`,
      `verify        9/9 live cross-tool edge-case checks`,
      `list          Sample release.zip listing`,
      `clear         Clear output`,
    );
  } else if (cmd === 'bench') {
    lines.push(`<span class="t-dim">WORKLOAD              BASELINE     ZIPR   SPEEDUP</span>`);
    for (const r of state.bench.benchmarks) {
      lines.push(`${esc(r.tab.padEnd(20, ' ').slice(0, 20))}  ${formatSeconds(r.sevenz_val).padStart(8)}  ${formatSeconds(r.zipr_val).padStart(7)}  <span class="t-ok">${r.speedup.toFixed(2)}×</span>`);
    }
    for (const w of state.bench.sustained_1gb.workloads) {
      const n = w.id === 'zip_1gib_extract' ? '1.00 GiB .zip' : '1.00 GiB .tar';
      lines.push(`${n.padEnd(20, ' ')}  ${formatSeconds(w.sevenz_val).padStart(8)}  ${formatSeconds(w.zipr_val).padStart(7)}  <span class="t-ok">${w.speedup.toFixed(2)}×</span> <span class="t-dim">${w.zipr_mb_s} MiB/s</span>`);
    }
  } else if (cmd.startsWith('seek')) {
    const n = Number.parseInt(cmd.replace('seek', '').trim() || '27', 10);
    const idx = Number.isFinite(n) ? Math.max(0, Math.min(27, n)) : 27;
    selectChunk(idx, true);
    const s = state.bench.scaling_100x;
    const t7 = idx === 27 ? s.sevenz_val : (s.sevenz_val * (idx + 1)) / 28;
    const sp = idx === 27 ? s.speedup : t7 / s.zipr_val;
    lines.push(
      `target   pkg_${String(idx).padStart(2, '0')}/file_${String(idx * 100 + 99).padStart(4, '0')}.txt`,
      `7-Zip    ${t7.toFixed(4)}s <span class="t-dim">(O(N) solid scan)</span>`,
      `zipR     ${s.zipr_val.toFixed(4)}s <span class="t-dim">(O(1) tail dir jump)</span>`,
      `speedup  <span class="t-ok">${sp.toFixed(2)}×</span>`,
    );
  } else if (cmd === 'codecs') {
    state.bench.codec_bench_stdout.split('\n').forEach((ln) => lines.push(esc(ln)));
  } else if (cmd === 'strace') {
    const z4 = state.bench.hardware_proofs.zip_400_syscalls;
    const t3 = state.bench.hardware_proofs.tar_3000_syscalls;
    lines.push(
      `400 .zip extract     ${z4.zipr.total_calls.toLocaleString()} vs ${z4.sevenz.total_calls.toLocaleString()} syscalls  <span class="t-ok">8.46× fewer</span>`,
      `3,000 .tar extract   ${t3.zipr.total_calls.toLocaleString()} vs ${t3.sevenz.total_calls.toLocaleString()} syscalls  <span class="t-ok">4.70× fewer</span>`,
      `spawn floor          ${state.bench.hardware_proofs.process_spawn_min_ms} ms min / ${state.bench.hardware_proofs.process_spawn_median_ms} ms median`,
    );
  } else if (cmd === 'verify') {
    for (const c of state.bench.edge_case_checks.checks) {
      lines.push(`<span class="t-ok">PASS</span>  ${esc(c.name.padEnd(28, ' '))} <span class="t-dim">${esc(c.detail)}</span>`);
    }
  } else if (cmd === 'list') {
    for (const e of ARCHIVE_FIXTURES.zip.entries) {
      lines.push(`${e.offset}  ${e.codec.padEnd(8)}  ${String(e.packedBytes).padStart(7)}B  ${esc(e.name)}`);
    }
  } else {
    lines.push(`<span class="t-dim">Unknown command '${esc(cmd)}'. Type help.</span>`);
  }
  out.innerHTML = lines
    .map((ln, i) => `<span class="term-line" style="--ld:${Math.min(i * 22, 260)}ms">${ln}</span>`)
    .join('');
}

function initTerm() {
  document.querySelectorAll('.term-key').forEach((b) => {
    b.addEventListener('click', () => runTerm(b.dataset.cmd || 'bench'));
  });
  const form = document.getElementById('termForm');
  const inp = document.getElementById('termInput');
  form?.addEventListener('submit', (e) => {
    e.preventDefault();
    if (!inp.value.trim()) return;
    runTerm(inp.value);
    inp.value = '';
  });
  runTerm('bench');
}

/* Inspector */
function getEntries() {
  const f = ARCHIVE_FIXTURES[state.archiveKey];
  if (state.archiveKey === 'zipr' && state.nestedMounted) {
    return f.entries.find((e) => e.isNested)?.children || [];
  }
  return f.entries;
}

function renderInspector() {
  const entries = filterWorkbenchEntries(getEntries(), state.inspQuery);
  if (state.inspIdx >= entries.length) state.inspIdx = 0;
  const list = document.getElementById('inspList');
  if (!entries.length) {
    list.innerHTML = `<div class="insp-item"><span class="insp-item-m">No match</span></div>`;
  } else {
    list.innerHTML = entries.map((e, i) => `
      <button type="button" class="insp-item${i === state.inspIdx ? ' active' : ''}" data-idx="${i}">
        <span class="insp-item-n">${esc(e.name)}${e.isNested ? ' ↳' : ''}</span>
        <span class="insp-item-m">${esc(e.codec)} · ${e.rawBytes.toLocaleString()} B · ${formatRatioPct(e.rawBytes, e.packedBytes)}</span>
      </button>`).join('');
    list.querySelectorAll('.insp-item').forEach((b) => {
      b.addEventListener('click', () => {
        const i = Number(b.dataset.idx);
        if (entries[i]?.isNested && state.inspIdx === i) {
          state.nestedMounted = true;
          state.inspIdx = 0;
        } else {
          state.inspIdx = i;
        }
        renderInspector();
      });
      b.addEventListener('dblclick', () => {
        const i = Number(b.dataset.idx);
        if (entries[i]?.isNested) {
          state.nestedMounted = true;
          state.inspIdx = 0;
          renderInspector();
        }
      });
    });
  }
  const sel = entries[state.inspIdx];
  const pathEl = document.getElementById('inspPath');
  const preEl = document.getElementById('inspPre');
  if (!sel) {
    pathEl.textContent = '—';
    preEl.textContent = '';
    return;
  }
  pathEl.textContent = state.nestedMounted && state.archiveKey === 'zipr' ? `inner/pkg_27.zipr / ${sel.name}` : sel.name;
  if (state.inspMode === 'preview') preEl.textContent = sel.preview;
  else if (state.inspMode === 'hex') preEl.textContent = hexDump(sel.preview, sel.offset);
  else preEl.textContent = `Entry:   ${sel.name}\nCodec:   ${sel.codec}\nOffset:  ${sel.offset}\nRaw:     ${sel.rawBytes.toLocaleString()} B\nPacked:  ${sel.packedBytes.toLocaleString()} B (${formatRatioPct(sel.rawBytes, sel.packedBytes)})\nHash:    ${sel.crc}`;
  preEl.style.animation = 'none';
  void preEl.offsetWidth;
  preEl.style.animation = '';
}

function initInspector() {
  document.querySelectorAll('.insp-arc').forEach((b) => {
    b.addEventListener('click', () => {
      state.archiveKey = b.dataset.archive || 'zip';
      state.nestedMounted = false;
      state.inspIdx = 0;
      document.querySelectorAll('.insp-arc').forEach((x) => {
        const on = x === b;
        x.classList.toggle('active', on);
        x.setAttribute('aria-selected', String(on));
      });
      renderInspector();
    });
  });
  document.querySelectorAll('.insp-mode').forEach((b) => {
    b.addEventListener('click', () => {
      state.inspMode = b.dataset.mode || 'preview';
      document.querySelectorAll('.insp-mode').forEach((x) => x.classList.toggle('active', x === b));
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

/* Open Execution Timeline */
function raceItem(id) {
  return state.bench.benchmarks.find((r) => r.id === id)
    || state.bench.sustained_1gb.workloads.find((w) => w.id === id);
}

function renderRace(smooth = false) {
  const r = raceItem(state.raceId);
  if (!r) return;
  const maxT = Math.max(r.sevenz_val, r.zipr_val, 0.001);
  const cur = maxT * state.scrub;
  const zPct = Math.min(100, (Math.min(cur, r.zipr_val) / maxT) * 100);
  const bPct = Math.min(100, (Math.min(cur, r.sevenz_val) / maxT) * 100);
  const zDonePct = Math.min(96, Math.max(4, (r.zipr_val / maxT) * 100));

  document.getElementById('raceDesc').textContent = `${r.workload} · vs ${r.baseline}`;
  document.getElementById('scrubVal').textContent = formatSeconds(cur);
  document.getElementById('raceRatio').textContent = `${r.speedup.toFixed(2)}× faster`;
  document.getElementById('bName').textContent = r.baseline;
  document.getElementById('t25').textContent = formatSeconds(maxT * 0.25);
  document.getElementById('t50').textContent = formatSeconds(maxT * 0.5);
  document.getElementById('t75').textContent = formatSeconds(maxT * 0.75);
  document.getElementById('t100').textContent = formatSeconds(maxT);

  const zFill = document.getElementById('zFill');
  const bFill = document.getElementById('bFill');
  zFill.classList.toggle('smooth', smooth);
  bFill.classList.toggle('smooth', smooth);
  zFill.style.width = `${zPct}%`;
  bFill.style.width = `${bPct}%`;

  const zDone = cur >= r.zipr_val;
  document.getElementById('zStat').textContent = zDone ? `${formatSeconds(r.zipr_val)} · Done` : formatSeconds(cur);
  document.getElementById('bStat').textContent = cur >= r.sevenz_val ? `${formatSeconds(r.sevenz_val)} · Done` : formatSeconds(cur);
  document.getElementById('zBadge')?.classList.toggle('show', zDone);

  const callout = document.getElementById('finishCallout');
  if (callout) {
    callout.style.left = `${zDonePct.toFixed(1)}%`;
    callout.textContent = `done · ${formatSeconds(r.zipr_val)}`;
    callout.classList.toggle('show', zDone && zDonePct < 88);
  }

  document.getElementById('needle').style.left = `${(state.scrub * 100).toFixed(2)}%`;
  document.getElementById('ruler')?.setAttribute('aria-valuenow', String(Math.round(state.scrub * 100)));
}

function stopPlay() {
  state.playing = false;
  if (state.rafId) cancelAnimationFrame(state.rafId);
  state.rafId = null;
  const b = document.getElementById('playBtn');
  if (b) b.textContent = 'Play race';
}

function initTimeline() {
  const group = document.querySelector('[data-slider="race"]');
  document.querySelectorAll('[data-race]').forEach((t) => {
    t.addEventListener('click', () => {
      stopPlay();
      state.raceId = t.dataset.race;
      state.scrub = 1;
      document.querySelectorAll('[data-race]').forEach((x) => {
        const on = x === t;
        x.classList.toggle('active', on);
        x.setAttribute('aria-selected', String(on));
      });
      moveTabInk(group);
      renderRace(true);
    });
  });

  const playBtn = document.getElementById('playBtn');
  playBtn?.addEventListener('click', () => {
    playBtn.classList.add('is-played');
    if (state.playing) return stopPlay();
    state.playing = true;
    state.scrub = 0;
    playBtn.textContent = 'Stop';
    const t0 = performance.now();
    const tick = (now) => {
      if (!state.playing) return;
      state.scrub = Math.min(1, (now - t0) / 2200);
      renderRace(false);
      if (state.scrub < 1) state.rafId = requestAnimationFrame(tick);
      else stopPlay();
    };
    state.rafId = requestAnimationFrame(tick);
  });

  const ruler = document.getElementById('ruler');
  let drag = false;
  const scrubAt = (cx) => {
    const rect = ruler.querySelector('.ruler-track').getBoundingClientRect();
    state.scrub = Math.max(0, Math.min(1, (cx - rect.left) / Math.max(1, rect.width)));
    renderRace(false);
  };
  ruler?.addEventListener('pointerdown', (e) => { stopPlay(); drag = true; ruler.setPointerCapture?.(e.pointerId); scrubAt(e.clientX); });
  ruler?.addEventListener('pointermove', (e) => { if (drag) scrubAt(e.clientX); });
  ruler?.addEventListener('pointerup', () => { drag = false; });
  ruler?.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowLeft') { stopPlay(); state.scrub = Math.max(0, state.scrub - 0.05); renderRace(false); }
    if (e.key === 'ArrowRight') { stopPlay(); state.scrub = Math.min(1, state.scrub + 0.05); renderRace(false); }
  });
  renderRace(false);
}

/* Proof Ledger with clean spacing & animated bars */
function animateLedgerBars(wrap) {
  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      wrap.querySelectorAll('[data-bw]').forEach((el) => {
        el.style.width = `${el.dataset.bw}%`;
      });
    });
  });
}

function renderLedger(animateSwap = false) {
  const wrap = document.getElementById('ledgerWrap');
  if (!wrap || !state.bench) return;

  if (state.sheet === 'suite') {
    const rows = [...state.bench.benchmarks, ...state.bench.sustained_1gb.workloads].map((r) => {
      const { sevenzPct, ziprPct } = computeBarWidths(r.sevenz_val, r.zipr_val);
      const sub = r.zipr_mb_s ? `${r.workload} · ${r.zipr_mb_s} MiB/s vs ${r.sevenz_mb_s} MiB/s` : `${r.workload} · vs ${r.baseline}`;
      const standout = r.speedup >= 8 || r.id === 'zip_1gib_extract';
      return `<tr class="${standout ? 'row-standout' : ''}">
        <td><strong>${esc(r.title)}</strong><span class="ledger-sub">${esc(sub)}</span></td>
        <td class="num muted">${formatSeconds(r.sevenz_val)}</td>
        <td class="num">${formatSeconds(r.zipr_val)}</td>
        <td><div class="bar-pair"><div class="bp-rail"><div class="bp-z" data-bw="${ziprPct}"></div></div><div class="bp-rail"><div class="bp-b" data-bw="${sevenzPct}"></div></div></div></td>
        <td class="num win">${r.speedup.toFixed(2)}×</td>
      </tr>`;
    }).join('');
    wrap.innerHTML = `<table class="ledger"><thead><tr><th>Workload</th><th class="num">Baseline</th><th class="num">zipR</th><th>Ratio</th><th class="num">Speedup</th></tr></thead><tbody>${rows}</tbody></table>`;
  } else if (state.sheet === 'bounds') {
    const rows = state.bench.hardware_proofs.per_format_bounds.map((b) => `<tr class="${b.efficiency_vs_floor_pct >= 90 ? 'row-standout' : ''}">
      <td><strong>${esc(b.domain)}</strong><span class="ledger-sub">${esc(b.limiting_constraint)}</span></td>
      <td class="num muted">${b.t_min_s.toFixed(4)}s</td>
      <td class="num">${b.zipr_s.toFixed(4)}s</td>
      <td class="num win">${b.achieved_speedup.toFixed(2)}×</td>
      <td class="num muted">${b.theoretical_max_speedup.toFixed(2)}×</td>
      <td class="num">${b.efficiency_vs_floor_pct.toFixed(1)}%</td>
    </tr>`).join('');
    wrap.innerHTML = `<table class="ledger"><thead><tr><th>Domain &amp; Constraint</th><th class="num">T_min</th><th class="num">zipR</th><th class="num">Achieved</th><th class="num">S_max</th><th class="num">Efficiency</th></tr></thead><tbody>${rows}</tbody></table>`;
  } else if (state.sheet === 'codecs') {
    const max = Math.max(...state.bench.codecs_16mb.map((c) => c.decompress_mb_s));
    const rows = state.bench.codecs_16mb.map((c, i) => `<tr class="${i === 0 ? 'row-standout' : ''}">
      <td><strong>${esc(c.codec)}</strong></td>
      <td class="num muted">${c.compress_mb_s.toFixed(1)} MB/s</td>
      <td class="num win">${c.decompress_mb_s.toFixed(1)} MB/s</td>
      <td><div class="bp-rail" style="min-width:120px"><div class="bp-z" data-bw="${computeCodecBarWidth(c.decompress_mb_s, max)}"></div></div></td>
      <td class="num muted">${esc(c.packed)}</td>
    </tr>`).join('');
    wrap.innerHTML = `<table class="ledger"><thead><tr><th>Codec (16 MiB)</th><th class="num">Compress</th><th class="num">Decompress</th><th>Throughput</th><th class="num">Packed</th></tr></thead><tbody>${rows}</tbody></table>`;
  } else if (state.sheet === 'syscalls') {
    const z4 = state.bench.hardware_proofs.zip_400_syscalls;
    const t3 = state.bench.hardware_proofs.tar_3000_syscalls;
    const mk = (side) => side.top_syscalls.slice(0, 5).map((s) => `<tr><td><code>${esc(s.syscall)}</code></td><td class="num">${s.calls.toLocaleString()}</td><td class="num muted">${s.pct_time.toFixed(1)}%</td></tr>`).join('');
    wrap.innerHTML = `<div class="syscall-split">
      <div><div class="sc-head"><div class="sc-big">8.46× fewer</div><div class="sc-sub">400 .zip extract · ${z4.zipr.total_calls.toLocaleString()} vs ${z4.sevenz.total_calls.toLocaleString()} calls</div></div><table class="ledger"><thead><tr><th>Syscall</th><th class="num">Calls</th><th class="num">Time</th></tr></thead><tbody>${mk(z4.zipr)}</tbody></table></div>
      <div><div class="sc-head"><div class="sc-big">4.70× fewer</div><div class="sc-sub">3,000 .tar extract · ${t3.zipr.total_calls.toLocaleString()} vs ${t3.sevenz.total_calls.toLocaleString()} calls</div></div><table class="ledger"><thead><tr><th>Syscall</th><th class="num">Calls</th><th class="num">Time</th></tr></thead><tbody>${mk(t3.zipr)}</tbody></table></div>
    </div>`;
  } else if (state.sheet === 'safety') {
    wrap.innerHTML = `<div class="safety-list">${state.bench.edge_case_checks.checks.map((c) => `<div class="safety-row"><span class="safety-tag">PASS</span><strong>${esc(c.name)}</strong><p>${esc(c.detail)}</p></div>`).join('')}</div>`;
  } else if (state.sheet === 'delta') {
    const rows = DELTA_ROWS.map(([w, p, c, d, s, good]) => `<tr class="${good ? 'row-standout' : ''}">
      <td><strong>${esc(w)}</strong></td>
      <td class="num muted">${p}</td>
      <td class="num">${c}</td>
      <td class="num ${good ? 'win' : 'muted'}">${d}</td>
      <td class="num muted">${s}</td>
    </tr>`).join('');
    wrap.innerHTML = `<p class="band-sub" style="margin-bottom:18px">Previous Run #50071657736 (1020-azure) vs Run #50375641984 (1024-azure). Baselines slowed on 1024-azure too (7z .zip +36.2%, unrar +106.2%). Hardening (O_NOFOLLOW, fchmod, duplicate checks) added small deltas on 4 workloads while 1 GiB .zip improved by 41.8%.</p>
    <table class="ledger"><thead><tr><th>Workload</th><th class="num">Prev</th><th class="num">Current</th><th class="num">Delta</th><th class="num">Speedup</th></tr></thead><tbody>${rows}</tbody></table>`;
  }

  if (animateSwap) {
    wrap.classList.remove('swap');
    void wrap.offsetWidth;
    wrap.classList.add('swap');
  }
  animateLedgerBars(wrap);
}

function initLedger() {
  const group = document.querySelector('[data-slider="sheet"]');
  document.querySelectorAll('[data-sheet]').forEach((t) => {
    t.addEventListener('click', () => {
      state.sheet = t.dataset.sheet;
      document.querySelectorAll('[data-sheet]').forEach((x) => {
        const on = x === t;
        x.classList.toggle('active', on);
        x.setAttribute('aria-selected', String(on));
      });
      moveTabInk(group);
      renderLedger(true);
    });
  });
  renderLedger(false);
}

/* Format Appendix */
function renderFormats() {
  const list = filterFormats(state.formats, state.fmtCat, state.fmtQuery);
  document.getElementById('fmtSummary').textContent = `Showing ${list.length} of ${state.formats.length} formats · R read, W write, E encrypt, S solid.`;
  const el = document.getElementById('fmtList');
  if (!list.length) {
    el.innerHTML = `<div class="fmt-none">No format matches “${esc(state.fmtQuery)}”.</div>`;
    return;
  }
  el.innerHTML = list.map((f) => {
    const flags = [f.read ? 'R' : '·', f.write ? 'W' : '·', f.encryption ? 'E' : '·', f.solid ? 'S' : '·'].join('');
    return `<div class="fmt-row">
      <div class="fmt-row-top"><span class="fmt-n">${esc(f.name)}</span><span class="fmt-f">${flags}</span></div>
      <div class="fmt-e">${esc((f.extensions || []).map((x) => `.${x}`).join(' '))}</div>
    </div>`;
  }).join('');
}

function initFormats() {
  const counts = countByCategory(state.formats);
  const cats = document.getElementById('fmtCats');
  cats.innerHTML = Object.keys(CATEGORY_LABELS).map((k) =>
    `<button type="button" class="line-tab${k === state.fmtCat ? ' active' : ''}" role="tab" aria-selected="${k === state.fmtCat}" data-cat="${k}">${esc(CATEGORY_LABELS[k])} <span class="muted">${counts[k] || 0}</span></button>`
  ).join('') + `<span class="tab-ink" aria-hidden="true"></span>`;
  cats.querySelectorAll('[data-cat]').forEach((b) => {
    b.addEventListener('click', () => {
      state.fmtCat = b.dataset.cat;
      cats.querySelectorAll('[data-cat]').forEach((x) => {
        const on = x === b;
        x.classList.toggle('active', on);
        x.setAttribute('aria-selected', String(on));
      });
      moveTabInk(cats);
      renderFormats();
    });
  });
  document.getElementById('fmtSearch')?.addEventListener('input', (e) => {
    state.fmtQuery = e.target.value;
    renderFormats();
  });
  renderFormats();
}

/* Modal */
function initModal() {
  const m = document.getElementById('gifModal');
  const close = () => { m.hidden = true; };
  document.getElementById('openGifBtn')?.addEventListener('click', () => { m.hidden = false; });
  document.getElementById('closeGifBtn')?.addEventListener('click', close);
  m?.addEventListener('click', (e) => { if (e.target === m) close(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !m.hidden) close(); });
}

async function boot() {
  initTheme();
  initCopy();
  initScrollProgress();
  initWorkbenchGlow();
  initWorkbenchTabs();
  initModal();
  const [bRes, fRes] = await Promise.all([fetch('data/benchmarks.json'), fetch('data/formats.json')]);
  state.bench = await bRes.json();
  state.formats = await fRes.json();
  initSeek();
  initTerm();
  initInspector();
  initTimeline();
  initLedger();
  initFormats();
  initReveals();
  requestAnimationFrame(syncAllTabInks);
  window.addEventListener('resize', syncAllTabInks, { passive: true });
  if (document.fonts?.ready) {
    document.fonts.ready.then(syncAllTabInks);
  }
}

boot().catch((e) => console.error('zipR load failed:', e));
