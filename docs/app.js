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

const WORKBENCH_ARCHIVES = {
  zip: {
    label: 'release_artifacts.zip',
    meta: 'ZIP · mmap · Deflate (zlib-rs SIMD)',
    entries: [
      {
        id: 'cargo',
        name: 'Cargo.toml',
        scope: 'root',
        rawBytes: 1126,
        packedBytes: 540,
        size: '1.1 KiB',
        packed: '540 B',
        codec: 'Deflate',
        kind: 'file',
        code: `[workspace]\nresolver = "2"\nmembers = [\n  "crates/zipr-core",\n  "crates/zipr-codecs",\n  "crates/zipr-format",\n  "crates/zipr-rar",\n  "crates/zipr-formats",\n  "crates/zipr-cli",\n  "crates/zipr-app",\n]`,
        hex: `00000000: 5b77 6f72 6b73 7061 6365 5d0a 7265 736f  [workspace].reso\n00000010: 6c76 6572 203d 2022 3222 0a6d 656d 6265  lver = "2".membe\n00000020: 7273 203d 205b 0a20 2022 6372 6174 6573  rs = [.  "crates`,
        meta: `Container: release_artifacts.zip\nParser:    Zero-copy EOCD + Central Directory\nCodec:     Deflate (zlib-rs SIMD pool)\nCRC32:     0x9a41d80e (verified)\nOffset:    0x00000042 (no pre-seek on open)`,
      },
      {
        id: 'mounted',
        name: 'core_crates.zipr/',
        scope: 'crates',
        rawBytes: 392000,
        packedBytes: 195380,
        size: '382.8 KiB',
        packed: '190.8 KiB',
        codec: 'Zstd',
        kind: 'mount',
        target: 'nested_zipr',
        code: `Mounted nested container: core_crates.zipr (click row again to enter layer)\n\nFooter Magic: RPIZ\\x01\\x00\nEntries:      2,000 indexed files\nDedup Saved:  50.0% unique BLAKE3 chunks\nDirectory:    Zstd-compressed binary footer`,
        hex: `0002faa0: 5250 495a 0100 0200 0000 0000 0000 0000  RPIZ............\n0002fab0: 28b5 2ffd 2090 4c00 00d0 0700 0041 5243  (./. .L......ARC\n0002fac0: 84e2 19f1 a03b 7c11 4950 5a52 0100 0000  .....;|.IPZR....`,
        meta: `Layer:       Nested Mount (Depth 2)\nFormat:      .zipr (FLAG_BINARY_DIR = 0x02)\nTail Seek:   O(1) binary directory lookup\nIntegrity:   BLAKE3 256-bit chunk digests`,
      },
      {
        id: 'zlib_rs',
        name: 'crates/zipr-codecs/src/lib.rs',
        scope: 'crates',
        rawBytes: 14800,
        packedBytes: 4210,
        size: '14.5 KiB',
        packed: '4.1 KiB',
        codec: 'Deflate',
        kind: 'file',
        code: `pub fn decompress_raw_deflate_into(\n    input: &[u8],\n    hint: Option<usize>,\n    dec: &mut flate2::Decompress,\n    out: &mut Vec<u8>,\n) -> Result<()> {\n    dec.reset(false);\n    out.clear();\n    // Reuses worker scratch capacity across entries\n    decompress_with_flate2(dec, input, out)\n}`,
        hex: `00001800: 7075 6220 666e 2064 6563 6f6d 7072 6573  pub fn decompres\n00001810: 735f 7261 775f 6465 666c 6174 655f 696e  s_raw_deflate_in`,
        meta: `Entry:       crates/zipr-codecs/src/lib.rs\nWorker Pool: Thread-local reusable Decompress\nHeap Churn:  0 per-file decoder allocations`,
      },
      {
        id: 'fast_zip',
        name: 'crates/zipr-formats/src/core_archives.rs',
        scope: 'crates',
        rawBytes: 47187,
        packedBytes: 11240,
        size: '46.1 KiB',
        packed: '11.0 KiB',
        codec: 'Deflate',
        kind: 'file',
        code: `// Linear Central Directory parse: 0 LFH seeks during open()\nlet data_start = off + 30 + fname_len + extra_len;\nlet raw = &bytes[data_start..data_start + compressed_size];\ndecompress_raw_deflate_into(raw, Some(uncompressed_size), dec, scratch)?;`,
        hex: `00004200: 504b 0304 1400 0000 0800 0000 0000 9a41  PK.............A\n00004210: d80e 420b 0000 842c 0000 2200 0000 6372  ..B....,.."...cr`,
        meta: `Format:      PKZIP 2.0 / Central Directory Fast Path\nParallelism: Lock-free Rayon work-stealing slices\nVerification: CRC32 SIMD`,
      },
    ],
  },
  rar5: {
    label: 'corpus_rar5.rar',
    meta: 'RAR5 · Clean-Room Spec · Huffman + LZSS',
    entries: [
      {
        id: 'rar5_vint',
        name: 'crates/zipr-rar/src/rar5.rs',
        scope: 'crates',
        rawBytes: 30018,
        packedBytes: 8420,
        size: '29.3 KiB',
        packed: '8.2 KiB',
        codec: 'RAR5',
        kind: 'file',
        code: `// Clean-room RAR5 block header + 11-bit quick Huffman LUT\nlet saved_checksum = br.read_bits(8)? as u8;\nlet block_total_bits = block_size.saturating_sub(1) * 8 + bit_size;\nlet sym = tables.main.decode(&mut br)? as usize;`,
        hex: `00000000: 5261 7221 1a07 0100 9461 520b 0b01 0004  Rar!.....aR.....\n00000010: 1403 0002 7265 6164 6d65 2e6d 6400 0a00  ....readme.md...`,
        meta: `Format:      RAR5 (Clean-room specification)\nHeader Sig:  52 61 72 21 1A 07 01 00\nBlock Check: 0x5A XOR header checksum\nHash Check:  BLAKE2sp + CRC32\nLicense:     100% UnRAR-free`,
      },
      {
        id: 'rar5_copy',
        name: 'bitstream_lut_11bit.bin',
        scope: 'root',
        rawBytes: 65536,
        packedBytes: 18400,
        size: '64.0 KiB',
        packed: '18.0 KiB',
        codec: 'RAR5',
        kind: 'file',
        code: `// Vectorized LZSS back-reference match expansion\nif dist >= len { out.extend_from_within(start..start + len); }\nelse if dist == 1 { out.resize(out.len() + len, out[start]); }\nelse { /* geometric doubling */ }`,
        hex: `00000040: f85a 1280 4f01 002e 9c44 82b1 3c7a 1094  .Z..O....D..<z..`,
        meta: `Lookup:      2,048-entry 11-bit Huffman quick LUT\nRefill:      Big-endian u32 fast refill\nConcurrency: Non-solid entries decoded across all cores`,
      },
    ],
  },
  iso: {
    label: 'ubuntu-boot.iso',
    meta: 'ISO-9660 + Joliet · Zero-Copy Mmap',
    entries: [
      {
        id: 'pvd',
        name: 'boot/grub/grub.cfg',
        scope: 'boot',
        rawBytes: 4096,
        packedBytes: 4096,
        size: '4.0 KiB',
        packed: '4.0 KiB',
        codec: 'Raw LBA',
        kind: 'file',
        code: `set timeout=5\nmenuentry "Try or Install Linux" {\n  linux /casper/vmlinuz quiet splash ---\n  initrd /casper/initrd\n}`,
        hex: `00008000: 0143 4430 3031 0100 4c49 4e55 5820 2020  .CD001..LINUX   \n00008010: 5a49 5052 5f4c 4956 455f 424f 4f54 2020  ZIPR_LIVE_BOOT  `,
        meta: `Volume:      ECMA-119 Primary Volume Descriptor (LBA 16)\nBlock Size:  2,048 bytes\nBacking:     Mmap slice (zero extraction temp files)`,
      },
      {
        id: 'squash',
        name: 'casper/filesystem.squashfs',
        scope: 'boot',
        rawBytes: 67108864,
        packedBytes: 67108864,
        size: '64.0 MiB',
        packed: '64.0 MiB',
        codec: 'SquashFS',
        kind: 'file',
        code: `SquashFS 4.0 Superblock detected at LBA 1024\nCompression: Zstd / XZ\nBlock Size:  131,072 bytes\nStatus:      Ready for recursive in-memory mount`,
        hex: `00080000: 6873 7173 4208 0000 0000 0200 0000 0400  hsqsB...........`,
        meta: `Format:      SquashFS 4.0 embedded image\nMagic:       hsqs (68 73 71 73)\nMount Mode:  Nested read-only VFS`,
      },
    ],
  },
  nested_zipr: {
    label: 'core_crates.zipr',
    meta: 'Nested .zipr Mount · Depth 2 · O(1) Tail Index',
    entries: [
      {
        id: 'n_mod',
        name: 'pkg_15/mod_14/file_1999.rs',
        scope: 'pkg_15',
        rawBytes: 41164,
        packedBytes: 410,
        size: '40.2 KiB',
        packed: '410 B',
        codec: 'Zstd',
        kind: 'file',
        code: `// Decoded directly via O(1) tail lookup\npub const BENCH_ENTRY_ID: usize = 1999;\n\npub fn verify_blake3_chunk(chunk: &[u8], digest: &[u8; 32]) -> bool {\n    blake3::hash(chunk).as_bytes() == digest\n}`,
        hex: `00000000: 2f2f 2044 6563 6f64 6564 2064 6972 6563  // Decoded direc\n00000010: 746c 7920 7669 6120 4f28 3129 2074 6169  tly via O(1) tai`,
        meta: `Archive:     core_crates.zipr\nChunk Index: 499 (dedup hit)\nVerify Hash: BLAKE3 OK`,
      },
      {
        id: 'n_dir',
        name: 'pkg_00/mod_00/file_0000.rs',
        scope: 'root',
        rawBytes: 41164,
        packedBytes: 410,
        size: '40.2 KiB',
        packed: '410 B',
        codec: 'Zstd',
        kind: 'file',
        code: `// Content-addressed duplicate blob pointer -> Chunk #0\npub fn parallel_extract_chunk(slot: usize, buf: &mut [u8]) {\n    rayon::scope(|s| s.spawn(|_| decode_zstd(slot, buf)));\n}`,
        hex: `00000000: 2f2f 2044 6564 7570 6c69 6361 7465 6420  // Deduplicated \n00000010: 6368 756e 6b20 7265 6665 7265 6e63 6520  chunk reference `,
        meta: `Archive:     core_crates.zipr\nChunk Index: 0 (50% dedup hit)\nEncryption:  Optional Argon2id + XChaCha20-Poly1305`,
      },
    ],
  },
};

function setupCopyButtons() {
  document.querySelectorAll('[data-copy-target]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const targetId = btn.getAttribute('data-copy-target');
      const el = document.getElementById(targetId);
      if (!el) return;
      const text = el.textContent.trim();
      const markCopied = () => {
        const prev = btn.textContent;
        btn.textContent = 'Copied';
        btn.classList.add('copied');
        setTimeout(() => {
          btn.textContent = prev;
          btn.classList.remove('copied');
        }, 1500);
      };

      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
        }
        markCopied();
      } catch {
        const range = document.createRange();
        range.selectNodeContents(el);
        const sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
        markCopied();
      }
    });
  });
}

function initHeroInstrument(benchmarks) {
  const modeRaceBtn = document.getElementById('mode-race-btn');
  const modeGifBtn = document.getElementById('mode-gif-btn');
  const racePanel = document.getElementById('inst-race-panel');
  const gifPanel = document.getElementById('inst-gif-panel');
  const scaleNote = document.getElementById('inst-scale-note');
  const presetsEl = document.getElementById('race-presets');
  const replayBtn = document.getElementById('race-replay-btn');
  const clockZipr = document.getElementById('race-clock-zipr');
  const clockBase = document.getElementById('race-clock-base');
  const baseName = document.getElementById('race-base-name');
  const baseBar = document.getElementById('race-base-bar');
  const workloadLabel = document.getElementById('race-workload-label');
  const speedupLabel = document.getElementById('race-speedup-label');
  const laneBars = document.querySelectorAll('[data-lane]');

  if (!modeRaceBtn || !modeGifBtn || !racePanel || !gifPanel || !presetsEl) return;

  function setMode(mode) {
    const isRace = mode === 'race';
    modeRaceBtn.setAttribute('aria-selected', isRace ? 'true' : 'false');
    modeGifBtn.setAttribute('aria-selected', isRace ? 'false' : 'true');
    racePanel.hidden = !isRace;
    gifPanel.hidden = isRace;
    if (replayBtn) replayBtn.hidden = !isRace;
    if (scaleNote) {
      scaleNote.textContent = isRace ? '1:1 CI trace' : 'Terminal capture';
    }
  }

  modeRaceBtn.addEventListener('click', () => setMode('race'));
  modeGifBtn.addEventListener('click', () => setMode('gif'));

  const raceIds = ['normal_zip_extract', 'parallel_zip_pack', 'rar5_extract', 'nested_zip_unwrap'];
  const items = raceIds.map((id) => benchmarks.find((b) => b.id === id)).filter(Boolean);
  if (items.length === 0) return;

  let activeItem = items[0];
  let rafId = null;

  function renderPresetButtons() {
    presetsEl.textContent = '';
    items.forEach((item) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'race-preset-btn';
      btn.setAttribute('role', 'tab');
      btn.setAttribute('aria-selected', item.id === activeItem.id ? 'true' : 'false');
      btn.textContent = `${item.tab} (${item.speedup.toFixed(2)}×)`;
      btn.addEventListener('click', () => {
        activeItem = item;
        renderPresetButtons();
        startRace(item);
      });
      presetsEl.appendChild(btn);
    });
  }

  function startRace(item) {
    if (rafId) cancelAnimationFrame(rafId);

    baseName.textContent = item.baseline || '7-Zip 26.00 (x64)';
    workloadLabel.textContent = item.workload;
    speedupLabel.textContent = `${item.speedup.toFixed(2)}× faster`;

    const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (reduceMotion) {
      laneBars.forEach((el) => { el.style.width = '100%'; });
      baseBar.style.width = '100%';
      clockZipr.textContent = formatSeconds(item.zipr_val);
      clockBase.textContent = formatSeconds(item.sevenz_val);
      return;
    }

    const totalVisualMs = Math.min(2200, Math.max(1050, item.sevenz_val * 240));
    const ziprFraction = Math.max(0.06, item.zipr_val / item.sevenz_val);
    const ziprFinishMs = totalVisualMs * ziprFraction;
    const laneOffsets = [1.0, 0.94, 1.04, 0.97];
    const startTs = performance.now();

    function frame(now) {
      const elapsed = Math.max(0, now - startTs);
      const baseProgress = Math.min(1, elapsed / totalVisualMs);
      const ziprProgress = Math.min(1, elapsed / ziprFinishMs);

      laneBars.forEach((el, idx) => {
        const pct = Math.min(100, Math.round(ziprProgress * 100 * laneOffsets[idx % 4]));
        el.style.width = `${pct}%`;
      });
      baseBar.style.width = `${Math.round(baseProgress * 100)}%`;

      clockZipr.textContent = formatSeconds(ziprProgress * item.zipr_val);
      clockBase.textContent = formatSeconds(baseProgress * item.sevenz_val);

      if (baseProgress < 1) {
        rafId = requestAnimationFrame(frame);
      } else {
        laneBars.forEach((el) => { el.style.width = '100%'; });
        baseBar.style.width = '100%';
        clockZipr.textContent = formatSeconds(item.zipr_val);
        clockBase.textContent = formatSeconds(item.sevenz_val);
        rafId = null;
      }
    }

    rafId = requestAnimationFrame(frame);
  }

  if (replayBtn) {
    replayBtn.addEventListener('click', () => startRace(activeItem));
  }

  renderPresetButtons();
  startRace(activeItem);
}

function initEnduranceAndProofs(data) {
  const cardsEl = document.getElementById('endurance-cards');
  const solidTitleEl = document.getElementById('solid-title');
  const solidWorkloadEl = document.getElementById('solid-workload');
  const solidZiprEl = document.getElementById('solid-zipr-val');
  const solid7zEl = document.getElementById('solid-7z-val');
  const solidVerifiedEl = document.getElementById('solid-verified');
  const solidSpeedTagEl = document.getElementById('solid-speedup-tag');
  const amdahlFormulaEl = document.getElementById('amdahl-formula');
  const amdahlNoteEl = document.getElementById('amdahl-note');

  const straceTabs = document.querySelectorAll('.strace-tab');
  const straceZiprCallsEl = document.getElementById('strace-zipr-calls');
  const straceZiprSubEl = document.getElementById('strace-zipr-sub');
  const strace7zCallsEl = document.getElementById('strace-7z-calls');
  const strace7zSubEl = document.getElementById('strace-7z-sub');
  const straceSpawnEl = document.getElementById('strace-spawn-floor');
  const straceSpawnSubEl = document.getElementById('strace-spawn-sub');
  const straceBodyEl = document.getElementById('strace-table-body');

  if (cardsEl && data.sustained_1gb && Array.isArray(data.sustained_1gb.workloads)) {
    cardsEl.textContent = '';
    data.sustained_1gb.workloads.forEach((w) => {
      const card = document.createElement('article');
      card.className = 'endurance-card';

      const top = document.createElement('div');
      top.className = 'end-top';

      const title = document.createElement('h3');
      title.className = 'end-title';
      title.textContent = w.title;

      const badge = document.createElement('span');
      badge.className = w.speedup >= 1 ? 'end-badge' : 'end-badge is-neutral';
      badge.textContent = w.speedup >= 1 ? `${w.speedup.toFixed(2)}× faster` : `${w.speedup.toFixed(2)}× baseline`;

      top.append(title, badge);

      const sub = document.createElement('p');
      sub.className = 'end-sub';
      sub.textContent = w.workload;

      const metrics = document.createElement('div');
      metrics.className = 'end-metrics';

      const zMetric = document.createElement('div');
      const zk = document.createElement('span');
      zk.className = 'end-metric-k';
      zk.textContent = 'zipR 0.1.0';
      const zv = document.createElement('span');
      zv.className = 'end-metric-v';
      zv.textContent = `${w.zipr_mb_s.toFixed(1)} MiB/s`;
      const zt = document.createElement('span');
      zt.className = 'end-metric-t';
      zt.textContent = `${formatSeconds(w.zipr_val)} elapsed`;
      zMetric.append(zk, zv, zt);

      const bMetric = document.createElement('div');
      const bk = document.createElement('span');
      bk.className = 'end-metric-k';
      bk.textContent = w.baseline || '7-Zip 26.00 (x64)';
      const bv = document.createElement('span');
      bv.className = 'end-metric-v';
      bv.textContent = `${w.sevenz_mb_s.toFixed(1)} MiB/s`;
      const bt = document.createElement('span');
      bt.className = 'end-metric-t';
      bt.textContent = `${formatSeconds(w.sevenz_val)} elapsed`;
      bMetric.append(bk, bv, bt);

      metrics.append(zMetric, bMetric);

      const bars = document.createElement('div');
      bars.className = 'end-bars';
      const maxRate = Math.max(w.zipr_mb_s, w.sevenz_mb_s, 1);

      const zRail = document.createElement('div');
      zRail.className = 'end-bar-rail';
      const zFill = document.createElement('div');
      zFill.className = 'end-bar-zipr';
      zFill.style.width = `${Math.max(4, Math.round((w.zipr_mb_s / maxRate) * 100))}%`;
      zRail.appendChild(zFill);

      const bRail = document.createElement('div');
      bRail.className = 'end-bar-rail';
      const bFill = document.createElement('div');
      bFill.className = 'end-bar-base';
      bFill.style.width = `${Math.max(4, Math.round((w.sevenz_mb_s / maxRate) * 100))}%`;
      bRail.appendChild(bFill);

      bars.append(zRail, bRail);

      const foot = document.createElement('div');
      foot.className = 'end-foot';
      foot.textContent = w.verified;

      card.append(top, sub, metrics, bars, foot);
      cardsEl.appendChild(card);
    });
  }

  if (data.scaling_100x) {
    const s = data.scaling_100x;
    if (solidTitleEl) solidTitleEl.textContent = s.title;
    if (solidWorkloadEl) solidWorkloadEl.textContent = s.workload;
    if (solidZiprEl) solidZiprEl.textContent = `${s.zipr_val.toFixed(4)}s`;
    if (solid7zEl) solid7zEl.textContent = `${s.sevenz_val.toFixed(4)}s`;
    if (solidVerifiedEl) solidVerifiedEl.textContent = s.verified;
    if (solidSpeedTagEl) solidSpeedTagEl.textContent = `${s.speedup.toFixed(2)}×`;
  }

  const hp = data.hardware_proofs;
  if (hp) {
    if (amdahlFormulaEl && hp.amdahl_ceiling) {
      amdahlFormulaEl.textContent = `${hp.amdahl_ceiling.formula}  (N = ${hp.amdahl_ceiling.N_cores} cores)`;
    }
    if (amdahlNoteEl && hp.amdahl_ceiling?.notes?.where_100x_is_real) {
      amdahlNoteEl.textContent = `${hp.amdahl_ceiling.notes.where_100x_is_real} ${hp.amdahl_ceiling.notes.single_stream_tar_gz}`;
    }
    if (straceSpawnEl && typeof hp.process_spawn_min_ms === 'number') {
      straceSpawnEl.textContent = `${hp.process_spawn_min_ms.toFixed(3)}ms`;
    }
    if (straceSpawnSubEl && typeof hp.process_spawn_median_ms === 'number') {
      straceSpawnSubEl.textContent = `median ${hp.process_spawn_median_ms.toFixed(3)}ms (×10)`;
    }

    function renderStrace(key) {
      const ds = hp[key];
      if (!ds || !straceBodyEl) return;

      straceTabs.forEach((btn) => {
        btn.setAttribute('aria-selected', btn.dataset.strace === key ? 'true' : 'false');
      });

      straceZiprCallsEl.textContent = ds.zipr.total_calls.toLocaleString();
      straceZiprSubEl.textContent = `${ds.zipr.total_errors} err · ${ds.zipr.kernel_wait_seconds}s sys`;
      strace7zCallsEl.textContent = ds.sevenz.total_calls.toLocaleString();
      strace7zSubEl.textContent = `${ds.sevenz.total_errors.toLocaleString()} err · ${ds.sevenz.kernel_wait_seconds}s sys`;

      const names = [];
      ds.zipr.top_syscalls.slice(0, 6).forEach((s) => {
        if (!names.includes(s.syscall)) names.push(s.syscall);
      });
      ds.sevenz.top_syscalls.slice(0, 6).forEach((s) => {
        if (!names.includes(s.syscall) && names.length < 7) names.push(s.syscall);
      });

      straceBodyEl.textContent = '';
      names.forEach((name) => {
        const zr = ds.zipr.top_syscalls.find((r) => r.syscall === name);
        const s7 = ds.sevenz.top_syscalls.find((r) => r.syscall === name);

        const tr = document.createElement('tr');
        const tdName = document.createElement('td');
        tdName.textContent = name;
        const tdZCalls = document.createElement('td');
        tdZCalls.textContent = zr ? zr.calls.toLocaleString() : '—';
        const tdZTime = document.createElement('td');
        tdZTime.textContent = zr ? `${(zr.seconds * 1000).toFixed(1)}ms` : '—';
        const td7Calls = document.createElement('td');
        td7Calls.textContent = s7 ? s7.calls.toLocaleString() : '—';
        const td7Time = document.createElement('td');
        td7Time.textContent = s7 ? `${(s7.seconds * 1000).toFixed(1)}ms` : '—';

        tr.append(tdName, tdZCalls, tdZTime, td7Calls, td7Time);
        straceBodyEl.appendChild(tr);
      });
    }

    straceTabs.forEach((btn) => {
      btn.addEventListener('click', () => renderStrace(btn.dataset.strace));
    });
    renderStrace(hp.zip_400_syscalls ? 'zip_400_syscalls' : 'tar_3000_syscalls');
  }
}

function initWorkbench() {
  const containerTabsEl = document.getElementById('wb-container-tabs');
  const filterInput = document.getElementById('wb-filter');
  const crumbsEl = document.getElementById('wb-breadcrumbs');
  const statsEl = document.getElementById('wb-stats');
  const treeListEl = document.getElementById('wb-tree-list');
  const listEl = document.getElementById('wb-list');
  const previewEl = document.getElementById('wb-preview');
  const selectedNameEl = document.getElementById('wb-selected-name');
  const footprintFillEl = document.getElementById('wb-footprint-fill');
  const footprintLabelEl = document.getElementById('wb-footprint-label');
  const modeBtns = document.querySelectorAll('[data-wb-mode]');

  if (!containerTabsEl || !crumbsEl || !listEl || !previewEl) return;

  let activeMountKey = 'zip';
  let mountStack = ['zip'];
  let activeScope = 'all';
  let filterQuery = '';
  let selectedId = WORKBENCH_ARCHIVES.zip.entries[0].id;
  let mode = 'code';

  function render() {
    const archive = WORKBENCH_ARCHIVES[activeMountKey] || WORKBENCH_ARCHIVES.zip;
    const scopes = ['all', ...new Set(archive.entries.map((e) => e.scope))];
    if (!scopes.includes(activeScope)) activeScope = 'all';

    const scopedEntries =
      activeScope === 'all'
        ? archive.entries
        : archive.entries.filter((e) => e.scope === activeScope);
    const entries = filterWorkbenchEntries(scopedEntries, filterQuery);

    containerTabsEl.textContent = '';
    for (const key of ['zip', 'rar5', 'iso', 'nested_zipr']) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'wb-archive-btn';
      btn.setAttribute('role', 'tab');
      btn.setAttribute('aria-selected', activeMountKey === key ? 'true' : 'false');
      btn.textContent = WORKBENCH_ARCHIVES[key].label;
      btn.addEventListener('click', () => {
        activeMountKey = key;
        mountStack = key === 'nested_zipr' ? ['zip', 'nested_zipr'] : [key];
        activeScope = 'all';
        selectedId = WORKBENCH_ARCHIVES[key].entries[0].id;
        render();
      });
      containerTabsEl.appendChild(btn);
    }

    crumbsEl.textContent = '';
    mountStack.forEach((key, idx) => {
      if (idx > 0) {
        const sep = document.createElement('span');
        sep.className = 'crumb-sep';
        sep.textContent = '/';
        crumbsEl.appendChild(sep);
      }
      const crumb = document.createElement('button');
      crumb.type = 'button';
      crumb.className = 'crumb-btn';
      crumb.textContent = WORKBENCH_ARCHIVES[key].label;
      crumb.addEventListener('click', () => {
        activeMountKey = key;
        mountStack = mountStack.slice(0, idx + 1);
        activeScope = 'all';
        selectedId = WORKBENCH_ARCHIVES[key].entries[0].id;
        render();
      });
      crumbsEl.appendChild(crumb);
    });

    statsEl.textContent = `${entries.length} entries · ${archive.meta}`;

    treeListEl.textContent = '';
    scopes.forEach((sc) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'tree-item';
      btn.setAttribute('aria-selected', sc === activeScope ? 'true' : 'false');
      btn.textContent = sc === 'all' ? './ (all entries)' : `${sc}/`;
      btn.addEventListener('click', () => {
        activeScope = sc;
        render();
      });
      treeListEl.appendChild(btn);
    });

    listEl.textContent = '';
    if (entries.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      empty.textContent = 'No entries match this filter.';
      listEl.appendChild(empty);
      selectedNameEl.textContent = 'No selection';
      previewEl.textContent = 'Clear the entry filter to inspect archive contents.';
      if (footprintFillEl) footprintFillEl.style.width = '0%';
      if (footprintLabelEl) footprintLabelEl.textContent = '0%';
      return;
    }

    const selected = entries.find((e) => e.id === selectedId) || entries[0];
    selectedId = selected.id;

    entries.forEach((entry) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'vfs-row';
      btn.setAttribute('role', 'option');
      btn.setAttribute('aria-selected', entry.id === selectedId ? 'true' : 'false');

      const nameEl = document.createElement('span');
      nameEl.className = entry.kind === 'mount' ? 'vfs-name is-mount' : 'vfs-name';
      nameEl.textContent = entry.name;

      const rawEl = document.createElement('span');
      rawEl.textContent = entry.size;

      const packedEl = document.createElement('span');
      packedEl.textContent = entry.packed;

      const codecEl = document.createElement('span');
      codecEl.textContent = entry.codec;

      const ratioEl = document.createElement('span');
      ratioEl.textContent = formatRatioPct(entry.rawBytes, entry.packedBytes);

      btn.append(nameEl, rawEl, packedEl, codecEl, ratioEl);
      btn.addEventListener('click', () => {
        if (entry.kind === 'mount' && selectedId === entry.id && entry.target) {
          activeMountKey = entry.target;
          if (!mountStack.includes(entry.target)) {
            mountStack.push(entry.target);
          }
          activeScope = 'all';
          selectedId = WORKBENCH_ARCHIVES[activeMountKey].entries[0].id;
        } else {
          selectedId = entry.id;
        }
        render();
      });
      listEl.appendChild(btn);
    });

    modeBtns.forEach((btn) => {
      btn.setAttribute('aria-selected', btn.dataset.wbMode === mode ? 'true' : 'false');
    });

    const ratio = formatRatioPct(selected.rawBytes, selected.packedBytes);
    if (footprintFillEl) footprintFillEl.style.width = ratio;
    if (footprintLabelEl) footprintLabelEl.textContent = `${selected.packed} / ${selected.size} (${ratio})`;

    selectedNameEl.textContent = selected.name;
    previewEl.textContent = selected[mode] || selected.code;
  }

  modeBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      mode = btn.dataset.wbMode;
      render();
    });
  });

  if (filterInput) {
    filterInput.addEventListener('input', (e) => {
      filterQuery = e.target.value;
      render();
    });
  }

  render();
}

function initBenchmarks(data) {
  const tabsEl = document.getElementById('bench-tabs');
  const titleEl = document.getElementById('bench-focus-title');
  const workloadEl = document.getElementById('bench-focus-workload');
  const speedupEl = document.getElementById('bench-focus-speedup');
  const ziprTimeEl = document.getElementById('bench-zipr-time');
  const sevenzTimeEl = document.getElementById('bench-7z-time');
  const baselineLabelEl = document.getElementById('bench-baseline-label');
  const ziprBarEl = document.getElementById('bench-zipr-bar');
  const sevenzBarEl = document.getElementById('bench-7z-bar');
  const cmdEl = document.getElementById('bench-focus-cmd');
  const verifiedEl = document.getElementById('bench-focus-verified');
  const ledgerBodyEl = document.getElementById('bench-ledger-body');
  const codecLanesEl = document.getElementById('codec-lanes');
  const envEl = document.getElementById('bench-env-summary');
  const heroReceiptEl = document.getElementById('hero-receipt-label');
  const benchCiLinkEl = document.getElementById('bench-ci-link');
  const footerCiLinkEl = document.getElementById('footer-ci-link');
  const navDownloadEl = document.getElementById('nav-download-link');
  const heroDownloadEl = document.getElementById('hero-download-link');

  if (!data || !Array.isArray(data.benchmarks) || data.benchmarks.length === 0) return;

  const zip1gb = data.sustained_1gb?.workloads?.find((w) => w.id === 'zip_1gib_extract');
  if (zip1gb) {
    const vEl = document.getElementById('hero-stat-1gb');
    const sEl = document.getElementById('hero-stat-1gb-sub');
    if (vEl) vEl.textContent = `${zip1gb.zipr_mb_s.toFixed(1)} MiB/s`;
    if (sEl) sEl.textContent = `${formatSeconds(zip1gb.zipr_val)} vs ${formatSeconds(zip1gb.sevenz_val)} · ${zip1gb.speedup.toFixed(2)}×`;
  }

  const zipRow = data.benchmarks.find((b) => b.id === 'normal_zip_extract');
  const rarRow = data.benchmarks.find((b) => b.id === 'rar5_extract');
  const packRow = data.benchmarks.find((b) => b.id === 'parallel_zip_pack');

  const setSpec = (idX, idSub, row) => {
    const elX = document.getElementById(idX);
    const elSub = document.getElementById(idSub);
    if (elX && row) elX.textContent = `${row.speedup.toFixed(2)}×`;
    if (elSub && row) elSub.textContent = `${formatSeconds(row.zipr_val)} vs ${formatSeconds(row.sevenz_val)}`;
  };
  setSpec('hero-stat-zip-x', 'hero-stat-zip', zipRow);
  setSpec('hero-stat-pack-x', 'hero-stat-pack', packRow);
  setSpec('hero-stat-rar-x', 'hero-stat-rar', rarRow);

  if (data.scaling_100x) {
    const tx = document.getElementById('hero-stat-tail-x');
    const ts = document.getElementById('hero-stat-tail');
    if (tx) tx.textContent = `${data.scaling_100x.speedup.toFixed(2)}×`;
    if (ts) ts.textContent = `${data.scaling_100x.zipr_val.toFixed(4)}s vs ${data.scaling_100x.sevenz_val.toFixed(4)}s`;
  }

  if (data.ci_url) {
    [benchCiLinkEl, footerCiLinkEl, navDownloadEl, heroDownloadEl].forEach((a) => {
      if (a) a.href = data.ci_url;
    });
  }
  if (benchCiLinkEl && data.ci_run_id) {
    benchCiLinkEl.textContent = `Inspect CI Run #${data.ci_run_id}`;
  }
  if (heroReceiptEl && data.environment && data.ci_run_id) {
    const cpuShort = data.environment.cpu_model
      .replace('Intel(R) ', '')
      .replace(' 80-Core Processor', '')
      .replace(' 64-Core Processor', '')
      .toUpperCase();
    heroReceiptEl.textContent = `${cpuShort} · ${data.environment.logical_cores} CORES · CI #${data.ci_run_id}`;
  }
  if (envEl && data.environment) {
    const tools = [data.versions?.zipr, data.versions?.['7z'], data.versions?.unrar]
      .filter((t) => t && t !== 'none' && t !== 'unknown')
      .map((t) => t.split(' : ')[0].split('  ')[0].trim())
      .join(' vs ');
    envEl.textContent = `Measured on ${data.environment.cpu_model} (${data.environment.logical_cores} logical cores, ${data.environment.os}) · ${tools}.`;
  }

  let activeId = data.benchmarks[0].id;

  function renderActive(item) {
    activeId = item.id;
    titleEl.textContent = item.title;
    workloadEl.textContent = item.workload;
    speedupEl.textContent = `${item.speedup.toFixed(2)}× faster`;
    ziprTimeEl.textContent = formatSeconds(item.zipr_val);
    sevenzTimeEl.textContent = formatSeconds(item.sevenz_val);
    baselineLabelEl.textContent = item.baseline || '7-Zip 26.00 (x64)';
    const { sevenzPct, ziprPct } = computeBarWidths(item.sevenz_val, item.zipr_val);
    ziprBarEl.style.width = `${ziprPct}%`;
    sevenzBarEl.style.width = `${sevenzPct}%`;
    cmdEl.textContent = item.command;
    verifiedEl.textContent = item.verified;

    tabsEl.querySelectorAll('.tab-btn').forEach((btn) => {
      btn.setAttribute('aria-selected', btn.dataset.benchId === activeId ? 'true' : 'false');
    });

    ledgerBodyEl.querySelectorAll('tr').forEach((tr) => {
      tr.classList.toggle('is-active', tr.dataset.benchId === activeId);
    });
  }

  tabsEl.textContent = '';
  ledgerBodyEl.textContent = '';

  data.benchmarks.forEach((item) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'tab-btn';
    btn.setAttribute('role', 'tab');
    btn.dataset.benchId = item.id;
    const labelSpan = document.createElement('span');
    labelSpan.textContent = item.tab;
    const speedSpan = document.createElement('span');
    speedSpan.className = 'tab-btn-x';
    speedSpan.textContent = `${item.speedup.toFixed(2)}×`;
    btn.append(labelSpan, speedSpan);
    btn.addEventListener('click', () => renderActive(item));
    tabsEl.appendChild(btn);

    const tr = document.createElement('tr');
    tr.dataset.benchId = item.id;
    tr.style.cursor = 'pointer';
    tr.addEventListener('click', () => renderActive(item));

    const titleTd = document.createElement('td');
    titleTd.textContent = item.title;

    const workTd = document.createElement('td');
    workTd.textContent = item.workload;

    const baseTd = document.createElement('td');
    baseTd.className = 'mono-num';
    baseTd.textContent = formatSeconds(item.sevenz_val);
    const baseTag = document.createElement('span');
    baseTag.className = 'base-tool-tag';
    baseTag.textContent = item.baseline || '7-Zip 26.00 (x64)';
    baseTd.appendChild(baseTag);

    const ziprTd = document.createElement('td');
    ziprTd.className = 'mono-num';
    ziprTd.textContent = formatSeconds(item.zipr_val);

    const speedTd = document.createElement('td');
    speedTd.className = 'speed-col';
    speedTd.textContent = `${item.speedup.toFixed(2)}×`;

    const verTd = document.createElement('td');
    verTd.textContent = item.verified;

    tr.append(titleTd, workTd, baseTd, ziprTd, speedTd, verTd);
    ledgerBodyEl.appendChild(tr);
  });

  if (codecLanesEl && Array.isArray(data.codecs_16mb)) {
    codecLanesEl.textContent = '';
    const maxDec = Math.max(...data.codecs_16mb.map((c) => c.decompress_mb_s), 1);
    data.codecs_16mb.forEach((codec) => {
      const row = document.createElement('div');
      row.className = 'codec-lane-row';

      const top = document.createElement('div');
      top.className = 'codec-lane-top';

      const name = document.createElement('span');
      name.textContent = `${codec.codec} (${codec.packed})`;

      const val = document.createElement('span');
      val.className = 'codec-lane-val';
      val.textContent = `${codec.decompress_mb_s.toLocaleString()} MB/s dec · ${codec.compress_mb_s.toLocaleString()} MB/s enc`;

      top.append(name, val);

      const bar = document.createElement('div');
      bar.className = 'codec-lane-bar';
      const fill = document.createElement('div');
      fill.className = 'codec-lane-fill';
      fill.style.width = `${computeCodecBarWidth(codec.decompress_mb_s, maxDec)}%`;
      bar.appendChild(fill);

      row.append(top, bar);
      codecLanesEl.appendChild(row);
    });
  }

  initEnduranceAndProofs(data);
  initHeroInstrument(data.benchmarks);
  renderActive(data.benchmarks[0]);
}

function initFormats(formats) {
  const tabsEl = document.getElementById('format-tabs');
  const searchEl = document.getElementById('format-search');
  const bodyEl = document.getElementById('format-ledger-body');
  const emptyEl = document.getElementById('format-empty');
  const countLabelEl = document.getElementById('format-count-label');

  if (!Array.isArray(formats) || !tabsEl || !bodyEl) return;

  const counts = countByCategory(formats);
  let activeCategory = 'ALL';
  let query = '';

  function renderRows() {
    const filtered = filterFormats(formats, activeCategory, query);
    countLabelEl.textContent = `${filtered.length} of ${formats.length} formats`;
    bodyEl.textContent = '';
    emptyEl.hidden = filtered.length > 0;

    filtered.forEach((fmt) => {
      const tr = document.createElement('tr');

      const caps = [];
      if (fmt.read) caps.push('Read');
      if (fmt.write) caps.push('Write');
      if (fmt.encryption) caps.push('Encrypt');
      if (fmt.solid) caps.push('Solid');

      const nameTd = document.createElement('td');
      nameTd.className = 'fmt-name';
      nameTd.textContent = fmt.name;

      const extTd = document.createElement('td');
      extTd.className = 'fmt-ext';
      extTd.textContent = (fmt.extensions || []).slice(0, 4).map((e) => `.${e}`).join(' ');

      const capsTd = document.createElement('td');
      capsTd.className = 'fmt-caps';
      capsTd.textContent = caps.join(' · ');

      const notesTd = document.createElement('td');
      notesTd.textContent = fmt.notes;

      tr.append(nameTd, extTd, capsTd, notesTd);
      bodyEl.appendChild(tr);
    });
  }

  tabsEl.textContent = '';
  Object.entries(CATEGORY_LABELS).forEach(([catKey, label]) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'tab-btn';
    btn.setAttribute('role', 'tab');
    btn.dataset.category = catKey;
    btn.textContent = `${label} (${counts[catKey] || 0})`;
    btn.setAttribute('aria-selected', catKey === activeCategory ? 'true' : 'false');
    btn.addEventListener('click', () => {
      activeCategory = catKey;
      tabsEl.querySelectorAll('.tab-btn').forEach((b) => {
        b.setAttribute('aria-selected', b.dataset.category === activeCategory ? 'true' : 'false');
      });
      renderRows();
    });
    tabsEl.appendChild(btn);
  });

  if (searchEl) {
    searchEl.addEventListener('input', (e) => {
      query = e.target.value;
      renderRows();
    });
  }

  renderRows();
}

async function boot() {
  setupCopyButtons();
  initWorkbench();

  const [benchRes, formatsRes] = await Promise.all([
    fetch('./data/benchmarks.json'),
    fetch('./data/formats.json'),
  ]);

  if (benchRes.ok) {
    initBenchmarks(await benchRes.json());
  }
  if (formatsRes.ok) {
    initFormats(await formatsRes.json());
  }
}

boot();
