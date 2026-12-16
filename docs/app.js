import {
  CATEGORY_LABELS,
  filterFormats,
  countByCategory,
  computeBarWidths,
  formatSeconds,
} from './logic.js';

const WORKBENCH_VFS = {
  root: [
    {
      id: 'manifest',
      name: 'Cargo.toml',
      size: '1.1 KiB',
      kind: 'file',
      code: `[workspace]\nresolver = "2"\nmembers = [\n  "crates/zipr-core",\n  "crates/zipr-codecs",\n  "crates/zipr-format",\n  "crates/zipr-rar",\n  "crates/zipr-formats",\n  "crates/zipr-cli",\n  "crates/zipr-app",\n]`,
      hex: `00000000: 5b77 6f72 6b73 7061 6365 5d0a 7265 736f  [workspace].reso\n00000010: 6c76 6572 203d 2022 3222 0a6d 656d 6265  lver = "2".membe\n00000020: 7273 203d 205b 0a20 2022 6372 6174 6573  rs = [.  "crates`,
      meta: `Container: release_bundle.zip\nCodec:     Deflate (zlib-rs SIMD)\nCRC32:     0x9a41d80e (verified)\nOffset:    0x00000042 (O(1) offset table)`,
    },
    {
      id: 'nested',
      name: 'core_crates.zipr/',
      size: '190.8 KiB',
      kind: 'mount',
      target: 'nested_zipr',
      code: `Mounted nested container: core_crates.zipr (Click again to open child VFS)\n\nFooter Magic: RPIZ\\x01\\x00\nEntries:      2,000 indexed files\nDedup Saved:  50.0% unique BLAKE3 chunks\nDirectory:    Zstd compressed binary directory`,
      hex: `0002faa0: 5250 495a 0100 0200 0000 0000 0000 0000  RPIZ............\n0002fab0: 28b5 2ffd 2090 4c00 00d0 0700 0041 5243  (./. .L......ARC\n0002fac0: 84e2 19f1 a03b 7c11 4950 5a52 0100 0000  .....;|.IPZR....`,
      meta: `Layer:       Child VFS Mount (Depth 2)\nFormat:      .zipr (FLAG_BINARY_DIR = 0x02)\nTail Seek:   0.003s cold open\nIntegrity:   BLAKE3 Merkle chunk hashes`,
    },
    {
      id: 'rar5',
      name: 'clean_room.rar',
      size: '42.4 KiB',
      kind: 'file',
      code: `// crates/zipr-rar/src/rar5.rs — clean-room parser\npub fn parse_vint(input: &[u8]) -> Result<(u64, usize)> {\n    let mut val = 0u64;\n    for (idx, &byte) in input.iter().take(10).enumerate() {\n        val |= u64::from(byte & 0x7f) << (idx * 7);\n        if byte & 0x80 == 0 { return Ok((val, idx + 1)); }\n    }\n    Err(ZiprError::CorruptArchive("RAR5 vint overflow".into()))\n}`,
      hex: `00000000: 5261 7221 1a07 0100 9461 520b 0b01 0004  Rar!.....aR.....\n00000010: 1403 0002 7265 6164 6d65 2e6d 6400 0a00  ....readme.md...`,
      meta: `Format:      RAR5 (Clean-room specification parser)\nHeader Sig:  52 61 72 21 1A 07 01 00\nHash Check:  BLAKE2sp (RFC 7693)\nLicense:     Independent of UnRAR`,
    },
    {
      id: 'disk',
      name: 'ubuntu-boot.iso',
      size: '64.0 MiB',
      kind: 'file',
      code: `Primary Volume Descriptor (LBA 16)\nSystem ID:   LINUX\nVolume ID:   ZIPR_LIVE_BOOT\nExtensions:  Rock Ridge RRIP + Joliet UCS-2\nRoot Tree:   /boot/grub, /casper/filesystem.squashfs`,
      hex: `00008000: 0143 4430 3031 0100 4c49 4e55 5820 2020  .CD001..LINUX   \n00008010: 2020 2020 2020 2020 2020 2020 2020 2020                  `,
      meta: `Format:      ISO-9660 + Joliet / Rock Ridge\nBlock Size:  2,048 bytes (ECMA-119)\nBacking:     Mmap zero-copy slice`,
    },
  ],
  nested_zipr: [
    {
      id: 'n_mod',
      name: 'pkg_15/mod_14/file_1999.rs',
      size: '40.2 KiB',
      kind: 'file',
      code: `// Decoded directly via O(1) tail lookup in 0.003s\npub const BENCH_ENTRY_ID: usize = 1999;\n\npub fn verify_blake3_chunk(chunk: &[u8], digest: &[u8; 32]) -> bool {\n    blake3::hash(chunk).as_bytes() == digest\n}`,
      hex: `00000000: 2f2f 2044 6563 6f64 6564 2064 6972 6563  // Decoded direc\n00000010: 746c 7920 7669 6120 4f28 3129 2074 6169  tly via O(1) tai`,
      meta: `Archive:     core_crates.zipr\nChunk Index: 499 (Zstd compressed, dedup hit)\nVerify Hash: BLAKE3 OK\nDecode Time: 0.003s (14.76x faster than 7z)`,
    },
    {
      id: 'n_dir',
      name: 'pkg_00/mod_00/file_0000.rs',
      size: '40.2 KiB',
      kind: 'file',
      code: `// Deduplicated chunk reference #0\npub fn parallel_extract_chunk(slot: usize, buf: &mut [u8]) {\n    rayon::scope(|s| s.spawn(|_| decode_zstd(slot, buf)));\n}`,
      hex: `00000000: 2f2f 2044 6564 7570 6c69 6361 7465 6420  // Deduplicated \n00000010: 6368 756e 6b20 7265 6665 7265 6e63 6520  chunk reference `,
      meta: `Archive:     core_crates.zipr\nChunk Index: 0 (shared across duplicate blobs)\nDecode Time: Parallel chunk cache`,
    },
  ],
};

function setupCopyButtons() {
  document.querySelectorAll('[data-copy-target]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const targetId = btn.getAttribute('data-copy-target');
      const el = document.getElementById(targetId);
      if (!el) return;
      const text = el.textContent.trim();
      try {
        await navigator.clipboard.writeText(text);
        const prev = btn.textContent;
        btn.textContent = 'Copied';
        btn.classList.add('copied');
        setTimeout(() => {
          btn.textContent = prev;
          btn.classList.remove('copied');
        }, 1600);
      } catch {
        // Fallback selection when clipboard permission is unavailable
        const range = document.createRange();
        range.selectNodeContents(el);
        const sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
      }
    });
  });
}

function initBenchmarks(data) {
  const tabsEl = document.getElementById('bench-tabs');
  const titleEl = document.getElementById('bench-focus-title');
  const workloadEl = document.getElementById('bench-focus-workload');
  const speedupEl = document.getElementById('bench-focus-speedup');
  const ziprTimeEl = document.getElementById('bench-zipr-time');
  const sevenzTimeEl = document.getElementById('bench-7z-time');
  const ziprBarEl = document.getElementById('bench-zipr-bar');
  const sevenzBarEl = document.getElementById('bench-7z-bar');
  const cmdEl = document.getElementById('bench-focus-cmd');
  const verifiedEl = document.getElementById('bench-focus-verified');
  const ledgerBodyEl = document.getElementById('bench-ledger-body');
  const codecStripEl = document.getElementById('codec-strip');
  const envEl = document.getElementById('bench-env-summary');

  if (!data || !Array.isArray(data.benchmarks) || data.benchmarks.length === 0) return;

  if (envEl && data.environment) {
    envEl.textContent = `Measured on ${data.environment.cpu_model} (${data.environment.logical_cores} logical cores, ${data.environment.os}) · ${data.versions.zipr} vs ${data.versions['7z']}.`;
  }

  let activeId = data.benchmarks[0].id;

  function renderActive(item) {
    activeId = item.id;
    titleEl.textContent = item.title;
    workloadEl.textContent = item.workload;
    speedupEl.textContent = `${item.speedup.toFixed(2)}x faster`;
    ziprTimeEl.textContent = formatSeconds(item.zipr_val);
    sevenzTimeEl.textContent = formatSeconds(item.sevenz_val);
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

  tabsEl.innerHTML = '';
  ledgerBodyEl.innerHTML = '';

  data.benchmarks.forEach((item) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'tab-btn';
    btn.setAttribute('role', 'tab');
    btn.dataset.benchId = item.id;
    btn.textContent = item.tab;
    btn.addEventListener('click', () => renderActive(item));
    tabsEl.appendChild(btn);

    const tr = document.createElement('tr');
    tr.dataset.benchId = item.id;
    tr.style.cursor = 'pointer';
    tr.addEventListener('click', () => renderActive(item));

    const cells = [
      { text: item.title, cls: '' },
      { text: item.workload, cls: '' },
      { text: formatSeconds(item.sevenz_val), cls: 'mono-num' },
      { text: formatSeconds(item.zipr_val), cls: 'mono-num' },
      { text: `${item.speedup.toFixed(2)}x`, cls: 'speed-col' },
      { text: item.verified, cls: '' },
    ];
    cells.forEach((c) => {
      const td = document.createElement('td');
      td.textContent = c.text;
      if (c.cls) td.className = c.cls;
      tr.appendChild(td);
    });
    ledgerBodyEl.appendChild(tr);
  });

  if (codecStripEl && Array.isArray(data.codecs_16mb)) {
    codecStripEl.innerHTML = '';
    data.codecs_16mb.forEach((codec) => {
      const card = document.createElement('div');
      card.className = 'codec-cell';

      const name = document.createElement('div');
      name.className = 'codec-name';
      name.textContent = codec.codec;

      const dec = document.createElement('div');
      dec.className = 'codec-rate';
      dec.textContent = `${codec.decompress_mb_s.toLocaleString()} MB/s dec`;

      const enc = document.createElement('div');
      enc.className = 'codec-sub';
      enc.textContent = `${codec.compress_mb_s.toLocaleString()} MB/s enc`;

      const packed = document.createElement('div');
      packed.className = 'codec-sub';
      packed.textContent = `Packed: ${codec.packed}`;

      card.append(name, dec, enc, packed);
      codecStripEl.appendChild(card);
    });
  }

  renderActive(data.benchmarks[0]);
}

function initWorkbench() {
  const crumbsEl = document.getElementById('wb-breadcrumbs');
  const statsEl = document.getElementById('wb-stats');
  const listEl = document.getElementById('wb-list');
  const previewEl = document.getElementById('wb-preview');
  const modeBtns = document.querySelectorAll('[data-wb-mode]');

  if (!crumbsEl || !listEl || !previewEl) return;

  let currentMount = 'root';
  let selectedId = WORKBENCH_VFS.root[0].id;
  let mode = 'code';

  function currentEntries() {
    return WORKBENCH_VFS[currentMount] || WORKBENCH_VFS.root;
  }

  function render() {
    const entries = currentEntries();
    const selected = entries.find((e) => e.id === selectedId) || entries[0];
    selectedId = selected.id;

    crumbsEl.innerHTML = '';
    const rootBtn = document.createElement('button');
    rootBtn.type = 'button';
    rootBtn.className = 'crumb-btn';
    rootBtn.textContent = 'release_bundle.zip';
    rootBtn.addEventListener('click', () => {
      currentMount = 'root';
      selectedId = WORKBENCH_VFS.root[0].id;
      render();
    });
    crumbsEl.appendChild(rootBtn);

    if (currentMount === 'nested_zipr') {
      const sep = document.createElement('span');
      sep.className = 'crumb-sep';
      sep.textContent = '/';
      crumbsEl.appendChild(sep);

      const childBtn = document.createElement('button');
      childBtn.type = 'button';
      childBtn.className = 'crumb-btn';
      childBtn.textContent = 'core_crates.zipr';
      crumbsEl.appendChild(childBtn);
    }

    statsEl.textContent = `${entries.length} entries · mmap`;

    listEl.innerHTML = '';
    entries.forEach((entry) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'vfs-row';
      btn.setAttribute('role', 'option');
      btn.setAttribute('aria-selected', entry.id === selectedId ? 'true' : 'false');

      const nameSpan = document.createElement('span');
      nameSpan.textContent = entry.name;
      const sizeSpan = document.createElement('span');
      sizeSpan.className = 'vfs-size';
      sizeSpan.textContent = entry.size;

      btn.append(nameSpan, sizeSpan);
      btn.addEventListener('click', () => {
        if (entry.kind === 'mount' && selectedId === entry.id && entry.target) {
          currentMount = entry.target;
          selectedId = WORKBENCH_VFS[currentMount][0].id;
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

    previewEl.textContent = selected[mode] || selected.code;
  }

  modeBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      mode = btn.dataset.wbMode;
      render();
    });
  });

  render();
}

function initFormats(formats) {
  const tabsEl = document.getElementById('format-tabs');
  const searchEl = document.getElementById('format-search');
  const gridEl = document.getElementById('format-grid');
  const emptyEl = document.getElementById('format-empty');
  const countLabelEl = document.getElementById('format-count-label');

  if (!Array.isArray(formats) || !tabsEl || !gridEl) return;

  const counts = countByCategory(formats);
  let activeCategory = 'ALL';
  let query = '';

  function renderCards() {
    const filtered = filterFormats(formats, activeCategory, query);
    countLabelEl.textContent = `${filtered.length} of ${formats.length} formats`;
    gridEl.innerHTML = '';
    emptyEl.hidden = filtered.length > 0;

    filtered.forEach((fmt) => {
      const card = document.createElement('article');
      card.className = 'format-card';

      const caps = [];
      if (fmt.read) caps.push('Read');
      if (fmt.write) caps.push('Write');
      if (fmt.encryption) caps.push('Encrypt');
      if (fmt.solid) caps.push('Solid');

      const exts = (fmt.extensions || []).slice(0, 3).map((e) => `.${e}`).join(' ');

      const top = document.createElement('div');
      top.className = 'format-top';

      const nameEl = document.createElement('span');
      nameEl.className = 'format-name';
      nameEl.textContent = fmt.name;

      const extEl = document.createElement('span');
      extEl.className = 'format-ext';
      extEl.textContent = exts;
      top.append(nameEl, extEl);

      const notesEl = document.createElement('p');
      notesEl.className = 'format-notes';
      notesEl.textContent = fmt.notes;

      const capsEl = document.createElement('div');
      capsEl.className = 'format-caps';
      capsEl.textContent = caps.join(' · ');

      card.append(top, notesEl, capsEl);
      gridEl.appendChild(card);
    });
  }

  tabsEl.innerHTML = '';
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
      renderCards();
    });
    tabsEl.appendChild(btn);
  });

  if (searchEl) {
    searchEl.addEventListener('input', (e) => {
      query = e.target.value;
      renderCards();
    });
  }

  renderCards();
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
