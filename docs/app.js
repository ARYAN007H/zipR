import {
  CATEGORY_LABELS,
  filterFormats,
  countByCategory,
  formatSeconds,
  computeCodecBarWidth,
} from './logic.js';

const state = {
  bench: null,
  formats: [],
  perfTab: 'throughput',
  demoTab: 'seek',
  selectedChunk: 27,
  formatCat: 'ALL',
  formatQuery: '',
};

const getEl = (id) => document.getElementById(id);

function esc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/* Mobile Navigation Drawer */
function initMobileNav() {
  const toggle = getEl('menuToggle');
  const nav = getEl('mobileNav');
  if (!toggle || !nav) return;

  const setOpen = (open) => {
    toggle.setAttribute('aria-expanded', String(open));
    toggle.setAttribute('aria-label', open ? 'Close navigation menu' : 'Open navigation menu');
    nav.hidden = !open;
  };

  toggle.addEventListener('click', () => {
    setOpen(toggle.getAttribute('aria-expanded') !== 'true');
  });

  nav.querySelectorAll('a').forEach((link) => {
    link.addEventListener('click', () => setOpen(false));
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !nav.hidden) {
      setOpen(false);
      toggle.focus();
    }
  });
}

/* Copy Buttons */
async function copyText(text, statusEl, message) {
  try {
    await navigator.clipboard.writeText(text);
    if (statusEl) statusEl.textContent = message;
  } catch {
    if (statusEl) statusEl.textContent = 'Select the command and press Ctrl+C / Cmd+C.';
  }
  window.setTimeout(() => {
    if (statusEl) statusEl.textContent = '';
  }, 2400);
}

/* Constant Full-Page Theme Toggle (light top-to-bottom OR dark top-to-bottom) */
function effectiveTheme() {
  const explicit = document.documentElement.getAttribute('data-theme');
  if (explicit === 'light' || explicit === 'dark') return explicit;
  return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches
    ? 'dark'
    : 'light';
}

function initThemeToggle() {
  const btn = getEl('themeToggle');
  if (!btn) return;
  const syncLabel = () => {
    const cur = effectiveTheme();
    const next = cur === 'dark' ? 'light' : 'dark';
    btn.textContent = cur === 'dark' ? 'Light' : 'Dark';
    btn.setAttribute('aria-label', `Switch to ${next} mode`);
    btn.setAttribute('aria-pressed', String(cur === 'dark'));
  };
  syncLabel();
  btn.addEventListener('click', () => {
    const next = effectiveTheme() === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    try {
      localStorage.setItem('zipr-theme', next);
    } catch {
      // Ignore storage errors in private browsing
    }
    syncLabel();
  });
}

function initCopyButtons() {
  const cmdEl = getEl('installCmd');
  const fb = getEl('copyFeedback');
  const copyInstall = () => {
    if (cmdEl) copyText(cmdEl.textContent.trim(), fb, 'Install command copied.');
  };
  getEl('copyInstallBtn')?.addEventListener('click', copyInstall);
  getEl('copyIconBtn')?.addEventListener('click', copyInstall);

  const cmdStatus = getEl('cmdCopyStatus');
  const qsStatus = getEl('qsCopyStatus');
  document.querySelectorAll('[data-copy]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.closest('.hero-quickstart') ? qsStatus : cmdStatus;
      copyText(btn.dataset.copy, target, target === qsStatus ? 'Copied.' : `Copied: ${btn.dataset.copy}`);
    });
  });
}

/* Hero Metrics (zipR own measurements only) */
function hydrateHero() {
  const b = state.bench;
  if (!b) return;
  const runId = b.ci_run_id || 'verified';
  const ciUrl = b.ci_url || 'https://github.com/ARYAN007H/zipR/actions';

  const artRun = getEl('artRunLabel');
  if (artRun) {
    artRun.textContent = `CI Run #${runId} ↗`;
    if (artRun.tagName === 'A') artRun.href = ciUrl;
  }
  const ciLink = getEl('ciReceiptLink');
  if (ciLink) ciLink.href = ciUrl;

  const sust = Object.fromEntries((b.sustained_1gb?.workloads || []).map((w) => [w.id, w]));
  if (sust.tar_1gib_extract) {
    getEl('statTar1g').textContent = `${(sust.tar_1gib_extract.zipr_mb_s / 1024).toFixed(2)} GiB/s`;
    getEl('statTar1gDetail').textContent = `${sust.tar_1gib_extract.zipr_val.toFixed(3)}s · 16 shards`;
  }
  if (sust.zip_1gib_extract) {
    getEl('statZip1g').textContent = `${(sust.zip_1gib_extract.zipr_mb_s / 1024).toFixed(2)} GiB/s`;
    getEl('statZip1gDetail').textContent = `${sust.zip_1gib_extract.zipr_val.toFixed(3)}s · CRC32 verified`;
  }
  const byId = Object.fromEntries((b.benchmarks || []).map((r) => [r.id, r]));
  if (byId.parallel_zip_pack) {
    getEl('statPack').textContent = formatSeconds(byId.parallel_zip_pack.zipr_val);
    getEl('statPackDetail').textContent = byId.parallel_zip_pack.workload;
  }
  if (b.scaling_100x) {
    getEl('statSeek').textContent = `${(b.scaling_100x.zipr_val * 1000).toFixed(1)} ms`;
    getEl('statSeekDetail').textContent = '2,800-file solid archive';
  }
}

/* Performance Workspace (zero competitor comparisons) */
function renderPerfPanel() {
  const panel = getEl('perfPanel');
  const b = state.bench;
  if (!panel || !b) return;

  if (state.perfTab === 'throughput') {
    const sust = b.sustained_1gb?.workloads || [];
    const byId = Object.fromEntries((b.benchmarks || []).map((r) => [r.id, r]));
    const items = [
      ...sust.map((w) => ({
        title: w.title,
        workload: w.workload,
        rate: w.zipr_mb_s,
        rateLabel: `${w.zipr_mb_s.toFixed(1)} MiB/s`,
        elapsed: `${w.zipr_val.toFixed(3)}s elapsed`,
        verified: w.verified,
      })),
      byId.normal_zip_extract && {
        title: 'Mainstream .zip Extraction',
        workload: byId.normal_zip_extract.workload,
        rate: 293.1 / byId.normal_zip_extract.zipr_val,
        rateLabel: `${(293.1 / byId.normal_zip_extract.zipr_val).toFixed(0)} MiB/s`,
        elapsed: `${formatSeconds(byId.normal_zip_extract.zipr_val)} elapsed`,
        verified: byId.normal_zip_extract.verified,
      },
      byId.rar5_extract && {
        title: 'Clean-Room RAR5 Extraction',
        workload: byId.rar5_extract.workload,
        rate: 210.2 / byId.rar5_extract.zipr_val,
        rateLabel: `${(210.2 / byId.rar5_extract.zipr_val).toFixed(0)} MiB/s`,
        elapsed: `${formatSeconds(byId.rar5_extract.zipr_val)} elapsed`,
        verified: byId.rar5_extract.verified,
      },
    ].filter(Boolean);

    const maxRate = Math.max(...items.map((x) => x.rate), 1);

    panel.innerHTML = `
      <div class="tp-grid">
        ${items
          .map(
            (item) => `
            <article class="tp-card">
              <h3>${esc(item.title)}</h3>
              <span class="cell-sub">${esc(item.workload)}</span>
              <span class="tp-rate">${esc(item.rateLabel)}</span>
              <div class="tp-bar"><span style="width:${Math.max(8, Math.round((item.rate / maxRate) * 100))}%"></span></div>
              <p class="tp-meta">${esc(item.elapsed)} · ${esc(item.verified)}</p>
            </article>`,
          )
          .join('')}
      </div>
      <p class="panel-note">Hardware: ${esc(b.environment?.cpu_model || 'Linux x86_64')} (${b.environment?.logical_cores || 4} vCPU). All payloads are checksum-verified after extraction.</p>`;
    return;
  }

  if (state.perfTab === 'all') {
    panel.innerHTML = `
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Workload</th>
              <th>Size / Files</th>
              <th>zipR Time</th>
              <th>Verification</th>
            </tr>
          </thead>
          <tbody>
            ${(b.benchmarks || [])
              .map(
                (r) => `
                <tr>
                  <td class="cell-title">${esc(r.title)}</td>
                  <td class="cell-sub">${esc(r.workload)}</td>
                  <td class="cell-accent">${formatSeconds(r.zipr_val)}</td>
                  <td>${esc(r.verified)}</td>
                </tr>`,
              )
              .join('')}
          </tbody>
        </table>
      </div>
      <p class="panel-note">Command examples: <code>zipr extract</code>, <code>zipr pack -f zip</code>, and <code>zipr preview</code>. See the raw CI receipt for full run logs.</p>`;
    return;
  }

  if (state.perfTab === 'codecs') {
    const codecs = b.codecs_16mb || [];
    const maxDec = Math.max(...codecs.map((c) => c.decompress_mb_s), 1);
    const maxEnc = Math.max(...codecs.map((c) => c.compress_mb_s), 1);
    panel.innerHTML = `
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Codec</th>
              <th>Compress (MB/s)</th>
              <th>Decompress (MB/s)</th>
              <th>16 MiB Packed</th>
            </tr>
          </thead>
          <tbody>
            ${codecs
              .map(
                (c) => `
                <tr>
                  <td class="cell-title">${esc(c.codec)}</td>
                  <td class="cell-mono">
                    ${c.compress_mb_s.toFixed(1)} MB/s
                    <div class="mbar is-light"><span style="width:${computeCodecBarWidth(c.compress_mb_s, maxEnc)}%"></span></div>
                  </td>
                  <td class="cell-mono">
                    ${c.decompress_mb_s.toFixed(1)} MB/s
                    <div class="mbar"><span style="width:${computeCodecBarWidth(c.decompress_mb_s, maxDec)}%"></span></div>
                  </td>
                  <td class="cell-mono">${esc(c.packed)} (${c.ratio_pct.toFixed(1)}%)</td>
                </tr>`,
              )
              .join('')}
          </tbody>
        </table>
      </div>
      <p class="panel-note">Measured on a 16 MiB payload using native SIMD codecs built directly into zipR.</p>`;
    return;
  }

  if (state.perfTab === 'safety') {
    const checks = b.edge_case_checks?.checks || [];
    const hp = b.hardware_proofs || {};
    panel.innerHTML = `
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Result</th>
              <th>Safety test</th>
              <th>Verified behavior</th>
            </tr>
          </thead>
          <tbody>
            ${checks
              .map(
                (c) => `
                <tr>
                  <td><span class="status-tag">${c.passed ? 'Pass' : 'Fail'}</span></td>
                  <td class="cell-mono">${esc(c.name)}</td>
                  <td>${esc(c.detail)}</td>
                </tr>`,
              )
              .join('')}
          </tbody>
        </table>
      </div>
      <p class="panel-note">
        <strong>Physical limits:</strong> On this ${esc(b.environment?.cpu_model || 'Linux x86_64')} (${hp.logical_cores || 4}-vCPU) runner, OS process startup takes ${hp.process_spawn_min_ms ?? '—'} ms minimum and measured 1.00 GiB <code>.tar</code> throughput reached <strong>${(() => {
          const w = (b.sustained_1gb?.workloads || []).find((x) => x.id === 'tar_1gib_extract');
          return w ? `${(w.zipr_mb_s / 1024).toFixed(2)} GiB/s` : '—';
        })()}</strong>. Single-stream gzip (RFC 1952) cannot be split across cores.
      </p>`;
  }
}

function initPerfTabs() {
  const bar = getEl('perfTabs');
  if (!bar) return;
  const tabs = Array.from(bar.querySelectorAll('.tab-btn'));

  const activate = (btn) => {
    state.perfTab = btn.dataset.tab;
    tabs.forEach((t) => {
      const on = t === btn;
      t.classList.toggle('is-active', on);
      t.setAttribute('aria-selected', String(on));
    });
    renderPerfPanel();
  };

  tabs.forEach((btn, idx) => {
    btn.addEventListener('click', () => activate(btn));
    btn.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
        e.preventDefault();
        const next = tabs[(idx + (e.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length];
        next.focus();
        activate(next);
      }
    });
  });
}

/* Guide Tabs (Indexed Lookup + Commands) */
function initDemoTabs() {
  const bar = getEl('demoTabs');
  if (!bar) return;
  const tabs = Array.from(bar.querySelectorAll('.tab-btn'));
  const seek = getEl('demoSeek');
  const cmds = getEl('demoCommands');
  const eng = getEl('demoEngineering');

  const activate = (btn) => {
    state.demoTab = btn.dataset.demo;
    tabs.forEach((t) => {
      const on = t === btn;
      t.classList.toggle('is-active', on);
      t.setAttribute('aria-selected', String(on));
    });
    if (seek) seek.hidden = state.demoTab !== 'seek';
    if (cmds) cmds.hidden = state.demoTab !== 'commands';
    if (eng) eng.hidden = state.demoTab !== 'engineering';
  };

  tabs.forEach((btn, idx) => {
    btn.addEventListener('click', () => activate(btn));
    btn.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
        e.preventDefault();
        const next = tabs[(idx + (e.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length];
        next.focus();
        activate(next);
      }
    });
  });
}

function renderChunkSeek() {
  const grid = getEl('chunkGrid');
  const seek = state.bench?.scaling_100x;
  if (!grid || !seek) return;
  const sel = state.selectedChunk;

  grid.innerHTML = Array.from({ length: 28 }, (_, i) => {
    const label = String(i).padStart(2, '0');
    const on = i === sel;
    return `<button type="button" class="chunk-btn ${on ? 'is-active' : ''}" data-chunk="${i}" aria-pressed="${on}" aria-label="Chunk ${label}">${label}</button>`;
  }).join('');

  grid.querySelectorAll('.chunk-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.selectedChunk = Number(btn.dataset.chunk);
      renderChunkSeek();
    });
  });

  getEl('seekFirstBtn')?.classList.toggle('is-active', sel === 0);
  getEl('seekTailBtn')?.classList.toggle('is-active', sel === 27);
  getEl('seekRandBtn')?.classList.toggle('is-active', sel !== 0 && sel !== 27);

  const file = `pkg_${String(sel).padStart(2, '0')}/file_${String(sel * 100 + 99).padStart(4, '0')}.txt`;
  getEl('seekPath').textContent = file;
  getEl('seekTime').textContent = `${(seek.zipr_val * 1000).toFixed(1)} ms`;
  getEl('seekDesc').innerHTML =
    `zipR reads the footer index and jumps straight to <strong>chunk ${String(sel).padStart(2, '0')}</strong> — skipping the other <strong>27 chunks (96.4%)</strong> completely.`;

  getEl('readBar').style.width = `${Math.round((1 / 28) * 100)}%`;
  getEl('skipBar').style.width = `${Math.round((27 / 28) * 100)}%`;
  getEl('readCount').textContent = '1 chunk';
  getEl('skipCount').textContent = '27 chunks';
}

function initSeekButtons() {
  getEl('seekFirstBtn')?.addEventListener('click', () => {
    state.selectedChunk = 0;
    renderChunkSeek();
  });
  getEl('seekTailBtn')?.addEventListener('click', () => {
    state.selectedChunk = 27;
    renderChunkSeek();
  });
  getEl('seekRandBtn')?.addEventListener('click', () => {
    let next = state.selectedChunk;
    while (next === state.selectedChunk) {
      next = Math.floor(Math.random() * 26) + 1;
    }
    state.selectedChunk = next;
    renderChunkSeek();
  });
}

/* 59-Format Searchable Directory */
function renderFormatCategories() {
  const bar = getEl('formatCats');
  if (!bar) return;
  const counts = countByCategory(state.formats);
  const keys = Object.keys(CATEGORY_LABELS).filter((k) => k === 'ALL' || (counts[k] || 0) > 0);
  bar.innerHTML = keys
    .map(
      (k) => `
      <button type="button" role="tab" aria-selected="${state.formatCat === k}" class="cat-btn ${state.formatCat === k ? 'is-active' : ''}" data-cat="${esc(k)}">
        ${esc(CATEGORY_LABELS[k])} (${counts[k] || 0})
      </button>`,
    )
    .join('');

  bar.querySelectorAll('.cat-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.formatCat = btn.dataset.cat;
      renderFormatCategories();
      renderFormats();
    });
  });
}

function renderFormats() {
  const grid = getEl('formatGrid');
  const count = getEl('formatCountLabel');
  if (!grid) return;

  const list = filterFormats(state.formats, state.formatCat, state.formatQuery);
  if (count) {
    count.textContent = `Showing ${list.length} of ${state.formats.length} formats`;
  }

  if (!list.length) {
    grid.innerHTML = `<div class="empty-state">No formats match "${esc(state.formatQuery)}". Try searching for zip, rar, tar, or iso.</div>`;
    return;
  }

  const cards = list
    .map((f) => {
      const caps = [
        f.read ? 'Read' : null,
        f.write ? 'Write' : null,
        f.encryption ? 'Encrypt' : null,
        f.solid ? 'Solid' : null,
      ].filter(Boolean);
      const exts = (f.extensions || []).map((e) => `.${e}`).join(' ');
      return `
        <article class="fmt-card">
          <span class="fmt-name">${esc(f.name)}</span>
          <span class="fmt-exts">${esc(exts || 'auto-detect')}</span>
          <p class="fmt-notes">${esc(f.notes || '')}</p>
          <div class="fmt-caps">${caps.map((c) => `<span>${c}</span>`).join(' · ')}</div>
        </article>`;
    })
    .join('');

  const filler =
    state.formatCat === 'ALL' && !state.formatQuery.trim() && list.length % 3 === 2
      ? `<article class="fmt-card is-summary">
          <span class="fmt-name">Automatic format detection</span>
          <span class="fmt-exts">59 formats built in</span>
          <p class="fmt-notes">zipR inspects file headers directly, so even renamed or extensionless files open safely.</p>
        </article>`
      : '';

  grid.innerHTML = cards + filler;
}

function initFormatSearch() {
  getEl('formatSearch')?.addEventListener('input', (e) => {
    state.formatQuery = e.target.value;
    renderFormats();
  });
}

async function boot() {
  initThemeToggle();
  initMobileNav();
  initCopyButtons();
  initPerfTabs();
  initDemoTabs();
  initSeekButtons();
  initFormatSearch();

  try {
    const [benchRes, fmtRes] = await Promise.all([
      fetch('./data/benchmarks.json'),
      fetch('./data/formats.json'),
    ]);
    if (!benchRes.ok || !fmtRes.ok) throw new Error('Data fetch failed');
    state.bench = await benchRes.json();
    state.formats = await fmtRes.json();
  } catch {
    const panel = getEl('perfPanel');
    if (panel) panel.textContent = 'Could not load performance data. Please reload the page.';
    return;
  }

  hydrateHero();
  renderPerfPanel();
  renderChunkSeek();
  renderFormatCategories();
  renderFormats();
}

boot();
