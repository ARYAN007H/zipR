/**
 * zipR V5 — Playable Parcel Band-Cutter & Freight Room
 * Zero SaaS chrome. Zero orange hues. Live verified CI data from docs/data/*.json.
 */

const $ = (s) => document.querySelector(s);
const still = matchMedia('(prefers-reduced-motion: reduce)').matches;

const FALLBACK_JOBS = [
  { id: 'solid_random_seek_100x', label: 'Solid tail seek', z: 0.0046, s: 2.0404, base: '7-Zip 26.00', x: 446.7, note: '2,800 unique files (350.1 MiB raw). Ratio from unrounded CI timer.' },
  { id: 'parallel_zip_pack', label: 'Pack .zip', z: 0.118, s: 1.589, base: '7-Zip 26.00', x: 13.51, note: '3,000 source files (155.3 MiB raw), parallel Deflate.' },
  { id: 'zip_1gib_extract', label: '1 GiB .zip', z: 0.66, s: 3.931, base: '7-Zip 26.00', x: 5.96, note: '16 × 64 MiB shards, 1,552.5 MiB/s sustained.' },
  { id: 'normal_zip_extract', label: 'Extract .zip', z: 0.063, s: 0.323, base: '7-Zip 26.00', x: 5.15, note: '400 Deflate files (293.1 MiB raw), CRC32 verified.' },
  { id: 'rar5_extract', label: 'Extract .rar', z: 0.055, s: 0.183, base: 'unrar 7.20', x: 3.35, note: '300 compressed RAR5 files, clean-room decoder.' },
  { id: 'tar_1gib_extract', label: '1 GiB .tar', z: 0.162, s: 0.361, base: '7-Zip 26.00', x: 2.23, note: '16 × 64 MiB shards, 6,321.7 MiB/s page-cache I/O.' },
];

const FALLBACK_RUNS = [
  { id: 'json_zipr_zstd_4t_ext_128m', title: 'JSONL .zipr extract (128M cap)', v: 5.6, anon: 0.8, file: 4.8, mib_s: 112.8 },
  { id: 'rand_zipr_zstd_4t_ext_128m', title: 'Random .zipr extract (128M cap)', v: 5.5, anon: 0.8, file: 4.8, mib_s: 124.8 },
  { id: 'json_zip_l6_4t_ext_128m', title: 'JSONL .zip extract (128M cap)', v: 5.6, anon: 0.8, file: 4.8, mib_s: 109.7 },
  { id: 'json_zip_l6_4t_ext_unrestricted', title: 'JSONL .zip extract (open)', v: 23.4, anon: 1.0, file: 21.5, mib_s: 325.0 },
  { id: 'json_zipr_zstd_4t_ext_unrestricted', title: 'JSONL .zipr extract (open)', v: 33.2, anon: 16.9, file: 16.3, mib_s: 790.9 },
  { id: 'rand_zipr_zstd_4t_pack', title: 'Random .zipr pack (open)', v: 46.7, anon: 41.1, file: 5.3, mib_s: 240.0 },
];

/* ==================== CONFETTI BURST ==================== */
function burst(el) {
  if (still || !el) return;
  const cols = ['#dfff3b', '#b8f2d8', '#1633d8', '#ffffff'];
  for (let i = 0; i < 24; i += 1) {
    const s = document.createElement('i');
    const a = (i / 24) * Math.PI * 2;
    s.className = 'bit';
    s.style.background = cols[i % cols.length];
    el.append(s);
    const dx = Math.cos(a) * (150 + Math.random() * 140);
    const dy = Math.sin(a) * (90 + Math.random() * 80) - 40;
    s.animate(
      [{ opacity: 1, transform: 'translate(0,0) rotate(0deg)' }, { opacity: 0, transform: `translate(${dx}px,${dy}px) rotate(${i * 42}deg)` }],
      { duration: 780, easing: 'cubic-bezier(.1,.8,.3,1)' },
    ).onfinish = () => s.remove();
  }
}

/* ==================== HERO: PLAYABLE PARCEL BAND-CUTTER ==================== */
const canvas = $('#c');
const ctx = canvas.getContext('2d');
const hero = $('#hero');
let W = 1280;
let H = 720;
let heroP = 0;
let dragY = null;

function roundRect(c, x, y, w, h, r) {
  c.beginPath();
  c.roundRect(x, y, w, h, r);
}

function sizeHero() {
  const d = Math.min(2, window.devicePixelRatio || 1);
  W = canvas.clientWidth || window.innerWidth;
  H = canvas.clientHeight || window.innerHeight - 52;
  canvas.width = Math.round(W * d);
  canvas.height = Math.round(H * d);
  ctx.setTransform(d, 0, 0, d, 0, 0);
  drawHero();
}

function drawHero() {
  const maxScroll = Math.max(1, hero.offsetHeight - window.innerHeight);
  heroP = Math.min(1, Math.max(0, window.scrollY / (maxScroll * 0.86)));
  ctx.clearRect(0, 0, W, H);

  // When fully sliced open, leave clean stage exposing giant 446.7× underneath
  if (heroP >= 0.995) {
    canvas.style.pointerEvents = 'none';
    $('#cue').hidden = true;
    return;
  }
  canvas.style.pointerEvents = heroP > 0.85 ? 'none' : 'auto';
  $('#cue').hidden = heroP > 0.42;

  // Curtain vault doors split cleanly open with crisp chartreuse trim edges
  const splitGap = Math.pow(heroP, 1.45) * (W * 0.62);
  ctx.fillStyle = '#0a1440';
  if (heroP < 0.015) {
    ctx.fillRect(0, 0, W, H);
  } else {
    const leftW = Math.max(0, W / 2 - splitGap);
    const rightX = Math.min(W, W / 2 + splitGap);
    ctx.fillRect(0, 0, leftW, H);
    ctx.fillRect(rightX, 0, W - rightX, H);
    ctx.fillStyle = '#dfff3b';
    if (leftW > 0) ctx.fillRect(leftW - 3, 0, 3, H);
    if (rightX < W) ctx.fillRect(rightX, 0, 3, H);
  }

  // Subtle diagonal freight twill on closed flaps
  ctx.save();
  ctx.strokeStyle = 'rgba(184, 242, 216, 0.065)';
  ctx.lineWidth = 1;
  const step = 28;
  for (let i = -H; i < W / 2 - splitGap; i += step) {
    ctx.beginPath();
    ctx.moveTo(i, 0);
    ctx.lineTo(i + H * 0.45, H);
    ctx.stroke();
  }
  for (let i = W / 2 + splitGap; i < W + H; i += step) {
    ctx.beginPath();
    ctx.moveTo(i, 0);
    ctx.lineTo(i - H * 0.45, H);
    ctx.stroke();
  }
  ctx.restore();

  // Towering stack of 7 crisp archive cartons strapped along outer flanks
  const layers = 7;
  const stackW = Math.min(W * 0.88, 760);
  const stackH = Math.min(H * 0.44, 340);
  const layerH = stackH / layers;
  const cx = W / 2;
  const wordSz = Math.min(W * 0.19, H * 0.19, 148);
  const topY = Math.max(wordSz * 0.92 + 24, H * 0.54 - stackH * 0.42);
  const slabColors = ['#1633d8', '#1e3fe6', '#1633d8', '#b8f2d8', '#1633d8', '#1e3fe6', '#1633d8'];
  const layerNames = ['2.50 GiB stream', 'Zstd chunks', 'Deflate 4t', '5.6 MiB peak cap', 'RAR5 decoder', 'ZDIR tail index', 'RPIZ footer'];

  // Blade slices down from top of stack to bottom
  const bladeY = topY - 36 + (stackH + 110) * Math.min(1, heroP * 1.15);

  for (let i = 0; i < layers; i += 1) {
    const ly = topY + i * layerH;
    const cutProgress = Math.max(0, Math.min(1, (bladeY - (ly + layerH * 0.5)) / 135));
    const ease = cutProgress * cutProgress * (3 - 2 * cutProgress);
    const dir = i % 2 === 0 ? -1 : 1;
    const tx = dir * ease * (W * 0.78);
    const ty = (i - 3) * ease * 18;
    const rot = dir * ease * (0.14 + (i % 3) * 0.06);
    const w = stackW - Math.abs(i - 3) * 10;
    const h = layerH - 6;

    ctx.save();
    ctx.translate(cx + tx, ly + layerH / 2 + ty);
    ctx.rotate(rot);

    // Offset graphic block shadow
    ctx.fillStyle = '#05091d';
    roundRect(ctx, -w / 2 + 7, -h / 2 + 7, w, h, 10);
    ctx.fill();

    // Carton plate
    ctx.fillStyle = slabColors[i];
    ctx.strokeStyle = '#0a1440';
    ctx.lineWidth = 3;
    roundRect(ctx, -w / 2, -h / 2, w, h, 10);
    ctx.fill();
    ctx.stroke();

    // Carton label centered cleanly in the wide unobstructed gap between straps!
    const lightText = slabColors[i] !== '#b8f2d8';
    ctx.fillStyle = lightText ? '#f0f4f8' : '#0a1440';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    const fs = Math.max(14, Math.min(24, w * 0.036));
    ctx.font = `900 ${fs}px 'Gabarito', system-ui, sans-serif`;
    ctx.fillText(layerNames[i], 0, 1);

    // Outer edge stencil numbers (clear of the freight straps)
    ctx.textAlign = 'left';
    ctx.font = `700 ${Math.max(11, Math.min(14, w * 0.022))}px 'Space Mono', monospace`;
    ctx.fillStyle = lightText ? '#dfff3b' : '#0a1440';
    ctx.fillText(`0${i + 1}`, -w / 2 + 16, 1);
    ctx.textAlign = 'right';
    ctx.fillText('zR', w / 2 - 16, 1);

    ctx.restore();
  }

  // Two taut chartreuse freight straps pinned along outer flanks (zero text collision!)
  for (const side of [-1, 1]) {
    const sx = cx + side * (stackW * 0.36);
    const strapW = Math.max(14, Math.min(26, stackW * 0.036));

    // Intact bottom half
    if (bladeY < topY + stackH + 10) {
      const y0 = Math.max(topY - 8, bladeY);
      const y1 = topY + stackH + 8;
      if (y1 > y0) {
        ctx.fillStyle = '#dfff3b';
        ctx.strokeStyle = '#0a1440';
        ctx.lineWidth = 3;
        ctx.fillRect(sx - strapW / 2, y0, strapW, y1 - y0);
        ctx.strokeRect(sx - strapW / 2, y0, strapW, y1 - y0);
      }
    }

    // Snapped upper half recoiling & curling outward!
    const snapAmt = Math.max(0, Math.min(1, (bladeY - topY) / (stackH * 0.72)));
    if (snapAmt > 0.02) {
      ctx.save();
      ctx.translate(sx, topY);
      ctx.rotate(side * snapAmt * 0.92);
      const curlH = Math.min(stackH * 0.44, Math.max(24, (bladeY - topY) * 0.55));
      ctx.fillStyle = '#dfff3b';
      ctx.strokeStyle = '#0a1440';
      ctx.lineWidth = 3;
      ctx.fillRect(-strapW / 2, -curlH * 0.75, strapW, curlH * 0.75);
      ctx.strokeRect(-strapW / 2, -curlH * 0.75, strapW, curlH * 0.75);
      ctx.restore();
    }
  }

  // Crisp giant wordmark ABOVE the strapped stack (zero overlap with carton labels!)
  const badgeFade = Math.max(0, 1 - heroP * 2.6);
  if (badgeFade > 0.02) {
    ctx.save();
    ctx.globalAlpha = badgeFade;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'bottom';
    const liftY = topY - 18 - heroP * 60;
    ctx.font = `900 ${wordSz}px 'Gabarito', system-ui, sans-serif`;
    ctx.fillStyle = '#f0f4f8';
    ctx.fillText('zipR', cx, liftY);

    ctx.textBaseline = 'top';
    const tagY = topY + stackH + Math.min(34, H * 0.048);
    ctx.font = `700 ${Math.max(15, Math.min(24, W * 0.032))}px 'Gabarito', system-ui, sans-serif`;
    ctx.fillStyle = '#b8f2d8';
    ctx.fillText('Archives, opened in parallel. Scroll or drag to slice.', cx, tagY);
    ctx.restore();
  }

  // Crisp chartreuse horizontal shear blade bar following bladeY
  if (heroP > 0.005 && bladeY < H + 30) {
    const bw = Math.min(W * 0.88, stackW + 90);
    ctx.save();
    ctx.fillStyle = '#dfff3b';
    ctx.strokeStyle = '#0a1440';
    ctx.lineWidth = 3;
    roundRect(ctx, cx - bw / 2, bladeY - 6, bw, 12, 6);
    ctx.fill();
    ctx.stroke();
    ctx.restore();
  }
}

canvas.addEventListener('pointerdown', (e) => {
  if (e.pointerType === 'mouse') {
    dragY = e.clientY;
    canvas.setPointerCapture(e.pointerId);
  }
});
canvas.addEventListener('pointermove', (e) => {
  if (dragY !== null) {
    window.scrollBy({ top: (e.clientY - dragY) * 3.8, behavior: 'instant' });
    dragY = e.clientY;
  }
});
canvas.addEventListener('pointerup', () => { dragY = null; });
canvas.addEventListener('pointercancel', () => { dragY = null; });
$('#cue').addEventListener('click', () => window.scrollTo({ top: hero.offsetHeight - window.innerHeight + 2 }));

/* ==================== TAPE & SCROLL RAIL ==================== */
$('#t1').textContent = 'Extract. Pack. Verify. Preview. '.repeat(8);
$('#t2').textContent = '59 FORMATS  446.7× SEEK  5.6 MiB PEAK  RAR5  ZSTD  '.repeat(6);

let scrollTick = false;
function updateScrollFX() {
  const doc = document.documentElement;
  const max = Math.max(1, doc.scrollHeight - window.innerHeight);
  doc.style.setProperty('--p', String(window.scrollY / max));
  if (!still) {
    const d = $('.tape').getBoundingClientRect().top;
    doc.style.setProperty('--x', `${d * 0.55 - 640}px`);
    doc.style.setProperty('--y', `${-d * 0.55 - 760}px`);
  }
  drawHero();
  scrollTick = false;
}
window.addEventListener('scroll', () => {
  if (!scrollTick) {
    scrollTick = true;
    requestAnimationFrame(updateScrollFX);
  }
}, { passive: true });
window.addEventListener('resize', sizeHero);

/* ==================== 1. LIVE RACE ==================== */
let JOBS = FALLBACK_JOBS;
let curJob = 0;
let raceRaf = null;
let raceSeen = false;

function buildRaceTabs() {
  const box = $('#tabs');
  box.innerHTML = '';
  JOBS.forEach((j, i) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.textContent = j.label;
    b.setAttribute('aria-pressed', String(i === curJob));
    b.onclick = () => {
      curJob = i;
      [...box.children].forEach((n, k) => n.setAttribute('aria-pressed', String(k === i)));
      runRace();
    };
    box.append(b);
  });
}

function runRace() {
  cancelAnimationFrame(raceRaf);
  const job = JOBS[curJob];
  const { z, s, base, x, note } = job;
  $('#baseLabel').textContent = base;
  $('#bs').textContent = base.toLowerCase().includes('unrar') ? 'rar' : '7z';
  $('#raceNote').textContent = note || '';
  $('#win').textContent = '';

  const T = still ? 1 : 2200;
  const t0 = performance.now();
  const decZ = z < 0.01 ? 4 : 3;
  const decS = s < 0.01 ? 4 : 3;

  const step = (now) => {
    const k = Math.min(1, (now - t0) / T);
    for (const [id, time, dec] of [['z', z, decZ], ['s', s, decS]]) {
      const q = still ? 1 : Math.min(1, (k * s) / time);
      const box = $(`#b${id}`);
      box.style.left = `calc(${q * 100}% - ${q * 68}px)`;
      $(`#t${id}`).textContent = `${(q * time).toFixed(dec)}s`;
    }
    if (k < 1 && !still) {
      raceRaf = requestAnimationFrame(step);
    } else {
      $('#win').textContent = `${x >= 100 ? x.toFixed(1) : x.toFixed(2)}× faster`;
      burst($('#win'));
    }
  };
  raceRaf = requestAnimationFrame(step);
}

new IntersectionObserver(([e]) => {
  if (e.isIntersecting && !raceSeen) {
    raceSeen = true;
    runRace();
  }
}, { threshold: 0.4 }).observe($('#bs'));

/* ==================== 2. REAL BROWSER VACUUM-PACKER ==================== */
const fmtBytes = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(2)} MB`);
let packJob = 0;

async function crush(file) {
  if (!file) return;
  const me = ++packJob;
  const out = $('#out');
  const topP = $('#ram-top');
  const botP = $('#ram-bot');
  const blk = $('#blk');
  if (!file.size) {
    out.textContent = 'That file is empty. Pick another one.';
    return;
  }
  topP.style.height = '28px';
  botP.style.height = '28px';
  blk.style.height = '230px';
  blk.style.width = '62%';
  blk.textContent = file.name;
  out.textContent = 'Vacuum-packing…';

  try {
    let packed = 0;
    const reader = file.stream().pipeThrough(new CompressionStream('deflate')).getReader();
    for (let chunk; !(chunk = await reader.read()).done;) packed += chunk.value.length;
    if (me !== packJob) return;
    const r = Math.min(1, packed / file.size);
    const ht = Math.max(46, Math.round(230 * r));
    const pistonH = Math.round((334 - ht) / 2);
    blk.style.height = `${ht}px`;
    blk.style.width = `${Math.round(62 + (1 - r) * 20)}%`;
    topP.style.height = `${pistonH}px`;
    botP.style.height = `${pistonH}px`;
    const bed = $('#bed');
    bed.classList.remove('hit');
    void bed.offsetWidth;
    bed.classList.add('hit');
    setTimeout(() => {
      if (me !== packJob) return;
      burst(bed);
      const pct = Math.round((1 - r) * 100);
      out.textContent = `${fmtBytes(file.size)} → ${fmtBytes(packed)}. ${r > 0.96 ? 'Already packed tight.' : `${pct}% smaller.`}`;
    }, still ? 0 : 820);
  } catch {
    out.textContent = 'Could not compress here. Try another file or browser.';
  }
}

$('#pick').onclick = () => $('#file').click();
$('#file').onchange = (e) => {
  crush(e.target.files[0]);
  e.target.value = '';
};
$('#self').onclick = () => crush(new File([document.documentElement.outerHTML], 'this-page.html'));
$('#sampleBtn').onclick = async () => {
  try {
    const blob = await (await fetch('data/sample.zipr')).blob();
    crush(new File([blob], 'sample.zipr'));
  } catch {
    $('#out').textContent = 'sample.zipr unavailable in this preview.';
  }
};
const bed = $('#bed');
bed.onclick = () => $('#file').click();
bed.onkeydown = (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); $('#file').click(); } };
bed.ondragover = (e) => e.preventDefault();
bed.ondrop = (e) => { e.preventDefault(); crush(e.dataTransfer.files[0]); };

/* ==================== 3. 59-FORMAT LOCKER WALL ==================== */
function renderFormatsWall(formats) {
  const pile = $('#pile');
  pile.innerHTML = '';
  const rw = formats.filter((f) => f.support === 'Full').length;
  const ex = formats.filter((f) => f.support === 'ExtractOnly').length;
  const id = formats.filter((f) => f.support === 'IdentifyOnly').length;
  $('#fmtLead').textContent = `${rw} full read/write, ${ex} extract-only, and ${id} identify-only formats. Search to isolate any format, or stack all ${formats.length} together.`;

  for (const f of formats) {
    const s = document.createElement('span');
    s.textContent = f.name;
    s.title = (f.extensions || []).map((e) => `.${e}`).join(' ');
    s.dataset.search = `${f.name} ${f.id} ${(f.extensions || []).join(' ')}`.toLowerCase();
    s.dataset.tier = f.support;
    if (f.support === 'Full') s.className = 'rw';
    else if (f.support === 'IdentifyOnly') s.className = 'id';
    pile.append(s);
  }

  $('#find').oninput = (e) => {
    const q = e.target.value.trim().toLowerCase().replace(/^\./, '');
    if (pile.classList.contains('zip')) toggleStack(false);
    const hits = [];
    for (const s of pile.children) {
      const m = Boolean(q) && s.dataset.search.includes(q);
      s.classList.toggle('hit', m);
      s.classList.toggle('off', Boolean(q) && !m);
      if (m) hits.push(s);
    }
    if (!q) $('#ans').textContent = '';
    else if (!hits.length) $('#ans').textContent = 'No matching format.';
    else if (hits.length > 1) $('#ans').textContent = `${hits.length} matches.`;
    else {
      const tier = hits[0].dataset.tier;
      $('#ans').textContent = tier === 'Full'
        ? `zipR reads and writes ${hits[0].textContent}.`
        : tier === 'ExtractOnly'
          ? `zipR extracts ${hits[0].textContent}.`
          : `zipR identifies ${hits[0].textContent}.`;
    }
  };

  function toggleStack(force) {
    const on = typeof force === 'boolean' ? force : !pile.classList.contains('zip');
    pile.classList.toggle('zip', on);
    $('#zb').setAttribute('aria-pressed', String(on));
    $('#zb').textContent = on ? 'Unpack them' : 'Stack into .zipr';
    [...pile.children].forEach((s, i) => {
      s.style.transitionDelay = still ? '0ms' : `${i * 7}ms`;
      if (on) {
        const dx = pile.clientWidth / 2 - s.offsetLeft - s.offsetWidth / 2 + ((i % 5) - 2) * 5;
        const dy = pile.clientHeight / 2 - s.offsetTop - s.offsetHeight / 2 - (i % 7) * 2;
        s.style.transform = `translate(${dx}px, ${dy}px) rotate(${((i % 7) - 3) * 3}deg)`;
      } else {
        s.style.transform = '';
      }
    });
  }
  $('#zb').onclick = () => toggleStack();
}

/* ==================== 4. SPRING-BALANCE MEMORY SCALE ==================== */
function initScale(runs) {
  const ticks = $('#dialTicks');
  if (ticks) {
    let html = '';
    for (let v = 0; v <= 128; v += 16) {
      const ang = ((v / 128) * 180 - 180) * (Math.PI / 180);
      const r1 = v % 32 === 0 ? 124 : 132;
      const r2 = 148;
      html += `<line x1="${(180 + Math.cos(ang) * r1).toFixed(1)}" y1="${(188 + Math.sin(ang) * r1).toFixed(1)}" x2="${(180 + Math.cos(ang) * r2).toFixed(1)}" y2="${(188 + Math.sin(ang) * r2).toFixed(1)}" stroke="#0a1440" stroke-width="${v % 32 === 0 ? 3 : 1.5}" />`;
    }
    ticks.innerHTML = html;
  }

  const box = $('#scaleBtns');
  const setRun = (idx) => {
    const r = runs[idx];
    const deg = -90 + Math.min(1, r.v / 128) * 180;
    $('#dialNeedle').style.transform = `rotate(${deg.toFixed(1)}deg)`;
    $('#dialVal').textContent = `${r.v.toFixed(1)} MiB`;
    $('#dialMeta').textContent = `RssAnon ${r.anon.toFixed(1)} + RssFile ${r.file.toFixed(1)} MiB at ${r.mib_s.toFixed(1)} MiB/s`;
    [...box.children].forEach((b, k) => b.setAttribute('aria-pressed', String(k === idx)));
  };

  box.innerHTML = '';
  runs.forEach((r, i) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'run-btn';
    b.innerHTML = `<span>${r.title}</span><span>${r.v.toFixed(1)} MiB</span>`;
    b.onclick = () => setRun(i);
    box.append(b);
  });
  setRun(0);
}

/* ==================== 5. SEVEN CRATES ACCORDION ==================== */
const CRATES = [
  ['core', 'Memory-mapped I/O, OutputCacheFlusher page-cache eviction, Zip-Slip path blocking, BombGuard limits, and atomic create_new staging.'],
  ['codecs', 'Parallel Deflate, Zstd, LZ4 (with ZRL4 allocation guard), LZMA2, BZip2, Brotli, BLAKE3, WinZip AE-2, 7z AES-256, and XChaCha20-Poly1305.'],
  ['format', 'The native .zipr container: 1 MiB parallel chunks, content-addressed deduplication, O(1) tail index, and v2 AEAD.'],
  ['rar', 'Clean-room RAR5 extraction verified against unrar 7.20, plus stored RAR4 entries.'],
  ['formats', '59 formats (10 read/write, 32 extract, 17 identify), streaming QCOW2/VDI/Dynamic VHD, single-stream packing, and safe archive mutation (delete/rename/update).'],
  ['cli', 'Drop-in 7z commands (x/a/l/t/p/b/f/h), zipr hash, -x excludes, -v splits, @listfile (16 MiB cap), and --stdout.'],
  ['app', 'GPUI desktop workbench with multi-select, cancel, zeroized password modal, instant previews, and zero temp clutter.'],
];
const shelf = $('#crateShelf');
CRATES.forEach(([name, desc], i) => {
  const b = document.createElement('button');
  b.type = 'button';
  b.innerHTML = `<b>zipr-${name}</b><span>${desc}</span>`;
  b.setAttribute('aria-pressed', String(i === 0));
  b.onclick = () => [...shelf.children].forEach((k) => k.setAttribute('aria-pressed', String(k === b)));
  shelf.append(b);
});

/* ==================== 6. COMMANDS & DOWNLOADS ==================== */
const CMDS = [
  ['curl -fsSL https://raw.githubusercontent.com/ARYAN007H/zipR/main/install.sh | sh', 'Install with SHA-256 verification'],
  ['zipr x archive.zip', 'Extract here'],
  ['zipr x archive.rar -o ./out', 'Extract RAR5 to a folder'],
  ['zipr a ./folder backup.zipr', 'Pack with dedup and tail index'],
  ['zipr p backup.zipr src/main.rs', 'Preview one file in O(1)'],
  ['zipr l archive.7z', 'List archive contents'],
  ['zipr t archive.zip', 'Verify integrity without extracting'],
  ['zipr h archive.zip', 'Hash archive entries (BLAKE3 / SHA-256)'],
  ['zipr b', 'Benchmark codecs on your CPU'],
];
const cmdsBox = $('#cmds');
for (const [cmd, desc] of CMDS) {
  const b = document.createElement('button');
  b.type = 'button';
  b.className = 'cmd';
  b.innerHTML = `<code>${cmd}</code><span>${desc}</span>`;
  b.onclick = () => navigator.clipboard?.writeText(cmd).then(() => {
    b.lastChild.textContent = 'Copied';
    setTimeout(() => { b.lastChild.textContent = desc; }, 1300);
  }, () => {});
  cmdsBox.append(b);
}

const DLS = [
  ['Linux x86_64', 'x86_64-unknown-linux-gnu'],
  ['macOS Apple silicon', 'aarch64-apple-darwin'],
  ['Windows x86_64', 'x86_64-pc-windows-msvc'],
];
for (const [name, target] of DLS) {
  $('#dls').insertAdjacentHTML(
    'beforeend',
    `<a class="dl" href="https://github.com/ARYAN007H/zipR/releases/latest/download/zipr-${target}.zip"><span>${name}</span><span aria-hidden="true">↓</span></a>`,
  );
}

/* ==================== CTRL+K QUICK JUMP ==================== */
const JUMP = [
  ['Race 7-Zip', 'race'],
  ['Vacuum-pack a file', 'press'],
  ['59 formats', 'formats'],
  ['128 MiB memory scale', 'scale'],
  ['Seven crates', 'crates'],
  ['Short commands', 'cli'],
  ['Download zipR 0.1.0', 'get'],
];
const pal = $('#pal');
const qInput = $('#q');
const listJump = () => {
  const term = qInput.value.toLowerCase();
  $('#res').innerHTML = JUMP
    .filter(([label]) => label.toLowerCase().includes(term))
    .map(([label, id]) => `<a href="#${id}">${label}</a>`)
    .join('');
};
const togglePal = () => {
  if (pal.open) return pal.close();
  qInput.value = '';
  listJump();
  pal.showModal();
};
$('#kb').onclick = togglePal;
qInput.oninput = listJump;
qInput.onkeydown = (e) => {
  if (e.key === 'Enter') {
    e.preventDefault();
    $('#res a')?.click();
  }
};
$('#res').onclick = () => pal.close();
addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    togglePal();
  }
});

/* ==================== BOOT & HYDRATE REAL CI JSON ==================== */
async function boot() {
  buildRaceTabs();
  initScale(FALLBACK_RUNS);
  sizeHero();
  updateScrollFX();
  document.fonts?.ready?.then(drawHero);

  const [bRes, fRes] = await Promise.allSettled([
    fetch('data/benchmarks.json').then((r) => r.json()),
    fetch('data/formats.json').then((r) => r.json()),
  ]);

  if (bRes.status === 'fulfilled') {
    const b = bRes.value;
    const seek = b.scaling_100x;
    if (seek?.speedup) $('#heroGiant').textContent = `${seek.speedup.toFixed(1)}×`;

    const findB = (id) => b.benchmarks?.find((r) => r.id === id);
    const findW = (id) => b.sustained_1gb?.workloads?.find((r) => r.id === id);
    const pZip = findB('parallel_zip_pack');
    const eZip = findB('normal_zip_extract');
    const rar = findB('rar5_extract');
    const gZip = findW('zip_1gib_extract');
    const gTar = findW('tar_1gib_extract');

    JOBS = [
      seek && { id: 'seek', label: 'Solid tail seek', z: seek.zipr_val, s: seek.sevenz_val, base: '7-Zip 26.00', x: seek.speedup, note: `${seek.workload}. Ratio from unrounded CI timer.` },
      pZip && { id: 'pack', label: 'Pack .zip', z: pZip.zipr_val, s: pZip.sevenz_val, base: pZip.baseline, x: pZip.speedup, note: `${pZip.workload}. ${pZip.verified}.` },
      gZip && { id: 'zip1g', label: '1 GiB .zip', z: gZip.zipr_val, s: gZip.sevenz_val, base: gZip.baseline, x: gZip.speedup, note: `${gZip.workload}. ${gZip.zipr_mb_s.toFixed(1)} MiB/s sustained.` },
      eZip && { id: 'ext', label: 'Extract .zip', z: eZip.zipr_val, s: eZip.sevenz_val, base: eZip.baseline, x: eZip.speedup, note: `${eZip.workload}. ${eZip.verified}.` },
      rar && { id: 'rar', label: 'Extract .rar', z: rar.zipr_val, s: rar.sevenz_val, base: 'unrar 7.20', x: rar.speedup, note: `${rar.workload}. ${rar.verified}.` },
      gTar && { id: 'tar1g', label: '1 GiB .tar', z: gTar.zipr_val, s: gTar.sevenz_val, base: gTar.baseline, x: gTar.speedup, note: `${gTar.workload}. ${gTar.zipr_mb_s.toFixed(1)} MiB/s sustained.` },
    ].filter(Boolean);
    buildRaceTabs();

    const cgRuns = b.low_ram_cgroup?.runs || [];
    const pick = [
      'json_zipr_zstd_4t_ext_128m',
      'rand_zipr_zstd_4t_ext_128m',
      'json_zip_l6_4t_ext_128m',
      'json_zip_l6_4t_ext_unrestricted',
      'json_zipr_zstd_4t_ext_unrestricted',
      'rand_zipr_zstd_4t_pack',
    ].map((id) => cgRuns.find((r) => r.id === id)).filter(Boolean).map((r) => ({
      id: r.id,
      title: r.label.replace(/^2\.50 GiB /, ''),
      v: r.vm_hwm_mib,
      anon: r.rss_anon_mib,
      file: r.rss_file_mib,
      mib_s: r.mib_s,
    }));
    if (pick.length) initScale(pick);
  }

  if (fRes.status === 'fulfilled' && Array.isArray(fRes.value)) {
    renderFormatsWall(fRes.value);
  }
}

boot();
