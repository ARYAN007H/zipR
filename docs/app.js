/* ==========================================================================
   ZIPR — THE ARCHIVE FOLD (DUAL PINE DARK / WHITE-ORANGE LIGHT)
   Zero 3D. Zero glassmorphism. Real CI benchmarks + live GitHub hydration.
   ========================================================================== */
(function () {
  'use strict';

  const REPO = 'ARYAN007H/zipR';
  const API_BASE = 'https://api.github.com/repos/' + REPO;
  const prefersReducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ------------------------------------------------------------------------
     1. UTILITIES: SAFE CLIPBOARD & FEEDBACK TOAST
     ------------------------------------------------------------------------ */
  const toastEl = document.getElementById('toastBanner');
  let toastTimer = null;

  function showToast(msg) {
    if (!toastEl) return;
    toastEl.textContent = msg;
    toastEl.classList.add('visible');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      toastEl.classList.remove('visible');
    }, 2200);
  }

  function safeCopyText(text) {
    function fallbackCopy() {
      try {
        const area = document.createElement('textarea');
        area.value = text;
        area.setAttribute('readonly', '');
        area.style.position = 'fixed';
        area.style.top = '-9999px';
        area.style.left = '-9999px';
        document.body.appendChild(area);
        area.select();
        area.setSelectionRange(0, area.value.length);
        const ok = document.execCommand('copy');
        document.body.removeChild(area);
        showToast(ok ? 'Copied command to clipboard' : 'Select command to copy');
      } catch (err) {
        showToast('Copy unavailable in this frame');
      }
    }

    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(function () {
        showToast('Copied command to clipboard');
      }).catch(fallbackCopy);
    } else {
      fallbackCopy();
    }
  }

  function tweenNumber(el, from, to, duration, formatter) {
    if (!el) return;
    if (prefersReducedMotion) {
      el.textContent = formatter(to);
      return;
    }
    const start = performance.now();
    function step(now) {
      const t = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - t, 3);
      el.textContent = formatter(from + (to - from) * eased);
      if (t < 1) requestAnimationFrame(step);
    }
    requestAnimationFrame(step);
  }

  /* ------------------------------------------------------------------------
     2. CREATIVE RADIAL COMPASS-IRIS THEME TRANSITION (PINE DARK ↔ WHITE/ORANGE)
     ------------------------------------------------------------------------ */
  const THEME_META = {
    dark: { label: 'DARK', badge: 'PINE DARK · BRUSHED BRASS', accent: '#C9B37E', bg: '#0C1714', ink: '#ECE8DF' },
    light: { label: 'LIGHT', badge: 'GALLERY WHITE · SIGNAL ORANGE', accent: '#EB4A1C', bg: '#F6F6F3', ink: '#111312' }
  };

  const themeToggleBtn = document.getElementById('themeToggleBtn');
  const themeToggleLabel = document.getElementById('themeToggleLabel');
  const irisOverlay = document.getElementById('themeIrisOverlay');
  const irisFillCircle = document.getElementById('irisFillCircle');
  const irisMainRing = document.getElementById('irisMainRing');
  const irisEchoRing = document.getElementById('irisEchoRing');
  const irisCrossH = document.getElementById('irisCrossH');
  const irisCrossV = document.getElementById('irisCrossV');
  const transitionTag = document.getElementById('themeTransitionTag');

  let currentTheme = 'dark';
  let isThemeTransitioning = false;

  function commitTheme(nextTheme) {
    currentTheme = nextTheme;
    document.documentElement.setAttribute('data-theme', nextTheme);
    document.body.setAttribute('data-theme', nextTheme);
    if (themeToggleLabel) {
      themeToggleLabel.textContent = THEME_META[nextTheme].label;
    }
    try {
      localStorage.setItem('zipr_theme_mode', nextTheme);
    } catch (e) {}
  }

  function animateCompassRings(ox, oy, maxR, nextTheme, useSvgMaskFallback, onMidpoint) {
    const meta = THEME_META[nextTheme];
    const duration = 680;
    const start = performance.now();
    let swapped = false;

    irisOverlay.classList.add('active');
    irisMainRing.setAttribute('cx', ox);
    irisMainRing.setAttribute('cy', oy);
    irisMainRing.setAttribute('stroke', meta.accent);

    irisEchoRing.setAttribute('cx', ox);
    irisEchoRing.setAttribute('cy', oy);
    irisEchoRing.setAttribute('stroke', meta.accent);

    irisFillCircle.setAttribute('cx', ox);
    irisFillCircle.setAttribute('cy', oy);
    irisFillCircle.setAttribute('fill', useSvgMaskFallback ? meta.bg : 'none');

    irisCrossH.setAttribute('stroke', meta.accent);
    irisCrossV.setAttribute('stroke', meta.accent);

    if (transitionTag) {
      transitionTag.textContent = meta.badge;
      transitionTag.style.backgroundColor = meta.bg;
      transitionTag.style.color = meta.ink;
      transitionTag.style.border = '1px solid ' + meta.accent;
      transitionTag.style.right = '24px';
      transitionTag.style.top = '78px';
      transitionTag.classList.add('show');
    }

    function frame(now) {
      const raw = Math.min(1, (now - start) / duration);
      const ease = raw < 0.5
        ? 4 * raw * raw * raw
        : 1 - Math.pow(-2 * raw + 2, 3) / 2;

      const r = Math.max(0, ease * maxR);
      const echoR = Math.max(0, Math.pow(Math.max(0, raw - 0.08) / 0.92, 1.4) * maxR);
      const ringOpacity = raw < 0.82 ? 0.92 : Math.max(0, (1 - raw) / 0.18);

      irisMainRing.setAttribute('r', r.toFixed(1));
      irisMainRing.setAttribute('stroke-opacity', ringOpacity.toFixed(3));

      irisEchoRing.setAttribute('r', echoR.toFixed(1));
      irisEchoRing.setAttribute('stroke-opacity', (ringOpacity * 0.45).toFixed(3));

      const crossLen = Math.max(10, 48 * (1 - raw));
      const crossOp = Math.max(0, 1 - raw * 1.45);
      irisCrossH.setAttribute('x1', ox - crossLen);
      irisCrossH.setAttribute('y1', oy);
      irisCrossH.setAttribute('x2', ox + crossLen);
      irisCrossH.setAttribute('y2', oy);
      irisCrossH.setAttribute('stroke-opacity', crossOp.toFixed(3));

      irisCrossV.setAttribute('x1', ox);
      irisCrossV.setAttribute('y1', oy - crossLen);
      irisCrossV.setAttribute('x2', ox);
      irisCrossV.setAttribute('y2', oy + crossLen);
      irisCrossV.setAttribute('stroke-opacity', crossOp.toFixed(3));

      if (useSvgMaskFallback) {
        irisFillCircle.setAttribute('r', r.toFixed(1));
        irisFillCircle.setAttribute('fill-opacity', raw < 0.72 ? '1' : ((1 - raw) / 0.28).toFixed(3));
        if (!swapped && raw >= 0.68) {
          swapped = true;
          if (onMidpoint) onMidpoint();
        }
      }

      if (raw < 1) {
        requestAnimationFrame(frame);
      } else {
        irisOverlay.classList.remove('active');
        irisFillCircle.setAttribute('r', '0');
        irisMainRing.setAttribute('r', '0');
        irisEchoRing.setAttribute('r', '0');
        if (transitionTag) {
          setTimeout(function () {
            transitionTag.classList.remove('show');
          }, 260);
        }
        isThemeTransitioning = false;
      }
    }

    requestAnimationFrame(frame);
  }

  function toggleThemeWithIris(originX, originY) {
    if (isThemeTransitioning) return;
    const nextTheme = currentTheme === 'dark' ? 'light' : 'dark';

    if (prefersReducedMotion) {
      commitTheme(nextTheme);
      return;
    }

    let ox = originX;
    let oy = originY;
    if (typeof ox !== 'number' || typeof oy !== 'number') {
      const rect = themeToggleBtn ? themeToggleBtn.getBoundingClientRect() : null;
      ox = rect ? rect.left + rect.width / 2 : window.innerWidth - 120;
      oy = rect ? rect.top + rect.height / 2 : 32;
    }

    const maxR = Math.hypot(
      Math.max(ox, window.innerWidth - ox),
      Math.max(oy, window.innerHeight - oy)
    ) + 24;

    isThemeTransitioning = true;

    if (typeof document.startViewTransition === 'function') {
      document.documentElement.classList.add('theme-animating');
      const vt = document.startViewTransition(function () {
        commitTheme(nextTheme);
      });

      vt.ready.then(function () {
        document.documentElement.animate(
          {
            clipPath: [
              'circle(0px at ' + ox + 'px ' + oy + 'px)',
              'circle(' + maxR.toFixed(1) + 'px at ' + ox + 'px ' + oy + 'px)'
            ]
          },
          {
            duration: 680,
            easing: 'cubic-bezier(0.65, 0, 0.35, 1)',
            pseudoElement: '::view-transition-new(root)'
          }
        );
        animateCompassRings(ox, oy, maxR, nextTheme, false, null);
      }).catch(function () {
        commitTheme(nextTheme);
        isThemeTransitioning = false;
      });

      vt.finished.finally(function () {
        document.documentElement.classList.remove('theme-animating');
      });
    } else {
      animateCompassRings(ox, oy, maxR, nextTheme, true, function () {
        commitTheme(nextTheme);
      });
    }
  }

  if (themeToggleBtn) {
    themeToggleBtn.addEventListener('click', function (ev) {
      const rect = themeToggleBtn.getBoundingClientRect();
      const ox = ev.clientX > 0 ? ev.clientX : rect.left + rect.width / 2;
      const oy = ev.clientY > 0 ? ev.clientY : rect.top + rect.height / 2;
      toggleThemeWithIris(ox, oy);
    });
  }

  window.addEventListener('keydown', function (ev) {
    if (ev.target && (ev.target.tagName === 'INPUT' || ev.target.tagName === 'TEXTAREA')) return;
    if (ev.metaKey || ev.ctrlKey || ev.altKey) return;
    if (ev.key === 't' || ev.key === 'T') {
      toggleThemeWithIris();
    }
  });

  try {
    const savedTheme = localStorage.getItem('zipr_theme_mode');
    if (savedTheme === 'light' || savedTheme === 'dark') {
      commitTheme(savedTheme);
    }
  } catch (e) {}

  /* ------------------------------------------------------------------------
     3. SCROLL PROGRESS HAIRLINE & GLIDING ACTIVE NAV INDICATOR
     ------------------------------------------------------------------------ */
  const scrollProgressBar = document.getElementById('scrollProgressBar');
  const navTrack = document.getElementById('navTrack');
  const navItems = Array.from(document.querySelectorAll('.nav-item'));
  const navSlider = document.getElementById('navSlider');

  function moveNavSlider(targetLink) {
    if (!navSlider || !navTrack || !targetLink) return;
    const trackRect = navTrack.getBoundingClientRect();
    const linkRect = targetLink.getBoundingClientRect();
    if (linkRect.width === 0) return;
    navSlider.style.width = linkRect.width + 'px';
    navSlider.style.transform = 'translateX(' + (linkRect.left - trackRect.left) + 'px)';
  }

  function setActiveNav(sectionId) {
    let activeLink = null;
    navItems.forEach(function (link) {
      const match = link.getAttribute('data-nav') === sectionId;
      link.classList.toggle('active', match);
      if (match) activeLink = link;
    });
    if (activeLink) moveNavSlider(activeLink);
  }

  function updateScrollProgress() {
    if (!scrollProgressBar) return;
    const maxScroll = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
    const ratio = Math.min(1, Math.max(0, window.scrollY / maxScroll));
    scrollProgressBar.style.transform = 'scaleX(' + ratio.toFixed(4) + ')';
  }

  /* ------------------------------------------------------------------------
     4. SIGNATURE ANIMATION #1: THE ARCHIVE FOLD (SPATIAL 2D CHOREOGRAPHY)
     ------------------------------------------------------------------------ */
  const foldStage = document.getElementById('foldStage');
  const toggleFoldBtn = document.getElementById('toggleFoldBtn');
  const foldStateLabel = document.getElementById('foldStateLabel');
  const stageHint = document.getElementById('stageHint');
  const stageByteSum = document.getElementById('stageByteSum');
  const foldPulseFrame = document.getElementById('foldPulseFrame');
  const sheets = Array.from(document.querySelectorAll('.file-sheet'));

  let isFolded = false;
  let userPinnedFold = null;
  let selectedSheetIdx = null;
  let pointerOffsetX = 0;
  let pointerOffsetY = 0;

  const UNFOLDED_DESKTOP = [
    { x: -122, y: -122, rot: -4.5, z: 1, depth: 0.7 },
    { x: 112,  y: -102, rot: 3.8,  z: 2, depth: 1.0 },
    { x: -6,   y: -6,   rot: -1.1, z: 4, depth: 1.35 },
    { x: -112, y: 112,  rot: 2.6,  z: 3, depth: 0.9 },
    { x: 108,  y: 116,  rot: -3.2, z: 2, depth: 1.15 }
  ];

  const UNFOLDED_MOBILE = [
    { x: -34, y: -126, rot: -3.2, z: 1, depth: 0.5 },
    { x: 32,  y: -64,  rot: 2.6,  z: 2, depth: 0.7 },
    { x: 0,   y: 0,    rot: -0.8, z: 4, depth: 1.0 },
    { x: -30, y: 66,   rot: 2.1,  z: 3, depth: 0.7 },
    { x: 28,  y: 126,  rot: -2.6, z: 2, depth: 0.5 }
  ];

  function triggerSealPulse() {
    if (!foldPulseFrame || prefersReducedMotion) return;
    foldPulseFrame.classList.remove('pulsing');
    void foldPulseFrame.offsetWidth;
    foldPulseFrame.classList.add('pulsing');
  }

  function applySheetPositions(animateMetrics) {
    const compact = window.innerWidth < 640;
    const spread = compact ? UNFOLDED_MOBILE : UNFOLDED_DESKTOP;

    sheets.forEach(function (sheet, idx) {
      if (isFolded) {
        const stackY = (idx - 2) * 3;
        const scale = 0.93 + idx * 0.014;
        sheet.style.transform = 'translate3d(-50%, -50%, 0) translate3d(0px, ' + stackY + 'px, 0) rotate(0deg) scale(' + scale.toFixed(3) + ')';
        sheet.style.zIndex = String(idx + 1);
        sheet.style.opacity = '0.9';
        sheet.classList.remove('is-selected');
      } else {
        const pos = spread[idx];
        const isSel = selectedSheetIdx === idx;
        const px = isSel ? 0 : pointerOffsetX * pos.depth;
        const py = isSel ? 0 : pointerOffsetY * pos.depth;
        const liftY = isSel ? pos.y - 12 : pos.y;
        const rot = isSel ? 0 : pos.rot;
        const scale = isSel ? 1.05 : 1;
        sheet.style.transform =
          'translate3d(-50%, -50%, 0) translate3d(' + (pos.x + px).toFixed(1) + 'px, ' + (liftY + py).toFixed(1) + 'px, 0) rotate(' + rot + 'deg) scale(' + scale + ')';
        sheet.style.zIndex = isSel ? '25' : String(pos.z);
        sheet.style.opacity = selectedSheetIdx !== null && !isSel ? '0.68' : '1';
        sheet.classList.toggle('is-selected', isSel);
      }
    });

    if (foldStage) foldStage.classList.toggle('is-folded', isFolded);
    if (toggleFoldBtn) toggleFoldBtn.textContent = isFolded ? 'Unfold Sheets' : 'Fold Archive';
    if (foldStateLabel) foldStateLabel.textContent = isFolded ? 'FOLDED — RELEASE.ZIPR' : 'UNFOLDED — 5 SHEETS';
    if (stageHint) {
      stageHint.textContent = isFolded
        ? 'ARCHIVE SEALED · CLICK UNFOLD TO INSPECT SHEETS'
        : (selectedSheetIdx !== null ? 'INSPECTING SHEET 0' + (selectedSheetIdx + 1) + ' · CLICK AGAIN TO RELEASE' : 'CLICK ANY SHEET TO INSPECT · SCROLL TO FOLD');
    }

    if (stageByteSum) {
      if (animateMetrics) {
        tweenNumber(stageByteSum, isFolded ? 24.6 : 8.9, isFolded ? 8.9 : 24.6, 460, function (v) {
          return v.toFixed(1) + (isFolded ? ' KB PACKED' : ' KB RAW');
        });
      } else {
        stageByteSum.textContent = isFolded ? '8.9 KB PACKED' : '24.6 KB RAW';
      }
    }
  }

  if (foldStage && !prefersReducedMotion) {
    foldStage.addEventListener('pointermove', function (ev) {
      if (isFolded || ev.pointerType === 'touch') return;
      const rect = foldStage.getBoundingClientRect();
      const nx = (ev.clientX - rect.left) / rect.width - 0.5;
      const ny = (ev.clientY - rect.top) / rect.height - 0.5;
      pointerOffsetX = nx * 16;
      pointerOffsetY = ny * 12;
      applySheetPositions(false);
    });

    foldStage.addEventListener('pointerleave', function () {
      pointerOffsetX = 0;
      pointerOffsetY = 0;
      if (!isFolded) applySheetPositions(false);
    });
  }

  sheets.forEach(function (sheet, idx) {
    function handleSelect(ev) {
      ev.stopPropagation();
      if (isFolded) {
        isFolded = false;
        userPinnedFold = false;
        selectedSheetIdx = idx;
      } else {
        selectedSheetIdx = selectedSheetIdx === idx ? null : idx;
      }
      applySheetPositions(true);
    }
    sheet.addEventListener('click', handleSelect);
    sheet.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        handleSelect(ev);
      }
    });
  });

  if (foldStage) {
    foldStage.addEventListener('click', function () {
      if (selectedSheetIdx !== null && !isFolded) {
        selectedSheetIdx = null;
        applySheetPositions(false);
      }
    });
  }

  if (toggleFoldBtn) {
    toggleFoldBtn.addEventListener('click', function () {
      isFolded = !isFolded;
      userPinnedFold = isFolded;
      selectedSheetIdx = null;
      if (isFolded) triggerSealPulse();
      applySheetPositions(true);
    });
  }

  function handleScrollFold() {
    updateScrollProgress();
    if (userPinnedFold !== null) return;
    const shouldFold = window.scrollY > 155;
    if (shouldFold !== isFolded) {
      isFolded = shouldFold;
      selectedSheetIdx = null;
      if (isFolded) triggerSealPulse();
      applySheetPositions(true);
    }
  }

  /* ------------------------------------------------------------------------
     5. SECTION 02: VERBATIM AUTOMATED CI BENCHMARKS ENGINE
     ------------------------------------------------------------------------ */
  const CI_ALL_9_TESTS = [
    {
      workload: 'Mainstream .zip Extraction (Deflate Bundle)',
      size: '400 Deflate files (293.1 MiB raw)',
      time: '0.083s',
      verify: '400 files + CRC32 checksums verified (4.42× vs 7z)'
    },
    {
      workload: 'Mainstream .zip Creation (Parallel Deflate)',
      size: '3,000 source files (155.3 MiB raw)',
      time: '0.118s',
      verify: 'Passed 7z t integrity check (14.98× vs 7z)'
    },
    {
      workload: 'Clean-Room RAR5 Archive Extraction',
      size: '300 files (210.2 MiB raw, Compressed RAR5 (-ma5 -m3))',
      time: '0.056s',
      verify: '300 files + CRC32/BLAKE2sp verified (4.17× vs unrar)'
    },
    {
      workload: 'Mainstream .tar.gz Extraction (zlib-rs + Mmap)',
      size: '1,500 files (258.7 MiB raw POSIX tarball)',
      time: '0.109s',
      verify: '1,500 files extracted in-memory (3.09× vs tar+gzip)'
    },
    {
      workload: 'Nested Archive Recursive Unwrap',
      size: '5,000 nested ZIPs -> 10,000 files (351.6 MiB raw)',
      time: '0.800s',
      verify: '10,000 files matched byte-for-byte (21.36× vs 7z)'
    },
    {
      workload: 'Single-File Random Preview (Tail Index vs Solid)',
      size: 'Open + decode pkg_15/mod_14/file_1999.rs from 2,000-file archive',
      time: '0.004s',
      verify: 'O(1) binary tail directory (21.80× vs 7z)'
    },
    {
      workload: '.zipr vs .7z Packing (50% Dedup Corpus)',
      size: '2,000 files (85.7 MiB raw, BLAKE3 dedup + Zstd)',
      time: '0.052s',
      verify: '.zipr=209.7 KiB vs .7z=31.4 KiB (12.48× vs 7z)'
    },
    {
      workload: '.zipr vs .7z Full Extraction',
      size: '2,000 files (85.7 MiB raw, BLAKE3 verified)',
      time: '0.093s',
      verify: '2,000 files + 256-bit BLAKE3 verified (2.86× vs 7z)'
    },
    {
      workload: 'Zero-Copy Mmap .tar Extraction',
      size: '3,000 files (155.3 MiB raw POSIX TAR)',
      time: '0.076s',
      verify: '3,000 files extracted from mmap (3.74× vs 7z)'
    }
  ];

  const CI_CODEC_SPEEDS = [
    { codec: 'LZ4',     compLabel: '2200.3 MB/s', compPct: 53.8, decompLabel: '1409.6 MB/s', decompPct: 63.8, packed: '64.6 KB (0.4%)' },
    { codec: 'Zstd',    compLabel: '4087.1 MB/s', compPct: 100,  decompLabel: '1924.1 MB/s', decompPct: 87.1, packed: '1.6 KB (0.0%)' },
    { codec: 'Deflate', compLabel: '2964.9 MB/s', compPct: 72.5, decompLabel: '2210.3 MB/s', decompPct: 100,  packed: '111.3 KB (0.7%)' },
    { codec: 'Brotli',  compLabel: '362.6 MB/s',  compPct: 8.9,  decompLabel: '1425.4 MB/s', decompPct: 64.5, packed: '94 B (0.0%)' },
    { codec: 'BZip2',   compLabel: '6.1 MB/s',    compPct: 2.2,  decompLabel: '169.3 MB/s',  decompPct: 7.7,  packed: '8.1 KB (0.0%)' },
    { codec: 'LZMA2',   compLabel: '86.7 MB/s',   compPct: 2.2,  decompLabel: '282.8 MB/s',  decompPct: 12.8, packed: '2.6 KB (0.0%)' }
  ];

  const CI_SAFETY_TESTS = [
    { test: 'zip_unicode_spaces_empty',       behavior: 'Empty dir, 0-byte file, UTF-8 emoji & spaces round-trip' },
    { test: 'zip_duplicate_entries',          behavior: 'Duplicate ZIP entry names handled without race' },
    { test: 'zip_corrupt_crc_rejected',       behavior: 'Bitflipped CRC32 rejected by zipr verify' },
    { test: 'zip_path_traversal_blocked',     behavior: "Zip Slip '../escaped.txt' blocked" },
    { test: 'symlink_escape_blocked',         behavior: 'Pre-existing symlink subdir escape blocked' },
    { test: 'sevenz_cross_tool_extract',      behavior: '7z solid + empty entry decoded & CRC32-verified' },
    { test: 'multistream_xz_concat',          behavior: 'Concatenated multi-stream .xz decoded completely' },
    { test: 'targz_incompressible_and_empty', behavior: 'Streaming .tar.gz spaces + random + 0-byte verified' },
    { test: 'zipr_pack_verify_extract',       behavior: '.zipr pack -> verify -> extract round-trip passed' }
  ];

  function populateCiLists() {
    const allTestsContainer = document.getElementById('ciAllTestsList');
    if (allTestsContainer) {
      allTestsContainer.innerHTML = '';
      CI_ALL_9_TESTS.forEach(function (row) {
        const el = document.createElement('div');
        el.className = 'ci-ledger-row grid grid-cols-12 gap-4 items-center py-3.5 px-2 text-xs';
        el.innerHTML =
          '<span class="col-span-4 font-semibold t-ink">' + row.workload + '</span>' +
          '<span class="col-span-4 font-mono-code text-[11px] t-sec">' + row.size + '</span>' +
          '<span class="col-span-1 font-mono-code font-bold t-accent text-right">' + row.time + '</span>' +
          '<span class="col-span-3 pl-3 text-[11px] t-sec">' + row.verify + '</span>';
        allTestsContainer.appendChild(el);
      });
    }

    const codecsContainer = document.getElementById('ciCodecsList');
    if (codecsContainer) {
      codecsContainer.innerHTML = '';
      CI_CODEC_SPEEDS.forEach(function (row) {
        const el = document.createElement('div');
        el.className = 'ci-ledger-row grid grid-cols-12 gap-5 items-center py-4 px-2 text-xs';
        el.innerHTML =
          '<div class="col-span-2 font-bold t-ink text-[13px]">' + row.codec + '</div>' +
          '<div class="col-span-4">' +
            '<div class="font-mono-code text-[11px] t-ink mb-2">' + row.compLabel + '</div>' +
            '<div class="ci-meter-track"><div class="ci-meter-fill-neutral" data-ci-bar="' + row.compPct + '"></div></div>' +
          '</div>' +
          '<div class="col-span-4">' +
            '<div class="font-mono-code text-[11px] t-ink mb-2">' + row.decompLabel + '</div>' +
            '<div class="ci-meter-track"><div class="ci-meter-fill" data-ci-bar="' + row.decompPct + '"></div></div>' +
          '</div>' +
          '<div class="col-span-2 text-right font-mono-code text-[11px] t-sec">' + row.packed + '</div>';
        codecsContainer.appendChild(el);
      });
    }

    const safetyContainer = document.getElementById('ciSafetyList');
    if (safetyContainer) {
      safetyContainer.innerHTML = '';
      CI_SAFETY_TESTS.forEach(function (row) {
        const el = document.createElement('div');
        el.className = 'ci-ledger-row grid grid-cols-12 gap-4 items-center py-3.5 px-2 text-xs';
        el.innerHTML =
          '<div class="col-span-2"><span class="ci-pass-badge font-mono-code">PASS</span></div>' +
          '<div class="col-span-4 font-mono-code text-[11px] t-ink">' + row.test + '</div>' +
          '<div class="col-span-6 text-[11px] t-sec">' + row.behavior + '</div>';
        safetyContainer.appendChild(el);
      });
    }
  }

  const benchTablist = document.getElementById('benchTablist');
  const benchPillBg = document.getElementById('benchPillBg');
  const benchTabs = Array.from(document.querySelectorAll('.bench-tab'));
  const benchPanelStage = document.getElementById('benchPanelStage');
  const benchPanels = Array.from(document.querySelectorAll('[data-bench-panel]'));
  const benchmarksSection = document.getElementById('benchmarks');

  let activeBenchKey = 'throughput';
  let benchRevealed = false;

  function moveBenchUnderline(activeBtn) {
    if (!benchPillBg || !benchTablist || !activeBtn) return;
    const listRect = benchTablist.getBoundingClientRect();
    const btnRect = activeBtn.getBoundingClientRect();
    benchPillBg.style.width = btnRect.width + 'px';
    benchPillBg.style.transform = 'translateX(' + (btnRect.left - listRect.left) + 'px)';
  }

  function animateBarsInPanel(panelEl) {
    if (!panelEl) return;
    const bars = Array.from(panelEl.querySelectorAll('[data-ci-bar]'));
    bars.forEach(function (bar) {
      bar.style.width = '0%';
    });
    requestAnimationFrame(function () {
      requestAnimationFrame(function () {
        bars.forEach(function (bar) {
          bar.style.width = bar.getAttribute('data-ci-bar') + '%';
        });
      });
    });

    const nums = Array.from(panelEl.querySelectorAll('[data-ci-num]'));
    nums.forEach(function (el) {
      const target = parseFloat(el.getAttribute('data-ci-num'));
      const dec = parseInt(el.getAttribute('data-ci-dec') || '0', 10);
      const unit = el.getAttribute('data-ci-unit') || '';
      tweenNumber(el, 0, target, 560, function (v) {
        return v.toFixed(dec) + unit;
      });
    });
  }

  function animateTopKpis() {
    const kpis = Array.from(document.querySelectorAll('[data-kpi-count]'));
    kpis.forEach(function (el) {
      const target = parseFloat(el.getAttribute('data-kpi-count'));
      const dec = parseInt(el.getAttribute('data-kpi-decimals') || '2', 10);
      const suffix = el.getAttribute('data-kpi-suffix') || '';
      tweenNumber(el, 0, target, 620, function (v) {
        return v.toFixed(dec) + suffix;
      });
    });
  }

  function switchBenchView(key, animateWipe) {
    activeBenchKey = key;
    let activeBtn = null;
    benchTabs.forEach(function (btn) {
      const match = btn.getAttribute('data-bench') === key;
      btn.classList.toggle('active', match);
      btn.setAttribute('aria-selected', match ? 'true' : 'false');
      if (match) activeBtn = btn;
    });
    if (activeBtn) moveBenchUnderline(activeBtn);

    const applyPanel = function () {
      let shownPanel = null;
      benchPanels.forEach(function (panel) {
        const match = panel.getAttribute('data-bench-panel') === key;
        panel.classList.toggle('hidden', !match);
        if (match) shownPanel = panel;
      });
      if (benchRevealed && shownPanel) {
        animateBarsInPanel(shownPanel);
      }
    };

    if (animateWipe && benchPanelStage && !prefersReducedMotion) {
      benchPanelStage.classList.add('wiping');
      setTimeout(function () {
        applyPanel();
        benchPanelStage.classList.remove('wiping');
      }, 150);
    } else {
      applyPanel();
    }
  }

  benchTabs.forEach(function (btn) {
    btn.addEventListener('click', function () {
      const key = btn.getAttribute('data-bench');
      if (key === activeBenchKey) return;
      switchBenchView(key, true);
    });
  });

  populateCiLists();

  if (benchmarksSection && 'IntersectionObserver' in window) {
    const benchObserver = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting && !benchRevealed) {
            benchRevealed = true;
            animateTopKpis();
            const currentPanel = document.querySelector('[data-bench-panel="' + activeBenchKey + '"]');
            animateBarsInPanel(currentPanel);
            benchObserver.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.14 }
    );
    benchObserver.observe(benchmarksSection);
  } else {
    benchRevealed = true;
  }

  /* ------------------------------------------------------------------------
     6. SECTION 03: STICKY 2D FOLDING PIPELINE BLUEPRINT
     ------------------------------------------------------------------------ */
  const blueprintFrame = document.getElementById('blueprintFrame');
  const bpStatusText = document.getElementById('bpStatusText');
  const bpMetricText = document.getElementById('bpMetricText');
  const phaseTriggers = Array.from(document.querySelectorAll('[data-phase-trigger]'));
  const phaseBtns = Array.from(document.querySelectorAll('[data-phase-btn]'));
  const bpNodes = [
    document.getElementById('bpNode0'),
    document.getElementById('bpNode1'),
    document.getElementById('bpNode2'),
    document.getElementById('bpNode3')
  ];

  function setSequencePhase(phase) {
    if (!blueprintFrame) return;
    blueprintFrame.setAttribute('data-phase', String(phase));

    phaseTriggers.forEach(function (el) {
      el.classList.toggle('active', Number(el.getAttribute('data-phase-trigger')) === phase);
    });
    phaseBtns.forEach(function (btn) {
      btn.classList.toggle('active', Number(btn.getAttribute('data-phase-btn')) === phase);
    });

    const phase2Widths = ['76%', '58%', '84%', '66%'];

    if (phase === 1) {
      bpStatusText.textContent = 'STAGE 01 · INDEXING 4 FILE ENTRIES';
      bpMetricText.textContent = 'ZERO-COPY METADATA';
      bpNodes.forEach(function (node) {
        if (!node) return;
        node.style.transform = 'translate3d(0, 0px, 0)';
        node.style.width = 'calc(100% - 48px)';
        node.style.opacity = '1';
        node.style.borderColor = '';
      });
    } else if (phase === 2) {
      bpStatusText.textContent = 'STAGE 02 · FOLDING SIMD STREAMS';
      bpMetricText.textContent = 'PARALLEL DEFLATE + ZSTD';
      bpNodes.forEach(function (node, idx) {
        if (!node) return;
        const compressY = (1.5 - idx) * 28;
        node.style.transform = 'translate3d(0, ' + compressY + 'px, 0)';
        node.style.width = phase2Widths[idx];
        node.style.opacity = '1';
        node.style.borderColor = 'var(--accent)';
      });
    } else {
      bpStatusText.textContent = 'STAGE 03 · ARCHIVE SEALED';
      bpMetricText.textContent = 'PORTABLE .ZIPR OUTPUT';
      bpNodes.forEach(function (node, idx) {
        if (!node) return;
        const centerY = (1.5 - idx) * 62;
        node.style.transform = 'translate3d(0, ' + centerY + 'px, 0)';
        node.style.width = 'calc(100% - 48px)';
        node.style.opacity = '0';
      });
    }
  }

  phaseTriggers.forEach(function (el) {
    const p = Number(el.getAttribute('data-phase-trigger'));
    el.addEventListener('click', function () { setSequencePhase(p); });
    el.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        setSequencePhase(p);
      }
    });
  });

  phaseBtns.forEach(function (btn) {
    btn.addEventListener('click', function () {
      setSequencePhase(Number(btn.getAttribute('data-phase-btn')));
    });
  });

  if ('IntersectionObserver' in window) {
    const phaseObserver = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            setSequencePhase(Number(entry.target.getAttribute('data-phase-trigger')));
          }
        });
      },
      { rootMargin: '-38% 0px -38% 0px', threshold: 0.1 }
    );
    phaseTriggers.forEach(function (el) { phaseObserver.observe(el); });
  }

  /* ------------------------------------------------------------------------
     7. SECTION 05: GLIDING PILL COMMAND SWITCHER (REAL ZIPR COMMANDS)
     ------------------------------------------------------------------------ */
  const CMD_MODES = {
    clone: {
      title: 'SHELL — RELEASE BINARY',
      raw: 'git clone https://github.com/ARYAN007H/zipR.git\ncd zipR\ncargo build --release',
      html: '<span class="code-prompt">$</span> git clone https://github.com/ARYAN007H/zipR.git\n<span class="code-prompt">$</span> cd zipR\n<span class="code-prompt">$</span> cargo build --release'
    },
    install: {
      title: 'CARGO — INSTALL DIRECT FROM GIT',
      raw: 'cargo install --git https://github.com/ARYAN007H/zipR.git',
      html: '<span class="code-prompt">$</span> cargo install --git https://github.com/ARYAN007H/zipR.git'
    },
    run: {
      title: 'ZIPR CLI — PACK, PREVIEW & EXTRACT',
      raw: 'zipr pack -f zip ./src release.zip\nzipr preview release.zipr pkg_15/mod_14/file_1999.rs\nzipr extract release.zip',
      html: '<span class="code-prompt">$</span> zipr pack -f zip ./src release.zip\n<span class="code-prompt">$</span> zipr preview release.zipr pkg_15/mod_14/file_1999.rs\n<span class="code-prompt">$</span> zipr extract release.zip'
    }
  };

  const cmdTablist = document.getElementById('cmdTablist');
  const cmdPillBg = document.getElementById('cmdPillBg');
  const cmdTabs = Array.from(document.querySelectorAll('.cmd-tab'));
  const cmdPlateTitle = document.getElementById('cmdPlateTitle');
  const cmdPanelInner = document.getElementById('cmdPanelInner');
  const cmdCodeText = document.getElementById('cmdCodeText');
  const copyCmdBtn = document.getElementById('copyCmdBtn');
  let activeCmdKey = 'clone';

  function moveCmdPill(activeBtn) {
    if (!cmdPillBg || !cmdTablist || !activeBtn) return;
    const listRect = cmdTablist.getBoundingClientRect();
    const btnRect = activeBtn.getBoundingClientRect();
    cmdPillBg.style.width = btnRect.width + 'px';
    cmdPillBg.style.transform = 'translateX(' + (btnRect.left - listRect.left - 4) + 'px)';
  }

  cmdTabs.forEach(function (tab) {
    tab.addEventListener('click', function () {
      const key = tab.getAttribute('data-cmd-tab');
      if (!CMD_MODES[key] || key === activeCmdKey) return;
      activeCmdKey = key;

      cmdTabs.forEach(function (t) {
        const active = t === tab;
        t.classList.toggle('active', active);
        t.setAttribute('aria-selected', active ? 'true' : 'false');
      });
      moveCmdPill(tab);

      if (cmdPanelInner && !prefersReducedMotion) {
        cmdPanelInner.classList.add('wiping');
        setTimeout(function () {
          cmdPlateTitle.textContent = CMD_MODES[key].title;
          cmdCodeText.innerHTML = '<code>' + CMD_MODES[key].html + '</code>';
          cmdPanelInner.classList.remove('wiping');
        }, 135);
      } else {
        cmdPlateTitle.textContent = CMD_MODES[key].title;
        cmdCodeText.innerHTML = '<code>' + CMD_MODES[key].html + '</code>';
      }
    });
  });

  if (copyCmdBtn) {
    copyCmdBtn.addEventListener('click', function () {
      safeCopyText(CMD_MODES[activeCmdKey].raw);
    });
  }

  /* ------------------------------------------------------------------------
     8. SCROLL SECTION TRACKING & EDITORIAL CURTAIN REVEALS
     ------------------------------------------------------------------------ */
  const sectionIds = ['folio-hero', 'benchmarks', 'sequence', 'ledger', 'acquire'];

  if ('IntersectionObserver' in window) {
    const navObserver = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            setActiveNav(entry.target.id);
          }
        });
      },
      { rootMargin: '-32% 0px -52% 0px', threshold: 0.02 }
    );
    sectionIds.forEach(function (id) {
      const sec = document.getElementById(id);
      if (sec) navObserver.observe(sec);
    });

    const revealObserver = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            entry.target.classList.add('in-view');
            revealObserver.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.14 }
    );
    document.querySelectorAll('.curtain-reveal, .curtain-wipe-x').forEach(function (el) {
      revealObserver.observe(el);
    });
  } else {
    document.querySelectorAll('.curtain-reveal, .curtain-wipe-x').forEach(function (el) {
      el.classList.add('in-view');
    });
  }

  /* ------------------------------------------------------------------------
     9. LIVE PUBLIC GITHUB API HYDRATION (ZERO TOKENS IN CLIENT CODE)
     ------------------------------------------------------------------------ */
  function formatDateShort(iso) {
    if (!iso) return 'Dec 2026';
    try {
      const d = new Date(iso);
      return d.toLocaleDateString('en-US', { month: 'short', year: 'numeric' });
    } catch (e) {
      return 'Dec 2026';
    }
  }

  function decodeBase64Utf8(b64) {
    try {
      const bin = atob(b64.replace(/\s/g, ''));
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return new TextDecoder('utf-8').decode(bytes);
    } catch (e) {
      return '';
    }
  }

  async function hydrateFromGitHub() {
    try {
      const [repoRes, relRes, cargoRes] = await Promise.allSettled([
        fetch(API_BASE, { headers: { Accept: 'application/vnd.github+json' } }),
        fetch(API_BASE + '/releases/latest', { headers: { Accept: 'application/vnd.github+json' } }),
        fetch(API_BASE + '/contents/Cargo.toml', { headers: { Accept: 'application/vnd.github+json' } })
      ]);

      if (repoRes.status === 'fulfilled' && repoRes.value.ok) {
        const repo = await repoRes.value.json();
        const lang = repo.language || 'Rust';
        const stars = typeof repo.stargazers_count === 'number' ? repo.stargazers_count : 0;
        const forks = typeof repo.forks_count === 'number' ? repo.forks_count : 0;
        const updated = formatDateShort(repo.pushed_at || repo.updated_at);

        document.getElementById('heroLang').textContent = lang.toUpperCase();
        document.getElementById('statLang').textContent = lang;
        document.getElementById('statStars').textContent = String(stars);
        document.getElementById('specLang').textContent = lang;
        document.getElementById('specStarsForks').textContent = stars + ' ★ / ' + forks + ' forks';
        document.getElementById('specUpdated').textContent = updated;
        document.getElementById('heroDate').textContent = updated.toUpperCase();
        if (repo.license && repo.license.spdx_id && repo.license.spdx_id !== 'NOASSERTION') {
          document.getElementById('specLicense').textContent = repo.license.spdx_id;
        }
        if (repo.description && repo.description.trim()) {
          document.getElementById('specDescription').textContent = repo.description.trim();
        }
        document.getElementById('apiSyncNote').textContent = 'LIVE · SYNCED';
      }

      if (relRes.status === 'fulfilled' && relRes.value.ok) {
        const rel = await relRes.value.json();
        const tag = rel.tag_name || 'v0.2.0';
        document.getElementById('headerTag').textContent = tag;
        document.getElementById('heroVersionBadge').textContent = tag;
        document.getElementById('statRelease').textContent = tag;
        document.getElementById('specTag').textContent = tag;

        const primaryLink = document.getElementById('primaryReleaseLink');
        const primaryLabel = document.getElementById('primaryReleaseLabel');
        if (Array.isArray(rel.assets) && rel.assets.length > 0 && rel.assets[0].browser_download_url) {
          primaryLink.href = rel.assets[0].browser_download_url;
          primaryLabel.textContent = 'Download ' + rel.assets[0].name;
        } else if (rel.html_url) {
          primaryLink.href = rel.html_url;
          primaryLabel.textContent = 'Release Notes (' + tag + ')';
        }
      }

      if (cargoRes.status === 'fulfilled' && cargoRes.value.ok) {
        const cargoJson = await cargoRes.value.json();
        if (cargoJson && cargoJson.content) {
          const toml = decodeBase64Utf8(cargoJson.content);
          const depBlock = toml.split('[workspace.dependencies]')[1] || toml.split('[dependencies]')[1];
          if (depBlock) {
            const sectionBody = depBlock.split(/\n\[/)[0];
            const crates = sectionBody
              .split('\n')
              .map(function (l) { return l.trim(); })
              .filter(function (l) { return l && !l.startsWith('#') && l.includes('='); })
              .map(function (l) { return l.split('=')[0].trim(); })
              .slice(0, 8);

            if (crates.length > 0) {
              const list = document.getElementById('cargoCratesList');
              list.innerHTML = '';
              crates.forEach(function (name) {
                const pill = document.createElement('span');
                pill.className = 'crate-pill';
                pill.textContent = name;
                list.appendChild(pill);
              });
            }
          }
        }
      }
    } catch (err) {
      /* Static fallback telemetry remains crisp and truthful */
    }
  }

  /* ------------------------------------------------------------------------
     10. INITIALIZE ON LOAD
     ------------------------------------------------------------------------ */
  function initPage() {
    applySheetPositions(false);
    setSequencePhase(1);
    updateScrollProgress();

    requestAnimationFrame(function () {
      document.body.classList.add('hero-ready');
      const activeNav = document.querySelector('.nav-item.active');
      if (activeNav) moveNavSlider(activeNav);
      const activeBench = document.querySelector('.bench-tab.active');
      if (activeBench) moveBenchUnderline(activeBench);
      const activeCmd = document.querySelector('.cmd-tab.active');
      if (activeCmd) moveCmdPill(activeCmd);
    });

    window.addEventListener('scroll', handleScrollFold, { passive: true });
    window.addEventListener('resize', function () {
      applySheetPositions(false);
      const activeNav = document.querySelector('.nav-item.active');
      if (activeNav) moveNavSlider(activeNav);
      const activeBench = document.querySelector('.bench-tab.active');
      if (activeBench) moveBenchUnderline(activeBench);
      const activeCmd = document.querySelector('.cmd-tab.active');
      if (activeCmd) moveCmdPill(activeCmd);
    });

    hydrateFromGitHub();
  }

  if (document.readyState === 'complete') {
    initPage();
  } else {
    window.addEventListener('load', initPage);
  }
})();
