/**
 * Pure domain logic for zipR GitHub Pages benchmark instrument,
 * CLI command workbench, and 59-format capability matrix.
 */

export const CATEGORY_LABELS = {
  ALL: 'All formats',
  ParallelNextGen: 'Next-gen (.zipr)',
  CoreArchive: 'Archives',
  CompressionStream: 'Streams',
  InstallerAndPackage: 'Installers & packages',
  ExecutableAndBinary: 'Binaries',
  DiskAndFilesystem: 'Disk & filesystems',
};

export const SUPPORT_LABELS = {
  ALL: 'All tiers',
  Full: 'Full read/write',
  ExtractOnly: 'Extract only',
  IdentifyOnly: 'Identify only',
};

export function filterFormats(formats, category = 'ALL', query = '') {
  const q = query.trim().toLowerCase();
  return formats.filter((item) => {
    if (category !== 'ALL' && item.category !== category) {
      return false;
    }
    if (!q) {
      return true;
    }
    const haystack = [
      item.name,
      item.id,
      item.support || '',
      item.notes || '',
      ...(item.extensions || []),
    ]
      .join(' ')
      .toLowerCase();
    return haystack.includes(q);
  });
}

export function filterFormatsBySupportAndCategory(
  formats,
  support = 'ALL',
  category = 'ALL',
  query = '',
) {
  const scoped =
    support === 'ALL'
      ? formats
      : formats.filter((item) => item.support === support);
  return filterFormats(scoped, category, query);
}

export function countByCategory(formats) {
  const counts = { ALL: formats.length };
  for (const item of formats) {
    counts[item.category] = (counts[item.category] || 0) + 1;
  }
  return counts;
}

export function countBySupport(formats) {
  const counts = { ALL: formats.length, Full: 0, ExtractOnly: 0, IdentifyOnly: 0 };
  for (const item of formats) {
    if (item.support && Object.hasOwn(counts, item.support)) {
      counts[item.support] += 1;
    } else if (item.support) {
      counts[item.support] = (counts[item.support] || 0) + 1;
    }
  }
  return counts;
}

export function computeBarWidths(sevenzSec, ziprSec) {
  const maxVal = Math.max(sevenzSec, ziprSec, 0.001);
  const sevenzPct = Math.max(2, Math.round((sevenzSec / maxVal) * 100));
  const ziprPct = Math.max(2, Math.round((ziprSec / maxVal) * 100));
  return { sevenzPct, ziprPct };
}

export function formatSeconds(sec) {
  if (typeof sec !== 'number' || Number.isNaN(sec)) return '—';
  return `${sec.toFixed(3)}s`;
}

export function formatThroughput(mibPerSec) {
  if (typeof mibPerSec !== 'number' || Number.isNaN(mibPerSec)) return '—';
  if (mibPerSec >= 1024) {
    return `${(mibPerSec / 1024).toFixed(2)} GiB/s`;
  }
  return `${mibPerSec.toFixed(1)} MiB/s`;
}

export function computeCgroupCeilingPct(vmHwmMib, ceilingMib = 128) {
  if (typeof vmHwmMib !== 'number' || Number.isNaN(vmHwmMib) || ceilingMib <= 0) {
    return 2;
  }
  return Math.max(2, Math.min(100, (vmHwmMib / ceilingMib) * 100));
}

export function filterWorkbenchEntries(entries, query = '') {
  const q = query.trim().toLowerCase();
  if (!q) return entries;
  return entries.filter((entry) => {
    const text = `${entry.name} ${entry.codec || ''} ${entry.size || ''}`.toLowerCase();
    return text.includes(q);
  });
}

export function formatRatioPct(rawBytes, packedBytes) {
  if (!rawBytes || rawBytes <= 0) return '100%';
  const pct = Math.round((packedBytes / rawBytes) * 100);
  return `${pct}%`;
}

export function computeCodecBarWidth(rateMbS, maxRate) {
  if (!maxRate || maxRate <= 0) return 4;
  return Math.max(4, Math.round((rateMbS / maxRate) * 100));
}

export function buildCliCommand(preset, opts = {}) {
  const useShort = Boolean(opts.shortAliases);
  const recursive = Boolean(opts.recursive);
  const strip = Boolean(opts.stripComponents);
  const lowRam = Boolean(opts.lowRam);
  const overwrite = Boolean(opts.overwrite);

  const threadFlag = lowRam ? ['--threads', '2'] : [];

  const sub = (shortName, fullName) => (useShort ? shortName : fullName);

  switch (preset) {
    case 'pack': {
      const parts = ['zipr', ...threadFlag, sub('a', 'pack'), './src', 'release.zipr', '--codec', 'zstd'];
      return parts.join(' ');
    }
    case 'verify': {
      const parts = ['zipr', ...threadFlag, sub('t', 'verify'), 'archive.zip'];
      return parts.join(' ');
    }
    case 'preview': {
      const parts = ['zipr', ...threadFlag, sub('p', 'preview'), 'backup.zipr', 'src/main.rs'];
      return parts.join(' ');
    }
    case 'lowram': {
      const parts = ['zipr', '--threads', '2', sub('x', 'extract'), 'dataset.zipr', '-o', './out'];
      if (overwrite) parts.push('-y');
      return parts.join(' ');
    }
    case 'stdin': {
      return `printf '%s' "$ZIPR_PW" | zipr ${sub('t', 'verify')} --password-stdin secret.zipr`;
    }
    case 'compound': {
      const parts = ['zipr', ...threadFlag, sub('x', 'extract')];
      if (recursive) parts.push('-r');
      if (strip) parts.push('--strip-components', '1');
      if (overwrite) parts.push('-y');
      parts.push('release.tar.zst', '-o', './out');
      return parts.join(' ');
    }
    case 'extract':
    default: {
      const parts = ['zipr', ...threadFlag, sub('x', 'extract')];
      if (recursive) parts.push('-r');
      if (strip) parts.push('--strip-components', '1');
      if (overwrite) parts.push('-y');
      parts.push('archive.zip', '-o', './out');
      return parts.join(' ');
    }
  }
}

export function exampleCommandForFormat(format) {
  const ext = (format?.extensions && format.extensions[0]) || 'bin';
  if (format?.support === 'Full') {
    if (format.id === 'Zipr') return 'zipr a ./folder archive.zipr --codec zstd';
    if (format.id === 'Gzip') return 'zipr a ./folder bundle.tar.gz -l 6';
    if (format.id === 'Zstd') return 'zipr a ./folder bundle.tar.zst -l 3';
    return `zipr a ./folder archive.${ext}`;
  }
  if (format?.support === 'ExtractOnly') {
    if (format.id === 'Rar4' || format.id === 'Rar5') {
      return `zipr x bundle.${ext} -o ./out`;
    }
    return `zipr x sample.${ext} -o ./out`;
  }
  return `zipr l image.${ext}   # identify-only header detection`;
}

export function recommendedCommandForDetected(format, filename) {
  const safeName = `"${String(filename || 'file').replace(/(["\\$`])/g, '\\$1')}"`;
  if (!format) {
    return `zipr l ${safeName}   # inspect headers`;
  }
  if (format.support === 'Full' || format.support === 'ExtractOnly') {
    return `zipr x ${safeName} -o ./out`;
  }
  return `zipr l ${safeName}   # identify-only`;
}

export function formatSecondsPrecise(sec) {
  if (typeof sec !== 'number' || Number.isNaN(sec)) return '—';
  if (sec < 0.01) return `${sec.toFixed(4)}s`;
  return `${sec.toFixed(3)}s`;
}
