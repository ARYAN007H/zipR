/**
 * Pure domain logic for zipR GitHub Pages benchmark explorer, GPUI workbench simulator, and 59-format ledger.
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
      item.notes || '',
      ...(item.extensions || []),
    ]
      .join(' ')
      .toLowerCase();
    return haystack.includes(q);
  });
}

export function countByCategory(formats) {
  const counts = { ALL: formats.length };
  for (const item of formats) {
    counts[item.category] = (counts[item.category] || 0) + 1;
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
