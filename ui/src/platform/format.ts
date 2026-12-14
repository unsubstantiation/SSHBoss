/**
 * Byte counts for display. The UI uses two conventions, each locked by tests:
 *
 * - `binary: true` labels transfers and monitor readings KiB/MiB/... with fixed
 *   decimals and no locale. This is what the transfer strip and monitor show.
 * - the default labels dialog and listing sizes B/KB/MB/GB in the page locale,
 *   with one decimal below GB and two from GB up. It stops at GB.
 *
 * Both step by 1024. Returns '' for a missing or invalid count.
 */
export interface ByteFormatOptions {
  binary?: boolean;
  locale?: string;
}

const BINARY_UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
const SHORT_UNITS = ['KB', 'MB', 'GB'];

export function formatByteCount(bytes: unknown, options: ByteFormatOptions = {}): string {
  if (bytes === null || bytes === undefined) return '';
  const value = Number(bytes);
  if (!Number.isFinite(value) || value < 0) return '';

  if (options.binary) {
    let scaled = value; let unit = 0;
    while (scaled >= 1024 && unit < BINARY_UNITS.length - 1) { scaled /= 1024; unit++; }
    return `${scaled.toFixed(unit ? 1 : 0)} ${BINARY_UNITS[unit]}`;
  }

  if (value < 1024) return value + ' B';
  let scaled = value / 1024; let unit = 0;
  while (scaled >= 1024 && unit < SHORT_UNITS.length - 1) { scaled /= 1024; unit++; }
  const digits = unit < 2 ? 1 : 2;
  return scaled.toLocaleString(options.locale || undefined, {
    minimumFractionDigits: digits, maximumFractionDigits: digits, useGrouping: false,
  }) + ' ' + SHORT_UNITS[unit];
}
