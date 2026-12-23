/**
 * Pane listing entry helpers shared by the page's file panes and dialogs:
 * link/broken-link predicates, displayed modification dates and sort times.
 */

export interface ListingEntryLike {
  name?: string;
  is_dir?: boolean;
  is_symlink?: boolean;
  broken_link?: boolean;
  mtime?: number;
  date?: string;
}

export function isSymlinkEntry(entry: ListingEntryLike | null | undefined): boolean {
  return Boolean(entry?.is_symlink);
}

export function isBrokenEntry(entry: ListingEntryLike | null | undefined): boolean {
  return Boolean(entry?.broken_link);
}

export function formatEntryDate(
  entry: ListingEntryLike | null | undefined,
  locale?: string,
): string {
  if (!entry) return '';
  if (entry.date) return String(entry.date);
  if (typeof entry.mtime === 'number' && entry.mtime > 0) {
    return new Date(entry.mtime * 1000).toLocaleString(locale);
  }
  return '';
}

export function entrySortTime(entry: ListingEntryLike | null | undefined): number {
  if (!entry) return 0;
  if (typeof entry.mtime === 'number' && Number.isFinite(entry.mtime)) return entry.mtime * 1000;
  if (entry.date) {
    const parsed = Date.parse(String(entry.date));
    if (Number.isFinite(parsed)) return parsed;
  }
  return 0;
}
