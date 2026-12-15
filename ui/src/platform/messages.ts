/**
 * Page message helpers shared by the page and its controllers.
 */

export type TranslateFn = (key: string, params?: Record<string, unknown>) => string;

/** Labels a local or remote side using the caller's translator. */
export function sideLabel(side: string, t: TranslateFn): string {
  return side === 'local' ? t('Local') : t('Remote');
}

/**
 * Translates a synchronization reason, including the "<reason> (N against M
 * bytes)" shape produced by the backend, which needs both the explanation and
 * the size summary translated.
 */
export function translateReason(reason: unknown, t: TranslateFn): string {
  const parts = /^(.*) \((\d+) against (\d+) bytes\)$/.exec(String(reason || ''));
  return parts && parts[1] !== undefined
    ? t('{reason} ({source} against {target} bytes)', {
      reason: t(parts[1]),
      source: parts[2] ?? '',
      target: parts[3] ?? '',
    })
    : t(String(reason || ''));
}

/**
 * Keeps server/OS diagnostics verbatim, but never replaces a translated UI
 * explanation with opaque backend output. Exact catalogued diagnostics can be
 * translated without interpreting names or arbitrary substrings.
 */
export function errorMessage(detail: unknown, fallback: string, t: TranslateFn): string {
  const translated = detail ? t(String(detail)) : '';
  return !translated || translated === fallback ? fallback : fallback + '\n' + translated;
}
