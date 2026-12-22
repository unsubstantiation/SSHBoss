/**
 * Shared browser-side localization catalog.
 *
 * One implementation normalizes BCP-47/POSIX locale tags, substitutes
 * `{placeholder}` values in a single pass, and selects plural forms with the
 * browser's CLDR rules. The page and the core bundle both use it, so a catalog
 * added to `locales/` is supported without a second registry of language codes.
 */

export type LocaleCode = string;

export interface UnifiedLocaleFile {
  cli: Record<string, string>;
  gui: Record<string, string>;
}

export type LocaleBundles = Record<string, Record<string, string>>;

/** Shipped codes, used only when normalizing without a bundle at hand. */
const SHIPPED_LOCALES: readonly string[] = ['de', 'en', 'es', 'fr'];

function normalizeLocaleTag(
  raw: string | null | undefined,
  supported: readonly string[],
): string | null {
  if (!raw) {
    return null;
  }
  const cleaned = raw.split(/[.@]/)[0]?.trim().replace(/-/g, '_') ?? '';
  if (!cleaned) {
    return null;
  }
  const lower = cleaned.toLowerCase();
  const exact = supported.find(code => code.toLowerCase() === lower);
  if (exact) {
    return exact;
  }
  const base = lower.split('_')[0] ?? '';
  return supported.find(code => code === base) ?? null;
}

/** Resolves a locale to a shipped code, falling back to English. */
export function normalizeLocale(
  raw: string | null | undefined,
  supported: readonly string[] = SHIPPED_LOCALES,
): LocaleCode {
  return normalizeLocaleTag(raw, supported) ?? 'en';
}

export function interpolate(
  template: string,
  values?: Record<string, unknown>,
): string {
  if (!values) {
    return template;
  }
  return template.replace(/\{([a-z]+)\}/g, (whole, key: string) => {
    if (Object.prototype.hasOwnProperty.call(values, key)) {
      return String(values[key]);
    }
    return whole;
  });
}

export class I18nCatalog {
  private readonly bundles: LocaleBundles;
  private readonly supported: readonly string[];
  private active: LocaleCode;
  private pluralRules: Intl.PluralRules;

  public constructor(bundles: LocaleBundles) {
    this.bundles = bundles;
    this.supported = Object.keys(bundles).sort();
    this.active = this.resolve('en') ?? 'en';
    this.pluralRules = new Intl.PluralRules(this.localeTag());
  }

  /** Shipped locale codes, in sorted order. */
  public get supportedLocales(): readonly string[] {
    return this.supported;
  }

  public get locale(): LocaleCode {
    return this.active;
  }

  /** Resolves a locale tag to a shipped code, or null when none matches. */
  public resolve(raw: string | null | undefined): LocaleCode | null {
    return normalizeLocaleTag(raw, this.supported);
  }

  public setLocale(locale: string | null | undefined): LocaleCode {
    const next = this.resolve(locale) ?? this.resolve('en') ?? 'en';
    if (next !== this.active) {
      this.active = next;
      this.pluralRules = new Intl.PluralRules(this.localeTag());
    }
    return this.active;
  }

  public t(message: unknown, values?: Record<string, unknown>): string {
    // Most callers pass a literal or a catalog key, but a few translate a
    // value that came from a payload - a transfer's type or status, say.
    // 'undefined.replace' threw out of the render that was drawing it, so
    // one undescribed task emptied the whole transfer queue.
    const key = message === null || message === undefined ? '' : String(message);
    const template = this.bundles[this.active]?.[key] ?? key;
    // Replacement values are literal data, never HTML, code or more templates.
    return interpolate(template, values);
  }

  public tn(
    singular: string,
    plural: string,
    count: number,
    values?: Record<string, unknown>,
  ): string {
    const chosen = this.pluralRules.select(count) === 'one' ? singular : plural;
    return this.t(chosen, { ...values, count });
  }

  private localeTag(): string {
    return this.active.replace(/_/g, '-');
  }
}
