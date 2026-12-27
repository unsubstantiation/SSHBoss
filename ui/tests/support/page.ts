import type { DOMWindow } from 'jsdom';

import * as core from '#core';

/**
 * How the tests see the page's DOM.
 *
 * The page is plain HTML, so nothing ties an id to an element type, and
 * `lib.dom` types every lookup as a possibly missing element without form
 * fields. These types say instead that a lookup finds the element and that the
 * element may be a form control. A lookup that finds nothing still returns null
 * and fails the test at the line that uses it, so an assertion about an absent
 * element can compare with null as usual.
 */
export interface PageLookups {
  getElementById(id: string): PageElement;
  /** Names the element type for code that asks for a specific one. */
  getElementById<E extends HTMLElement>(id: string): E;
  querySelector(selectors: string): PageElement;
  querySelectorAll(selectors: string): NodeListOf<PageElement>;
}

type OptionElement = { hidden: boolean } & HTMLOptionElement;

type FormControl = {
  readonly options: HTMLCollectionOf<OptionElement>;
  readonly selectedOptions: HTMLCollectionOf<OptionElement>;
  selectedIndex: number;
  /** Set on `<details>`. */
  open: boolean;
} & Pick<HTMLInputElement,
  'value' | 'checked' | 'disabled' | 'placeholder' | 'type' | 'name' | 'minLength' | 'maxLength' | 'readOnly' | 'files' | 'select'>;

export type PageElement = Omit<PageLookups, 'getElementById'> & {
  readonly children: HTMLCollectionOf<PageElement>;
  readonly parentElement: PageElement;
  readonly firstElementChild: PageElement;
  readonly lastElementChild: PageElement;
  readonly previousElementSibling: PageElement;
  readonly nextElementSibling: PageElement;
  closest(selectors: string): PageElement;
  readonly textContent: string;
  hidden: boolean;
} & FormControl & HTMLElement;

export type PageDocument = PageLookups & {
  readonly body: PageElement;
  readonly activeElement: PageElement;
} & Document;

/** The built page's window. Functions `app.ts` installs on it resolve to `any`. */
export type PageWindow = {
  readonly document: PageDocument;
  SSHBossCore: typeof import('#core');
  /** Reaches the page script's own variables, such as its `state`. */
  eval(source: string): any;
} & DOMWindow;

/** Installs the shared core global the way the built page's footer does. */
export function installCoreGlobal(host: object): void {
  core.installWindowGlobals(host, core);
}

/** The same document, typed for the tests. */
export function pageDocument(source: { window: DOMWindow } | Document): PageDocument {
  return ('window' in source ? source.window.document : source) as PageDocument;
}

/** jsdom has no canvas. This types a test's drawing recorder as the real context. */
export function fakeContext(create: () => unknown): HTMLCanvasElement['getContext'] {
  return create as HTMLCanvasElement['getContext'];
}

/** A `DesktopInputEvent` read across its variants: absent fields are undefined. */
export interface RecordedInput {
  type: string;
  down?: boolean;
  code?: string;
  key?: string;
  button?: number;
  text?: string;
  x?: number;
  y?: number;
  width?: number;
  height?: number;
}

/** Node's globals, for tests that lend Node a browser global and take it back. */
export const nodeGlobals = globalThis as Record<string, any>;
