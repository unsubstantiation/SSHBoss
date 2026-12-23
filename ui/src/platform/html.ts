/** Escapes text for use inside HTML element content or a double-quoted attribute. */
export function escapeHtml(text: unknown): string {
  return String(text === null || text === undefined ? '' : text)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

/** The tab-button shape every tab strip toggles. */
export interface TabStripElement {
  classList: { toggle(name: string, force?: boolean): unknown };
  setAttribute(name: string, value: string): unknown;
}

/**
 * Marks one tab button as chosen: the `active` class carries the styling and
 * `aria-selected` the accessibility state. The site form, the preferences
 * dialog and the mobile bottom nav each spelled this pair out before.
 */
export function setTabButtonActive(button: TabStripElement, active: boolean): void {
  button.classList.toggle('active', active);
  button.setAttribute('aria-selected', active ? 'true' : 'false');
}

/**
 * Shows one tab pane of a button/pane id pair map and hides the rest. The
 * site form and the preferences dialog each carried an identical copy of
 * this walk; only their id maps differ.
 */
export function activateTabPane<E extends TabStripElement>(
  find: (id: string) => E | null,
  tabs: Record<string, readonly [string, string]>,
  name: string,
): void {
  Object.entries(tabs).forEach(([key, [buttonId, paneId]]) => {
    const active = key === name;
    const button = find(buttonId);
    if (button) setTabButtonActive(button, active);
    const pane = find(paneId);
    if (pane) pane.classList.toggle('active', active);
  });
}

/** Sets `checked` on every checkbox matching `selector` (a list's Select all / Select none buttons). */
export function setCheckboxesChecked(doc: Document, selector: string, checked: boolean): void {
  doc.querySelectorAll<HTMLInputElement>(selector).forEach((box) => {
    box.checked = checked;
  });
}

/**
 * Reads one `data-*` value from every checkbox matching `selector` (usually a
 * checked filter such as `#backupSessionList input[type="checkbox"]:checked`).
 * A missing attribute reads as the empty string, matching the callers' `|| ''`.
 */
export function checkedCheckboxData(
  doc: Document,
  selector: string,
  datasetKey: string,
): string[] {
  return Array.from(doc.querySelectorAll<HTMLInputElement>(selector)).map(
    (box) => box.dataset[datasetKey] || '',
  );
}

/**
 * Shows the octal permissions row only while the sibling select asks for
 * explicit mode entry. The Keep-Up-To-Date and synchronization dialogs
 * each carried this pair before.
 */
export function syncModePermissionsRow(
  select: { value: string } | null | undefined,
  row: { style: { display: string } } | null | undefined,
): void {
  if (!select || !row) {
    return;
  }
  row.style.display = select.value === 'mode' ? '' : 'none';
}
