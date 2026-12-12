/** Search the live application menus without duplicating their handlers or state. */
export interface ActionCenterDeps {
  doc: Document;
  t(message: string): string;
  openModal(id: string): void;
  closeModal(id: string): void;
  closeMenus(): void;
}

type Action = { button: HTMLButtonElement; group: string; section: string; label: string; shortcut: string };

export function createActionCenter({ doc, t, openModal, closeModal, closeMenus }: ActionCenterDeps) {
  const modal = doc.getElementById('actionCenterModal')!;
  const input = doc.getElementById('actionCenterSearch') as HTMLInputElement;
  const filters = doc.getElementById('actionCenterFilters')!;
  const results = doc.getElementById('actionCenterResults')!;
  const status = doc.getElementById('actionCenterStatus')!;
  let previousFocus: HTMLElement | null = null;
  let activeGroup = '';
  let actions: Action[] = [];

  function available(button: HTMLButtonElement): boolean {
    // Menu dropdowns themselves are closed while this dialog is open. Only
    // respect explicit capability visibility, not the closed menu's CSS.
    return !button.disabled && button.getAttribute('aria-disabled') !== 'true' &&
      !button.hidden && button.style.display !== 'none' &&
      !button.closest('[hidden]');
  }

  function collect(): Action[] {
    const found: Action[] = [];
    for (const group of doc.querySelectorAll<HTMLElement>('.menu-bar .menu-group')) {
      const name = group.querySelector<HTMLElement>('.menu-item')?.textContent?.trim() || '';
      const menu = group.querySelector<HTMLElement>('.menu-dropdown');
      if (!name || !menu || group.hidden || group.style.display === 'none') continue;
      let section = '';
      for (const child of Array.from(menu.children)) {
        if (child.classList.contains('menu-section-title')) section = child.textContent?.trim() || '';
        if (child.tagName !== 'BUTTON') continue;
        const button = child as HTMLButtonElement;
        if (!available(button)) continue;
        const copy = button.cloneNode(true) as HTMLButtonElement;
        const shortcut = copy.querySelector('.shortcut')?.textContent?.trim() || '';
        copy.querySelectorAll('.shortcut').forEach(node => node.remove());
        const label = copy.textContent?.trim() || '';
        if (label) found.push({ button, group: name, section, label, shortcut });
      }
    }
    return found;
  }

  function renderFilters(): void {
    filters.replaceChildren();
    for (const group of ['', ...new Set(actions.map(action => action.group))]) {
      const button = doc.createElement('button');
      button.type = 'button';
      button.className = 'action-center-filter';
      button.textContent = group || t('All actions');
      button.setAttribute('aria-pressed', String(activeGroup === group));
      button.addEventListener('click', () => {
        activeGroup = group;
        render();
        filters.querySelector<HTMLButtonElement>('[aria-pressed="true"]')?.focus();
      });
      filters.append(button);
    }
  }

  function closeActionCenter(restore = true): void {
    closeModal('actionCenterModal');
    if (restore && previousFocus?.isConnected) previousFocus.focus();
    previousFocus = null;
  }

  function render(): void {
    renderFilters();
    results.replaceChildren();
    const terms = input.value.toLocaleLowerCase().trim().split(/\s+/).filter(Boolean);
    const matches = actions.filter(action => available(action.button) &&
      (!activeGroup || action.group === activeGroup) &&
      terms.every(term => `${action.group} ${action.section} ${action.label} ${action.shortcut}`.toLocaleLowerCase().includes(term)));
    let heading = '';
    for (const action of matches) {
      const nextHeading = [action.group, action.section].filter(Boolean).join(' · ');
      if (nextHeading !== heading) {
        heading = nextHeading;
        const title = doc.createElement('h3');
        title.className = 'action-center-group';
        title.textContent = heading;
        results.append(title);
      }
      const button = doc.createElement('button');
      button.type = 'button';
      button.className = 'action-center-action';
      const label = doc.createElement('span');
      label.textContent = action.label;
      button.append(label);
      if (action.shortcut) {
        const shortcut = doc.createElement('kbd');
        shortcut.textContent = action.shortcut;
        button.append(shortcut);
      }
      button.addEventListener('click', () => {
        // A capability or connection may have changed while the dialog was open.
        if (!available(action.button)) { actions = collect(); render(); return; }
        closeActionCenter();
        action.button.click();
      });
      results.append(button);
    }
    status.textContent = matches.length ? '' : t('No matching actions.');
  }

  function openActionCenter(): void {
    if (modal.classList.contains('open')) return;
    previousFocus = doc.activeElement as HTMLElement | null;
    closeMenus();
    actions = collect();
    activeGroup = '';
    input.value = '';
    render();
    openModal('actionCenterModal');
    input.focus();
  }
  input.addEventListener('input', render);
  input.addEventListener('keydown', event => {
    if (event.key === 'Enter') {
      event.preventDefault();
      results.querySelector<HTMLButtonElement>('.action-center-action')?.click();
    }
  });
  return { openActionCenter, closeActionCenter };
}
