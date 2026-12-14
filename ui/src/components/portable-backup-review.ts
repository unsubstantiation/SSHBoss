/** Shared, secret-free category review used by portable backup imports. */
export type PortableChangeKind = 'added' | 'unchanged' | 'conflict' | 'destination_only';
export interface PortableItemPreview { name: string; kind: PortableChangeKind }
export interface PortableOrderPreview { name: string; current: string[] | null; incoming: string[] | null }
export interface PortableCategoryPreview {
  name: string;
  included: boolean;
  items: PortableItemPreview[];
  orders?: PortableOrderPreview[];
}
export type PortableCategoryChoice =
  | { action: 'skip' | 'replace' }
  | { action: 'merge'; conflicts: Record<string, 'keep_existing' | 'use_imported'> }
  | { action: 'set_order'; items: string[] }
  | { action: 'set_orders'; items: Record<string, string[]> };

interface CategoryControls {
  preview: PortableCategoryPreview;
  action: HTMLSelectElement;
  conflicts: Map<string, HTMLSelectElement>;
  orders: Map<string, HTMLTextAreaElement>;
}

/** Creates review controls without inserting any backup values into the DOM. */
export function renderPortableBackupReview(
  container: HTMLElement,
  categories: PortableCategoryPreview[],
  t: (key: string) => string,
): { choices(): Record<string, PortableCategoryChoice> } {
  const doc = container.ownerDocument;
  const controls: CategoryControls[] = [];
  container.replaceChildren();
  const addOption = (select: HTMLSelectElement, value: string, label: string): void => {
    const option = doc.createElement('option');
    option.value = value;
    option.textContent = label;
    select.appendChild(option);
  };
  for (const category of categories) {
    const section = doc.createElement('section');
    section.className = 'portable-backup-category';
    const title = doc.createElement('h4');
    title.textContent = category.name;
    section.appendChild(title);
    const action = doc.createElement('select');
    action.setAttribute('aria-label', t('Category action') + ': ' + category.name);
    if (category.included) {
      addOption(action, '', t('Choose…'));
      addOption(action, 'skip', t('Skip category'));
      addOption(action, 'merge', t('Merge category'));
      addOption(action, 'replace', t('Replace entire category'));
      if (category.orders?.length) addOption(action, 'order', t('Set merged order'));
      section.appendChild(action);
    } else {
      const text = doc.createElement('p');
      text.textContent = t('Not included in this backup');
      section.appendChild(text);
    }
    const conflicts = new Map<string, HTMLSelectElement>();
    const list = doc.createElement('ul');
    for (const item of category.items) {
      const row = doc.createElement('li');
      const label = doc.createElement('span');
      label.textContent = item.name + ' — ' + t(item.kind);
      row.appendChild(label);
      if (category.included && item.kind === 'conflict') {
        const choice = doc.createElement('select');
        choice.setAttribute('aria-label', t('Conflict choice') + ': ' + item.name);
        addOption(choice, '', t('Choose…'));
        addOption(choice, 'keep_existing', t('Keep existing'));
        addOption(choice, 'use_imported', t('Use imported'));
        row.appendChild(choice);
        conflicts.set(item.name, choice);
      }
      list.appendChild(row);
    }
    section.appendChild(list);
    const orders = new Map<string, HTMLTextAreaElement>();
    for (const order of category.orders || []) {
      const info = doc.createElement('p');
      info.textContent = order.name + ': ' + t('Existing order') + ' ' + JSON.stringify(order.current)
        + '; ' + t('Imported order') + ' ' + JSON.stringify(order.incoming);
      section.appendChild(info);
      const label = doc.createElement('label');
      label.textContent = t('Merged order, one exact item name per line') + ': ' + order.name;
      const input = doc.createElement('textarea');
      input.setAttribute('aria-label', label.textContent);
      label.appendChild(input);
      section.appendChild(label);
      orders.set(order.name, input);
    }
    controls.push({ preview: category, action, conflicts, orders });
    container.appendChild(section);
  }
  const lines = (input: HTMLTextAreaElement): string[] => {
    const items = input.value.split('\n').map((line) => line.replace(/\r$/, '')).filter((line) => line.length > 0);
    if (new Set(items).size !== items.length) throw new Error(t('An order contains duplicate items.'));
    return items;
  };
  return {
    choices(): Record<string, PortableCategoryChoice> {
      const result: Record<string, PortableCategoryChoice> = Object.create(null);
      for (const control of controls) {
        if (!control.preview.included) continue;
        const action = control.action.value;
        if (action === 'skip' || action === 'replace') {
          result[control.preview.name] = { action };
        } else if (action === 'merge') {
          const conflicts: Record<string, 'keep_existing' | 'use_imported'> = Object.create(null);
          for (const [name, input] of control.conflicts) {
            if (input.value !== 'keep_existing' && input.value !== 'use_imported') {
              throw new Error(t('Choose a resolution for every conflict.'));
            }
            conflicts[name] = input.value;
          }
          result[control.preview.name] = { action, conflicts };
        } else if (action === 'order' && control.preview.name === 'bookmark_order') {
          const items: Record<string, string[]> = Object.create(null);
          for (const side of ['local', 'remote', 'both']) {
            const input = control.orders.get(side);
            if (!input) throw new Error(t('The bookmark order is incomplete.'));
            items[side] = lines(input);
          }
          result[control.preview.name] = { action: 'set_orders', items };
        } else if (action === 'order' && ['transfer_preset_order', 'custom_command_order', 'explorer_command_order'].includes(control.preview.name)) {
          const input = control.orders.get('order');
          if (!input) throw new Error(t('The merged order is incomplete.'));
          result[control.preview.name] = { action: 'set_order', items: lines(input) };
        } else {
          throw new Error(t('Choose an action for every included category.'));
        }
      }
      return result;
    },
  };
}
