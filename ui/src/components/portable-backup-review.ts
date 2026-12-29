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

/**
 * Backup categories are grouped so related domains share one skip/merge/replace
 * decision. The engine still resolves each category independently; the group
 * decision is expanded into per-category choices before it is sent, so the
 * wire format and engine logic are unchanged. Categories that must resolve
 * together (an ordered category and its items) are always in the same group.
 */
const GROUPS: readonly { label: string; members: readonly string[] }[] = [
  // Connections and the material they reference: sessions, private keys,
  // public keys, TLS material and host keys. These travel together, so one
  // decision covers all of them.
  { label: 'Connections & keys', members: ['sessions', 'ssh_keys', 'public_keys', 'tls_material', 'ssh_host_keys'] },
  { label: 'Transfer presets', members: ['transfer_presets', 'transfer_preset_order'] },
  { label: 'Bookmarks & workspaces', members: ['bookmarks', 'bookmark_order', 'workspaces'] },
  { label: 'Custom commands', members: ['custom_commands', 'custom_command_order'] },
  { label: 'Preferences', members: ['preferences'] },
  { label: 'Monitor', members: ['monitor'] },
];

/** Order categories resolve their order through a textarea, not a conflict dropdown. */
const ORDER_CATEGORIES = new Set(['transfer_preset_order', 'bookmark_order', 'custom_command_order']);

interface MemberControls {
  name: string;
  conflicts: Map<string, HTMLSelectElement>;
  orders: Map<string, HTMLTextAreaElement>;
  /** Wrapper elements holding each order input, hidden unless the group merges. */
  orderLabels: HTMLLabelElement[];
  orderInfos: HTMLParagraphElement[];
}
interface GroupControls {
  label: string;
  members: MemberControls[];
  action: HTMLSelectElement;
}

/** Creates review controls without inserting any backup values into the DOM. */
export function renderPortableBackupReview(
  container: HTMLElement,
  categories: PortableCategoryPreview[],
  t: (key: string) => string,
): { choices(): Record<string, PortableCategoryChoice> } {
  const doc = container.ownerDocument;
  const controls: GroupControls[] = [];
  container.replaceChildren();
  const addOption = (select: HTMLSelectElement, value: string, label: string): void => {
    const option = doc.createElement('option');
    option.value = value;
    option.textContent = label;
    select.appendChild(option);
  };
  for (const group of GROUPS) {
    const included: PortableCategoryPreview[] = [];
    for (const name of group.members) {
      const category = categories.find((category) => category.name === name);
      if (category?.included) included.push(category);
    }
    if (included.length === 0) continue;
    const section = doc.createElement('section');
    section.className = 'portable-backup-category';
    const title = doc.createElement('h4');
    title.textContent = group.label;
    section.appendChild(title);
    const action = doc.createElement('select');
    action.setAttribute('aria-label', t('Category action') + ': ' + group.label);
    addOption(action, '', t('Choose…'));
    addOption(action, 'skip', t('Skip group'));
    addOption(action, 'merge', t('Merge group'));
    addOption(action, 'replace', t('Replace entire group'));
    section.appendChild(action);
    const memberControls: MemberControls[] = included.map((category) => {
      const conflicts = new Map<string, HTMLSelectElement>();
      const isOrder = ORDER_CATEGORIES.has(category.name);
      const list = doc.createElement('ul');
      list.className = 'portable-backup-member';
      const memberTitle = doc.createElement('h5');
      memberTitle.textContent = category.name;
      list.appendChild(memberTitle);
      for (const item of category.items) {
        const row = doc.createElement('li');
        const label = doc.createElement('span');
        label.textContent = item.name + ' — ' + t(item.kind);
        row.appendChild(label);
        // Order categories resolve their 'order' item through the textarea,
        // so their conflict is not a separate dropdown.
        if (item.kind === 'conflict' && !isOrder) {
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
      const orderLabels: HTMLLabelElement[] = [];
      const orderInfos: HTMLParagraphElement[] = [];
      for (const order of category.orders || []) {
        const info = doc.createElement('p');
        info.textContent = order.name + ': ' + t('Existing order') + ' ' + JSON.stringify(order.current)
          + '; ' + t('Imported order') + ' ' + JSON.stringify(order.incoming);
        section.appendChild(info);
        orderInfos.push(info);
        const label = doc.createElement('label');
        label.textContent = t('Merged order, one exact item name per line') + ': ' + order.name;
        const input = doc.createElement('textarea');
        input.setAttribute('aria-label', label.textContent);
        label.appendChild(input);
        section.appendChild(label);
        orders.set(order.name, input);
        orderLabels.push(label);
      }
      return { name: category.name, conflicts, orders, orderLabels, orderInfos };
    });
    controls.push({ label: group.label, members: memberControls, action });
    container.appendChild(section);
  }
  // Order inputs only apply to a merged group; hide them otherwise so they are
  // not left filled in for a skip/replace that would ignore them.
  for (const control of controls) {
    const sync = (): void => {
      const merging = control.action.value === 'merge';
      for (const member of control.members) {
        for (const el of [...member.orderLabels, ...member.orderInfos]) {
          el.style.display = merging ? '' : 'none';
        }
      }
    };
    control.action.addEventListener('change', sync);
    sync();
  }
  const lines = (input: HTMLTextAreaElement): string[] => {
    const items = input.value.split('\n').map((line) => line.replace(/\r$/, '')).filter((line) => line.length > 0);
    if (new Set(items).size !== items.length) throw new Error(t('An order contains duplicate items.'));
    return items;
  };
  /** Expand one group's decision into per-category choices the engine expects. */
  const expandGroup = (control: GroupControls): Record<string, PortableCategoryChoice> => {
    const result: Record<string, PortableCategoryChoice> = Object.create(null);
    const action = control.action.value;
    if (action === 'skip' || action === 'replace') {
      for (const member of control.members) result[member.name] = { action };
    } else if (action === 'merge') {
      for (const member of control.members) {
        if (ORDER_CATEGORIES.has(member.name)) {
          // The group's merge sets the order explicitly via the textareas.
          if (member.name === 'bookmark_order') {
            const items: Record<string, string[]> = Object.create(null);
            for (const side of ['local', 'remote', 'both']) {
              const input = member.orders.get(side);
              if (!input) throw new Error(t('The bookmark order is incomplete.'));
              items[side] = lines(input);
            }
            result[member.name] = { action: 'set_orders', items };
          } else {
            const input = member.orders.get('order');
            if (!input) throw new Error(t('The merged order is incomplete.'));
            result[member.name] = { action: 'set_order', items: lines(input) };
          }
          continue;
        }
        const conflicts: Record<string, 'keep_existing' | 'use_imported'> = Object.create(null);
        for (const [name, input] of member.conflicts) {
          if (input.value !== 'keep_existing' && input.value !== 'use_imported') {
            throw new Error(t('Choose a resolution for every conflict.'));
          }
          conflicts[name] = input.value;
        }
        result[member.name] = { action: 'merge', conflicts };
      }
    } else {
      throw new Error(t('Choose an action for every included group.'));
    }
    return result;
  };
  return {
    choices(): Record<string, PortableCategoryChoice> {
      const result: Record<string, PortableCategoryChoice> = Object.create(null);
      for (const control of controls) {
        Object.assign(result, expandGroup(control));
      }
      return result;
    },
  };
}
