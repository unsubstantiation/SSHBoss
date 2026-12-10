/**
 * Explorer-style persisted custom command templates controller.
 *
 * Extracted from inline `<script>` in `ui/web/index.html` into the typed
 * TypeScript bundle (`SSHBossCore`).
 */

export type CustomCommandSide = 'local' | 'remote';

export interface CustomCommandTemplate {
  name: string;
  command: string;
  description?: string;
  scope?: string;
  apply_to_directories?: boolean;
}

export interface CustomCommandElementLike {
  value: string;
  checked: boolean;
  textContent: string | null;
  innerHTML: string;
  selectionStart?: number | null;
  selectionEnd?: number | null;
  focus(): void;
  setSelectionRange?(start: number, end: number): void;
  appendChild(child: Node): Node;
}

export interface CustomCommandsStateLike {
  focusPane: CustomCommandSide;
  local: { entries: unknown[] };
  remote: { entries: unknown[] };
}

export interface CustomCommandsDeps {
  $(id: string): CustomCommandElementLike | null;
  t(key: string, params?: Record<string, unknown>): string;
  tn(singular: string, plural: string, count: number, params?: Record<string, unknown>): string;
  sideLabel(side: string): string;
  state: CustomCommandsStateLike;
  selectedNames(side: CustomCommandSide): string[];
  tabId(): number;
  openModal(id: string): void;
  toast(message: string, isError?: boolean): void;
  errorMessage(raw: unknown, fallback: string): string;
  refreshPanes(side?: string | null): Promise<unknown>;
  apiPost<T = Record<string, unknown>>(path: string, body?: Record<string, unknown>): Promise<T>;
  doc?: Document;
  promptDialog?: (message: string, defaultValue?: string) => string | null;
  confirmDialog?: (message: string) => boolean;
}

interface CustomCommandsApiResponse {
  success?: boolean;
  error?: unknown;
  commands?: CustomCommandTemplate[];
  needs_selection?: boolean;
  files_only_empty?: boolean;
  chosen_names?: string[];
  prompts?: Array<{ label?: string; defaultValue?: string }>;
  preview?: string;
  results?: Array<{
    file: string;
    success: boolean;
    error?: string;
    stdout?: string;
    stderr?: string;
  }>;
}

export function createCustomCommandsController(deps: CustomCommandsDeps) {
  const {
    $,
    t,
    tn,
    sideLabel,
    state,
    selectedNames,
    tabId,
    openModal,
    toast,
    errorMessage,
    refreshPanes,
    apiPost,
  } = deps;

  const doc = deps.doc ?? document;
  const promptUser =
    deps.promptDialog ?? ((msg: string, def?: string) => (def !== undefined ? prompt(msg, def) : prompt(msg)));
  const confirmUser = deps.confirmDialog ?? ((msg: string) => confirm(msg));

  let customCommands: CustomCommandTemplate[] = [];
  let selectedCustomCommand: string | null = null;

  async function loadCustomCommands(): Promise<CustomCommandTemplate[]> {
    const data = await apiPost<CustomCommandsApiResponse>('/api/custom-commands', {
      action: 'list',
    });
    customCommands = (data && data.commands) || [];
    return customCommands;
  }

  async function openCustomCommands(): Promise<void> {
    await loadCustomCommands();
    selectedCustomCommand = null;
    const nameEl = $('customCmdName');
    const cmdEl = $('customCmdCommand');
    const descEl = $('customCmdDescription');
    const scopeEl = $('customCmdScope');
    const dirsEl = $('customCmdDirs');
    const resultEl = $('customCommandsResult');
    if (nameEl) nameEl.value = '';
    if (cmdEl) cmdEl.value = '';
    if (descEl) descEl.value = '';
    if (scopeEl) scopeEl.value = 'remote';
    if (dirsEl) dirsEl.checked = false;
    if (resultEl) resultEl.textContent = '';
    renderCustomCommandsList();
    openModal('customCommandsModal');
  }

  function renderCustomCommandsList(): void {
    const list = $('customCommandsList');
    if (!list) return;
    list.innerHTML = '';
    if (!customCommands.length) {
      const empty = doc.createElement('div');
      empty.className = 'custom-command-empty';
      empty.textContent = t('No custom commands saved yet.');
      list.appendChild(empty);
      return;
    }
    customCommands.forEach((command, index) => {
      const row = doc.createElement('div');
      row.className =
        'custom-command' + (selectedCustomCommand === command.name ? ' selected' : '');
      row.setAttribute('role', 'button');
      row.tabIndex = 0;
      const title = doc.createElement('strong');
      title.textContent = command.name;
      const scope = doc.createElement('span');
      scope.className = 'custom-command-scope';
      scope.textContent = command.scope === 'local' ? t('Local') : t('Remote');
      const body = doc.createElement('code');
      body.textContent = command.command;
      row.appendChild(title);
      row.appendChild(scope);
      row.appendChild(body);
      if (command.description) {
        const desc = doc.createElement('span');
        desc.className = 'custom-command-desc';
        desc.textContent = command.description;
        row.appendChild(desc);
      }
      row.onclick = () => selectCustomCommand(index);
      row.onkeydown = (event: KeyboardEvent) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          selectCustomCommand(index);
        }
      };
      list.appendChild(row);
    });
  }

  function selectCustomCommand(index: number): void {
    const command = customCommands[index];
    if (!command) return;
    selectedCustomCommand = command.name;
    const nameEl = $('customCmdName');
    const cmdEl = $('customCmdCommand');
    const descEl = $('customCmdDescription');
    const scopeEl = $('customCmdScope');
    const dirsEl = $('customCmdDirs');
    const resultEl = $('customCommandsResult');
    if (nameEl) nameEl.value = command.name;
    if (cmdEl) cmdEl.value = command.command;
    if (descEl) descEl.value = command.description || '';
    if (scopeEl) scopeEl.value = command.scope === 'local' ? 'local' : 'remote';
    if (dirsEl) dirsEl.checked = !!command.apply_to_directories;
    if (resultEl) resultEl.textContent = '';
    renderCustomCommandsList();
  }

  function customCommandForm() {
    const nameEl = $('customCmdName');
    const cmdEl = $('customCmdCommand');
    const descEl = $('customCmdDescription');
    const scopeEl = $('customCmdScope');
    const dirsEl = $('customCmdDirs');
    return {
      name: nameEl ? nameEl.value.trim() : '',
      command: cmdEl ? cmdEl.value.trim() : '',
      description: descEl ? descEl.value.trim() : '',
      scope: (scopeEl && scopeEl.value === 'local' ? 'local' : 'remote') as CustomCommandSide,
      apply_to_directories: dirsEl ? dirsEl.checked : false,
    };
  }

  async function saveCustomCommand(): Promise<void> {
    const form = customCommandForm();
    if (!form.name || !form.command) {
      toast(t('A name and a command are required.'), true);
      return;
    }
    const result = await apiPost<CustomCommandsApiResponse>(
      '/api/custom-commands',
      Object.assign({ action: 'save' }, form),
    );
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot save the command.')), true);
      return;
    }
    customCommands = result.commands || [];
    selectedCustomCommand = form.name;
    toast(t('Saved the command "{name}".', { name: form.name }));
    renderCustomCommandsList();
  }

  async function deleteCustomCommand(): Promise<void> {
    const nameEl = $('customCmdName');
    const name = nameEl ? nameEl.value.trim() : '';
    if (!name) {
      toast(t('Select a command to remove.'), true);
      return;
    }
    if (!confirmUser(t('Remove the command "{name}"?', { name }))) return;
    const result = await apiPost<CustomCommandsApiResponse>('/api/custom-commands', {
      action: 'delete',
      name,
    });
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot remove the command.')), true);
      return;
    }
    customCommands = result.commands || [];
    if (selectedCustomCommand === name) selectedCustomCommand = null;
    if (nameEl) nameEl.value = '';
    const cmdEl = $('customCmdCommand');
    const descEl = $('customCmdDescription');
    const dirsEl = $('customCmdDirs');
    const resultEl = $('customCommandsResult');
    if (cmdEl) cmdEl.value = '';
    if (descEl) descEl.value = '';
    if (dirsEl) dirsEl.checked = false;
    if (resultEl) resultEl.textContent = '';
    toast(t('Removed the command "{name}".', { name }));
    renderCustomCommandsList();
  }

  function insertCustomCommandToken(token: string): void {
    const input = $('customCmdCommand');
    if (!input) return;
    const start =
      typeof input.selectionStart === 'number' ? input.selectionStart : input.value.length;
    const end = typeof input.selectionEnd === 'number' ? input.selectionEnd : input.value.length;
    const before = input.value.slice(0, start);
    const after = input.value.slice(end);
    const prefix = before && !/\s$/.test(before) ? ' ' : '';
    input.value = before + prefix + token + after;
    const cursor = (before + prefix + token).length;
    input.focus();
    try {
      if (input.setSelectionRange) input.setSelectionRange(cursor, cursor);
    } catch (_) {
      // Selection range unsupported on non-text input stubs.
    }
  }

  async function customTemplateNamesFile(cmd: string): Promise<boolean> {
    const inspected = await apiPost<CustomCommandsApiResponse>('/api/custom-commands', {
      action: 'inspect',
      command: String(cmd || ''),
    });
    return !!(inspected && inspected.needs_selection);
  }

  function customCommandTargets() {
    const side = state.focusPane;
    return { side, names: selectedNames(side) };
  }

  async function runCustomCommand(): Promise<void> {
    const form = customCommandForm();
    const resultEl = $('customCommandsResult');
    if (!form.name) {
      toast(t('Select or enter a command name first.'), true);
      return;
    }
    const template = customCommands.find((item) => item.name === form.name);
    if (!template) {
      toast(t('Save the command before running it.'), true);
      return;
    }
    const targets = customCommandTargets();
    const runsOn: CustomCommandSide = template.scope === 'local' ? 'local' : 'remote';
    if (runsOn !== targets.side) {
      toast(
        t(
          '{command} is saved for the {saved} side, and the {pane} panel is selected. Select the files in the {saved} panel, or save the command for the {pane} side.',
          { command: form.name, saved: sideLabel(runsOn), pane: sideLabel(targets.side) },
        ),
        true,
      );
      return;
    }
    const entries = (state[targets.side] && state[targets.side].entries) || [];
    const initialPlan = await apiPost<CustomCommandsApiResponse>('/api/custom-commands', {
      action: 'prepare',
      command: template.command,
      apply_to_directories: template.apply_to_directories !== false,
      selected_names: targets.names.slice(),
      entries,
    });
    const needsSelection = !!(initialPlan && initialPlan.needs_selection);
    if (needsSelection && !targets.names.length) {
      toast(
        t('Select one or more files in the {side} panel first.', {
          side: sideLabel(targets.side),
        }),
        true,
      );
      return;
    }
    if (needsSelection && initialPlan && initialPlan.files_only_empty) {
      toast(
        t(
          '"{command}" applies to files only. Enable "Apply to directories" to run it on folders.',
          { command: form.name },
        ),
        true,
      );
      return;
    }
    let chosenNames: string[] =
      initialPlan && Array.isArray(initialPlan.chosen_names)
        ? initialPlan.chosen_names
        : targets.names.slice();
    const promptDefs: Array<{ label?: string; defaultValue?: string }> =
      initialPlan && Array.isArray(initialPlan.prompts) ? initialPlan.prompts : [];
    const promptValues: string[] = [];
    for (const def of promptDefs) {
      const answer = promptUser(def.label || t('Command parameter:'), def.defaultValue || '');
      if (answer === null) return;
      promptValues.push(answer);
    }
    const finalPlan = promptValues.length
      ? await apiPost<CustomCommandsApiResponse>('/api/custom-commands', {
          action: 'prepare',
          command: template.command,
          apply_to_directories: template.apply_to_directories !== false,
          selected_names: chosenNames,
          entries,
          prompt_values: promptValues,
        })
      : initialPlan;
    const preview =
      finalPlan && typeof finalPlan.preview === 'string'
        ? finalPlan.preview
        : String(template.command || '');
    if (needsSelection) {
      if (
        !confirmUser(
          t('Run this command on {count} item(s) of the {side} panel?\n\n{command}\n\n{names}', {
            count: chosenNames.length,
            side: sideLabel(targets.side),
            command: preview,
            names: chosenNames.join('\n'),
          }),
        )
      ) {
        return;
      }
    } else {
      chosenNames = [];
      if (
        !confirmUser(
          t('Run this command in the {side} panel?\n\n{command}', {
            side: sideLabel(targets.side),
            command: preview,
          }),
        )
      ) {
        return;
      }
    }
    if (resultEl) resultEl.textContent = t('Running\u2026');
    const runBody: Record<string, unknown> = {
      action: 'run',
      name: form.name,
      filenames: chosenNames,
      pane: targets.side,
      tab: tabId(),
    };
    if (promptValues.length) runBody.prompt_values = promptValues;
    const result = await apiPost<CustomCommandsApiResponse>('/api/custom-commands', runBody);
    if (!result.success) {
      if (resultEl) resultEl.textContent = '';
      toast(errorMessage(result.error, t('Cannot run the command.')), true);
      return;
    }
    if (resultEl) resultEl.textContent = '';
    let failed = 0;
    for (const item of result.results || []) {
      if (!item.success) failed++;
      const line = doc.createElement('div');
      line.className = 'custom-command-result' + (item.success ? ' ok' : ' failed');
      const head = doc.createElement('strong');
      head.textContent = item.file + ': ' + (item.success ? t('Done') : t('Failed'));
      line.appendChild(head);
      const detail = [item.error, item.stdout, item.stderr]
        .filter((text): text is string => Boolean(text && text.trim()))
        .join('\n')
        .trim();
      if (detail) {
        const body = doc.createElement('pre');
        body.textContent = detail;
        line.appendChild(body);
      }
      if (resultEl) resultEl.appendChild(line);
    }
    toast(
      failed
        ? tn('{count} command failed.', '{count} commands failed.', failed)
        : t('The command finished.'),
      !!failed,
    );
    await refreshPanes(null);
  }

  return {
    loadCustomCommands,
    openCustomCommands,
    renderCustomCommandsList,
    selectCustomCommand,
    customCommandForm,
    saveCustomCommand,
    deleteCustomCommand,
    insertCustomCommandToken,
    customTemplateNamesFile,
    customCommandTargets,
    runCustomCommand,
  };
}
