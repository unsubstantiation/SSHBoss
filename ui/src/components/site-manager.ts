/**
 * Site Manager, encrypted SSH vault key picker/server installer, folder
 * organization, protocol form projection, and session connection launcher.
 *
 * Extracted from inline `<script>` in `ui/web/index.html` into the typed
 * TypeScript bundle (`SSHBossCore`).
 */

export interface SiteManagerElementLike {
  value: string;
  checked: boolean;
  disabled: boolean;
  open?: boolean;
  title?: string;
  placeholder?: string;
  textContent: string | null;
  innerHTML: string;
  files?: FileList | null;
  children?: ArrayLike<unknown>;
  style: { display: string };
  classList: {
    toggle(name: string, force?: boolean): boolean;
    contains(name: string): boolean;
  };
  setAttribute(name: string, value: string): void;
  replaceChildren(...nodes: Node[]): void;
  appendChild(child: Node): Node;
}

export interface SiteRecord {
  name?: string;
  protocol?: string;
  host?: string;
  port?: number;
  alt_hostname?: string;
  alt_port?: number;
  alt_fallback?: boolean;
  username?: string;
  password?: string;
  sudo_password_auto?: boolean | string;
  auto_reconnect?: boolean;
  auto_reconnect_seconds?: number;
  has_unreadable_credential?: boolean;
  has_unreadable_secret?: boolean;
  has_password?: boolean;
  keyfile?: string;
  has_key_passphrase?: boolean;
  hostkey?: string;
  initial_dir?: string;
  local_dir?: string;
  other_local_dir?: string;
  has_proxy_password?: boolean;
  has_s3_session_token?: boolean;
  tunnel?: boolean;
  tunnel_enabled?: boolean;
  tunnel_host?: string;
  tunnel_port?: number | string;
  tunnel_username?: string;
  tunnel_password?: string;
  has_tunnel_password?: boolean;
  tunnel_private_key?: string;
  tunnel_keyfile?: string;
  tunnel_passphrase?: string;
  has_tunnel_passphrase?: boolean;
  tunnel_hostkey?: string;
  tunnel_local_port?: number;
  tunnel_error?: string;
  tunnel_prior_hops?: string;
  tunnel_auth_gssapi?: unknown;
  tunnel_gssapi_fwd_tgt?: unknown;
  tunnel_logical_host?: string;
  auth_gssapi?: unknown;
  auth_gssapi_kex?: unknown;
  gssapi_fwd_tgt?: unknown;
  logical_host?: string;
  mosh?: boolean | string;
  mosh_port?: string;
  proxy_method?: string;
  proxy_host?: string;
  proxy_port?: number | string;
  proxy_username?: string;
  proxy_password?: string;
  proxy_command?: string;
  proxy_dns?: number | string;
  proxy_localhost?: boolean;
  proxy_exclude?: string;
  ftps?: string;
  min_tls_version?: string;
  max_tls_version?: string;
  ftp_pasv_mode?: unknown;
  ftp_force_pasv_ip?: unknown;
  ftp_use_mlsd?: unknown;
  ftp_account?: string;
  tls_certificate_file?: string;
  tls_certificate_key_file?: string;
  tls_key_file?: string;
  ca_certificate_file?: string;
  ca_certificate_dir?: string;
  pinned_public_key?: string;
  pinned_pubkey?: string;
  s3_protocol?: string | number;
  s3_region?: string;
  s3_default_region?: string;
  s3_url_style?: string;
  s3_storage_class?: string;
  s3_acl?: string;
  s3_sse?: string;
  s3_sse_algorithm?: string;
  s3_kms_key?: string;
  s3_sse_kms_key_id?: string;
  s3_metadata?: string;
  s3_multipart_threshold?: string | number;
  s3_min_part_size?: string | number;
  s3_request_payer?: unknown;
  color?: string;
  note?: string;
  rdp_domain?: string;
  rdp_security?: string;
  rdp_color_depth?: string | number;
  rdp_width?: string | number;
  rdp_height?: string | number;
  rdp_fullscreen?: unknown;
  rdp_drive_redirection?: unknown;
  rdp_compression?: unknown;
  vnc_view_only?: unknown;
  vnc_quality?: string | number;
  spice_tls_port?: string | number;
  x2go_session_type?: string;
  x2go_command?: string;
  x11_display?: string;
  waypipe?: unknown;
  preset?: string;
  last_used?: number;
  [key: string]: unknown;
}

export interface SiteManagerTabInfo {
  id: number | string;
  name?: string;
  site?: string;
  protocol?: string;
  session?: Record<string, unknown>;
}

export interface SiteManagerDeps {
  $(id: string): SiteManagerElementLike | null;
  t(key: string, params?: Record<string, unknown>): string;
  state: {
    sessions: SiteRecord[];
    selectedSite: string | null;
    activeTab: number | string | null;
    local: { path: string };
    remote: { path: string };
  };
  activeTab(): SiteManagerTabInfo | null | undefined;
  canInstallVaultKey(tab: SiteManagerTabInfo | null | undefined): boolean;
  escapeHtml(text: string): string;
  openModal(id: string): void;
  closeModal(id: string): void;
  toast(message: string, isError?: boolean): void;
  errorMessage(err: unknown, fallback: string): string;
  addClientLog(text: string, kind?: string): void;
  switchTab(name: string): void;
  renderRemoteEmptyHub(): void;
  refreshStatus(): Promise<unknown>;
  refreshLogs(): Promise<unknown>;
  loadLocal(path: string): Promise<unknown>;
  loadRemote(path: string): Promise<unknown>;
  loadTransferPresets(): Promise<unknown>;
  openRemoteDesktop(tabId: number | string): unknown;
  showHostKeyChallenge(challenge: Record<string, unknown>): void;
  apiGet<T = Record<string, unknown>>(path: string): Promise<T>;
  apiPost<T = Record<string, unknown>>(path: string, body?: Record<string, unknown>): Promise<T>;
  doc?: Document;
}

const DEFAULT_PORTS: Record<string, number> = {
  sftp: 22,
  scp: 22,
  ssh: 22,
  ftp: 21,
  ftpes: 21,
  ftps: 990,
  dav: 80,
  webdav: 443,
  s3: 443,
  rdp: 3389,
  vnc: 5900,
  spice: 5900,
  x2go: 22,
  x11: 22,
};

const INSTALL_VAULT_KEY_TARGET = 'installVaultKeyOnServer';

export function createSiteManagerController(deps: SiteManagerDeps) {
  const {
    $, t, state, activeTab, canInstallVaultKey, escapeHtml, openModal,
    closeModal, toast, errorMessage, addClientLog, switchTab,
    renderRemoteEmptyHub, refreshStatus, refreshLogs, loadLocal,
    loadRemote, loadTransferPresets, openRemoteDesktop,
    showHostKeyChallenge, apiGet, apiPost,
  } = deps;
  const getDoc = (): Document => deps.doc ?? document;

  let sshKeyPickerTargetId = 'siteKey';
  let sshKeyPickerRequest = 0;
  let sshKeyDeleteInProgress = false;
  let sitePortProtocol = 'sftp';
  let siteTunnelError = '';
  let siteConnectionInProgress = false;

  const valOf = (id: string): string => $(id)?.value || '';
  const checkedOf = (id: string): boolean => Boolean($(id)?.checked);

  async function loadSessions(): Promise<void> {
    const data = await apiGet<{ sessions?: SiteRecord[] }>('/api/sessions');
    state.sessions = (data && data.sessions) || [];
    renderSites();
    renderRemoteEmptyHub();
  }

  async function importSshKeyFile(input: SiteManagerElementLike | null, targetId: string): Promise<void> {
    const target = $(targetId === 'siteTunnelKey' ? 'siteTunnelKey' : 'siteKey');
    const file = input && input.files && input.files[0];
    if (!file || !target) return;
    try {
      if (file.size > 1024 * 1024) {
        toast(t('Choose a non-empty SSH key file no larger than 1 MiB.'), true);
        return;
      }
      const contents = typeof file.text === 'function'
        ? await file.text()
        : await new Promise<string>((resolve, reject) => {
          const reader = new FileReader();
          reader.onload = () => resolve(String(reader.result || ''));
          reader.onerror = () => reject(reader.error || new Error('Could not read the file.'));
          reader.readAsText(file);
        });
      if (!contents) {
        toast(t('Choose a non-empty SSH key file no larger than 1 MiB.'), true);
        return;
      }
      const result = await apiPost<{ success?: boolean; error?: unknown; reference?: string; label?: string }>(
        '/api/vault/keys/import',
        { name: file.name || '', private_key: contents },
      );
      if (!result || !result.success || !result.reference) {
        toast(errorMessage(result && result.error, t('Could not import SSH key.')), true);
        return;
      }
      target.value = result.reference;
      target.title = t('Encrypted key: {name}', { name: result.label || file.name });
      toast(t('Imported SSH key "{name}" into the encrypted vault.', {
        name: result.label || file.name,
      }));
    } catch {
      toast(t('Could not import SSH key.'), true);
    } finally {
      if (input) input.value = '';
    }
  }

  function setSshKeyVaultPickerTitle(message: string): void {
    const title = $('sshKeyVaultTitle');
    if (title) title.textContent = message;
  }

  async function openSshKeyVaultPicker(targetId: string): Promise<void> {
    sshKeyPickerTargetId = targetId === 'siteTunnelKey' ? 'siteTunnelKey' : 'siteKey';
    setSshKeyVaultPickerTitle(t('Choose a private key from the vault'));
    openModal('sshKeyVaultModal');
    await refreshSshKeyVaultPicker();
  }

  async function refreshSshKeyVaultPicker(): Promise<void> {
    const d = getDoc();
    const request = ++sshKeyPickerRequest;
    const list = $('sshKeyVaultList')!;
    list.replaceChildren();
    list.textContent = t('Loading encrypted SSH keys…');
    const result = await apiGet<{
      success?: boolean;
      error?: unknown;
      keys?: Array<{ reference?: string; label?: string }>;
    }>('/api/vault/keys');
    if (request !== sshKeyPickerRequest) return;
    list.replaceChildren();
    if (!result || !result.success) {
      list.textContent = errorMessage(result && result.error, t('Could not load SSH keys from the vault.'));
      return;
    }
    const keys = Array.isArray(result.keys) ? result.keys : [];
    if (!keys.length) {
      list.textContent = t('No SSH keys are stored in the vault.');
      return;
    }
    for (const key of keys) {
      if (!key || typeof key.reference !== 'string' || !key.reference.startsWith('vaultkey://')) continue;
      const reference = key.reference;
      const label = String(key.label || t('SSH key'));
      const row = d.createElement('div');
      row.className = 'vault-key-row';
      const button = d.createElement('button');
      button.type = 'button';
      button.className = 'site-item';
      button.textContent = label;
      button.title = t('Encrypted key: {name}', { name: String(key.label || reference) });
      button.addEventListener('click', () => {
        if (sshKeyPickerTargetId === INSTALL_VAULT_KEY_TARGET) {
          closeModal('sshKeyVaultModal');
          void installVaultKeyOnServer(reference, label);
          return;
        }
        const target = $(sshKeyPickerTargetId);
        if (target) {
          target.value = reference;
          target.title = button.title;
        }
        closeModal('sshKeyVaultModal');
      });
      const remove = d.createElement('button');
      remove.type = 'button';
      remove.className = 'btn tiny vault-key-delete';
      remove.textContent = t('Delete');
      remove.setAttribute('aria-label', t('Delete vault key {name}', { name: label }));
      remove.addEventListener('click', async () => {
        if (sshKeyDeleteInProgress || !confirm(t('Delete "{name}" from the vault? Keys used by stored sessions cannot be deleted. The original file and backups are not deleted.', { name: label }))) return;
        sshKeyDeleteInProgress = true;
        remove.disabled = true;
        try {
          const delRes = await apiPost<{ success?: boolean; deleted?: boolean; error?: unknown }>(
            '/api/vault/keys/delete',
            { reference, confirm: true },
          );
          if (delRes && (delRes.success || delRes.deleted)) {
            for (const id of ['siteKey', 'siteTunnelKey']) {
              const field = $(id);
              if (field && field.value === reference) { field.value = ''; field.title = ''; }
            }
          }
          if (delRes && delRes.success) toast(t('Deleted the SSH key from the vault.'));
          else toast(errorMessage(delRes && delRes.error, t('Could not delete the SSH key from the vault.')), true);
          if ($('sshKeyVaultModal')?.classList.contains('open')) await refreshSshKeyVaultPicker();
        } catch {
          toast(t('Could not delete the SSH key from the vault.'), true);
          if ($('sshKeyVaultModal')?.classList.contains('open')) await refreshSshKeyVaultPicker();
        } finally {
          sshKeyDeleteInProgress = false;
          remove.disabled = false;
        }
      });
      row.append(button, remove);
      list.appendChild(row);
    }
    if (!list.children || !list.children.length) list.textContent = t('No SSH keys are stored in the vault.');
  }

  async function openInstallVaultKey(): Promise<void> {
    const tab = activeTab();
    if (!canInstallVaultKey(tab)) {
      toast(t('Installing a key needs an SSH, SFTP or SCP session.'), true);
      return;
    }
    sshKeyPickerTargetId = INSTALL_VAULT_KEY_TARGET;
    setSshKeyVaultPickerTitle(t('Choose the key to install on this server'));
    openModal('sshKeyVaultModal');
    await refreshSshKeyVaultPicker();
  }

  async function installVaultKeyOnServer(reference: string, label: string): Promise<void> {
    const tab = activeTab();
    if (!tab || !canInstallVaultKey(tab)) {
      toast(t('Installing a key needs an SSH, SFTP or SCP session.'), true);
      return;
    }
    const site = typeof tab.site === 'string' ? tab.site.trim() : '';
    const question = site
      ? t('Install "{name}" on this server and make the session "{site}" use it?', { name: label, site })
      : t('Install "{name}" on this server?', { name: label });
    if (!confirm(question)) return;
    const installed = await apiPost<{ success?: boolean; error?: unknown; output?: string }>(
      '/api/session/copyid',
      { tab: tab.id, reference },
    );
    if (!installed || !installed.success) {
      toast(errorMessage(installed && installed.error, t('Cannot upload the public key.')), true);
      return;
    }
    if (installed.output) addClientLog(installed.output, 'cmd');
    if (site) {
      const saved = await apiPost<{ success?: boolean; error?: unknown }>(
        '/api/vault/keys/use',
        { site, reference },
      );
      if (!saved || !saved.success) {
        toast(errorMessage(saved && saved.error,
          t('The key is installed, but the stored session could not be changed.')), true);
        return;
      }
      toast(t('Installed "{name}"; the session "{site}" uses it from its next connection.', { name: label, site }));
      await loadSessions();
      return;
    }
    const answer = prompt(t('Save this connection as a session that uses "{name}"?', { name: label }), tab.name || '');
    const name = (answer === null ? '' : String(answer)).trim();
    if (!name) { toast(t('The public key was uploaded.')); return; }
    const prepared = await apiPost<{ success?: boolean; session?: Record<string, unknown> }>(
      '/api/session/prepare-key-install',
      { tab: tab.id, reference, session: tab.session || {} },
    );
    const session = (prepared && prepared.success && prepared.session)
      ? prepared.session
      : Object.assign({}, tab.session, { keyfile: reference });
    const saved = await apiPost<{ success?: boolean; error?: unknown }>('/api/sessions/save', { name, session });
    if (!saved || !saved.success) {
      toast(errorMessage(saved && saved.error,
        t('The key is installed, but the new session could not be saved.')), true);
      return;
    }
    toast(t('Installed "{name}" and saved the session "{site}".', { name: label, site: name }));
    await loadSessions();
    state.selectedSite = name;
    renderSites();
  }

  function renderSites(): void {
    const d = getDoc();
    const list = $('siteList');
    if (!list) return;
    list.innerHTML = '';
    const query = (($('siteSearchInput') && $('siteSearchInput')!.value) || '').trim().toLowerCase();
    const sortBy = (($('siteSortSelect') && $('siteSortSelect')!.value) || 'name');
    let sites = Array.isArray(state.sessions) ? state.sessions.slice() : [];
    if (query) {
      sites = sites.filter(site => {
        const hay = [site.name || '', site.host || '', site.username || '', site.note || '']
          .join('\n')
          .toLowerCase();
        return hay.includes(query);
      });
    }
    if (sortBy === 'recent') {
      sites.sort((a, b) => {
        const dt = (Number(b.last_used) || 0) - (Number(a.last_used) || 0);
        if (dt !== 0) return dt;
        return String(a.name || '').localeCompare(String(b.name || ''));
      });
    }
    const seenFolders = new Set<string>();
    const selectedVisible = sites.some(site => site.name === state.selectedSite);
    for (const [index, site] of sites.entries()) {
      const siteName = site.name || '';
      const slash = siteName.lastIndexOf('/');
      const div = d.createElement('div');
      const selected = state.selectedSite === siteName;
      div.className = 'site-item' + (selected ? ' selected' : '');
      div.tabIndex = selected || (!selectedVisible && index === 0) ? 0 : -1;
      if (selected) div.setAttribute('aria-current', 'true');
      const unreadableCred = !!(site.has_unreadable_credential || site.has_unreadable_secret);
      if (site.note && !unreadableCred) {
        div.title = site.note;
      }
      if (/^#[0-9a-f]{6}$/i.test(site.color || '')) {
        const swatch = d.createElement('span');
        swatch.className = 'site-color-swatch';
        swatch.style.background = site.color!;
        swatch.setAttribute('aria-hidden', 'true');
        div.appendChild(swatch);
      }
      const nameSpan = d.createElement('span');
      nameSpan.textContent = unreadableCred ? (siteName + ' ⚠') : siteName;
      if (unreadableCred) {
        nameSpan.title = t('Stored credentials cannot be read with the current vault key; re-enter them to update.');
      }
      div.appendChild(nameSpan);
      if (slash > 0) {
        const folder = siteName.substring(0, slash);
        div.dataset.folder = folder;
        if (!seenFolders.has(folder)) {
          seenFolders.add(folder);
          const renBtn = d.createElement('button');
          renBtn.className = 'btn tiny site-folder-rename';
          renBtn.textContent = '✎';
          renBtn.title = t('Rename folder "{folder}"', { folder });
          renBtn.onclick = (event: MouseEvent) => { event.stopPropagation(); void renameSiteFolder(folder); };
          div.appendChild(renBtn);
          const delBtn = d.createElement('button');
          delBtn.className = 'btn tiny site-folder site-folder-delete';
          delBtn.textContent = '×';
          delBtn.title = t('Delete folder "{folder}"', { folder });
          delBtn.onclick = (event: MouseEvent) => { event.stopPropagation(); void deleteSiteFolder(folder); };
          div.appendChild(delBtn);
        }
      }
      const selectAndFocus = (next: SiteRecord): void => {
        fillSiteForm(next);
        const selectedRow = d.querySelector<HTMLElement>('#siteList .site-item.selected');
        selectedRow?.focus();
      };
      div.onclick = () => selectAndFocus(site);
      div.onkeydown = (event: KeyboardEvent) => {
        if (event.target !== div || event.altKey || event.ctrlKey || event.metaKey || event.isComposing) return;
        const key = event.key.toLowerCase();
        const direction = ['arrowup', 'arrowleft', 'w', 'a'].includes(key) ? -1
          : ['arrowdown', 'arrowright', 's', 'd'].includes(key) ? 1 : 0;
        if (direction) {
          event.preventDefault();
          const nextIndex = Math.max(0, Math.min(sites.length - 1, index + direction));
          if (nextIndex !== index) selectAndFocus(sites[nextIndex]!);
        } else if (key === 'enter' || key === ' ') {
          event.preventDefault();
          selectAndFocus(site);
        }
      };
      list.appendChild(div);
    }
    if (!state.sessions.length) {
      list.innerHTML = ('<div class="site-empty">' + escapeHtml(t('No stored sessions yet.')) + '</div>');
    } else if (!sites.length) {
      list.innerHTML = ('<div class="site-empty">' + escapeHtml(t('No matching sessions.')) + '</div>');
    }
  }

  async function deleteSiteFolder(folder: string): Promise<void> {
    if (!folder) return;
    if (!confirm(t('Remove all stored sessions in folder "{folder}"?', { folder }))) return;
    const result = await apiPost<{ success?: boolean; error?: unknown }>('/api/sessions/delete', { name: folder, folder: true });
    if (!result.success) { toast(errorMessage(result.error, t('Cannot remove the folder.')), true); return; }
    if (state.selectedSite && state.selectedSite.startsWith(folder + '/')) {
      state.selectedSite = null;
    }
    await loadSessions();
    newSite();
  }

  async function renameSiteFolder(folder: string): Promise<void> {
    if (!folder) return;
    const nextRaw = prompt(t('Rename folder "{folder}" to:', { folder }), folder);
    if (nextRaw === null) return;
    const next = nextRaw.trim();
    if (!next || next === folder) return;
    const result = await apiPost<{ success?: boolean; error?: unknown; name?: string }>('/api/sessions/rename', {
      old_name: folder,
      new_name: next,
      folder: true,
    });
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot rename the folder.')), true);
      return;
    }
    if (state.selectedSite && state.selectedSite.startsWith(folder + '/')) {
      state.selectedSite = (result.name || next) + state.selectedSite.substring(folder.length);
    }
    await loadSessions();
    if (state.selectedSite) {
      const updated = state.sessions.find(site => site.name === state.selectedSite);
      if (updated) fillSiteForm(updated);
    }
    await refreshStatus();
    toast(t('Renamed folder to "{name}".', { name: result.name || next }));
  }

  function defaultPort(protocol: string): number {
    return DEFAULT_PORTS[protocol] || 22;
  }

  function siteTunnelChanged(): void {
    $('siteTunnelFields')!.disabled = !$('siteTunnel')!.checked;
  }

  function siteS3ProtocolChanged(): void {
    if ($('siteProtocol')!.value !== 's3' || !$('siteS3Protocol')) return;
    const useHttp = $('siteS3Protocol')!.value === '0';
    const port = parseInt($('sitePort')!.value, 10);
    if (!port || (useHttp && port === 443) || (!useHttp && port === 80)) {
      $('sitePort')!.value = String(useHttp ? 80 : 443);
    }
    const altPort = parseInt($('siteAltPort')!.value, 10);
    if ((useHttp && altPort === 443) || (!useHttp && altPort === 80)) {
      $('siteAltPort')!.value = String(useHttp ? 80 : 443);
    }
  }

  function switchSiteFormTab(name: string): void {
    const map: Record<string, [string, string]> = {
      general: ['siteTabGeneralBtn', 'siteTabGeneral'],
      network: ['siteTabNetworkBtn', 'siteTabNetwork'],
      protocol: ['siteTabProtocolBtn', 'siteTabProtocol'],
    };
    Object.entries(map).forEach(([key, [btnId, paneId]]) => {
      const active = key === name;
      const btn = $(btnId);
      if (btn) {
        btn.classList.toggle('active', active);
        btn.setAttribute('aria-selected', active ? 'true' : 'false');
      }
      const pane = $(paneId);
      if (pane) pane.classList.toggle('active', active);
    });
  }

  function siteProtocolChanged(): void {
    const d = getDoc();
    const protocol = $('siteProtocol')!.value;
    const local = protocol === 'local';
    if (local && $('siteTabNetwork') && $('siteTabNetwork')!.classList.contains('active')) {
      switchSiteFormTab('general');
    }
    if ($('siteTabProtocolBtn')) {
      const hasSpecialProto = ['s3', 'ftp', 'ftpes', 'ftps', 'rdp', 'vnc', 'spice', 'x2go', 'x11'].includes(protocol);
      $('siteTabProtocolBtn')!.classList.toggle('has-proto-opts', hasSpecialProto);
    }
    const targetDefaultPort = (protocol === 's3' && $('siteS3Protocol') && $('siteS3Protocol')!.value === '0')
      ? 80
      : defaultPort(protocol);
    const port = parseInt($('sitePort')!.value, 10);
    if (!port || port === defaultPort(sitePortProtocol)) {
      $('sitePort')!.value = String(targetDefaultPort);
    }
    const altPort = parseInt($('siteAltPort')!.value, 10);
    if (!altPort || altPort === defaultPort(sitePortProtocol)) {
      $('siteAltPort')!.value = String(targetDefaultPort);
    }
    sitePortProtocol = protocol;
    d.querySelectorAll<HTMLElement>('#siteModal .remote-only-row').forEach(row => {
      row.style.display = local ? 'none' : '';
    });
    d.querySelectorAll<HTMLElement>('#siteModal .local-only-row').forEach(row => {
      row.style.display = local ? '' : 'none';
    });
    if ($('siteS3Settings')) {
      $('siteS3Settings')!.style.display = protocol === 's3' ? '' : 'none';
      if (protocol === 's3') $('siteS3Settings')!.open = true;
    }
    if ($('siteDesktopSettings')) {
      const isDesktopProto = ['rdp', 'vnc', 'spice', 'x2go', 'x11'].includes(protocol);
      $('siteDesktopSettings')!.style.display = isDesktopProto ? '' : 'none';
      if (isDesktopProto) $('siteDesktopSettings')!.open = true;
      ['rdp', 'vnc', 'spice', 'x2go', 'x11'].forEach(kind => {
        d.querySelectorAll<HTMLElement>('#siteDesktopSettings .desktop-opt-' + kind).forEach(row => {
          row.style.display = protocol === kind ? '' : 'none';
        });
      });
    }
    if ($('siteConnectBtn') && !siteConnectionInProgress) {
      $('siteConnectBtn')!.textContent = local ? t('Open') : t('Connect');
    }
    if ($('siteSaveBtn')) $('siteSaveBtn')!.disabled = false;
  }

  function fillSiteForm(site: SiteRecord): void {
    state.selectedSite = site.name ?? null;
    $('siteName')!.value = site.name || '';
    $('siteProtocol')!.value = site.protocol || 'sftp';
    sitePortProtocol = $('siteProtocol')!.value;
    $('siteHost')!.value = site.host || '';
    const primaryPort = site.port || defaultPort(sitePortProtocol);
    $('sitePort')!.value = String(primaryPort);
    $('siteAltHost')!.value = site.alt_hostname || '';
    $('siteAltPort')!.value = String(site.alt_port || primaryPort);
    $('siteAltFallback')!.checked = site.alt_fallback === true;
    $('siteUser')!.value = site.username || '';
    $('sitePass')!.value = site.password || '';
    $('siteSudoPassword')!.checked = site.sudo_password_auto === true || site.sudo_password_auto === '1';
    $('siteAutoReconnect')!.checked = site.auto_reconnect === true;
    $('siteAutoReconnectSeconds')!.value = String(site.auto_reconnect_seconds ?? 30);
    const unreadableCred = !!(site.has_unreadable_credential || site.has_unreadable_secret);
    $('sitePass')!.placeholder = unreadableCred
      ? t('(unreadable stored secret - enter a new one)')
      : (site.has_password
        ? t('(stored - leave empty to use the saved one)')
        : t('(not stored by default)'));
    if (unreadableCred) {
      toast(t('Stored credentials cannot be read with the current vault key; re-enter them to update.'), true);
    }
    $('siteKey')!.value = site.keyfile || '';
    $('siteKeyPassphrase')!.value = '';
    $('siteKeyPassphrase')!.placeholder = site.has_key_passphrase
      ? t('(stored - leave empty to use the saved one)')
      : t('(not stored by default)');
    $('siteHostKey')!.value = site.hostkey || '';
    $('siteRemoteDir')!.value = site.initial_dir || '/';
    $('siteLocalDir')!.value = site.local_dir || state.local.path || '';
    $('siteOtherLocalDir')!.value = site.other_local_dir || state.remote.path || '';
    $('siteRemember')!.checked = !!(site.has_password || site.has_key_passphrase || site.has_proxy_password || site.has_s3_session_token);
    $('siteTunnel')!.checked = !!(site.tunnel || site.tunnel_enabled);
    $('siteTunnelHost')!.value = site.tunnel_host || '';
    $('siteTunnelPort')!.value = String(site.tunnel_port || 22);
    $('siteTunnelUser')!.value = site.tunnel_username || '';
    $('siteTunnelPass')!.value = site.tunnel_password || '';
    $('siteTunnelPass')!.placeholder = site.has_tunnel_password
      ? t('(stored - leave empty to use the saved one)')
      : t('(not stored by default)');
    $('siteTunnelKey')!.value = site.tunnel_private_key || site.tunnel_keyfile || '';
    $('siteTunnelPassphrase')!.value = site.tunnel_passphrase || '';
    $('siteTunnelPassphrase')!.placeholder = site.has_tunnel_passphrase
      ? t('(stored - leave empty to use the saved one)')
      : t('(not stored by default)');
    $('siteTunnelHostKey')!.value = site.tunnel_hostkey || '';
    $('siteTunnelRemember')!.checked = !!(site.has_tunnel_password || site.has_tunnel_passphrase);
    $('siteTunnelLocalPort')!.value = String(site.tunnel_local_port || 0);
    const tri = (value: unknown): boolean | null =>
      (value === undefined || value === null || value === '')
        ? null : !(value === '0' || value === 0 || value === false);
    $('siteTunnelPriorHops')!.value = site.tunnel_prior_hops || '';
    $('siteTunnelGssapi')!.checked = tri(site.tunnel_auth_gssapi) === true;
    $('siteTunnelGssapiDelegate')!.checked = tri(site.tunnel_gssapi_fwd_tgt) === true;
    $('siteTunnelLogicalHost')!.value = site.tunnel_logical_host || '';
    $('siteGssapiAuth')!.checked = tri(site.auth_gssapi) !== false;
    $('siteGssapiKex')!.checked = tri(site.auth_gssapi_kex) === true;
    $('siteGssapiFwdTgt')!.checked = tri(site.gssapi_fwd_tgt) === true;
    $('siteLogicalHost')!.value = site.logical_host || '';
    if ($('siteMosh')) $('siteMosh')!.checked = site.mosh === true || site.mosh === '1';
    if ($('siteMoshPort')) $('siteMoshPort')!.value = site.mosh_port || '';
    if ($('siteMoshSettings')) $('siteMoshSettings')!.open = !!(site.mosh === true || site.mosh === '1' || site.mosh_port);
    if ($('siteProxyMethod')) $('siteProxyMethod')!.value = site.proxy_method || '';
    if ($('siteProxyHost')) $('siteProxyHost')!.value = site.proxy_host || '';
    if ($('siteProxyPort')) $('siteProxyPort')!.value = String(site.proxy_port || '');
    if ($('siteProxyUsername')) $('siteProxyUsername')!.value = site.proxy_username || '';
    if ($('siteProxyPassword')) {
      $('siteProxyPassword')!.value = site.proxy_password || '';
      $('siteProxyPassword')!.placeholder = site.has_proxy_password
        ? t('(stored - leave empty to use the saved one)')
        : t('(not stored by default)');
    }
    if ($('siteProxyCommand')) $('siteProxyCommand')!.value = site.proxy_command || '';
    if ($('siteProxyDns')) $('siteProxyDns')!.value = String(site.proxy_dns ?? 0);
    if ($('siteProxyLocalhost')) $('siteProxyLocalhost')!.checked = !!site.proxy_localhost;
    if ($('siteProxyExclude')) $('siteProxyExclude')!.value = site.proxy_exclude || '';
    const ftpsMap: Record<string, string> = { '1': 'implicit', '2': 'explicit', '3': 'explicit' };
    if ($('siteFtps')) $('siteFtps')!.value = (site.ftps && ftpsMap[site.ftps]) || site.ftps || '';
    if ($('siteMinTls')) $('siteMinTls')!.value = site.min_tls_version || '';
    if ($('siteMaxTls')) $('siteMaxTls')!.value = site.max_tls_version || '';
    if ($('siteFtpPasv')) $('siteFtpPasv')!.checked = ![false, 0, '0'].includes(site.ftp_pasv_mode as string | number | boolean);
    if ($('siteFtpPasvIp')) {
      const pasvIp = String(site.ftp_force_pasv_ip ?? '0');
      $('siteFtpPasvIp')!.value = (pasvIp === '1' || pasvIp === 'true') ? '1' : (pasvIp === '2' || pasvIp === 'false' ? '2' : '0');
    }
    if ($('siteFtpMlsd')) {
      $('siteFtpMlsd')!.value = [false, 0, '0'].includes(site.ftp_use_mlsd as string | number | boolean)
        ? '0'
        : (String(site.ftp_use_mlsd) === '2' ? '2' : '1');
    }
    if ($('siteFtpAccount')) $('siteFtpAccount')!.value = site.ftp_account || '';
    if ($('siteTlsCert')) $('siteTlsCert')!.value = site.tls_certificate_file || '';
    if ($('siteTlsKey')) $('siteTlsKey')!.value = site.tls_certificate_key_file || site.tls_key_file || '';
    if ($('siteCaCert')) $('siteCaCert')!.value = site.ca_certificate_file || '';
    if ($('siteCaCertDir')) $('siteCaCertDir')!.value = site.ca_certificate_dir || '';
    if ($('sitePinnedKey')) $('sitePinnedKey')!.value = site.pinned_public_key || site.pinned_pubkey || '';
    const formatS3Bytes = (raw: unknown): string => {
      const text = String(raw ?? '').trim();
      if (!text || !/^\d+$/.test(text)) return text;
      const n = Number(text);
      if (!Number.isSafeInteger(n) || n <= 0) return text;
      if (n % 1073741824 === 0) return (n / 1073741824) + 'G';
      if (n % 1048576 === 0) return (n / 1048576) + 'M';
      if (n % 1024 === 0) return (n / 1024) + 'K';
      return text;
    };
    if ($('siteS3Protocol')) {
      const s3Proto = String(site.s3_protocol ?? '1').toLowerCase();
      $('siteS3Protocol')!.value = (s3Proto === '0' || s3Proto === 'http') ? '0' : '1';
    }
    if ($('siteS3Region')) $('siteS3Region')!.value = site.s3_region || site.s3_default_region || '';
    if ($('siteS3UrlStyle')) $('siteS3UrlStyle')!.value = site.s3_url_style || '';
    if ($('siteS3SessionToken')) {
      $('siteS3SessionToken')!.value = '';
      $('siteS3SessionToken')!.placeholder = site.has_s3_session_token
        ? t('(stored - leave empty to use the saved one)')
        : t('(not stored by default)');
    }
    if ($('siteS3StorageClass')) $('siteS3StorageClass')!.value = site.s3_storage_class || '';
    if ($('siteS3Acl')) $('siteS3Acl')!.value = site.s3_acl || '';
    if ($('siteS3Sse')) $('siteS3Sse')!.value = site.s3_sse || site.s3_sse_algorithm || '';
    if ($('siteS3KmsKey')) $('siteS3KmsKey')!.value = site.s3_kms_key || site.s3_sse_kms_key_id || '';
    if ($('siteS3Metadata')) $('siteS3Metadata')!.value = site.s3_metadata || '';
    if ($('siteS3MultipartThreshold')) $('siteS3MultipartThreshold')!.value = formatS3Bytes(site.s3_multipart_threshold || '');
    if ($('siteS3MinPartSize')) $('siteS3MinPartSize')!.value = formatS3Bytes(site.s3_min_part_size || '');
    if ($('siteS3RequestPayer')) {
      $('siteS3RequestPayer')!.checked = tri(site.s3_request_payer) === true ||
        String(site.s3_request_payer || '').toLowerCase() === 'requester';
    }
    if ($('siteColor')) $('siteColor')!.value = (site.color || '').toLowerCase();
    if ($('siteNote')) $('siteNote')!.value = site.note || '';
    if ($('siteRdpDomain')) $('siteRdpDomain')!.value = site.rdp_domain || '';
    if ($('siteRdpSecurity')) $('siteRdpSecurity')!.value = (site.rdp_security || '').toLowerCase();
    if ($('siteRdpColorDepth')) $('siteRdpColorDepth')!.value = String(site.rdp_color_depth || '');
    if ($('siteRdpWidth')) $('siteRdpWidth')!.value = String(site.rdp_width || '');
    if ($('siteRdpHeight')) $('siteRdpHeight')!.value = String(site.rdp_height || '');
    if ($('siteRdpFullscreen')) $('siteRdpFullscreen')!.checked = tri(site.rdp_fullscreen) === true;
    if ($('siteRdpDrives')) $('siteRdpDrives')!.checked = tri(site.rdp_drive_redirection) === true;
    if ($('siteRdpCompression')) $('siteRdpCompression')!.checked = tri(site.rdp_compression) === true;
    if ($('siteVncViewOnly')) $('siteVncViewOnly')!.checked = tri(site.vnc_view_only) === true;
    if ($('siteVncQuality')) $('siteVncQuality')!.value = String(site.vnc_quality ?? '');
    if ($('siteSpiceTlsPort')) $('siteSpiceTlsPort')!.value = String(site.spice_tls_port || '');
    if ($('siteX2goSessionType')) $('siteX2goSessionType')!.value = site.x2go_session_type || '';
    if ($('siteX2goCommand')) $('siteX2goCommand')!.value = site.x2go_command || '';
    if ($('siteX11Display')) $('siteX11Display')!.value = site.x11_display || '';
    if ($('siteWaypipe')) $('siteWaypipe')!.checked = tri(site.waypipe) === true;
    if ($('sitePreset')) $('sitePreset')!.value = site.preset || '';
    if (site.proxy_method && $('siteProxySettings')) $('siteProxySettings')!.open = true;
    if ((site.ftps || site.min_tls_version || site.tls_certificate_file || site.tls_certificate_key_file || site.ca_certificate_dir || site.ftp_account) && $('siteAdvancedSettings')) {
      $('siteAdvancedSettings')!.open = true;
    }
    $('siteTunnelSettings')!.open = !!site.tunnel;
    if ($('siteLastUsedHint')) {
      const lu = Number(site.last_used) || 0;
      if (lu > 0) {
        $('siteLastUsedHint')!.textContent = t('Last connected: {date}', {
          date: new Date(lu * 1000).toISOString().slice(0, 19).replace('T', ' '),
        });
        $('siteLastUsedHint')!.style.display = '';
      } else {
        $('siteLastUsedHint')!.textContent = '';
        $('siteLastUsedHint')!.style.display = 'none';
      }
    }
    siteTunnelError = site.tunnel_error || '';
    siteTunnelChanged();
    siteProtocolChanged();
    renderSites();
  }

  function newSite(): void {
    state.selectedSite = null;
    fillSiteForm({
      name: '',
      protocol: 'sftp',
      host: '',
      port: 22,
      username: '',
      password: '',
      keyfile: '',
      hostkey: '',
      initial_dir: '/',
      local_dir: state.local.path || '',
      other_local_dir: state.remote.path || '',
    });
    $('siteRemember')!.checked = true;
  }

  function currentSiteForm(): Record<string, unknown> & {
    protocol: string;
    host: string;
    port: number;
    alt_hostname: string;
    alt_port: number;
    alt_fallback: boolean;
    auto_reconnect_seconds: number;
    local_dir: string;
    other_local_dir: string;
    password: string;
    key_passphrase: string;
    proxy_password: string;
    proxy_method: string;
    tunnel: boolean;
    tunnel_host: string;
    tunnel_port: string;
    tunnel_password: string;
    tunnel_passphrase: string;
  } {
    const primaryPort = parseInt($('sitePort')!.value, 10) || defaultPort($('siteProtocol')!.value);
    const rawAltPort = $('siteAltPort')!.value.trim();
    const altPort = rawAltPort === '' ? primaryPort : Number(rawAltPort);
    const sessionToken = valOf('siteS3SessionToken');
    return {
      protocol: $('siteProtocol')!.value,
      host: $('siteHost')!.value.trim(),
      port: primaryPort,
      alt_hostname: $('siteAltHost')!.value.trim(),
      alt_port: altPort,
      alt_fallback: $('siteAltFallback')!.checked,
      username: $('siteUser')!.value,
      password: $('sitePass')!.value,
      sudo_password_auto: $('siteSudoPassword')!.checked,
      auto_reconnect: $('siteAutoReconnect')!.checked,
      auto_reconnect_seconds: Number($('siteAutoReconnectSeconds')!.value),
      key_passphrase: $('siteKeyPassphrase')!.value,
      keyfile: $('siteKey')!.value.trim(),
      hostkey: $('siteHostKey')!.value.trim(),
      initial_dir: $('siteRemoteDir')!.value.trim() || '/',
      local_dir: $('siteLocalDir')!.value.trim(),
      other_local_dir: $('siteOtherLocalDir')!.value.trim(),
      proxy_method: valOf('siteProxyMethod'),
      proxy_host: valOf('siteProxyHost'),
      proxy_port: parseInt(valOf('siteProxyPort'), 10) || 0,
      proxy_username: valOf('siteProxyUsername'),
      proxy_password: valOf('siteProxyPassword'),
      proxy_command: valOf('siteProxyCommand'),
      proxy_dns: parseInt(valOf('siteProxyDns'), 10) || 0,
      proxy_localhost: checkedOf('siteProxyLocalhost'),
      proxy_exclude: valOf('siteProxyExclude'),
      ftps: valOf('siteFtps'),
      min_tls_version: valOf('siteMinTls'),
      max_tls_version: valOf('siteMaxTls'),
      ftp_pasv_mode: checkedOf('siteFtpPasv'),
      ftp_force_pasv_ip: valOf('siteFtpPasvIp') || '0',
      ftp_use_mlsd: valOf('siteFtpMlsd') || '1',
      ftp_account: valOf('siteFtpAccount').trim(),
      tls_certificate_file: valOf('siteTlsCert'),
      tls_certificate_key_file: valOf('siteTlsKey').trim(),
      ca_certificate_file: valOf('siteCaCert'),
      ca_certificate_dir: valOf('siteCaCertDir').trim(),
      pinned_pubkey: valOf('sitePinnedKey'),
      tunnel: $('siteTunnel')!.checked,
      tunnel_host: $('siteTunnelHost')!.value.trim(),
      tunnel_port: $('siteTunnelPort')!.value || '22',
      tunnel_username: $('siteTunnelUser')!.value,
      tunnel_password: $('siteTunnelPass')!.value,
      tunnel_private_key: $('siteTunnelKey')!.value.trim(),
      tunnel_passphrase: $('siteTunnelPassphrase')!.value,
      tunnel_hostkey: $('siteTunnelHostKey')!.value.trim(),
      tunnel_local_port: Number($('siteTunnelLocalPort')!.value || 0),
      tunnel_prior_hops: $('siteTunnelPriorHops')!.value.trim(),
      tunnel_auth_gssapi: $('siteTunnelGssapi')!.checked,
      tunnel_gssapi_fwd_tgt: $('siteTunnelGssapiDelegate')!.checked,
      tunnel_logical_host: $('siteTunnelLogicalHost')!.value.trim(),
      auth_gssapi: $('siteGssapiAuth')!.checked,
      auth_gssapi_kex: $('siteGssapiKex')!.checked,
      gssapi_fwd_tgt: $('siteGssapiFwdTgt')!.checked,
      logical_host: $('siteLogicalHost')!.value.trim(),
      mosh: checkedOf('siteMosh'),
      mosh_port: valOf('siteMoshPort').trim(),
      s3_protocol: valOf('siteS3Protocol') || '1',
      s3_region: valOf('siteS3Region').trim(),
      s3_url_style: valOf('siteS3UrlStyle'),
      s3_storage_class: valOf('siteS3StorageClass'),
      s3_acl: valOf('siteS3Acl'),
      s3_sse: valOf('siteS3Sse'),
      s3_kms_key: valOf('siteS3KmsKey').trim(),
      s3_metadata: valOf('siteS3Metadata').trim(),
      s3_multipart_threshold: valOf('siteS3MultipartThreshold').trim(),
      s3_min_part_size: valOf('siteS3MinPartSize').trim(),
      s3_request_payer: checkedOf('siteS3RequestPayer'),
      color: valOf('siteColor').trim(),
      note: valOf('siteNote').trim(),
      rdp_domain: valOf('siteRdpDomain').trim(),
      rdp_security: valOf('siteRdpSecurity'),
      rdp_color_depth: valOf('siteRdpColorDepth'),
      rdp_width: valOf('siteRdpWidth').trim(),
      rdp_height: valOf('siteRdpHeight').trim(),
      rdp_fullscreen: checkedOf('siteRdpFullscreen'),
      rdp_drive_redirection: checkedOf('siteRdpDrives'),
      rdp_compression: checkedOf('siteRdpCompression'),
      vnc_view_only: checkedOf('siteVncViewOnly'),
      vnc_quality: valOf('siteVncQuality').trim(),
      spice_tls_port: valOf('siteSpiceTlsPort').trim(),
      x2go_session_type: valOf('siteX2goSessionType'),
      x2go_command: valOf('siteX2goCommand').trim(),
      x11_display: valOf('siteX11Display').trim(),
      waypipe: checkedOf('siteWaypipe'),
      preset: valOf('sitePreset').trim(),
      ...(sessionToken ? { s3_session_token: sessionToken } : {}),
      tunnel_error: siteTunnelError,
    };
  }

  async function saveSite(): Promise<void> {
    const name = $('siteName')!.value.trim();
    if (!name) { toast(t('A site name is required.'), true); return; }
    const session = currentSiteForm();
    if (!Number.isInteger(session.auto_reconnect_seconds) || session.auto_reconnect_seconds < 1 || session.auto_reconnect_seconds > 3600) {
      toast(t('Auto reconnect time must be an integer from 1 to 3600 seconds.'), true); return;
    }
    if (session.protocol !== 'local' && (!Number.isInteger(session.alt_port) || session.alt_port < 1 || session.alt_port > 65535)) {
      toast(t('Enter a valid alternate port from 1 to 65535.'), true); return;
    }
    if (session.protocol !== 'local' && session.alt_fallback && !session.alt_hostname) {
      toast(t('An alternate hostname is required when fallback is enabled.'), true); return;
    }
    if (session.protocol === 'local') {
      if (!session.local_dir || !session.other_local_dir) {
        toast(t('Both local directories are required.'), true);
        return;
      }
      session.password = '';
      session.key_passphrase = '';
    } else {
      if (!session.host) { toast(t('A host name is required.'), true); return; }
      const keepsStored = Array.isArray(state.sessions) && state.sessions.some(s => s.name === name);
      if (!$('siteRemember')!.checked) {
        session.password = '';
        session.key_passphrase = '';
        session.proxy_password = '';
        session.s3_session_token = '';
      } else if (keepsStored) {
        if (!session.password) session.keep_password = true;
        if (!session.key_passphrase) session.keep_key_passphrase = true;
        if (!session.proxy_password) session.keep_proxy_password = true;
      }
      if (!$('siteTunnelRemember')!.checked) {
        session.tunnel_password = '';
        session.tunnel_passphrase = '';
      } else if (keepsStored) {
        if (!session.tunnel_password) session.keep_tunnel_password = true;
        if (!session.tunnel_passphrase) session.keep_tunnel_passphrase = true;
      }
    }
    const result = await apiPost<{ success?: boolean; error?: unknown }>('/api/sessions/save', { name, session });
    if (!result.success) { toast(errorMessage(result.error, t('Cannot save the site.')), true); return; }
    toast(t('Saved "{name}".', { name }));
    await loadSessions();
    state.selectedSite = name;
    renderSites();
  }

  async function copySite(): Promise<void> {
    const source = state.selectedSite;
    if (!source) { toast(t('Select a site first.'), true); return; }
    const proposed = source + ' copy';
    const answer = prompt(t('Name for the copy of "{name}":', { name: source }), proposed);
    if (answer === null) return;
    const name = answer.trim();
    if (!name) { toast(t('A site name is required.'), true); return; }
    const result = await apiPost<{ success?: boolean; error?: unknown }>('/api/sessions/copy', { source, name });
    if (!result.success) { toast(errorMessage(result.error, t('Cannot copy the site.')), true); return; }
    await loadSessions();
    const copied = state.sessions.find(site => site.name === name);
    if (copied) fillSiteForm(copied);
    else { state.selectedSite = name; renderSites(); }
    toast(t('Copied "{name}".', { name }));
  }

  async function renameSite(): Promise<void> {
    if (!state.selectedSite) { toast(t('Select a site first.'), true); return; }
    const oldName = state.selectedSite;
    const nextRaw = prompt(t('Rename "{name}" to:', { name: oldName }), oldName);
    if (nextRaw === null) return;
    const next = nextRaw.trim();
    if (!next || next === oldName) return;
    const result = await apiPost<{ success?: boolean; error?: unknown; name?: string }>('/api/sessions/rename', {
      old_name: oldName,
      new_name: next,
    });
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot rename the site.')), true);
      return;
    }
    const targetName = result.name || next;
    await loadSessions();
    const renamed = state.sessions.find(site => site.name === targetName);
    if (renamed) fillSiteForm(renamed);
    else { state.selectedSite = targetName; renderSites(); }
    await refreshStatus();
    toast(t('Renamed site to "{name}".', { name: targetName }));
  }

  async function deleteSite(): Promise<void> {
    if (!state.selectedSite) { toast(t('Select a site first.'), true); return; }
    if (!confirm(t('Remove the stored session "{name}"?', { name: state.selectedSite }))) return;
    const result = await apiPost<{ success?: boolean; error?: unknown }>('/api/sessions/delete', { name: state.selectedSite });
    if (!result.success) { toast(errorMessage(result.error, t('Cannot remove the site.')), true); return; }
    state.selectedSite = null;
    await loadSessions();
    newSite();
  }

  function setSiteConnectionProgress(busy: boolean): void {
    siteConnectionInProgress = busy;
    $('siteConnectBtn')!.disabled = busy;
    $('siteAltConnectBtn')!.disabled = busy;
    $('siteConnectBtn')!.textContent = busy ? t('Connecting…') :
      ($('siteProtocol')!.value === 'local' ? t('Open') : t('Connect'));
  }

  async function connectFromSiteManager(useAlt = false): Promise<void> {
    if (siteConnectionInProgress) return;
    const session = currentSiteForm();
    const local = session.protocol === 'local';
    if (local) {
      if (!session.local_dir || !session.other_local_dir) {
        toast(t('Both local directories are required.'), true);
        return;
      }
    } else if (!session.host) {
      toast(t('A host name is required.'), true);
      return;
    }
    if (!local && (!Number.isInteger(session.alt_port) || session.alt_port < 1 || session.alt_port > 65535)) {
      toast(t('Enter a valid alternate port from 1 to 65535.'), true); return;
    }
    if (useAlt && (local || !session.alt_hostname)) {
      toast(t('An alternate hostname is required.'), true); return;
    }
    const name = $('siteName')!.value.trim() ||
      (local
        ? (session.local_dir.split('/').filter(Boolean).pop() || '') + ' ↔ ' +
          (session.other_local_dir.split('/').filter(Boolean).pop() || '')
        : session.host);
    if (!local && !$('siteRemember')!.checked) {
      if (!session.password) session.clear_password = true;
      if (!session.key_passphrase) session.clear_key_passphrase = true;
      if (!session.proxy_password) session.clear_proxy_password = true;
    }
    setSiteConnectionProgress(true);
    closeModal('siteModal');
    switchTab('log');
    if (local) {
      addClientLog(t('Opening local session {name}.', { name }), 'info');
    } else {
      addClientLog(t('Connecting session {name}: {protocol} to {host}:{port}.', {
        name,
        protocol: session.protocol.toUpperCase(),
        host: useAlt ? session.alt_hostname : session.host,
        port: useAlt ? session.alt_port : session.port,
      }), 'info');
      if (session.tunnel) {
        addClientLog(t('SSH tunnel configured via {host}:{port}.', {
          host: session.tunnel_host,
          port: session.tunnel_port,
        }), 'info');
      }
      if (session.proxy_method && session.proxy_method !== '0' && session.proxy_method.toLowerCase() !== 'none') {
        addClientLog(t('A proxy is configured for this connection.'), 'info');
      }
      addClientLog(t('Waiting for the connection; progress will appear below.'), 'info');
    }
    const progressPoll = setInterval(() => { void refreshLogs(); }, 1000);
    let result: {
      success?: boolean;
      warning?: string;
      error?: unknown;
      challenge?: Record<string, unknown>;
      tab?: { id: number | string; protocol?: string; session?: { protocol?: string; host?: string } };
    };
    try {
      result = await apiPost('/api/tabs/open', {
        session,
        name,
        site_name: state.selectedSite === name ? name : '',
        use_alt_host: useAlt,
      });
    } finally {
      clearInterval(progressPoll);
      setSiteConnectionProgress(false);
      await refreshLogs();
    }
    if (result.success && result.tab) {
      addClientLog(local ? t('Local session opened.') : t('Connection established.'), 'success');
      state.activeTab = result.tab.id;
      await refreshStatus();
      await loadLocal(state.local.path);
      const openedProto = (result.tab.session?.protocol || result.tab.protocol || '').toLowerCase();
      if (['rdp', 'vnc', 'spice', 'x2go', 'x11'].includes(openedProto)) openRemoteDesktop(result.tab.id);
      else await loadRemote(state.remote.path);
      toast(result.warning || (local ? t('Opened the local panes.') :
        t('Connected to {host}.', { host: result.tab.session?.host || (useAlt ? session.alt_hostname : session.host) })), !!result.warning);
      return;
    }
    if (result.challenge) {
      if (result.warning) toast(result.warning, true);
      addClientLog(t('Host-key verification is required before connecting.'), 'info');
      result.challenge.name = name;
      showHostKeyChallenge(result.challenge);
      return;
    }
    toast(errorMessage(result.error, t('Cannot connect.')), true);
    await refreshStatus();
  }

  // Refresh only a selected session actually replaced by import. Normal list
  // reloads must not discard a user's unsaved edits in the site form.
  function refreshImportedSite(names: string[]): void {
    if (!state.selectedSite || !names.some(name => name.toLowerCase() === state.selectedSite!.toLowerCase())) return;
    const selected = state.sessions.find(site => site.name?.toLowerCase() === state.selectedSite!.toLowerCase());
    if (selected) fillSiteForm(selected);
  }

  function openSiteManager(): void {
    void loadSessions();
    void loadTransferPresets();
    const first = state.sessions[0];
    if (first && !state.selectedSite) fillSiteForm(first);
    openModal('siteModal');
  }

  return {
    loadSessions,
    refreshImportedSite,
    importSshKeyFile,
    setSshKeyVaultPickerTitle,
    openSshKeyVaultPicker,
    refreshSshKeyVaultPicker,
    openInstallVaultKey,
    installVaultKeyOnServer,
    renderSites,
    deleteSiteFolder,
    renameSiteFolder,
    defaultPort,
    siteTunnelChanged,
    siteS3ProtocolChanged,
    switchSiteFormTab,
    siteProtocolChanged,
    fillSiteForm,
    newSite,
    currentSiteForm,
    saveSite,
    copySite,
    renameSite,
    deleteSite,
    setSiteConnectionProgress,
    connectFromSiteManager,
    openSiteManager,
  };
}
