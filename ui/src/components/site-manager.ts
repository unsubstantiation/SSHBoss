/**
 * Site Manager, encrypted SSH vault key picker/server installer, folder
 * organization, protocol form projection, and session connection launcher.
 *
 * Extracted from inline `<script>` in `ui/web/index.html` into the typed
 * TypeScript bundle (`SSHBossCore`).
 */

import { delegateEvent } from '../platform/delegated-events.js';
import { hostDocument } from '../platform/host-deps.js';
import { makeToastError } from '../platform/host-deps.js';
import { activateTabPane, escapeHtml } from '../platform/html.js';
import { readFileAsText } from '../platform/files.js';
import { formatUtcTimestamp } from '../platform/format.js';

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

/** Delegate Site Manager tunnel credential edits to the typed controller. */
export function bindSiteTunnelCredentialInputs(
  root: Document,
  onCredentialInput: () => void,
): () => void {
  return delegateEvent(root, 'input', '[data-site-tunnel-credential]', () => onCredentialInput());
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
  sudo_password_auto?: boolean;
  auto_reconnect?: boolean;
  auto_reconnect_seconds?: number;
  has_unreadable_credential?: boolean;
  has_password?: boolean;
  keyfile?: string;
  has_key_passphrase?: boolean;
  hostkey?: string;
  initial_dir?: string;
  local_dir?: string;
  other_local_dir?: string;
  has_proxy_password?: boolean;
  has_s3_session_token?: boolean;
  s3_session_token_expires_at?: number | null;
  has_s3_sts_credentials?: boolean;
  s3_token_refresh?: string;
  s3_token_refresh_duration_secs?: string;
  s3_sts_endpoint?: string;
  tunnel?: boolean;
  tunnel_host?: string;
  tunnel_port?: number | string;
  tunnel_username?: string;
  tunnel_password?: string;
  has_tunnel_password?: boolean;
  tunnel_private_key?: string;
  tunnel_passphrase?: string;
  has_tunnel_passphrase?: boolean;
  tunnel_hostkey?: string;
  tunnel_local_port?: number;
  tunnel_error?: string;
  tunnel_prior_hops?: string;
  mosh?: boolean;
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
  ca_certificate_file?: string;
  ca_certificate_dir?: string;
  pinned_public_key?: string;
  s3_protocol?: string | number;
  s3_region?: string;
  s3_url_style?: string;
  s3_storage_class?: string;
  s3_acl?: string;
  s3_sse_algorithm?: string;
  s3_sse_kms_key_id?: string;
  s3_metadata?: string;
  s3_multipart_threshold?: string | number;
  s3_min_part_size?: string | number;
  s3_request_payer?: unknown;
  color?: string;
  note?: string;
  rdp_domain?: string;
  rdp_security?: string;
  rdp_app?: string;
  rdp_color_depth?: string | number;
  rdp_width?: string | number;
  rdp_height?: string | number;
  rdp_fullscreen?: unknown;
  rdp_drive_redirection?: unknown;
  rdp_compression?: unknown;
  rdp_audio_mode?: string | number;
  rdp_clipboard?: unknown;
  rdp_audio_capture?: unknown;
  rdp_drives?: string;
  x2go_session_type?: string;
  x2go_command?: string;
  x2go_link?: string;
  x2go_pack?: string;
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
    protocolDefaultPorts?: Record<string, number>;
  };
  activeTab(): SiteManagerTabInfo | null | undefined;
  canInstallVaultKey(tab: SiteManagerTabInfo | null | undefined): boolean;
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
  /** Opens the remote terminal of the active tab (a Telnet tab's only view). */
  openTerminal(): unknown;
  showHostKeyChallenge(challenge: Record<string, unknown>): void;
  apiGet<T = Record<string, unknown>>(path: string): Promise<T>;
  apiPost<T = Record<string, unknown>>(path: string, body?: Record<string, unknown>): Promise<T>;
  doc?: Document;
}

const INSTALL_VAULT_KEY_TARGET = 'installVaultKeyOnServer';

export function createSiteManagerController(deps: SiteManagerDeps) {
  const {
    $, t, state, activeTab, canInstallVaultKey, openModal,
    closeModal, toast, errorMessage, addClientLog, switchTab,
    renderRemoteEmptyHub, refreshStatus, refreshLogs, loadLocal,
    loadRemote, loadTransferPresets, openRemoteDesktop, openTerminal,
    showHostKeyChallenge, apiGet, apiPost,
  } = deps;
  const toastError = makeToastError(toast, errorMessage);
  const getDoc = (): Document => hostDocument(deps.doc);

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
      const contents = await readFileAsText(file, t('The file could not be read.'));
      if (!contents) {
        toast(t('Choose a non-empty SSH key file no larger than 1 MiB.'), true);
        return;
      }
      const result = await apiPost<{ success?: boolean; error?: unknown; reference?: string; label?: string }>(
        '/api/vault/keys/import',
        { name: file.name || '', private_key: contents },
      );
      if (!result || !result.success || !result.reference) {
        toastError(result && result.error, t('Could not import SSH key.'));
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
          else toastError(delRes && delRes.error, t('Could not delete the SSH key from the vault.'));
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
      toastError(installed && installed.error, t('Cannot upload the public key.'));
      return;
    }
    if (installed.output) addClientLog(installed.output, 'cmd');
    if (site) {
      const saved = await apiPost<{ success?: boolean; error?: unknown }>(
        '/api/vault/keys/use',
        { site, reference },
      );
      if (!saved || !saved.success) {
        toastError(saved && saved.error, t('The key is installed, but the stored session could not be changed.'));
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
      toastError(saved && saved.error, t('The key is installed, but the new session could not be saved.'));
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
      const unreadableCred = !!site.has_unreadable_credential;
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
          renBtn.addEventListener('click', (event: MouseEvent) => { event.stopPropagation(); void renameSiteFolder(folder); });
          div.appendChild(renBtn);
          const delBtn = d.createElement('button');
          delBtn.className = 'btn tiny site-folder site-folder-delete';
          delBtn.textContent = '×';
          delBtn.title = t('Delete folder "{folder}"', { folder });
          delBtn.addEventListener('click', (event: MouseEvent) => { event.stopPropagation(); void deleteSiteFolder(folder); });
          div.appendChild(delBtn);
        }
      }
      const selectAndFocus = (next: SiteRecord): void => {
        fillSiteForm(next);
        const selectedRow = d.querySelector<HTMLElement>('#siteList .site-item.selected');
        selectedRow?.focus();
      };
      div.addEventListener('click', () => selectAndFocus(site));
      div.addEventListener('keydown', (event: KeyboardEvent) => {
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
      });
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
    if (!result.success) { toastError(result.error, t('Cannot remove the folder.')); return; }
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
      toastError(result.error, t('Cannot rename the folder.'));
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
    const port = state.protocolDefaultPorts?.[protocol.toLowerCase()];
    return typeof port === 'number' && Number.isInteger(port) && port >= 0 ? port : 22;
  }

  function siteTunnelChanged(): void {
    $('siteTunnelFields')!.disabled = !$('siteTunnel')!.checked;
  }

  function onSiteTunnelCredentialInput(): void {
    siteTunnelError = '';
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
    activateTabPane($, {
      general: ['siteTabGeneralBtn', 'siteTabGeneral'],
      network: ['siteTabNetworkBtn', 'siteTabNetwork'],
      protocol: ['siteTabProtocolBtn', 'siteTabProtocol'],
    }, name);
  }

  function siteProtocolChanged(): void {
    const d = getDoc();
    const protocol = $('siteProtocol')!.value;
    const local = protocol === 'local';
    if (local && $('siteTabNetwork') && $('siteTabNetwork')!.classList.contains('active')) {
      switchSiteFormTab('general');
    }
    if ($('siteTabProtocolBtn')) {
      const hasSpecialProto = ['s3', 'ftp', 'ftpes', 'ftps', 'rdp', 'x2go'].includes(protocol);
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
      const isDesktopProto = ['rdp', 'x2go'].includes(protocol);
      $('siteDesktopSettings')!.style.display = isDesktopProto ? '' : 'none';
      if (isDesktopProto) $('siteDesktopSettings')!.open = true;
      ['rdp', 'x2go'].forEach(kind => {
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
    $('siteSudoPassword')!.checked = site.sudo_password_auto === true;
    $('siteAutoReconnect')!.checked = site.auto_reconnect === true;
    $('siteAutoReconnectSeconds')!.value = String(site.auto_reconnect_seconds ?? 30);
    const unreadableCred = !!site.has_unreadable_credential;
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
    $('siteTunnel')!.checked = !!site.tunnel;
    $('siteTunnelHost')!.value = site.tunnel_host || '';
    $('siteTunnelPort')!.value = String(site.tunnel_port || 22);
    $('siteTunnelUser')!.value = site.tunnel_username || '';
    $('siteTunnelPass')!.value = site.tunnel_password || '';
    $('siteTunnelPass')!.placeholder = site.has_tunnel_password
      ? t('(stored - leave empty to use the saved one)')
      : t('(not stored by default)');
    $('siteTunnelKey')!.value = site.tunnel_private_key || '';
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
    if ($('siteMosh')) $('siteMosh')!.checked = site.mosh === true;
    if ($('siteMoshPort')) $('siteMoshPort')!.value = site.mosh_port || '';
    if ($('siteMoshSettings')) $('siteMoshSettings')!.open = !!(site.mosh === true || site.mosh_port);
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
    if ($('siteTlsKey')) $('siteTlsKey')!.value = site.tls_certificate_key_file || '';
    if ($('siteCaCert')) $('siteCaCert')!.value = site.ca_certificate_file || '';
    if ($('siteCaCertDir')) $('siteCaCertDir')!.value = site.ca_certificate_dir || '';
    if ($('sitePinnedKey')) $('sitePinnedKey')!.value = site.pinned_public_key || '';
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
    if ($('siteS3Region')) $('siteS3Region')!.value = site.s3_region || '';
    if ($('siteS3UrlStyle')) $('siteS3UrlStyle')!.value = site.s3_url_style || '';
    if ($('siteS3SessionToken')) {
      $('siteS3SessionToken')!.value = '';
      $('siteS3SessionToken')!.placeholder = site.has_s3_session_token
        ? t('(stored - leave empty to use the saved one)')
        : t('(not stored by default)');
    }
    if ($('siteS3TokenExpiry')) {
      const expiryMs = typeof site.s3_session_token_expires_at === 'number' && site.s3_session_token_expires_at > 0
        ? site.s3_session_token_expires_at : 0;
      const expiryInput = $('siteS3TokenExpiry')!;
      if (expiryMs > 0) {
        const d = new Date(expiryMs);
        const pad = (n: number): string => String(n).padStart(2, '0');
        expiryInput.value = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
      } else {
        expiryInput.value = '';
      }
      const hint = $('siteS3TokenExpiryHint');
      if (hint) {
        if (expiryMs > 0) {
          const when = new Date(expiryMs).toLocaleString();
          hint.textContent = expiryMs <= Date.now()
            ? t('Session token expired {date}; S3 operations are refused until a renewed token is saved.', { date: when })
            : t('Session token expires {date}.', { date: when });
          hint.style.display = '';
        } else {
          hint.textContent = '';
          hint.style.display = 'none';
        }
      }
    }
    if ($('siteS3TokenRefresh')) $('siteS3TokenRefresh')!.value = site.s3_token_refresh || '';
    if ($('siteS3TokenRefreshDuration')) $('siteS3TokenRefreshDuration')!.value = site.s3_token_refresh_duration_secs || '';
    if ($('siteS3StsEndpoint')) $('siteS3StsEndpoint')!.value = site.s3_sts_endpoint || '';
    const stsHint = $('siteS3StsCredentialsHint');
    if (stsHint) {
      if (site.has_s3_sts_credentials) {
        stsHint.textContent = t('STS-minted credentials are stored beside the session token and sign requests with it.');
        stsHint.style.display = '';
      } else {
        stsHint.textContent = '';
        stsHint.style.display = 'none';
      }
    }
    if ($('siteS3StorageClass')) $('siteS3StorageClass')!.value = site.s3_storage_class || '';
    if ($('siteS3Acl')) $('siteS3Acl')!.value = site.s3_acl || '';
    if ($('siteS3Sse')) $('siteS3Sse')!.value = site.s3_sse_algorithm || '';
    if ($('siteS3KmsKey')) $('siteS3KmsKey')!.value = site.s3_sse_kms_key_id || '';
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
    if ($('siteRdpApp')) $('siteRdpApp')!.value = site.rdp_app || '';
    if ($('siteRdpColorDepth')) $('siteRdpColorDepth')!.value = String(site.rdp_color_depth || '');
    if ($('siteRdpWidth')) $('siteRdpWidth')!.value = String(site.rdp_width || '');
    if ($('siteRdpHeight')) $('siteRdpHeight')!.value = String(site.rdp_height || '');
    if ($('siteRdpFullscreen')) $('siteRdpFullscreen')!.checked = tri(site.rdp_fullscreen) === true;
    if ($('siteRdpDrives')) $('siteRdpDrives')!.checked = tri(site.rdp_drive_redirection) === true;
    if ($('siteRdpCompression')) $('siteRdpCompression')!.checked = tri(site.rdp_compression) === true;
    if ($('siteRdpClipboard')) $('siteRdpClipboard')!.checked = tri(site.rdp_clipboard) !== false;
    if ($('siteRdpAudioCapture')) $('siteRdpAudioCapture')!.checked = tri(site.rdp_audio_capture) === true;
    if ($('siteRdpAudioMode')) $('siteRdpAudioMode')!.value = site.rdp_audio_mode === undefined || site.rdp_audio_mode === null ? '' : String(site.rdp_audio_mode);
    if ($('siteRdpDriveMappings')) $('siteRdpDriveMappings')!.value = site.rdp_drives || '';
    if ($('siteX2goSessionType')) $('siteX2goSessionType')!.value = site.x2go_session_type || '';
    if ($('siteX2goCommand')) $('siteX2goCommand')!.value = site.x2go_command || '';
    if ($('siteX2goLink')) $('siteX2goLink')!.value = (site.x2go_link || '').toLowerCase();
    if ($('siteX2goPack')) $('siteX2goPack')!.value = (site.x2go_pack || '').toLowerCase();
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
          date: formatUtcTimestamp(lu),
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

  function portFieldValue(raw: string, fallback: number): number | string {
    const text = raw.trim();
    if (!text) return fallback;
    if (!/^-?\d+$/.test(text)) return text;
    const parsed = Number(text);
    return Number.isSafeInteger(parsed) ? parsed : text;
  }

  function currentSiteForm(): Record<string, unknown> & {
    protocol: string;
    host: string;
    port: number | string;
    alt_hostname: string;
    alt_port: number | string;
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
    const primaryPort = portFieldValue($('sitePort')!.value, defaultPort($('siteProtocol')!.value));
    const rawAltPort = $('siteAltPort')!.value;
    const altPort = rawAltPort.trim() === ''
      ? primaryPort : portFieldValue(rawAltPort, defaultPort($('siteProtocol')!.value));
    const sessionToken = valOf('siteS3SessionToken');
    const tokenExpiryRaw = valOf('siteS3TokenExpiry').trim();
    const tokenExpiryMs = tokenExpiryRaw ? Date.parse(tokenExpiryRaw) : NaN;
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
      pinned_public_key: valOf('sitePinnedKey'),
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
      mosh: checkedOf('siteMosh'),
      mosh_port: valOf('siteMoshPort').trim(),
      s3_protocol: valOf('siteS3Protocol') || '1',
      s3_region: valOf('siteS3Region').trim(),
      s3_url_style: valOf('siteS3UrlStyle'),
      s3_storage_class: valOf('siteS3StorageClass'),
      s3_acl: valOf('siteS3Acl'),
      s3_sse_algorithm: valOf('siteS3Sse'),
      s3_sse_kms_key_id: valOf('siteS3KmsKey').trim(),
      s3_metadata: valOf('siteS3Metadata').trim(),
      s3_multipart_threshold: valOf('siteS3MultipartThreshold').trim(),
      s3_min_part_size: valOf('siteS3MinPartSize').trim(),
      s3_token_refresh: valOf('siteS3TokenRefresh'),
      s3_token_refresh_duration_secs: valOf('siteS3TokenRefreshDuration').trim(),
      s3_sts_endpoint: valOf('siteS3StsEndpoint').trim(),
      s3_request_payer: checkedOf('siteS3RequestPayer'),
      color: valOf('siteColor').trim(),
      note: valOf('siteNote').trim(),
      rdp_domain: valOf('siteRdpDomain').trim(),
      rdp_security: valOf('siteRdpSecurity'),
      rdp_app: valOf('siteRdpApp').trim(),
      rdp_color_depth: valOf('siteRdpColorDepth'),
      rdp_width: valOf('siteRdpWidth').trim(),
      rdp_height: valOf('siteRdpHeight').trim(),
      rdp_fullscreen: checkedOf('siteRdpFullscreen'),
      rdp_drive_redirection: checkedOf('siteRdpDrives'),
      rdp_compression: checkedOf('siteRdpCompression'),
      rdp_audio_mode: valOf('siteRdpAudioMode'),
      rdp_clipboard: checkedOf('siteRdpClipboard'),
      rdp_audio_capture: checkedOf('siteRdpAudioCapture'),
      rdp_drives: valOf('siteRdpDriveMappings').trim(),
      x2go_session_type: valOf('siteX2goSessionType'),
      x2go_command: valOf('siteX2goCommand').trim(),
      x2go_link: valOf('siteX2goLink'),
      x2go_pack: valOf('siteX2goPack'),
      preset: valOf('sitePreset').trim(),
      ...(sessionToken ? { s3_session_token: sessionToken } : {}),
      // Always sent (null clears): the input is loaded from the stored
      // expiry, so an unchanged form round-trips it, while clearing the
      // input deliberately drops it instead of resurrecting the old value.
      s3_session_token_expires_at: Number.isFinite(tokenExpiryMs) && tokenExpiryMs > 0 ? Math.floor(tokenExpiryMs) : null,
      tunnel_error: siteTunnelError,
    };
  }

  async function saveSite(): Promise<void> {
    const name = $('siteName')!.value.trim();
    if (!name) { toast(t('A site name is required.'), true); return; }
    const session = currentSiteForm();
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
    if (!result.success) { toastError(result.error, t('Cannot save the site.')); return; }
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
    if (!result.success) { toastError(result.error, t('Cannot copy the site.')); return; }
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
      toastError(result.error, t('Cannot rename the site.'));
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
    if (!result.success) { toastError(result.error, t('Cannot remove the site.')); return; }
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
    if (useAlt && local) {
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
      if (['rdp', 'x2go'].includes(openedProto)) openRemoteDesktop(result.tab.id);
      // A Telnet tab is an interactive terminal: there is no listing to load,
      // so the page opens the remote terminal straight away, the way a
      // desktop tab opens its viewer.
      else if (openedProto === 'telnet') openTerminal();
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
    toastError(result.error, t('Cannot connect.'));
    await refreshStatus();
  }

  // Refresh only a selected session actually replaced by import. Normal list
  // reloads must not discard a user's unsaved edits in the site form.
  function refreshImportedSite(names: string[]): void {
    if (!state.selectedSite || !names.some(name => name.toLowerCase() === state.selectedSite!.toLowerCase())) return;
    const selected = state.sessions.find(site => site.name?.toLowerCase() === state.selectedSite!.toLowerCase());
    if (selected) fillSiteForm(selected);
    else newSite();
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
    onSiteTunnelCredentialInput,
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
