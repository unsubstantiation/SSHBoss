/**
 * One description of what the shared frontend can do, whichever host embeds it.
 *
 * The same `ui/dist` bundle backs the Tauri desktop window and the experimental
 * Android app. Those hosts differ in what the *backend* can reach (native IPC,
 * Android Storage Access Framework, a foreground service, OS desktop
 * launchers), while the page has to look and behave the same. Keeping the list
 * here - instead of scattering `if (window.__TAURI_INTERNALS__)` through the
 * page - is what lets the parity test assert that every app exposes the same
 * feature surface.
 */

import type { HostCapabilitiesResponse, HostPlatform } from '../types/api.js';

export type { HostCapabilitiesResponse, HostPlatform };
export type HostCapabilities = HostCapabilitiesResponse;

const HOST_PLATFORMS = ['linux', 'windows', 'android', 'unknown'] as const;
const HOST_CAPABILITY_FLAGS = [
  'nativeIpc',
  'localRoots',
  'safTrees',
  'shareIntents',
  'foregroundTransfers',
  'fileDrop',
  'nativeFileDrop',
  'desktopLaunchers',
  'terminal',
  'backgroundTransfers',
  'sshAgent',
  'gssapi',
  'gssapiKex',
  'biometrics',
] as const satisfies readonly (keyof HostCapabilitiesResponse)[];

/**
 * Normalize the native host's capability response. Never use the WebView user
 * agent or a platform-name default to grant a native feature; absent or
 * malformed host data disables every integration until the host answers.
 */
export function hostCapabilities(response: unknown = null): HostCapabilities {
  if (!response || typeof response !== 'object' || Array.isArray(response)) {
    return unavailableHostCapabilities();
  }
  const candidate = response as Record<string, unknown>;
  if (candidate.transport !== 'tauri' ||
      !HOST_PLATFORMS.includes(candidate.platform as HostPlatform) ||
      !HOST_CAPABILITY_FLAGS.every(flag => typeof candidate[flag] === 'boolean')) {
    return unavailableHostCapabilities();
  }
  const platform = candidate.platform as HostPlatform;
  if (platform === 'unknown' && HOST_CAPABILITY_FLAGS.some(flag => candidate[flag] !== false)) {
    return unavailableHostCapabilities();
  }
  return {
    transport: 'tauri',
    platform,
    nativeIpc: candidate.nativeIpc as boolean,
    localRoots: candidate.localRoots as boolean,
    safTrees: candidate.safTrees as boolean,
    shareIntents: candidate.shareIntents as boolean,
    foregroundTransfers: candidate.foregroundTransfers as boolean,
    fileDrop: candidate.fileDrop as boolean,
    nativeFileDrop: candidate.nativeFileDrop as boolean,
    desktopLaunchers: candidate.desktopLaunchers as boolean,
    terminal: candidate.terminal as boolean,
    backgroundTransfers: candidate.backgroundTransfers as boolean,
    sshAgent: candidate.sshAgent as boolean,
    gssapi: candidate.gssapi as boolean,
    gssapiKex: candidate.gssapiKex as boolean,
    biometrics: candidate.biometrics as boolean,
  };
}

/**
 * Read the native profile through the page's existing request boundary. The
 * request callback is injected so this module stays independent of any host
 * transport implementation and can be tested without a WebView.
 */
export async function loadHostCapabilities(
  request: (path: string) => Promise<unknown>,
): Promise<HostCapabilities> {
  try {
    return hostCapabilities(await request('/api/host/capabilities'));
  } catch {
    return unavailableHostCapabilities();
  }
}

function unavailableHostCapabilities(): HostCapabilities {
  return {
    transport: 'tauri',
    platform: 'unknown',
    nativeIpc: false,
    localRoots: false,
    safTrees: false,
    shareIntents: false,
    foregroundTransfers: false,
    fileDrop: false,
    nativeFileDrop: false,
    desktopLaunchers: false,
    terminal: false,
    backgroundTransfers: false,
    sshAgent: false,
    gssapi: false,
    gssapiKex: false,
    biometrics: false,
  };
}

/**
 * Intended common workflows across the native apps. This list is a contract,
 * not runtime evidence that each workflow is fully wired; behavioral parity
 * still requires per-platform acceptance tests. Platform-specific host
 * integrations are reported separately below.
 */
export const SHARED_FEATURES = [
  'paneListings',
  'paneTransfer',
  'queueControl',
  'savedSites',
  'workspaces',
  'bookmarks',
  'editor',
  'search',
  'checksum',
  'synchronize',
  'keepUpToDate',
  'terminal',
  'serverMonitor',
  'preferences',
  'logs',
] as const;

export type SharedFeature = (typeof SHARED_FEATURES)[number];

/** Feature list an app must offer; identical for every host by design. */
export function sharedFeatureSet(): SharedFeature[] {
  return [...SHARED_FEATURES];
}

/**
 * True when a host difference is expected rather than a parity gap. Callers use
 * it to explain - never to hide - a disabled control.
 */
/** True when the host is the Android app. The one place UI code asks this question. */
export function isAndroidHost(caps: { platform?: string } | null | undefined): boolean {
  return !!caps && caps.platform === 'android';
}

export function hostDifferenceReason(
  capability: keyof HostCapabilities,
  caps: HostCapabilities,
): string | null {
  if (capability === 'safTrees' && !caps.safTrees) {
    return isAndroidHost(caps)
      ? 'Android folder grants are not available in this build.'
      : 'Folder grants require the Android Storage Access Framework.';
  }
  if (capability === 'shareIntents' && !caps.shareIntents) {
    return 'File sharing from other apps is not integrated in this build.';
  }
  if (capability === 'biometrics' && !caps.biometrics) {
    return 'Biometric unlock is not available in this build; use the vault password.';
  }
  if ((capability === 'foregroundTransfers' || capability === 'backgroundTransfers') && !caps[capability]) {
    return 'Background transfer support is not available in this build.';
  }
  if (capability === 'nativeFileDrop' && !caps.nativeFileDrop) {
    return 'Operating-system file drops require a native desktop window.';
  }
  if (capability === 'desktopLaunchers' && !caps.desktopLaunchers) {
    return 'Remote desktop viewers require a supported native launcher integration.';
  }
  if (capability === 'sshAgent' && !caps.sshAgent) {
    return 'SSH agent authentication is not available on this build; use a private key file instead.';
  }
  if (capability === 'gssapi' && !caps.gssapi) {
    return 'Kerberos (GSSAPI) authentication needs a Linux Kerberos runtime or Windows SSPI; this build cannot use these settings.';
  }
  if (capability === 'gssapiKex' && !caps.gssapiKex) {
    return 'GSSAPI key exchange is not supported; leave it off or the connection is refused.';
  }
  return null;
}

/**
 * Local actions the granted-folder bridge cannot perform. Listing, creating,
 * renaming, deleting, editing, reading properties, copying, moving,
 * transferring and synchronizing inside a granted folder work through
 * `LocalFs` or staged temporary files; these need a plain filesystem path
 * (symlinks cannot point into a `content://` tree, and POSIX modes do not
 * exist there), so the backend refuses them with a message that names the
 * limitation - and the page asks here first so it does not offer a control
 * that could only fail.
 */
export type SafLimitedAction =
  | 'permissions'
  | 'symlink';

/**
 * The reason a local action is not offered for `path`, or null when the path
 * is not a granted Android folder. The wording mirrors the service's own
 * refusals (`saf_unsupported` plus the bridge's permissions message) so the
 * page and the backend tell one story; an unknown action still gets the
 * generic limitation rather than silence.
 */
export function safLimitationReason(
  action: SafLimitedAction,
  path: string | null | undefined,
): string | null {
  if (typeof path !== 'string' || !path.startsWith('content://')) {
    return null;
  }
  switch (action) {
    case 'permissions':
      return 'POSIX permissions do not exist on a granted Android folder.';
    case 'symlink':
      return 'Creating symbolic links needs a folder in app storage, not a granted Android folder.';
    default:
      return 'This action needs a folder in app storage, not a granted Android folder.';
  }
}
