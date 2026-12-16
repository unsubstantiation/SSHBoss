// Compile-time half of the Rust/TypeScript wire-contract fixture. The Rust
// test in `sshboss-types` deserializes the same JSON into the production DTOs,
// so a required field cannot be added, removed, or renamed on only one side.
// The casts below only narrow JSON's widened string literals to the same
// protocol/transfer unions the wire format uses; object shape is still checked.

import contract from '../../../fixtures/api/status-contract.json';
import hostCapabilitiesContract from '../../../fixtures/api/host-capabilities-contract.json';
import localFilesContract from '../../../fixtures/api/local-files-contract.json';
import transfersContract from '../../../fixtures/api/transfers-contract.json';
import type {
  HostCapabilitiesResponse,
  HostPlatform,
  LocalListResponse,
  LocalRootEntry,
  LocalRootsResponse,
  SessionConfig,
  StatusResponse,
  TabSummary,
  TransfersListResponse,
  UserPreferences,
} from './api.js';

export const userPreferencesContract = {
  ...contract.user_preferences,
  transfer: contract.user_preferences.transfer as UserPreferences['transfer'],
} satisfies UserPreferences;

export const tabSummaryContract = {
  ...contract.tab_summary,
  protocol: contract.tab_summary.protocol as TabSummary['protocol'],
  session: {
    ...contract.tab_summary.session,
    protocol: contract.tab_summary.session.protocol as SessionConfig['protocol'],
  },
} satisfies TabSummary;

export const statusResponseContract = {
  ...contract.status_response,
  tabs: [tabSummaryContract],
  local_roots: contract.status_response.local_roots.map(root => ({
    ...root,
    kind: root.kind as LocalRootEntry['kind'],
  })),
  preferences: userPreferencesContract,
} satisfies StatusResponse;

export const hostCapabilitiesContracts = {
  linux: {
    ...hostCapabilitiesContract.profiles.linux,
    transport: 'tauri' as const,
    platform: 'linux' as HostPlatform,
  },
  windows: {
    ...hostCapabilitiesContract.profiles.windows,
    transport: 'tauri' as const,
    platform: 'windows' as HostPlatform,
  },
  android: {
    ...hostCapabilitiesContract.profiles.android,
    transport: 'tauri' as const,
    platform: 'android' as HostPlatform,
  },
} satisfies Record<'linux' | 'windows' | 'android', HostCapabilitiesResponse>;

export const localRootsResponseContract = {
  roots: localFilesContract.roots_response.roots.map(root => ({
    ...root,
    kind: root.kind as LocalRootEntry['kind'],
  })),
} satisfies LocalRootsResponse;

export const localListResponseContract =
  localFilesContract.local_list_response satisfies LocalListResponse;

export const transfersListResponseContract =
  transfersContract.transfers_response satisfies TransfersListResponse;
