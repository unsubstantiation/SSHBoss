// Compile-time half of the Rust/TypeScript wire-contract fixture. The Rust
// test in `sshboss-types` deserializes the same JSON into the production DTOs,
// so a required field cannot be added, removed, or renamed on only one side.
// The casts below only narrow JSON's widened string literals to the same
// protocol/transfer unions the wire format uses; object shape is still checked.

import contract from '../../../fixtures/api/status-contract.json';
import type {
  LocalRootEntry,
  SessionConfig,
  StatusResponse,
  TabSummary,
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