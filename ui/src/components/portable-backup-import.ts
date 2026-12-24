import { renderPortableBackupReview, type PortableCategoryPreview, type PortableCategoryChoice } from './portable-backup-review.js';

interface ReviewResponse { success?: boolean; error?: unknown; revision?: string; categories?: PortableCategoryPreview[] }
interface CommitResponse { success?: boolean; error?: unknown }

/** A review is bound to the exact encrypted file and destination revision; the server authenticates the password again. */
export function createPortableBackupImport(deps: {
  container: HTMLElement;
  t(key: string): string;
  apiPost<T>(path: string, body: Record<string, unknown>): Promise<T>;
}) {
  let state: { base64: string; revision: string; categories: PortableCategoryPreview[]; choices(): Record<string, PortableCategoryChoice> } | null = null;
  let generation = 0;
  let committing = false;
  function clear(): void {
    generation++;
    state = null;
    deps.container.replaceChildren();
  }
  async function review(base64: string, password: string): Promise<void> {
    clear();
    const requestGeneration = generation;
    const response = await deps.apiPost<ReviewResponse>('/api/backup/review', { data_base64: base64, password });
    if (requestGeneration !== generation) throw new Error(deps.t('The review was cancelled.'));
    if (!response?.success || !response.revision || !Array.isArray(response.categories)) {
      throw new Error(response?.error ? String(response.error) : deps.t('The backup could not be read.'));
    }
    const view = renderPortableBackupReview(deps.container, response.categories, deps.t);
    state = { base64, revision: response.revision, categories: response.categories, choices: view.choices };
  }
  async function commit(base64: string, password: string): Promise<string[]> {
    if (!state || state.base64 !== base64) {
      clear();
      throw new Error(deps.t('The backup file or password changed. Read the backup again before importing.'));
    }
    if (committing) throw new Error(deps.t('A backup restore is already in progress.'));
    const requestGeneration = generation;
    const choices = state.choices();
    const sessions = state.categories.find((category) => category.name === 'sessions');
    const choice = choices.sessions;
    const affected = sessions?.items.filter((item) => {
      if (choice?.action === 'replace') return item.kind === 'conflict' || item.kind === 'destination_only';
      return choice?.action === 'merge' && item.kind === 'conflict' && choice.conflicts[item.name] === 'use_imported';
    }).map((item) => item.name) || [];
    committing = true;
    try {
      const response = await deps.apiPost<CommitResponse>('/api/backup/commit', {
        data_base64: base64, password, revision: state.revision, choices,
      });
      if (!response?.success) throw new Error(response?.error ? String(response.error) : deps.t('Import failed.'));
      return affected;
    } finally {
      committing = false;
      // A transport error can mean publication occurred despite the lost reply.
      // Never reuse that review, and do not clear a newer review.
      if (requestGeneration === generation) clear();
    }
  }
  return { clear, review, commit };
}

/** The review of one dialog, built when first needed inside the element `containerId`. */
export function lazyPortableBackupImport(
  getDoc: () => Document,
  containerId: string,
  deps: Omit<Parameters<typeof createPortableBackupImport>[0], 'container'>,
) {
  let review: ReturnType<typeof createPortableBackupImport> | null = null;
  return {
    get(): ReturnType<typeof createPortableBackupImport> {
      if (!review) {
        const container = getDoc().getElementById(containerId);
        if (!container) throw new Error(deps.t('Backup review is unavailable.'));
        review = createPortableBackupImport({ container, ...deps });
      }
      return review;
    },
    /** Forgets what was reviewed, when anything was. */
    clear(): void {
      review?.clear();
    },
  };
}
