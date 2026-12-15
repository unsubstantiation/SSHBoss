/** Small error-formatting utilities shared by UI controllers. */

/** Returns an Error's message (or an equivalent message property) without the `Error:` prefix. */
export function thrownMessage(error: unknown): string {
  if (error && typeof error === 'object' && 'message' in error) {
    const message = (error as { message?: unknown }).message;
    if (message !== undefined && message !== null) return String(message);
  }
  return String(error);
}
