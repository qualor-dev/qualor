/** Limits and waits of connected mode (plan 0.18-4, Global Constraints). */
export const SERVER_WAIT_MS = 300;
export const REQUEST_TIMEOUT_MS = 15_000;
export const TOKEN_WAIT_MS = 30_000;
/** Profile rows older than this are refetched at the next rebind; the LSP runs no timer. */
export const PROFILE_MAX_AGE_MS = 600_000;
export const BRANCH_CHECK_MS = 5_000;
export const MAX_PATHS_PER_CALL = 20;
export const ISSUE_PAGE_LIMIT = 500;
export const MAX_ISSUE_PAGES = 20;
export const PLACEMENT_WINDOW = 20;
export const AI_DEADLINE_MS = 120_000;
/** Clamped by `retryAfterMs(h, 1_000, 10_000)`. */
export const AI_POLL_DEFAULT_MS = 2_000;
export const BACKOFF_MS: readonly number[] = [30_000, 60_000, 120_000, 300_000, 600_000];
export const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
/** The API's page maximum, so the project a user remembers is among the candidates. */
export const PICKER_LIMIT = 500;
export const MAX_MARKDOWN_CHARS = 65_536;
export const MAX_CACHED_PATHS = 500;
