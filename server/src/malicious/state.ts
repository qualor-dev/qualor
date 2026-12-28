import { eq, sql } from 'drizzle-orm';
import { z } from 'zod';
import type { Db, Executor } from '../db/client';
import { LOCKS } from '../db/locks';
import { instanceSettings } from '../db/schema';
import { MALWARE_ECOSYSTEMS, type MalwareType } from './ecosystems';

export const MALICIOUS_STATE_KEY = 'malicious_packages_state';

export const MALWARE_TYPES = Object.keys(MALWARE_ECOSYSTEMS) as MalwareType[];

/** Where the list of one ecosystem stands. */
export interface EcosystemState {
  source: 'official' | 'mirror' | 'upload' | null;
  /** The time of the newest change that is in the table, as OSV writes it. */
  cursor: string | null;
  /** The validator of the change list, and the address it is of. */
  etag: string | null;
  url: string | null;
  count: number | null;
  loadedAt: string | null;
  lastCheckAt: string | null;
  lastError: { code: string; message: string } | null;
  /** When an inventory first asked for this ecosystem. */
  requestedAt: string | null;
}

export type MaliciousState = Record<MalwareType, EcosystemState>;

const text = z.string().nullable().catch(null);
const ecosystemShape = z.object({
  source: z.enum(['official', 'mirror', 'upload']).nullable().catch(null),
  cursor: text,
  etag: text,
  url: text,
  count: z.number().int().nonnegative().nullable().catch(null),
  loadedAt: text,
  lastCheckAt: text,
  lastError: z.object({ code: z.string(), message: z.string() }).nullable().catch(null),
  requestedAt: text,
});

const recordOf = (value: unknown): Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};

/** Each entry reads on its own: a damaged one is its empty value, the others survive. */
export async function readMaliciousState(db: Executor): Promise<MaliciousState> {
  const [row] = await db
    .select({ value: instanceSettings.value })
    .from(instanceSettings)
    .where(eq(instanceSettings.key, MALICIOUS_STATE_KEY));
  const stored = recordOf(row?.value);
  return Object.fromEntries(
    MALWARE_TYPES.map((type) => [type, ecosystemShape.parse(recordOf(stored[type]))]),
  ) as MaliciousState;
}

/** Changes the state of one ecosystem, one writer at a time; inside a transaction until it ends. */
export async function updateMaliciousState(
  db: Db | Executor,
  type: MalwareType,
  change: (state: EcosystemState) => EcosystemState,
): Promise<EcosystemState> {
  return db.transaction(async (tx) => {
    await tx.execute(sql`SELECT pg_advisory_xact_lock(${LOCKS.maliciousPackages})`);
    const state = await readMaliciousState(tx);
    const next = change(state[type]);
    const value: MaliciousState = { ...state, [type]: next };
    await tx
      .insert(instanceSettings)
      .values({ key: MALICIOUS_STATE_KEY, value })
      .onConflictDoUpdate({
        target: instanceSettings.key,
        set: { value, updatedAt: sql`now()` },
      });
    return next;
  });
}
