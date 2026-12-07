import { delayMs } from './backoff';

export type Send = (body: string) => Promise<{ status: number }>;

const MAX_RETRIES = 3;

/** Sends the body; a network error or a 5xx answer is tried again, up to MAX_RETRIES times. */
export async function deliver(
  send: Send,
  body: string,
  sleep: (ms: number) => Promise<void>,
  delay: (retry: number) => number = delayMs,
): Promise<number> {
  for (let retry = 1; ; retry += 1) {
    let status = 0;
    try {
      status = (await send(body)).status;
    } catch {
      status = 0;
    }
    const failed = status === 0 || status >= 500;
    if (!failed || retry > MAX_RETRIES) return status;
    await sleep(delay(retry));
  }
}
