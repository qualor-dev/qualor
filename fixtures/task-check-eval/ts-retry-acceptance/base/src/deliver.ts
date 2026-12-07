export type Send = (body: string) => Promise<{ status: number }>;

/** Sends the body once. */
export async function deliver(send: Send, body: string): Promise<number> {
  return (await send(body)).status;
}
