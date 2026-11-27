/** Restart budget: `max` restarts inside `windowMs`; the next crash stops the client. */
export class RestartPolicy {
  private crashes: number[] = [];

  constructor(
    private readonly now: () => number,
    private readonly max = 4,
    private readonly windowMs = 180_000,
  ) {}

  onClosed(): 'restart' | 'stop' {
    const t = this.now();
    this.crashes = this.crashes.filter((c) => t - c < this.windowMs);
    this.crashes.push(t);
    return this.crashes.length > this.max ? 'stop' : 'restart';
  }

  reset(): void {
    this.crashes = [];
  }
}
