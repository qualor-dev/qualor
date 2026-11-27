export class Throttle {
  private last: number | null = null;

  constructor(
    private readonly now: () => number,
    private readonly minGapMs: number,
  ) {}

  /** True, and starts a new gap, when at least minGapMs passed since the last true. */
  allow(): boolean {
    const at = this.now();
    if (this.last !== null && at - this.last < this.minGapMs) return false;
    this.last = at;
    return true;
  }
}
