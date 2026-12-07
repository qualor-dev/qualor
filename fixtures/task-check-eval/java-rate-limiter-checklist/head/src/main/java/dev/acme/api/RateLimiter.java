package dev.acme.api;

import java.util.function.LongSupplier;

/** Lets a client make at most `limit` calls in each window of `windowMs` milliseconds. */
public final class RateLimiter {
  private final int limit;
  private final long windowMs;
  private final LongSupplier clock;
  private long windowStart;
  private int used;

  public RateLimiter(int limit, long windowMs, LongSupplier clock) {
    this.limit = limit;
    this.windowMs = windowMs;
    this.clock = clock;
    this.windowStart = clock.getAsLong();
  }

  /** Returns 0 when the call may go ahead, otherwise the milliseconds until the window ends. */
  public synchronized long tryAcquire() {
    long now = clock.getAsLong();
    if (now - windowStart >= windowMs) {
      windowStart = now;
      used = 0;
    }
    if (used < limit) {
      used++;
      return 0;
    }
    return windowStart + windowMs - now;
  }
}
