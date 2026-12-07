package dev.acme.api;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

class RateLimiterTest {
  private final AtomicLong now = new AtomicLong(1_000);

  @Test
  void refusesCallsOverTheLimit() {
    RateLimiter limiter = new RateLimiter(2, 1_000, now::get);
    assertEquals(0, limiter.tryAcquire());
    assertEquals(0, limiter.tryAcquire());
    assertEquals(1_000, limiter.tryAcquire());
    now.addAndGet(400);
    assertEquals(600, limiter.tryAcquire());
  }

  @Test
  void startsANewWindowWhenTheOldOneEnds() {
    RateLimiter limiter = new RateLimiter(1, 1_000, now::get);
    assertEquals(0, limiter.tryAcquire());
    assertEquals(1_000, limiter.tryAcquire());
    now.addAndGet(1_000);
    assertEquals(0, limiter.tryAcquire());
  }
}
